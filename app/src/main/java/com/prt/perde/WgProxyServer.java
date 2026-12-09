/*
 * Perde - Android VPN / gizlilik uygulamasi
 * Copyright (c) 2026 Ulas Cavusoglu. Tum haklari saklidir.
 *
 * Lisans: GNU GPL-3.0 (bkz. LICENSE) veya ticari lisans (COMMERCIAL-LICENSE.md).
 * Kapalı kaynakli ticari kullanim, lisanssiz marka/dergi kullanimi veya bu
 * kodun ucuncu taraf model egitimi icin veri seti olarak kullanilmasi
 * telif hakki ihlalidir; hak sahibi yasal haklarini kullanir.
 */
package com.prt.perde;

import android.util.Log;

import java.io.ByteArrayOutputStream;
import java.io.EOFException;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.DatagramPacket;
import java.net.DatagramSocket;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;

/**
 * VPN çıkışı için SOCKS5 sunucusu (127.0.0.1:9051).
 * Faz 1: bağlantılar direkt (korumalı soketlerle) açılır; çift çıkış
 * yönlendirmesini (Tor vs Proxy) kanıtlamak için.
 * Faz 2: dialer, kullanıcı-alanı WireGuard (Go/netstack) ile değişecek;
 * arayüz aynı kalacak.
 */
public class WgProxyServer {
    private static final String TAG = "WgProxy";
    public static final int PORT = 9051;

    private volatile boolean running = false;
    private ServerSocket serverSocket;
    private DatagramSocket udpRelay;
    private Thread acceptThread;
    private final ExecutorService pool = Executors.newCachedThreadPool(r -> {
        Thread t = new Thread(r, "WgProxyConn");
        t.setDaemon(true);
        return t;
    });

    /** Çıkış dialer'ı: Faz 1 direkt, Faz 2'de WG netstack bağlanacak. */
    public interface EgressDialer {
        Socket dialTcp(InetAddress addr, int port) throws IOException;
        DatagramSocket dialUdp() throws IOException;
    }

    private volatile EgressDialer dialer = new EgressDialer() {
        @Override
        public Socket dialTcp(InetAddress addr, int port) throws IOException {
            Socket s = new Socket();
            s.connect(new InetSocketAddress(addr, port), 15000);
            return s;
        }

        @Override
        public DatagramSocket dialUdp() throws IOException {
            return new DatagramSocket();
        }
    };

    public void setDialer(EgressDialer d) {
        if (d != null) dialer = d;
    }

    /** Zincir SOCKS portlari: WG (Go) ve I2P (i2pd). 0 = kapali. */
    public volatile int fallbackSocksPort = 0;
    public volatile int i2pSocksPort = 0;

    /** Ust SOCKS'e zincir baglanti kurar; basariliysa tunellenmis soket doner. */
    private Socket chainConnect(int socksPort, String host, int port, boolean isDomain) throws IOException {
        Socket s = new Socket();
        s.connect(new InetSocketAddress(InetAddress.getByName("127.0.0.1"), socksPort), 10000);
        OutputStream o = s.getOutputStream();
        InputStream in = s.getInputStream();
        o.write(new byte[]{5, 1, 0});
        o.flush();
        byte[] greet = new byte[2];
        readFullyStatic(in, greet);
        if (greet[0] != 5 || greet[1] != 0) {
            s.close();
            throw new IOException("chain greeting fail");
        }
        ByteArrayOutputStream req = new ByteArrayOutputStream();
        req.write(new byte[]{5, 1, 0});
        if (isDomain) {
            byte[] hb = host.getBytes(java.nio.charset.StandardCharsets.UTF_8);
            req.write(3);
            req.write(hb.length);
            req.write(hb);
        } else {
            req.write(1);
            req.write(InetAddress.getByName(host).getAddress());
        }
        req.write((port >> 8) & 0xFF);
        req.write(port & 0xFF);
        o.write(req.toByteArray());
        o.flush();
        byte[] rep = new byte[4];
        readFullyStatic(in, rep);
        if (rep[1] != 0) {
            s.close();
            throw new IOException("chain reply " + rep[1]);
        }
        int atyp = rep[3] & 0xFF;
        int skip = atyp == 1 ? 4 : atyp == 4 ? 16 : 0;
        if (atyp == 3) {
            int len = in.read();
            if (len < 0) throw new IOException("chain reply eof");
            skip = len;
        }
        byte[] rest = new byte[skip + 2];
        readFullyStatic(in, rest);
        return s;
    }

    private static void readFullyStatic(InputStream in, byte[] b) throws IOException {
        int off = 0;
        while (off < b.length) {
            int n = in.read(b, off, b.length - off);
            if (n < 0) throw new EOFException();
            off += n;
        }
    }

    public synchronized boolean start() {
        if (running) return true;
        try {
            serverSocket = new ServerSocket(PORT, 50, InetAddress.getByName("127.0.0.1"));
            udpRelay = new DatagramSocket(0, InetAddress.getByName("127.0.0.1"));
            running = true;
            acceptThread = new Thread(this::acceptLoop, "WgProxyAccept");
            acceptThread.setDaemon(true);
            acceptThread.start();
            new Thread(this::udpRelayLoop, "WgProxyUdp").start();
            Log.i(TAG, "SOCKS5 proxy hazır (:" + PORT + ")");
            return true;
        } catch (Exception e) {
            Log.e(TAG, "proxy baslatilamadi", e);
            stop();
            return false;
        }
    }

    public synchronized void stop() {
        running = false;
        try { if (serverSocket != null) serverSocket.close(); } catch (Exception ignored) { }
        try { if (udpRelay != null) udpRelay.close(); } catch (Exception ignored) { }
        serverSocket = null;
        udpRelay = null;
    }

    public boolean isRunning() {
        return running;
    }

    private void acceptLoop() {
        while (running) {
            try {
                Socket s = serverSocket.accept();
                pool.execute(() -> handleTcp(s));
            } catch (Exception e) {
                if (!running) break;
            }
        }
    }

    private void handleTcp(Socket client) {
        Socket upstream = null;
        try {
            InputStream in = client.getInputStream();
            OutputStream out = client.getOutputStream();
            int ver = in.read();
            if (ver != 5) return;
            int n = in.read();
            if (n < 0) return;
            byte[] methods = readFully(in, n);
            if (methods == null) return;
            out.write(new byte[]{5, 0});
            out.flush();
            ParsedRequest req = readRequest(in);
            if (req == null) {
                writeReply(out, 7);
                return;
            }
            if (req.cmd == 3) { // UDP ASSOCIATE
                handleUdpAssociate(client, out, req);
                return;
            }
            if (req.cmd != 1) {
                writeReply(out, 7);
                return;
            }
            try {
                String hostStr = req.host != null ? req.host
                        : (req.addr != null ? req.addr.getHostAddress() : null);
                boolean toI2p = hostStr != null && hostStr.toLowerCase(java.util.Locale.ROOT).endsWith(".i2p");
                if (toI2p && i2pSocksPort > 0) {
                    upstream = chainConnect(i2pSocksPort, hostStr, req.port, true);
                } else if (fallbackSocksPort > 0 && req.addr != null) {
                    upstream = chainConnect(fallbackSocksPort, req.addr.getHostAddress(), req.port, false);
                } else if (req.addr != null) {
                    upstream = dialer.dialTcp(req.addr, req.port);
                } else {
                    writeReply(out, 5);
                    return;
                }
            } catch (Exception e) {
                writeReply(out, 5);
                return;
            }
            writeReply(out, 0);
            final Socket up = upstream;
            Thread t1 = new Thread(() -> pipe(client, up), "WgProxyPipe1");
            Thread t2 = new Thread(() -> pipe(up, client), "WgProxyPipe2");
            t1.setDaemon(true);
            t2.setDaemon(true);
            t1.start();
            t2.start();
            t1.join();
            try { client.close(); } catch (Exception ignored) { }
            try { up.close(); } catch (Exception ignored) { }
            return;
        } catch (Exception ignored) {
        } finally {
            try { client.close(); } catch (Exception ignored) { }
            if (upstream != null) {
                try { upstream.close(); } catch (Exception ignored) { }
            }
        }
    }

    private void handleUdpAssociate(Socket client, OutputStream out, ParsedRequest req) throws IOException {
        InetAddress bound = InetAddress.getByName("127.0.0.1");
        int port = udpRelay.getLocalPort();
        writeReplyAddr(out, 0, bound, port);
        // TCP bağlantısı açık kaldıkça associate yaşar (SOCKS5 kuralı)
        byte[] buf = new byte[1024];
        try {
            while (running && client.getInputStream().read(buf) >= 0) {
                // istemci TCP'yi kapatınca döngü biter; veri yok sayılır
            }
        } catch (Exception ignored) {
        }
    }

    // ---- UDP relay ----
    private final ConcurrentHashMap<String, UdpSession> udpSessions = new ConcurrentHashMap<>();

    private static class UdpSession {
        DatagramSocket out;
        InetSocketAddress clientAddr;
        InetAddress destAddr;
        int destPort;
    }

    private void udpRelayLoop() {
        byte[] buf = new byte[65535];
        while (running) {
            try {
                DatagramPacket pkt = new DatagramPacket(buf, buf.length);
                udpRelay.receive(pkt);
                byte[] data = java.util.Arrays.copyOf(pkt.getData(), pkt.getLength());
                InetSocketAddress from = new InetSocketAddress(pkt.getAddress(), pkt.getPort());
                pool.execute(() -> handleUdpFromClient(data, from));
            } catch (Exception e) {
                if (!running) break;
            }
        }
    }

    private void handleUdpFromClient(byte[] data, InetSocketAddress clientAddr) {
        try {
            if (data.length < 4) return;
            // RSV(2) FRAG(1) ATYP(1) ...
            int frag = data[2] & 0xFF;
            if (frag != 0) return;
            int off = 3;
            int atyp = data[off++] & 0xFF;
            InetAddress dest;
            if (atyp == 1) {
                dest = InetAddress.getByAddress(java.util.Arrays.copyOfRange(data, off, off + 4));
                off += 4;
            } else if (atyp == 3) {
                int len = data[off++] & 0xFF;
                String host = new String(data, off, len, StandardCharsets.UTF_8);
                off += len;
                dest = InetAddress.getByName(host);
            } else if (atyp == 4) {
                dest = InetAddress.getByAddress(java.util.Arrays.copyOfRange(data, off, off + 16));
                off += 16;
            } else {
                return;
            }
            int dport = ((data[off] & 0xFF) << 8) | (data[off + 1] & 0xFF);
            off += 2;
            int payloadOff = off;
            int payloadLen = data.length - off;
            String key = dest.getHostAddress() + ":" + dport;
            UdpSession sess = udpSessions.get(key);
            if (sess == null) {
                sess = new UdpSession();
                sess.out = dialer.dialUdp();
                sess.clientAddr = clientAddr;
                sess.destAddr = dest;
                sess.destPort = dport;
                udpSessions.put(key, sess);
                final UdpSession fs = sess;
                new Thread(() -> udpReplyLoop(fs), "WgProxyUdpReply").start();
            }
            sess.out.send(new DatagramPacket(data, payloadOff, payloadLen, dest, dport));
        } catch (Exception ignored) {
        }
    }

    private void udpReplyLoop(UdpSession sess) {
        byte[] buf = new byte[65535];
        try {
            while (running) {
                DatagramPacket pkt = new DatagramPacket(buf, buf.length);
                sess.out.receive(pkt);
                byte[] payload = java.util.Arrays.copyOf(pkt.getData(), pkt.getLength());
                ByteArrayOutputStream head = new ByteArrayOutputStream();
                head.write(0); head.write(0); head.write(0);
                byte[] ip = sess.destAddr.getAddress();
                if (ip.length == 4) {
                    head.write(1);
                    head.write(ip);
                } else {
                    head.write(4);
                    head.write(ip);
                }
                head.write((sess.destPort >> 8) & 0xFF);
                head.write(sess.destPort & 0xFF);
                byte[] hb = head.toByteArray();
                byte[] msg = new byte[hb.length + payload.length];
                System.arraycopy(hb, 0, msg, 0, hb.length);
                System.arraycopy(payload, 0, msg, hb.length, payload.length);
                udpRelay.send(new DatagramPacket(msg, msg.length, sess.clientAddr));
            }
        } catch (Exception ignored) {
        } finally {
            try { sess.out.close(); } catch (Exception ignored) { }
        }
    }

    private static class ParsedRequest {
        int cmd;
        InetAddress addr;
        String host;
        int port;
    }

    private ParsedRequest readRequest(InputStream in) throws IOException {
        int ver = in.read();
        int cmd = in.read();
        int rsv = in.read();
        int atyp = in.read();
        if (ver != 5 || cmd < 0 || atyp < 0) return null;
        InetAddress addr;
        String host = null;
        if (atyp == 1) {
            byte[] ip = readFully(in, 4);
            if (ip == null) return null;
            addr = InetAddress.getByAddress(ip);
        } else if (atyp == 3) {
            int len = in.read();
            if (len <= 0) return null;
            byte[] h = readFully(in, len);
            if (h == null) return null;
            host = new String(h, StandardCharsets.UTF_8);
            try { addr = InetAddress.getByName(host); } catch (Exception ignored) { addr = null; }
        } else if (atyp == 4) {
            byte[] ip = readFully(in, 16);
            if (ip == null) return null;
            addr = InetAddress.getByAddress(ip);
        } else {
            return null;
        }
        int p1 = in.read();
        int p2 = in.read();
        if (p1 < 0 || p2 < 0) return null;
        ParsedRequest r = new ParsedRequest();
        r.cmd = cmd;
        r.addr = addr;
        r.host = host;
        r.port = (p1 << 8) | p2;
        return r;
    }

    private static byte[] readFully(InputStream in, int n) throws IOException {
        byte[] b = new byte[n];
        int off = 0;
        while (off < n) {
            int r = in.read(b, off, n - off);
            if (r < 0) throw new EOFException();
            off += r;
        }
        return b;
    }

    private static void writeReply(OutputStream out, int status) throws IOException {
        writeReplyAddr(out, status, InetAddress.getByName("127.0.0.1"), 0);
    }

    private static void writeReplyAddr(OutputStream out, int status, InetAddress addr, int port) throws IOException {
        ByteArrayOutputStream b = new ByteArrayOutputStream();
        b.write(5);
        b.write(status);
        b.write(0);
        byte[] ip = addr.getAddress();
        if (ip.length == 4) {
            b.write(1);
            b.write(ip);
        } else {
            b.write(4);
            b.write(ip);
        }
        b.write((port >> 8) & 0xFF);
        b.write(port & 0xFF);
        out.write(b.toByteArray());
        out.flush();
    }

    private static void pipe(Socket from, Socket to) {
        try {
            InputStream in = from.getInputStream();
            OutputStream out = to.getOutputStream();
            byte[] buf = new byte[16384];
            int n;
            while ((n = in.read(buf)) >= 0) {
                if (n == 0) continue;
                out.write(buf, 0, n);
                out.flush();
            }
        } catch (Exception ignored) {
        } finally {
            try { from.close(); } catch (Exception ignored) { }
            try { to.close(); } catch (Exception ignored) { }
        }
    }
}
