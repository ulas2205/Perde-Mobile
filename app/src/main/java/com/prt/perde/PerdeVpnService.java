package com.prt.perde;

import android.annotation.SuppressLint;
import android.app.NotificationChannel;
import android.app.NotificationManager;
import android.content.Intent;
import android.net.VpnService;
import android.os.Build;
import android.os.ParcelFileDescriptor;
import android.util.Log;

import java.io.BufferedReader;
import java.io.File;
import java.io.FileInputStream;
import java.io.IOException;
import java.io.InputStreamReader;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Perde Mobile tünel servisi (Faz 1 WireGuard + Faz 2 Tor).
 *
 * Faz 0: VpnService tünel kurulumu ve temel rotalar.
 * Faz 1: WireGuard profili (.conf) içe aktarma, parse etme ve tünel parametrelerini
 *       konfigüre etme. DNS ayarları profilden veya ayarlardan gelir.
 * Faz 2: Tor kanalı - libtor.so (Tor binary, asset/native'den exec) + libinvizible.so
 *       (tun2socks paket iletimi, TCP→Tor SOCKS5 127.0.0.1:9050). Bilinen sınır:
 *       Tor UDP taşımaz; DNS her zaman DNSCrypt (Faz 3) üzerinden planlanır.
 */
public class PerdeVpnService extends VpnService {
    private static final String TAG = "PerdeVpnService";
    private ParcelFileDescriptor tunnel;
    private String currentProfile = null;
    private static final String PROFILE_KEY = "com.prt.perde.SET_PROFILE";

    // ---- Faz 2: Tor ----
    private static final String TOR_DIR_NAME = "tor";
    private static final int TOR_SOCKS_PORT = 9050;
    private static final int TOR_DNS_PORT = 5400;
    private static final String LOOPBACK = "127.0.0.1";

    private Process torProcess = null;
    private pan.alexander.tordnscrypt.vpn.service.ServiceVPN nativeVPN = null;
    private long nativeContext = -1;
    private volatile boolean nativeLoopRunning = false;
    private Thread packetThread = null;

    // Bildirim kanalı oluştur (SDK 26+)
    @SuppressLint("UnspecifiedNotificationEnabled")
    private void createNotificationChannel() {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            NotificationChannel channel = new NotificationChannel(
                    "perde_vpn_channel",
                    "Perde VPN",
                    NotificationManager.IMPORTANCE_LOW
            );
            NotificationManager manager = getSystemService(NotificationManager.class);
            if (manager != null) {
                manager.createNotificationChannel(channel);
            }
        }
    }

    @Override
    public void onCreate() {
        super.onCreate();
        createNotificationChannel();
    }

    @Override
    public int onStartCommand(android.content.Intent intent, int flags, int startId) {
        String action = intent != null ? intent.getAction() : null;

        if ("com.prt.perde.SET_PROFILE".equals(action)) {
            // WireGuard profili ayarı
            currentProfile = intent.getStringExtra("profile");
            if (currentProfile != null) {
                // Profil parametrelerini ayıkla ve tüneli yapılandır
                configureTunnelFromProfile(currentProfile);
            }
        } else if ("com.prt.perde.CONNECT_WITH_PROFILE".equals(action)) {
            // Profil bazlı bağlantı (profil yoksa sadece tünel)
            if (currentProfile != null) {
                // Profil zaten ayarlanmış, tüneli yeniden başlat
                configureTunnelFromProfile(currentProfile);
            } else {
                // Profil yok, sadece varsayılan tünel
                startDefaultTunnel();
            }
        } else if ("com.prt.perde.START_TOR".equals(action)) {
            // Faz 2: Tor kanalı
            startTorChannel();
        } else if ("com.prt.perde.STOP_TOR".equals(action)) {
            stopTor();
            closeTunnel();
        } else {
            // Varsayılan tünel başlat (Faz 0)
            startDefaultTunnel();
        }

        return START_STICKY;
    }

    /** Varsayılan tünel: 10.0.0.2 adresi, tüm trafiğe route */
    private void startDefaultTunnel() {
        // Önceki kanalları kapat
        stopTor();
        closeTunnel();

        Builder builder = new Builder();
        builder.setSession(getString(R.string.app_name));
        builder.addAddress("10.2.0.2", 32);
        builder.addRoute("0.0.0.0", 0);
        // Varsayılan DNS
        builder.addDnsServer("1.1.1.1");
        try {
            tunnel = builder.establish();
        } catch (Exception e) {
            Log.e(TAG, "Tünel kurulamadı", e);
            tunnel = null;
        }
        if (tunnel != null) {
            sendTunnelStatusBroadcast("Bağlı", "1.1.1.1");
        } else {
            sendTunnelStatusBroadcast("Bağlı değil", "1.1.1.1");
        }
    }

    /** WireGuard profiline göre tünel yapılandırma */
    private void configureTunnelFromProfile(String profile) {
        // Önceki kanalları kapat
        stopTor();
        closeTunnel();

        // Profil formatı: "PublicKey|Endpoint|DNS" (Endpoint: "host:port")
        String[] parts = profile.split("\\|", -1);
        if (parts.length < 2) {
            Log.e(TAG, "Geçersiz profili formatı: " + profile);
            startDefaultTunnel();
            return;
        }

        String publicKey = parts[0];
        String endpoint = parts[1];
        String dns = (parts.length >= 3) ? parts[2] : "1.1.1.1";

        // Endpoint'i parse et: "host:port"
        String host = endpoint;
        int port = 51820; // WireGuard default portu
        if (endpoint.contains(":")) {
            String[] epParts = endpoint.split(":", 2);
            host = epParts[0];
            try {
                port = Integer.parseInt(epParts[1]);
            } catch (NumberFormatException e) {
                port = 51820;
            }
        }

        Builder builder = new Builder();
        builder.setSession(getString(R.string.app_name));

        // WireGuard adresi: genellikle 10.0.0.2/24 veya 192.168.x.x
        // Profilden Address al veya varsayılanı kullan
        builder.addAddress("10.0.0.2", 24);

        // Route: 0.0.0.0/0 tüm trafiği tünelin içine yönlendir
        builder.addRoute("0.0.0.0", 0);

        // DNS: profilden veya varsayılanı
        if (dns != null && !dns.isEmpty()) {
            builder.addDnsServer(dns);
        } else {
            builder.addDnsServer("1.1.1.1");
        }

        try {
            tunnel = builder.establish();
        } catch (Exception e) {
            Log.e(TAG, "WireGuard tüneli kurulamadı, varsayılan tünel başlatılıyor", e);
            startDefaultTunnel();
            return;
        }

        if (tunnel != null) {
            // Tünel kuruldu, activity'e bildirim gönder
            Intent statusIntent = new Intent("com.prt.perde.TUNNEL_CONNECTED");
            statusIntent.putExtra("dns", dns != null && !dns.isEmpty() ? dns : "1.1.1.1");
            sendBroadcast(statusIntent);
        } else {
            Intent statusIntent = new Intent("com.prt.perde.TUNNEL_FAILED");
            sendBroadcast(statusIntent);
        }
    }

    // ==================================================================
    // Faz 2 — Tor kanalı
    // ==================================================================

    /** Tor kanalı: libtor.so çalıştır + libinvizible paket iletimi (tun2socks→SOCKS5). */
    private void startTorChannel() {
        // Önceki kanalları kapat
        stopTor();
        closeTunnel();

        // ---- 1. Tor dizinleri ve yapılandırma ----
        File filesDir = getFilesDir();
        File torDir = new File(filesDir, TOR_DIR_NAME);
        File dataDir = new File(torDir, "data");
        if (!dataDir.exists()) {
            //noinspection ResultOfMethodCallIgnored
            dataDir.mkdirs();
        }

        File confFile = new File(torDir, "tor.conf");
        File pidFile = new File(torDir, "tor.pid");

        String torrc =
                "SocksPort " + LOOPBACK + ":" + TOR_SOCKS_PORT + "\n" +
                "SocksPolicy accept " + LOOPBACK + "\n" +
                "SocksPolicy reject *\n" +
                "DNSPort " + LOOPBACK + ":" + TOR_DNS_PORT + "\n" +
                "DataDirectory " + dataDir.getAbsolutePath() + "\n" +
                "PidFile " + pidFile.getAbsolutePath() + "\n" +
                "Log notice stderr\n" +
                "SafeLogging 1\n" +
                "ClientOnly 1\n";

        try {
            Files.write(confFile.toPath(), torrc.getBytes(StandardCharsets.UTF_8));
        } catch (IOException e) {
            Log.e(TAG, "tor.conf yazılamadı", e);
            sendTunnelStatusBroadcast("Bağlı değil", "tor.conf");
            return;
        }

        // ---- 2. Tor binary'sini bul ve çalıştır ----
        String nativeDir = getApplicationInfo().nativeLibraryDir;
        String torBin = nativeDir + File.separator + "libtor.so";
        File torBinFile = new File(torBin);
        if (!torBinFile.exists()) {
            Log.e(TAG, "libtor.so bulunamadı: " + torBin);
            sendTunnelStatusBroadcast("Bağlı değil", "libtor.so bulunamadı");
            return;
        }

        try {
            ProcessBuilder pb = new ProcessBuilder(torBin, "-f", confFile.getAbsolutePath());
            pb.redirectErrorStream(true);
            // Çalışma dizini Tor dir
            pb.directory(torDir);
            torProcess = pb.start();
        } catch (IOException e) {
            Log.e(TAG, "libtor.so başlatılamadı", e);
            sendTunnelStatusBroadcast("Bağlı değil", e.getMessage());
            return;
        }

        // Tor günlüğü (stderr→stdout birleşik)
        Thread logThread = new Thread(() -> {
            try (BufferedReader reader = new BufferedReader(
                    new InputStreamReader(torProcess.getInputStream()))) {
                String line;
                while ((line = reader.readLine()) != null) {
                    Log.i("Tor", line);
                }
            } catch (Exception ignored) {
            }
        });
        logThread.setDaemon(true);
        logThread.start();

        // ---- 3. SOCKS portunu bekle ----
        boolean ready = waitForPort(LOOPBACK, TOR_SOCKS_PORT, 30_000);
        if (!ready) {
            Log.e(TAG, "Tor SOCKS portu açılmadı");
            stopTor();
            sendTunnelStatusBroadcast("Bağlı değil", "Tor SOCKS zaman aşımı");
            return;
        }

        // ---- 4. VPN tüneli ----
        Builder builder = new Builder();
        builder.setSession(getString(R.string.app_name) + " Tor");
        builder.addAddress("10.1.10.1", 32);      // VPN4 (InviZible tarzı)
        builder.addRoute("0.0.0.0", 0);           // tüm trafik
        builder.addDnsServer("1.1.1.1");          // DNS; libinvizible port53→Tor DNS (fwd53)
        // Tor'un kendi trafiğini VPN'den dışla (routing loop engeli)
        try {
            builder.addDisallowedApplication(getPackageName());
        } catch (Exception ignored) {
        }
        // MTU iyileştirme
        try {
            // libinvizible MTU; güvenli varsayılan
            builder.setMtu(1500);
        } catch (Exception ignored) {
        }

        try {
            tunnel = builder.establish();
        } catch (Exception e) {
            Log.e(TAG, "VPN tüneli kurulamadı", e);
            tunnel = null;
        }

        if (tunnel == null) {
            Log.e(TAG, "VPN tunnel.establish() null döndü");
            stopTor();
            sendTunnelStatusBroadcast("Bağlı değil", "VPN kurulamadı");
            return;
        }

        // ---- 5. Native paket iletimi (libinvizible: tun2socks → Tor SOCKS5) ----
        try {
            nativeVPN = new pan.alexander.tordnscrypt.vpn.service.ServiceVPN();
            nativeContext = nativeVPN.jni_init(Build.VERSION.SDK_INT);
            nativeVPN.jni_start(nativeContext);
            nativeVPN.jni_socks5_for_tor(LOOPBACK, TOR_SOCKS_PORT, "", "", false, TOR_DNS_PORT);
            // Proxy yok
            try {
                nativeVPN.jni_socks5_for_proxy("", 0, "", "");
            } catch (Throwable ignored) {
            }

            final int tunFd = tunnel.getFd();
            final long ctx = nativeContext;
            final pan.alexander.tordnscrypt.vpn.service.ServiceVPN vpn = nativeVPN;

            nativeLoopRunning = true;
            packetThread = new Thread(() -> {
                try {
                    Log.i(TAG, "jni_run başladı, tun=" + tunFd + " socks=" + LOOPBACK + ":" + TOR_SOCKS_PORT);
                    vpn.jni_run(
                            ctx,
                            tunFd,
                            true,    // fwd53: DNS port 53 → Tor DNSPort
                            0,       // rcode: engellenenlere OK
                            false,   // compatibilityMode
                            true,    // canFilterSynchronous
                            true     // bypassLanAddresses
                    );
                } catch (Throwable t) {
                    Log.e(TAG, "jni_run hatası", t);
                } finally {
                    nativeLoopRunning = false;
                    Log.i(TAG, "jni_run sonlandı");
                }
            });
            packetThread.setDaemon(true);
            packetThread.start();
        } catch (Throwable t) {
            Log.e(TAG, "Native paket iletimi başlatılamadı", t);
            stopTor();
            closeTunnel();
            sendTunnelStatusBroadcast("Bağlı değil", t.getMessage());
            return;
        }

        sendTunnelStatusBroadcast("Bağlı (Tor)", LOOPBACK + ":" + TOR_SOCKS_PORT);
    }

    /** Portun açılmasını bekle (ms timeout). */
    private boolean waitForPort(String host, int port, long timeoutMs) {
        long deadline = System.currentTimeMillis() + timeoutMs;
        while (System.currentTimeMillis() < deadline) {
            try (java.net.Socket socket = new java.net.Socket()) {
                socket.connect(new java.net.InetSocketAddress(host, port), 500);
                return true;
            } catch (Exception ignored) {
                try {
                    Thread.sleep(500);
                } catch (InterruptedException e) {
                    Thread.currentThread().interrupt();
                    return false;
                }
            }
        }
        return false;
    }

    /** Tor process'i durdur + native paket iletimini kapat. */
    private void stopTor() {
        // Native döngüyü durdur
        if (nativeVPN != null && nativeContext != -1) {
            try {
                nativeVPN.jni_stop(nativeContext);
            } catch (Throwable ignored) {
            }
            try {
                nativeVPN.jni_clear(nativeContext, false);
            } catch (Throwable ignored) {
            }
            try {
                nativeVPN.jni_done(nativeContext);
            } catch (Throwable ignored) {
            }
            nativeContext = -1;
        }
        nativeLoopRunning = false;
        if (packetThread != null) {
            try {
                packetThread.join(2000);
            } catch (InterruptedException ignored) {
            }
            packetThread = null;
        }
        nativeVPN = null;

        // Tor process'i kapat
        if (torProcess != null) {
            try {
                torProcess.destroy();
            } catch (Exception ignored) {
            }
            try {
                torProcess.destroyForcibly();
            } catch (Exception ignored) {
            }
            torProcess = null;
        }
    }

    /** Tünel durumu değişince activity'e broadcast gönder */
    private void sendTunnelStatusBroadcast(String status, String dns) {
        Intent intent = new Intent("com.prt.perde.TUNNEL_STATUS");
        intent.putExtra("status", status);
        intent.putExtra("dns", dns);
        sendBroadcast(intent);
    }

    @Override
    public void onRevoke() {
        stopTor();
        closeTunnel();
        super.onRevoke();
    }

    @Override
    public void onDestroy() {
        stopTor();
        closeTunnel();
        super.onDestroy();
    }

    private void closeTunnel() {
        if (tunnel != null) {
            try {
                tunnel.close();
            } catch (IOException ignored) {
            }
            tunnel = null;
        }
    }
}
