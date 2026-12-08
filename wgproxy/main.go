// Perde kullanıcı-alanı WireGuard çıkışı: wireguard-go netstack üzerinde
// SOCKS5 (TCP CONNECT + UDP ASSOCIATE) sunar. libinvizible'ın
// jni_socks5_for_proxy çıkışı buraya bağlanır; 🛡️ yanan uygulamaların
// akışları bu SOCKS üzerinden WG tünelinden çıkar.
//
// JNI: com.prt.perde.WgNative -> nativeStart/nativeStop/nativeStats
package main

/*
#include <stdlib.h>
#include <string.h>
#include <jni.h>
#include <android/log.h>
static void perde_log(const char* line) { __android_log_write(4, "PerdeWG", line); }
static const char* perde_get_chars(JNIEnv* env, jstring s) { return (*env)->GetStringUTFChars(env, s, NULL); }
static void perde_release_chars(JNIEnv* env, jstring s, const char* p) { (*env)->ReleaseStringUTFChars(env, s, p); }
static jstring perde_new_string(JNIEnv* env, const char* s) { return (*env)->NewStringUTF(env, s); }
*/
import "C"

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"strings"
	"sync"
	"time"
	"unsafe"

	"golang.zx2c4.com/wireguard/conn"
	"golang.zx2c4.com/wireguard/device"
	"golang.zx2c4.com/wireguard/tun/netstack"
	"gvisor.dev/gvisor/pkg/tcpip/adapters/gonet"
)

var (
	mu       sync.Mutex
	wgDev    *device.Device
	wgNet    *netstack.Net
	socksLn  net.Listener
	udpRelay *net.UDPConn
	started  bool
	wgStopCh chan struct{}
	lastErr  string
)

// --- JNI yardımcıları ---

func jstringToGo(env *C.JNIEnv, js C.jstring) string {
	if js == 0 {
		return ""
	}
	p := C.perde_get_chars(env, js)
	if p == nil {
		return ""
	}
	str := C.GoString(p)
	C.perde_release_chars(env, js, p)
	return str
}

func goToJstring(env *C.JNIEnv, str string) C.jstring {
	cs := C.CString(str)
	defer C.free(unsafe.Pointer(cs))
	return C.perde_new_string(env, cs)
}

//export Java_com_prt_perde_WgNative_nativeStart
func Java_com_prt_perde_WgNative_nativeStart(env *C.JNIEnv, _ C.jclass, ipcConfig C.jstring, localAddrs C.jstring, socksPort C.jint) C.jint {
	mu.Lock()
	defer mu.Unlock()
	if started {
		return 0
	}
	ipc := jstringToGo(env, ipcConfig)
	locals := jstringToGo(env, localAddrs)
	port := int(socksPort)
	if port <= 0 {
		port = 9051
	}
	setupAndroidLog()
	var addrs []netip.Addr
	for _, a := range strings.Split(locals, ",") {
		a = strings.TrimSpace(a)
		if a == "" {
			continue
		}
		if ip, err := netip.ParseAddr(a); err == nil {
			addrs = append(addrs, ip)
		}
	}
	if len(addrs) == 0 {
		addrs = append(addrs, netip.MustParseAddr("10.8.0.2"))
	}
		tunDev, tnet, err := netstack.CreateNetTUN(addrs, []netip.Addr{netip.MustParseAddr("1.1.1.1")}, 1420)
	if err != nil {
		return 1
	}
	dev := device.NewDevice(tunDev, conn.NewDefaultBind(), device.NewLogger(2, "PerdeWG: "))
	if err := dev.Up(); err != nil {
		dev.Close()
		return 2
	}
	if err := dev.IpcSet(ipc); err != nil {
		lastErr = err.Error()
		dev.Close()
		return 3
	}
	wgStopCh = make(chan struct{})
	ln, err := net.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", port))
	if err != nil {
		dev.Close()
		return 4
	}
	udpAddr, err := net.ResolveUDPAddr("udp", "127.0.0.1:0")
	if err != nil {
		dev.Close()
		ln.Close()
		return 5
	}
	uc, err := net.ListenUDP("udp", udpAddr)
	if err != nil {
		dev.Close()
		ln.Close()
		return 6
	}
	wgDev = dev
	wgNet = tnet
	socksLn = ln
	udpRelay = uc
	started = true
	go udpRelayLoop(uc, tnet)
	go acceptLoop(ln, tnet, uc)
	return 0
}

//export Java_com_prt_perde_WgNative_nativeStop
func Java_com_prt_perde_WgNative_nativeStop(env *C.JNIEnv, _ C.jclass) {
	mu.Lock()
	defer mu.Unlock()
	stopLocked()
}

func stopLocked() {
	if !started {
		return
	}
	started = false
	if wgStopCh != nil {
		close(wgStopCh)
		wgStopCh = nil
	}
	if socksLn != nil {
		socksLn.Close()
		socksLn = nil
	}
	if udpRelay != nil {
		udpRelay.Close()
		udpRelay = nil
	}
	if wgDev != nil {
		wgDev.Close()
		wgDev = nil
	}
	wgNet = nil
}

//export Java_com_prt_perde_WgNative_nativeStats
func Java_com_prt_perde_WgNative_nativeStats(env *C.JNIEnv, _ C.jclass) C.jstring {
	mu.Lock()
	defer mu.Unlock()
	if !started || wgDev == nil {
		return goToJstring(env, "stopped lastErr="+lastErr)
	}
	s, err := wgDev.IpcGet()
	if err != nil {
		return goToJstring(env, "error")
	}
	// Sadece handshake zamanı + transfer satırlarını özetle
	var out []string
	for _, ln := range strings.Split(s, "\n") {
		if strings.HasPrefix(ln, "last_handshake_time_sec=") ||
			strings.HasPrefix(ln, "rx_bytes=") ||
			strings.HasPrefix(ln, "tx_bytes=") ||
			strings.HasPrefix(ln, "endpoint=") {
			out = append(out, ln)
		}
	}
	if len(out) == 0 {
		return goToJstring(env, "running")
	}
	return goToJstring(env, strings.Join(out, " "))
}

var logSetupOnce sync.Once

func setupAndroidLog() {
	logSetupOnce.Do(func() {
		r, w, err := os.Pipe()
		if err != nil {
			return
		}
		os.Stdout = w
		os.Stderr = w
		go func() {
			sc := bufio.NewScanner(r)
			sc.Buffer(make([]byte, 65536), 65536)
			for sc.Scan() {
				line := sc.Text()
				cs := C.CString(line)
				C.perde_log(cs)
				C.free(unsafe.Pointer(cs))
			}
		}()
	})
}

func main() {}

// --- SOCKS5 ---

func acceptLoop(ln net.Listener, tnet *netstack.Net, uc *net.UDPConn) {
	for {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		go handleSocks(c, tnet, uc)
	}
}

func readFull(r io.Reader, buf []byte) error {
	_, err := io.ReadFull(r, buf)
	return err
}

func parseAddr(r io.Reader, atyp byte) (string, int, error) {
	var host string
	switch atyp {
	case 1:
		var b [4]byte
		if err := readFull(r, b[:]); err != nil {
			return "", 0, err
		}
		host = netip.AddrFrom4(b).String()
	case 3:
		var lb [1]byte
		if err := readFull(r, lb[:]); err != nil {
			return "", 0, err
		}
		hb := make([]byte, int(lb[0]))
		if err := readFull(r, hb); err != nil {
			return "", 0, err
		}
		host = string(hb)
	case 4:
		var b [16]byte
		if err := readFull(r, b[:]); err != nil {
			return "", 0, err
		}
		host = netip.AddrFrom16(b).String()
	default:
		return "", 0, fmt.Errorf("bad atyp")
	}
	var pb [2]byte
	if err := readFull(r, pb[:]); err != nil {
		return "", 0, err
	}
	return host, int(pb[0])<<8 | int(pb[1]), nil
}

func resolveHost(tnet *netstack.Net, host string) (netip.Addr, error) {
	if ip, err := netip.ParseAddr(host); err == nil {
		return ip, nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	ips, err := tnet.LookupContextHost(ctx, host)
	if err != nil || len(ips) == 0 {
		// Sistem çözümleyicisine düş (netstack DNS'i yoksa)
		ips2, err2 := net.LookupHost(host)
		if err2 != nil || len(ips2) == 0 {
			if err != nil {
				return netip.Addr{}, err
			}
			return netip.Addr{}, fmt.Errorf("no addr for %s", host)
		}
		return netip.ParseAddr(ips2[0])
	}
	return netip.ParseAddr(ips[0])
}

func writeReply(w io.Writer, status byte, addr netip.Addr, port int) {
	ip := addr.AsSlice()
	if len(ip) == 4 {
		w.Write([]byte{5, status, 0, 1, ip[0], ip[1], ip[2], ip[3], byte(port >> 8), byte(port)})
	} else {
		w.Write([]byte{5, status, 0, 4})
		w.Write(ip)
		w.Write([]byte{byte(port >> 8), byte(port)})
	}
}

func handleSocks(c net.Conn, tnet *netstack.Net, uc *net.UDPConn) {
	defer c.Close()
	buf := make([]byte, 257)
	if _, err := io.ReadFull(c, buf[:2]); err != nil {
		return
	}
	if buf[0] != 5 {
		return
	}
	n := int(buf[1])
	if _, err := io.ReadFull(c, buf[:n]); err != nil {
		return
	}
	c.Write([]byte{5, 0})
	head := make([]byte, 4)
	if _, err := io.ReadFull(c, head); err != nil {
		return
	}
	if head[0] != 5 {
		return
	}
	cmd := head[1]
	host, port, err := parseAddr(c, head[3])
	if err != nil {
		writeReply(c, 7, netip.MustParseAddr("127.0.0.1"), 0)
		return
	}
	ip, err := resolveHost(tnet, host)
	if err != nil {
		writeReply(c, 5, netip.MustParseAddr("127.0.0.1"), 0)
		return
	}
	ap := netip.AddrPortFrom(ip, uint16(port))
	switch cmd {
	case 1: // CONNECT
		fmt.Printf("SOCKS CONNECT %s\n", ap.String())
		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		up, err := tnet.DialContextTCPAddrPort(ctx, ap)
		cancel()
		if err != nil {
			writeReply(c, 5, netip.MustParseAddr("127.0.0.1"), 0)
			return
		}
		defer up.Close()
		writeReply(c, 0, netip.MustParseAddr("127.0.0.1"), 0)
		done := make(chan struct{}, 2)
		go func() { io.Copy(up, c); done <- struct{}{} }()
		go func() { io.Copy(c, up); done <- struct{}{} }()
		<-done
	case 3: // UDP ASSOCIATE
		writeReply(c, 0, netip.MustParseAddr("127.0.0.1"), uc.LocalAddr().(*net.UDPAddr).Port)
		io.Copy(io.Discard, c) // TCP kapanana kadar bekle
	default:
		writeReply(c, 7, netip.MustParseAddr("127.0.0.1"), 0)
	}
}

// --- UDP relay ---

type udpDest struct {
	conn   *gonet.UDPConn
	client *net.UDPAddr
	dest   netip.AddrPort
}

var udpDests sync.Map // string -> *udpDest

func udpRelayLoop(uc *net.UDPConn, tnet *netstack.Net) {
	buf := make([]byte, 65535)
	for {
		n, clientAddr, err := uc.ReadFromUDP(buf)
		if err != nil {
			return
		}
		data := append([]byte(nil), buf[:n]...)
		go handleUdpPacket(data, clientAddr, uc, tnet)
	}
}

func handleUdpPacket(data []byte, clientAddr *net.UDPAddr, uc *net.UDPConn, tnet *netstack.Net) {
	if len(data) < 4 {
		return
	}
	off := 3
	if data[2] != 0 {
		return // frag desteklenmez
	}
	atyp := data[off]
	off++
	var host string
	switch atyp {
	case 1:
		if len(data) < off+6 {
			return
		}
		host = netip.AddrFrom4([4]byte(data[off : off+4])).String()
		off += 4
	case 3:
		l := int(data[off])
		off++
		if len(data) < off+l+2 {
			return
		}
		host = string(data[off : off+l])
		off += l
	case 4:
		if len(data) < off+18 {
			return
		}
		var b [16]byte
		copy(b[:], data[off:off+16])
		host = netip.AddrFrom16(b).String()
		off += 16
	default:
		return
	}
	port := int(data[off])<<8 | int(data[off+1])
	off += 2
	ip, err := resolveHost(tnet, host)
	if err != nil {
		return
	}
	destAP := netip.AddrPortFrom(ip, uint16(port))
	key := destAP.String()
	var sess *udpDest
	if v, ok := udpDests.Load(key); ok {
		sess = v.(*udpDest)
	} else {
		gc, err := tnet.DialUDPAddrPort(netip.AddrPort{}, destAP)
		if err != nil {
			return
		}
		sess = &udpDest{conn: gc, client: clientAddr, dest: destAP}
		udpDests.Store(key, sess)
		go udpReplyLoop(sess, uc)
	}
	sess.client = clientAddr
	sess.conn.Write(data[off:])
}

func udpReplyLoop(sess *udpDest, uc *net.UDPConn) {
	buf := make([]byte, 65535)
	for {
		n, _, err := sess.conn.ReadFrom(buf)
		if err != nil {
			return
		}
		payload := append([]byte(nil), buf[:n]...)
		var hdr []byte
		ip := sess.dest.Addr().AsSlice()
		if len(ip) == 4 {
			hdr = []byte{0, 0, 0, 1, ip[0], ip[1], ip[2], ip[3], byte(sess.dest.Port() >> 8), byte(sess.dest.Port())}
		} else {
			hdr = append([]byte{0, 0, 0, 4}, ip...)
			hdr = append(hdr, byte(sess.dest.Port()>>8), byte(sess.dest.Port()))
		}
		uc.WriteToUDP(append(hdr, payload...), sess.client)
	}
}

