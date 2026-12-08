// wghelper: kernel WireGuard cihazini root ile kurar/kaldirir (wgctrl netlink).
// Kullanim (root): wghelper -iface perdewg -privatekey <hex> -peerpub <hex>
//   [-preshared <hex>] -endpoint <ip:port> -allowed <cidr,cidr> [-keepalive sn]
//   -address <cidr,cidr> [-teardown]
package main

import (
	"flag"
	"fmt"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"strings"
	"time"

	"golang.zx2c4.com/wireguard/wgctrl"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
)

func mustKey(s string) wgtypes.Key {
	k, err := wgtypes.ParseKey(s)
	if err != nil {
		fmt.Fprintln(os.Stderr, "key parse:", err)
		os.Exit(2)
	}
	return k
}

func runIp(args ...string) {
	cmd := exec.Command("ip", args...)
	out, err := cmd.CombinedOutput()
	if err != nil {
		fmt.Fprintf(os.Stderr, "ip %v: %s (%v)\n", args, string(out), err)
	}
}

func main() {
	iface := flag.String("iface", "perdewg", "arayuz adi")
	priv := flag.String("privatekey", "", "hex/base64 private key")
	peerPub := flag.String("peerpub", "", "hex/base64 peer public key")
	preshared := flag.String("preshared", "", "hex/base64 preshared key (opsiyonel)")
	endpoint := flag.String("endpoint", "", "ip:port")
	allowed := flag.String("allowed", "0.0.0.0/0,::/0", "allowed ip listesi")
	keepalive := flag.Int("keepalive", 25, "persistent keepalive sn")
	address := flag.String("address", "", "arayuz adresleri (cidr listesi)")
	teardown := flag.Bool("teardown", false, "arayuzu sil")
	flag.Parse()

	if *teardown {
		runIp("link", "del", *iface)
		fmt.Println("OK teardown")
		return
	}
	if *priv == "" || *peerPub == "" || *endpoint == "" {
		fmt.Fprintln(os.Stderr, "eksik parametre: privatekey/peerpub/endpoint zorunlu")
		os.Exit(2)
	}

	// Arayuzu olustur (varsa hata yok say)
	runIp("link", "add", *iface, "type", "wireguard")

	udpAddr, err := net.ResolveUDPAddr("udp", *endpoint)
	if err != nil {
		fmt.Fprintln(os.Stderr, "endpoint cozulemedi:", err)
		os.Exit(3)
	}
	ka := time.Duration(*keepalive) * time.Second
	peer := wgtypes.PeerConfig{
		PublicKey:                   mustKey(*peerPub),
		Endpoint:                    udpAddr,
		PersistentKeepaliveInterval: &ka,
		ReplaceAllowedIPs:           true,
	}
	if *preshared != "" {
		peer.PresharedKey = &[]wgtypes.Key{mustKey(*preshared)}[0]
	}
	for _, a := range strings.Split(*allowed, ",") {
		a = strings.TrimSpace(a)
		if a == "" {
			continue
		}
		pfx, err := netip.ParsePrefix(a)
		if err != nil {
			fmt.Fprintln(os.Stderr, "allowed parse:", a, err)
			os.Exit(4)
		}
		peer.AllowedIPs = append(peer.AllowedIPs, net.IPNet{IP: pfx.Addr().AsSlice(), Mask: net.CIDRMask(pfx.Bits(), pfx.Addr().BitLen())})
	}
	privKey := mustKey(*priv)
	cfg := wgtypes.Config{
		PrivateKey:   &privKey,
		ReplacePeers: true,
		Peers:        []wgtypes.PeerConfig{peer},
	}
	client, err := wgctrl.New()
	if err != nil {
		fmt.Fprintln(os.Stderr, "wgctrl new:", err)
		os.Exit(5)
	}
	defer client.Close()
	if err := client.ConfigureDevice(*iface, cfg); err != nil {
		fmt.Fprintln(os.Stderr, "configure:", err)
		os.Exit(6)
	}
	for _, a := range strings.Split(*address, ",") {
		a = strings.TrimSpace(a)
		if a == "" {
			continue
		}
		runIp("addr", "replace", a, "dev", *iface)
	}
	runIp("link", "set", *iface, "up")
	fmt.Println("OK")
}
