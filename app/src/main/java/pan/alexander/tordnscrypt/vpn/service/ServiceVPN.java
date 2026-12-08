package pan.alexander.tordnscrypt.vpn.service;

import android.content.Intent;
import android.content.SharedPreferences;
import android.net.VpnService;
import android.util.Log;

import java.text.SimpleDateFormat;
import java.util.ArrayList;
import java.util.Collections;
import java.util.Date;
import java.util.HashMap;
import java.util.HashSet;
import java.util.Iterator;
import java.util.LinkedHashMap;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.atomic.AtomicInteger;

import com.prt.perde.PerdeTrafficWidgetProvider;

import pan.alexander.tordnscrypt.vpn.Allowed;
import pan.alexander.tordnscrypt.vpn.Packet;
import pan.alexander.tordnscrypt.vpn.ResourceRecord;
import pan.alexander.tordnscrypt.vpn.Usage;

/**
 * JNI köprü sınıfı - libinvizible.so'nun paket iletimi için gerekli native metodlar.
 *
 * Perde Mobile Faz 2 için minimal sürüm; orijinal InviZible ServiceVPN'i
 * değiştirmez, yalnızca native sembolleri (Java_pan_alexander_...) sağlar.
 *
 * VpnService'ten türer: native kod `protect()` gibi VpnService metotlarını
 * bu nesne üzerinden çağırır (midProtect); düz sınıfta metot bulunamaması
 * native tarafta abort'a yol açıyordu (cihazda görülen çökme).
 * Not: Bu nesne sistem servisi olarak bağlanmaz, yalnızca JNI alıcısıdır;
 * asıl tünel PerdeVpnService üzerindedir ve kendi paketini dışladığı için
 * protect() sonucu kritik değildir.
 */
public class ServiceVPN extends VpnService {
    private static final String TAG = "PerdeServiceVPN";

    static {
        System.loadLibrary("invizible");
    }

    /** Elle olusturulan bu nesneyi gercek servisin baglamina baglar
     *  (getPackageName/sendBroadcast/getSharedPreferences calissin diye). */
    public void initWithContext(android.content.Context ctx) {
        attachBaseContext(ctx);
        try {
            android.content.SharedPreferences gp = ctx.getSharedPreferences("perde_prefs", android.content.Context.MODE_PRIVATE);
            cachedGhost = gp.getBoolean("ghost_mode", false);
            if (cachedGhost) {
                gp.edit().putString("widget_lines", "").putString("widget_down", "").putString("widget_up", "")
                        .putString("widget_exit_ip", "").putString("widget_exit_country", "")
                        .putString("widget_exit_city", "").putString("widget_exit_cc", "").apply();
            }
        } catch (Exception ignored) {
        }
    }

    /** Sisteme bağlı gerçek VpnService (PerdeVpnService.onCreate yazar).
     *  Bu nesne bağlı olmadığı için protect() burada sonuç vermez; native
     *  iletim soketlerini gerçek servise korutmak gerekir (yoksa direkt
     *  modda soketler tünele geri döner, internet kesilir). */
    public static volatile VpnService realVpnService = null;

    @Override
    public boolean protect(int fd) {
        try {
            VpnService real = realVpnService;
            if (real != null && real != this) return real.protect(fd);
        } catch (Exception ignored) {
        }
        return super.protect(fd);
    }

    /** Port 53 paketlerinin yönlendirileceği yerel DNS portu (0=kapalı).
     *  PerdeVpnService her tünel başlangıcında yazar. */
    public static volatile int dnsForwardPort = 0;
    /** Hangi çıkışlar yapılandırıldı (PerdeVpnService yazar). */
    public static volatile boolean torSocksConfigured = false;
    public static volatile boolean proxySocksConfigured = false;

    public native long jni_init(int sdk);

    public native void jni_start(long context);

    public native void jni_run(
            long context,
            int tun,
            boolean fwd53,
            int rcode,
            boolean compatibilityMode,
            boolean canFilterSynchronous,
            boolean bypassLanAddresses
    );

    public native void jni_stop(long context);

    public native void jni_clear(long context, boolean preserveUidCaches);

    public native int jni_get_mtu();

    public native void jni_socks5_for_tor(
            String addr,
            int port,
            String username,
            String password,
            boolean isolateUid,
            int dnsPort
    );

    public native void jni_socks5_for_proxy(
            String addr,
            int port,
            String username,
            String password
    );

    public native void jni_validate_socks5(
            String addr,
            String username,
            String password
    );

    public native void jni_internet_is_available(boolean available);

    public native void jni_done(long context);

    // ---- libinvizible.so geri-çağrıları (JNI_OnLoad bunları önbelleğe alır;
    //      eksik olursa kütüphane JNI_ERR döner ve hiç yüklenmez) ----

    /** Native kodundan çağrılabilir callback. */
    public void nativeExit(String reason) {
        Log.w(TAG, "nativeExit: " + reason);
        try {
            Intent i = new Intent("com.prt.perde.TUNNEL_STATUS");
            i.setPackage(getPackageName());
            i.putExtra("status", "Bağlı değil");
            i.putExtra("dns", reason != null ? reason : "");
            sendBroadcast(i);
        } catch (Exception ignored) {
        }
    }

    /** Native kodundan çağrılabilir callback. */
    public void nativeError(int error, String message) {
        Log.e(TAG, "nativeError " + error + ": " + message);
    }

    // ---- Baglanti kaydi (Gunluk sayfasi): native paket/DNS geri-cagrilarindan beslenir ----

    private static class Conn {
        int uid;
        String daddr;
        int dport;
        int protocol;
        String dir;
        String query;
        long lastSeen;
        long packets;
        long sent;
        long received;
    }

    private static final LinkedHashMap<String, Conn> CONNS = new LinkedHashMap<>();
    private static final HashMap<Integer, String> UID_LABELS = new HashMap<>();
    private static long lastConnBroadcast = 0;

    private static boolean isIncomingAddr(String daddr) {
        return daddr != null && (daddr.startsWith("10.") || daddr.contains("fd00:"));
    }

    private Conn registerConn(int uid, String daddr, int dport, int protocol, String dir, String query, boolean countPacket) {
        if (cachedGhost) return null; // Ghost Mode: kayit yok
        if (daddr == null) return null;
        String key = uid + "|" + daddr + "|" + dport + "|" + protocol;
        long now = System.currentTimeMillis();
        synchronized (CONNS) {
            Conn c = CONNS.get(key);
            if (c == null) {
                c = new Conn();
                c.uid = uid;
                c.daddr = daddr;
                c.dport = dport;
                c.protocol = protocol;
                c.dir = dir;
                c.query = query;
                CONNS.put(key, c);
                while (CONNS.size() > 200) {
                    Iterator<Map.Entry<String, Conn>> it = CONNS.entrySet().iterator();
                    it.next();
                    it.remove();
                }
            }
            if (countPacket) c.packets++;
            c.lastSeen = now;
            return c;
        }
    }

    /** Native kodundan çağrılabilir callback (paket kaydı). */
    public void logPacket(Packet packet) {
        if (packet == null) return;
        try {
            registerConn(packet.uid, packet.daddr, packet.dport, packet.protocol,
                    isIncomingAddr(packet.daddr) ? "gelen" : "giden", null, true);
            maybeBroadcastConnections();
        } catch (Exception ignored) {
        }
    }

    /** DNS engeli mi? (InviZible ConnectionRecordsConverter olcutleri) */
    private boolean isDnsBlocked(ResourceRecord rr) {
        if (rr == null) return true;
        String res = rr.Resource != null ? rr.Resource.trim() : "";
        String hinfo = rr.HInfo != null ? rr.HInfo : "";
        String cname = rr.CName != null ? rr.CName.trim() : "";
        String qname = rr.QName != null ? rr.QName.trim().toLowerCase(java.util.Locale.ROOT) : "";
        if (rr.Rcode != 0) return true;
        if (res.equals("0.0.0.0") || res.equals("127.0.0.1") || res.equals("::") || res.equals("::1")) return true;
        String low = (hinfo + " " + res).toLowerCase(java.util.Locale.ROOT);
        if (low.contains("dnscrypt")) return true;
        if (res.isEmpty() && cname.isEmpty()
                && !qname.endsWith(".arpa") && !qname.endsWith(".in-addr.arpa")
                && !qname.endsWith(".ip6.arpa")) return true;
        return false;
    }

    /** Native kodundan çağrılabilir callback (DNS çözüm kaydı). */
    public void dnsResolved(ResourceRecord rr) {
        if (rr == null || cachedGhost) return; // Ghost Mode: kayit yok
        try {
            long now = System.currentTimeMillis();
            String key = "DNS|" + rr.QName + "|" + rr.Resource;
            synchronized (CONNS) {
                Conn c = CONNS.get(key);
                if (c == null) {
                    c = new Conn();
                    c.uid = -1;
                    c.daddr = rr.Resource;
                    c.dport = 53;
                    c.protocol = 17;
                    c.dir = isDnsBlocked(rr) ? "dnsb" : "dns";
                    c.query = rr.QName;
                    CONNS.put(key, c);
                    while (CONNS.size() > 200) {
                        Iterator<Map.Entry<String, Conn>> it = CONNS.entrySet().iterator();
                        it.next();
                        it.remove();
                    }
                }
                c.packets++;
                c.lastSeen = now;
                c.dir = isDnsBlocked(rr) ? "dnsb" : "dns";
            }
            maybeBroadcastConnections();
        } catch (Exception ignored) {
        }
    }

    // ---- getUidQ: native paket->uid eşlemesi (InviZible referansı) ----
    // ConnectivityManager.getConnectionOwnerUid sistemden çözer; root/proc gerekmez.
    @androidx.annotation.Keep
    public int getUidQ(int version, int protocol, String saddr, int sport, String daddr, int dport) {
        if (saddr == null || daddr == null) {
            return android.os.Process.INVALID_UID;
        }
        // ICMP workaround (InviZible ile ayni)
        if (protocol == 1 || protocol == 58) {
            sport = 0;
            dport = 0;
            protocol = 17;
        } else if (protocol != 6 && protocol != 17) {
            return android.os.Process.INVALID_UID;
        }
        try {
            android.net.ConnectivityManager cm = (android.net.ConnectivityManager)
                    getSystemService(android.content.Context.CONNECTIVITY_SERVICE);
            if (cm == null) return android.os.Process.INVALID_UID;
            java.net.InetSocketAddress local = new java.net.InetSocketAddress(saddr, sport);
            java.net.InetSocketAddress remote = new java.net.InetSocketAddress(daddr, dport);
            return cm.getConnectionOwnerUid(protocol, local, remote);
        } catch (Exception e) {
            return android.os.Process.INVALID_UID;
        }
    }

    /** Ghost Mode acilinca eski tum baglanti kayitlarini siler. */
    public static void clearConnectionRecords() {
        synchronized (CONNS) {
            CONNS.clear();
        }
    }

    /** DNS engel proxy'sinden: engellenen alan adını kırmızı DNS kaydi olarak ekler. */
    public void registerBlockedDns(String qname) {
        if (qname == null || qname.isEmpty() || cachedGhost) return; // Ghost Mode: kayit yok
        String key = "DNS|" + qname + "|0.0.0.0";
        synchronized (CONNS) {
            Conn c = CONNS.get(key);
            if (c == null) {
                c = new Conn();
                c.uid = -1;
                c.daddr = "0.0.0.0";
                c.dport = 53;
                c.protocol = 17;
                c.dir = "dnsb";
                c.query = qname;
                CONNS.put(key, c);
                while (CONNS.size() > 200) {
                    java.util.Iterator<Conn> it = CONNS.values().iterator();
                    if (it.hasNext()) { it.next(); it.remove(); }
                }
            }
            c.dir = "dnsb";
            c.lastSeen = System.currentTimeMillis();
        }
        maybeBroadcastConnections();
    }

    /** Native kodundan çağrılabilir callback (kullanım sayacı). */
    public void accountUsage(Usage usage) {
        if (usage == null || cachedGhost) return; // Ghost Mode: kayit yok
        try {
            int proto = usage.Protocol;
            Conn c = registerConn(usage.Uid, usage.DAddr, usage.DPort, proto,
                    isIncomingAddr(usage.DAddr) ? "gelen" : "giden", null, false);
            if (c != null) {
                synchronized (CONNS) {
                    c.sent = usage.Sent;
                    c.received = usage.Received;
                }
            }
            maybeBroadcastConnections();
        } catch (Exception ignored) {
        }
    }

    private String firstPackageForUid(int uid) {
        try {
            String[] pkgs = getPackageManager().getPackagesForUid(uid);
            if (pkgs != null && pkgs.length > 0) return pkgs[0];
        } catch (Exception ignored) {
        }
        return null;
    }

    private String resolveLabel(int uid) {
        synchronized (UID_LABELS) {
            String cached = UID_LABELS.get(uid);
            if (cached != null) return cached;
            String label = "uid:" + uid;
            try {
                String pkg = firstPackageForUid(uid);
                if (pkg != null) {
                    label = getPackageManager().getApplicationLabel(
                            getPackageManager().getApplicationInfo(pkg, 0)).toString();
                }
            } catch (Exception ignored) {
            }
            UID_LABELS.put(uid, label);
            return label;
        }
    }

    private static String fmtBytes(long bytes) {
        if (bytes < 1024) return bytes + "B";
        long kb = bytes / 1024;
        if (kb < 1024) return kb + "KB";
        return (kb / 1024) + "MB";
    }

    private void maybeBroadcastConnections() {
        if (cachedGhost) return; // Ghost Mode: kayit/yayin yok
        Log.i("PerdeConn", "maybeBroadcastConnections cagrildi conn=" + CONNS.size());
        long now = System.currentTimeMillis();
        synchronized (CONNS) {
            if (now - lastConnBroadcast < 2000) return;
            lastConnBroadcast = now;
        }
        try {
            ArrayList<Conn> snapshot;
            synchronized (CONNS) {
                snapshot = new ArrayList<>(CONNS.values());
            }
            snapshot.sort((x, y) -> Long.compare(y.lastSeen, x.lastSeen));

            SimpleDateFormat fmt = new SimpleDateFormat("HH:mm:ss", Locale.getDefault());
            ArrayList<String> lines = new ArrayList<>();
            ArrayList<String> pkgs = new ArrayList<>();
            ArrayList<String> dests = new ArrayList<>();
            for (Conn c : snapshot) {
                if (lines.size() >= 60) break;
                String mark = (c.uid >= 0 && isTrafficStoppedForUid(c.uid)) || "dnsb".equals(c.dir)
                        || (c.daddr != null && (c.dport == 853 || DOH_IPS.contains(c.daddr))) ? "⛔ " : "";
                String time = fmt.format(new Date(c.lastSeen));
                if ("dns".equals(c.dir) || "dnsb".equals(c.dir)) {
                    lines.add(mark + time + "  DNS  " + c.query + " → " + c.daddr);
                    pkgs.add("");
                    dests.add(c.query != null ? c.query : "");
                } else {
                    String proto = c.protocol == 6 ? "TCP" : c.protocol == 17 ? "UDP" : "IP" + c.protocol;
                    String line = mark + time + "  " + resolveLabel(c.uid) + " " + c.dir + " → "
                            + c.daddr + ":" + c.dport + "/" + proto + " · " + c.packets + " pkt";
                    long total = c.sent + c.received;
                    if (total > 0) {
                        line += " · ↓" + fmtBytes(c.received) + " ↑" + fmtBytes(c.sent);
                    }
                    lines.add(line);
                    String entryPkg = c.uid >= 0 ? firstPackageForUid(c.uid) : null;
                    pkgs.add(entryPkg != null ? entryPkg : "");
                    dests.add(c.daddr != null ? c.daddr : "");
                }
            }

            // Trafik widget'i verisi: son baglantilar + toplamlar
            try {
                long downTotal = 0;
                long upTotal = 0;
                synchronized (CONNS) {
                    for (Conn c : CONNS.values()) {
                        downTotal += c.received;
                        upTotal += c.sent;
                    }
                }
                getSharedPreferences("perde_prefs", MODE_PRIVATE).edit()
                        .putString("widget_lines", String.join("\n", lines))
                        .putString("widget_down", fmtBytes(downTotal))
                        .putString("widget_up", fmtBytes(upTotal))
                        .apply();
                PerdeTrafficWidgetProvider.updateAll(this);
            } catch (Exception ignored) {
            }

            Intent i = new Intent("com.prt.perde.CONNECTIONS");
            i.setPackage(getPackageName());
            i.putStringArrayListExtra("lines", lines);
            i.putStringArrayListExtra("pkgs", pkgs);
            i.putStringArrayListExtra("dests", dests);
            sendBroadcast(i);
        } catch (Exception ignored) {
        }
    }

    /** Native kodundan çağrılabilir callback (DNS yeniden-bağlama koruması). */
    public boolean isDomainBlocked(String name) {
        return false;
    }

    /**
     * Native kodundan çağrılabilir callback (paket yönlendirme kararı).
     * Varsayılan Allowed: yönlendirme yok, paket yapılandırılan SOCKS
     * üzerinden hedefe normal iletilir (filtre yok).
     */
    /** Bilinen DoH/DoT uclarına çıkış DNS'i baypas eder; engellenince
     *  uygulamalar tünel DNS'ine (proxy) düşer. Kendi paketimiz hariç. */
    private boolean isDnsBypassForUid(int uid, String daddr, int dport) {
        try {
            if (daddr == null) return false;
            String pkg = uid >= 0 ? packageForUidCached(uid) : null;
            if (pkg != null && pkg.equals(getPackageName())) return false;
            if (dport == 853) return true;
            return DOH_IPS.contains(daddr);
        } catch (Exception e) {
            return false;
        }
    }

    private static final java.util.HashSet<String> DOH_IPS = new java.util.HashSet<>(
            java.util.Arrays.asList("1.1.1.1", "1.0.0.1", "8.8.8.8", "8.8.4.4",
                    "9.9.9.9", "149.112.112.112", "94.140.14.14", "94.140.15.15",
                    "208.67.222.222", "208.67.220.220"));

    private boolean isLanAddress(String addr) {
        if (addr == null) return true;
        try {
            return java.net.InetAddress.getByName(addr).isSiteLocalAddress()
                    || addr.equals("127.0.0.1") || addr.equals("::1");
        } catch (Exception e) {
            return false;
        }
    }

    private boolean packageInOnSet(int uid, java.util.Set<String> onSet) {
        if (uid < 0) return false;
        String pkg = packageForUidCached(uid);
        if (pkg == null || pkg.equals(getPackageName())) return false;
        if (onSet == null) return true; // migrasyon oncesi: herkes
        synchronized (UID_PKG) {
            return onSet.contains(pkg);
        }
    }

    /** Native geri-çağrısı: bu akış Tor çıkışına mı gidiyor? */

    public boolean isRedirectToTor(int uid, String destAddress, int destPort) {
        try {
            if (destAddress == null || isLanAddress(destAddress)) return false;
            refreshPrefsCache();
            if (!torSocksConfigured) return false;
            if (cachedGhost) {
                String pkg = packageForUidCached(uid);
                return pkg == null || !pkg.equals(getPackageName());
            }
            java.util.Set<String> on;
            synchronized (UID_PKG) { on = cachedTorOn; }
            boolean r = packageInOnSet(uid, on);
            return r;
        } catch (Exception e) {
            return false;
        }
    }

    /** Native geri-çağrısı: bu akış Proxy (WireGuard) çıkışına mı gidiyor? */
    public boolean isRedirectToProxy(int uid, String destAddress, int destPort) {
        try {
            if (destAddress == null || isLanAddress(destAddress)) return false;
            refreshPrefsCache();
            java.util.Set<String> torOn;
            java.util.Set<String> vpnOn;
            java.util.Set<String> i2pOn;
            synchronized (UID_PKG) { torOn = cachedTorOn; vpnOn = cachedVpnOn; i2pOn = cachedI2pOn; }
            if (!proxySocksConfigured) return false;
            if (cachedGhost && torSocksConfigured) return false; // Ghost: her sey Tor'a (WG onun altinda)
            if (packageInOnSet(uid, torOn)) return false; // Tor oncelikli
            boolean rp = packageInOnSet(uid, vpnOn) || packageInOnSet(uid, i2pOn);
            return rp;
        } catch (Exception e) {
            return false;
        }
    }

    /** Native geri-çağrısı: soketi tünel dışına koru (gerçek servise delege). */
    public boolean protectSocket(int socket) {
        return protect(socket);
    }

    public Allowed isAddressAllowed(Packet packet) {
        try {
            if (packet != null && packet.uid >= 0) {
                boolean stopped = isTrafficStoppedForUid(packet.uid)
                        || isDnsBypassForUid(packet.uid, packet.daddr, packet.dport);
                packet.allowed = !stopped;
                if (packet.daddr != null) {
                    registerConn(packet.uid, packet.daddr, packet.dport, packet.protocol,
                            isIncomingAddr(packet.daddr) ? "gelen" : "giden", null, true);
                    maybeBroadcastConnections();
                }
            }
        } catch (Exception ignored) {
        }
        Allowed result = new Allowed();
        try {
            int fwdPort = dnsForwardPort;
            if (fwdPort > 0 && packet != null && packet.allowed && packet.dport == 53 && packet.uid >= 0) {
                String pkg = packageForUidCached(packet.uid);
                refreshPrefsCache();
                boolean dnsOn;
                synchronized (UID_PKG) {
                    dnsOn = cachedDnsOn == null || pkg == null || cachedDnsOn.contains(pkg);
                }
                if (dnsOn && (pkg == null || !pkg.equals(getPackageName()))) {
                    result.raddr = "127.0.0.1";
                    result.rport = fwdPort;
                }
            }
        } catch (Exception ignored) {
        }
        return result;
    }

    // Tercih onbellegi (her pakette SharedPreferences okumamak icin 5 sn)
    private static java.util.Set<String> cachedBlocked = null;
    private static java.util.Set<String> cachedDnsOn = null; // null = herkes (migrasyon oncesi)
    private static java.util.Set<String> cachedTorOn = null;
    private static java.util.Set<String> cachedVpnOn = null;
    private static java.util.Set<String> cachedI2pOn = null;
    private static volatile boolean cachedGhost = false;
    private static java.util.Set<String> cachedAllowBlocked = null;
    private static boolean cachedGlobalBlock = false;
    private static long prefsCacheAt = 0;
    private static final java.util.HashMap<Integer, String> UID_PKG = new java.util.HashMap<>();

    private String packageForUidCached(int uid) {
        synchronized (UID_PKG) {
            String pkg = UID_PKG.get(uid);
            if (pkg != null) return pkg;
        }
        String found = firstPackageForUid(uid);
        if (found != null) {
            synchronized (UID_PKG) {
                UID_PKG.put(uid, found);
            }
        }
        return found;
    }

    private void refreshPrefsCache() {
        long now = System.currentTimeMillis();
        synchronized (UID_PKG) {
            if (now - prefsCacheAt < 5000 && cachedBlocked != null) return;
            prefsCacheAt = now;
        }
        try {
            SharedPreferences p = getSharedPreferences("perde_prefs", MODE_PRIVATE);
            java.util.Set<String> bl = new HashSet<>(p.getStringSet("blocked_apps", new HashSet<>()));
            java.util.Set<String> netOff = p.getStringSet("app_net_off", null);
            if (netOff != null) bl.addAll(netOff);
            boolean migrated = p.getBoolean("icons_migrated_v2", false);
            java.util.Set<String> dnsOn = migrated ? p.getStringSet("app_dns_on", new HashSet<>()) : null;
            java.util.Set<String> torOn = migrated ? p.getStringSet("app_tor_on", new HashSet<>()) : null;
            java.util.Set<String> vpnOn = migrated ? p.getStringSet("app_vpn_on", new HashSet<>()) : null;
            java.util.Set<String> i2pOn = migrated ? p.getStringSet("app_i2p_on", new HashSet<>()) : null;
            java.util.Set<String> al = p.getStringSet("allow_when_blocked_apps", new HashSet<>());
            synchronized (UID_PKG) {
                cachedBlocked = bl;
                cachedDnsOn = dnsOn;
                cachedTorOn = torOn;
                cachedVpnOn = vpnOn;
                cachedI2pOn = i2pOn;
                cachedAllowBlocked = al != null ? al : new HashSet<>();
                cachedGlobalBlock = p.getBoolean("global_block", false);
                cachedGhost = p.getBoolean("ghost_mode", false);
            }
        } catch (Exception ignored) {
        }
    }

    /** Paketin gecisine izin verilmiyor mu? (Engelli modu veya genel durdurma) */
    private boolean isTrafficStoppedForUid(int uid) {
        String pkg = packageForUidCached(uid);
        if (pkg == null) return false;
        if (pkg.equals(getPackageName())) return false;
        refreshPrefsCache();
        java.util.Set<String> bl;
        java.util.Set<String> al;
        boolean gb;
        synchronized (UID_PKG) {
            bl = cachedBlocked;
            al = cachedAllowBlocked;
            gb = cachedGlobalBlock;
        }
        if (bl != null && bl.contains(pkg)) return true;
        if (gb) {
            return al == null || !al.contains(pkg);
        }
        return false;
    }
}
