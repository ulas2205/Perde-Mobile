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

import android.annotation.SuppressLint;
import android.app.Notification;
import android.app.NotificationChannel;
import android.app.PendingIntent;
import android.app.NotificationManager;
import android.content.Intent;
import android.content.SharedPreferences;
import android.net.VpnService;
import android.os.Build;
import android.os.ParcelFileDescriptor;
import android.util.Log;

import java.io.BufferedReader;
import java.io.File;
import java.io.FileInputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.InputStreamReader;
import java.nio.charset.StandardCharsets;
import java.net.HttpURLConnection;
import java.net.URL;
import java.nio.file.Files;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.Locale;
import java.util.Set;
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

    // Faz 3: DNSCrypt + engelli uygulamalar + baglanti bildirimleri
    private static final int DNSCRYPT_PORT = 5354;
    private Process dnscryptProcess = null;
    private WgProxyServer wgProxy = null;
    private static final int WG_GO_PORT = 9052;
    private Process i2pdProcess = null;
    private static final int BLOCK_PROXY_PORT = 5355;
    private java.net.DatagramSocket blockProxySocket = null;
    private volatile boolean blockProxyRun = false;
    private volatile int activeDnsPort = DNSCRYPT_PORT;
    // Ekran/widget senkronu icin son durum (aktivite onCreate'de okur)
    public static volatile String currentChannelState = "none";
    public static volatile String currentStatusText = "";
    public static volatile String currentDnsText = "";

    private static volatile boolean geoFetchRunning = false;
    private volatile boolean stopping = false;
    private volatile boolean connected = false;
    private final List<Integer> appliedBlockedUids = new ArrayList<>();
    private final List<Integer> appliedWifiUids = new ArrayList<>();
    private final List<Integer> appliedMobileUids = new ArrayList<>();
    private final List<Integer> appliedMarkUids = new ArrayList<>();
    private volatile boolean kernelWgActive = false;
    private volatile boolean kernelOwnedByChannel = false;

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
        pan.alexander.tordnscrypt.vpn.service.ServiceVPN.realVpnService = this;
        createNotificationChannel();
        try {
            SharedPreferences pp = getSharedPreferences("perde_prefs", MODE_PRIVATE);
            if (!pp.contains("last_unlock_time")) {
                pp.edit().putLong("last_unlock_time", System.currentTimeMillis()).apply();
            }
            android.content.IntentFilter uf = new android.content.IntentFilter(android.content.Intent.ACTION_USER_PRESENT);
            android.content.BroadcastReceiver unlockReceiver = new android.content.BroadcastReceiver() {
                @Override public void onReceive(android.content.Context c, android.content.Intent i) {
                    try {
                        getSharedPreferences("perde_prefs", MODE_PRIVATE).edit()
                                .putLong("last_unlock_time", System.currentTimeMillis()).apply();
                    } catch (Exception ignored) { }
                }
            };
            // Android 14+ (API 34) exported flag zorunlu; eski API'lerde overload yok
            if (android.os.Build.VERSION.SDK_INT >= 33) {
                registerReceiver(unlockReceiver, uf, android.content.Context.RECEIVER_NOT_EXPORTED);
            } else {
                registerReceiver(unlockReceiver, uf);
            }
        } catch (Exception ignored) {
        }
        new Thread(this::ghostWatchLoop, "PerdeGhostWatch").start();
    }

    /** Ghost otomatik yeniden baslatma bekcisi: kilit acilmasi gecerse tetikler. */
    private void ghostWatchLoop() {
        while (true) {
            try {
                Thread.sleep(60000);
            } catch (InterruptedException e) {
                return;
            }
            try {
                SharedPreferences pp = getSharedPreferences("perde_prefs", MODE_PRIVATE);
                if (!pp.getBoolean("ghost_mode", false)) continue;
                int hours = pp.getInt("ghost_reboot_hours", 24);
                if (hours <= 0) continue;
                long last = pp.getLong("last_unlock_time", System.currentTimeMillis());
                if (System.currentTimeMillis() - last > hours * 3600000L) {
                    ghostRebootNow();
                }
            } catch (Exception ignored) {
            }
        }
    }

    private void ghostRebootNow() {
        try {
            getSharedPreferences("perde_prefs", MODE_PRIVATE).edit()
                    .putLong("last_unlock_time", System.currentTimeMillis()).apply();
        } catch (Exception ignored) {
        }
        Log.i(TAG, "Ghost: hareketsizlik suresi doldu, yeniden baslatma tetikleniyor");
        try { runSu("logcat -c"); } catch (Exception ignored) { }
        boolean rebooted = false;
        try { rebooted = runSu("reboot"); } catch (Exception ignored) { }
        if (!rebooted) {
            try { rebooted = runSu("setprop sys.powerctl reboot"); } catch (Exception ignored) { }
        }
        boolean ok = rebooted;
        if (!ok) {
            // Rootsuz dusus: tuneli durdur, kayitlari sil, sureci kapat
            try { pan.alexander.tordnscrypt.vpn.service.ServiceVPN.clearConnectionRecords(); } catch (Exception ignored) { }
            try { stopping = true; stopTor(); closeTunnel(); } catch (Exception ignored) { }
            try { android.os.Process.killProcess(android.os.Process.myPid()); } catch (Exception ignored) { }
        }
    }

    @Override
    public int onStartCommand(android.content.Intent intent, int flags, int startId) {
        String action = intent != null ? intent.getAction() : null;

        if ("com.prt.perde.STOP_ALL".equals(action)) {
            new Thread(() -> {
                stopping = true;
                try { WireGuardChannel.stop(this); } catch (Exception ignored) { }
                try { stopKernelWg(); } catch (Exception ignored) { }
                stopTor();
                closeTunnel();
                stopSelf();
            }, "PerdeStopAll").start();
            return START_NOT_STICKY;
        } else if ("com.prt.perde.BLOCK_ALL".equals(action)) {
            // Tum trafigi durdur: paket iletimi olmayan kara delik tunel
            startBlackholeTunnel();
        } else if ("com.prt.perde.GHOST_CLEAN".equals(action)) {
            new Thread(() -> {
                try { runSu("logcat -c"); } catch (Exception ignored) { }
                if (tunnel == null && !connected) stopSelf(startId);
            }, "PerdeGhostClean").start();
        } else if ("com.prt.perde.RELOAD_APP_RULES".equals(action)) {
            final android.content.Intent ruleIntent = intent;
            new Thread(() -> {
                try { applyBlockedApps(); } catch (Exception ignored) { }
                try { if (kernelWgActive) applyKernelRouting(); } catch (Exception ignored) { }
                if (tunnel == null && !connected) stopSelf(startId);
            }, "PerdeAppRules").start();
        } else if ("com.prt.perde.SYNC_KERNEL_WG".equals(action)) {
            // Tor kanali acikken VPN simgesi yeni secildi: kernel WG canli baslatilir
            new Thread(() -> {
                try {
                    boolean wantWg = !vpnOnApps().isEmpty();
                    boolean torLive = connected && !kernelOwnedByChannel;
                    if (wantWg && torLive) {
                        if (!kernelWgActive && startKernelWg()) {
                            applyKernelRouting();
                            Log.i(TAG, "Kernel WG canli baslatildi (Tor kanali icinde)");
                        }
                    } else if (!wantWg && kernelWgActive && torLive) {
                        stopKernelWg();
                        Log.i(TAG, "Kernel WG kapatildi (VPN simgesi kaldirildi)");
                    }
                    try { applyBlockedApps(); } catch (Exception ignored) { }
                } catch (Throwable ignored) { }
                if (tunnel == null && !connected) stopSelf(startId);
            }, "PerdeSyncKernelWg").start();
        } else if ("com.prt.perde.RELOAD_BLOCKLIST".equals(action)) {
            // Alan adi engeli eklendi/kaldirildi: listeyi + proxy kumelerini canli yenile
            new Thread(() -> {
                try {
                    SharedPreferences pp = getSharedPreferences("perde_prefs", MODE_PRIVATE);
                    String bl = pp.getString("dns_blocklist", "ads");
                    if (bl != null && !"off".equals(bl)) {
                        File dir = new File(getFilesDir(), "dnscrypt");
                        if (!dir.exists()) dir.mkdirs();
                        generateBlockedNames(dir, bl);
                        startDnsBlockProxy();
                    } else {
                        stopDnsBlockProxy();
                    }
                } catch (Exception ignored) { }
            }, "PerdeReloadBlock").start();
        } else if ("com.prt.perde.START_WG".equals(action)) {
            new Thread(this::startWgTunnel, "PerdeWgTunnel").start();
        } else if ("com.prt.perde.START_MONITOR".equals(action)) {
            new Thread(this::startMonitorTunnel, "PerdeMonitor").start();
        } else if ("com.prt.perde.START_TOR".equals(action)) {
            // Faz 2: Tor kanalı - ANR engeli: ağır iş arka planda
            new Thread(this::startTorChannel, "PerdeTor").start();
        } else if ("com.prt.perde.STOP_TOR".equals(action)) {
            new Thread(() -> {
                stopTor();
                closeTunnel();
            }, "PerdeTorStop").start();
        } else {
            // Varsayılan tünel başlat (Faz 0)
            startDefaultTunnel();
        }

        return START_STICKY;
    }

    /** Seçili tercih kümelerinin birleşimi (yeni simge kümeleri + eski excluded_apps). */
    private java.util.Set<String> offUnion(String... keys) {
        java.util.Set<String> out = new HashSet<>();
        try {
            SharedPreferences prefs = getSharedPreferences("perde_prefs", MODE_PRIVATE);
            for (String k : keys) {
                java.util.Set<String> v = prefs.getStringSet(k, null);
                if (v != null) out.addAll(v);
            }
        } catch (Exception ignored) {
        }
        return out;
    }

    /** Verilen uygulamaları builder'da tünel dışında bırakır. */
    private void applyExcludedApps(Builder builder, java.util.Collection<String> pkgs) {
        if (pkgs == null) return;
        for (String pkg : pkgs) {
            if (pkg == null || pkg.isEmpty() || pkg.equals(getPackageName())) continue;
            try {
                builder.addDisallowedApplication(pkg);
            } catch (Exception ignored) {
            }
        }
    }

    /** Tor tünelinde dislanacaklar: yeni modelde tor_on olmayanlar;
     *  migrasyon olmadiysa eski app_tor_off/excluded_apps kumesi. */
    private java.util.Set<String> torExcluded() {
        try {
            SharedPreferences prefs = getSharedPreferences("perde_prefs", MODE_PRIVATE);
            if (prefs.getBoolean("icons_migrated_v2", false)) {
                java.util.Set<String> on = prefs.getStringSet("app_tor_on", new HashSet<>());
                java.util.Set<String> out = new HashSet<>();
                android.content.pm.PackageManager pm = getPackageManager();
                for (android.content.pm.ApplicationInfo ai : pm.getInstalledApplications(0)) {
                    if ((ai.flags & android.content.pm.ApplicationInfo.FLAG_SYSTEM) != 0) continue;
                    if (ai.packageName.equals(getPackageName())) continue;
                    if (pm.getLaunchIntentForPackage(ai.packageName) == null) continue;
                    if (!on.contains(ai.packageName)) out.add(ai.packageName);
                }
                return out;
            }
        } catch (Exception ignored) {
        }
        return offUnion("app_tor_off", "excluded_apps");
    }

    private void applyExcludedApps(Builder builder) {
        applyExcludedApps(builder, offUnion("excluded_apps"));
    }

    /** Kara delik tünelinde internete cikabilenler: sadece "trafik durdurulunca izin ver" isaretliler. */
    private void applyAllowWhenBlocked(Builder builder) {
        try {
            Set<String> allow = getSharedPreferences("perde_prefs", MODE_PRIVATE)
                    .getStringSet("allow_when_blocked_apps", new HashSet<>());
            if (allow == null) return;
            for (String pkg : allow) {
                if (pkg == null || pkg.isEmpty() || pkg.equals(getPackageName())) continue;
                try {
                    builder.addDisallowedApplication(pkg);
                } catch (Exception ignored) {
                }
            }
        } catch (Exception ignored) {
        }
    }

    /** Tüm trafiği durdur: iletimi olmayan kara delik tünel (istisnalar: Direkt modundakiler). */
    private void startBlackholeTunnel() {
        pan.alexander.tordnscrypt.vpn.service.ServiceVPN.torSocksConfigured = false;
        pan.alexander.tordnscrypt.vpn.service.ServiceVPN.proxySocksConfigured = false;
        pan.alexander.tordnscrypt.vpn.service.ServiceVPN.dnsForwardPort = 0;
        stopTor();
        closeTunnel();
        stopping = false;
        connected = false;

        Builder builder = new Builder();
        builder.setSession(getString(R.string.app_name) + " Block");
        builder.addAddress("10.2.0.2", 32);
        builder.addRoute("0.0.0.0", 0);
        builder.addDnsServer("1.1.1.1");
        applyOptionalIpv6(builder);
        applyAllowWhenBlocked(builder);
        try {
            tunnel = builder.establish();
        } catch (Exception e) {
            Log.e(TAG, "Kara delik tüneli kurulamadı", e);
            tunnel = null;
        }
        if (tunnel != null) {
            connected = true;
            applyBlockedApps();
            // Paket dongusu: durdurulan denemeler gunluge dusur (isAddressAllowed karar verir)
            try {
                nativeVPN = new pan.alexander.tordnscrypt.vpn.service.ServiceVPN();
                nativeVPN.initWithContext(this);
                nativeContext = nativeVPN.jni_init(Build.VERSION.SDK_INT);
                nativeVPN.jni_start(nativeContext);
                nativeVPN.jni_socks5_for_tor("", 0, "", "", false, 0);
                final int tunFd = tunnel.getFd();
                final long ctx = nativeContext;
                final pan.alexander.tordnscrypt.vpn.service.ServiceVPN vpn = nativeVPN;
                nativeLoopRunning = true;
                packetThread = new Thread(() -> {
                    try {
                        Log.i(TAG, "Kara delik dongusu basladi, tun=" + tunFd);
                        vpn.jni_run(ctx, tunFd, false, 0, false, true, true);
                    } catch (Throwable t) {
                        Log.e(TAG, "Kara delik jni_run hatasi", t);
                    } finally {
                        nativeLoopRunning = false;
                    }
                });
                packetThread.setDaemon(true);
                packetThread.start();
            } catch (Throwable t) {
                Log.e(TAG, "Kara delik dongusu baslatilamadi", t);
            }
            sendTunnelStatusBroadcast("Trafik durduruldu", "");
        } else {
            sendTunnelStatusBroadcast("Bağlı değil", "VPN kurulamadı");
        }
    }

    /** WireGuard kanalı: tek tünel bizde; vpn_on akışlar userspace WG SOCKS'una gider. */
    private void startWgTunnel() {
        stopTor();
        closeTunnel();
        stopping = false;
        connected = false;
        if (startKernelWg()) {
            kernelOwnedByChannel = true;
            applyKernelRouting();
            connected = true;
            applyBlockedApps();
            Log.i(TAG, "WireGuard kanali: kernel WG aktif");
            sendTunnelStatusBroadcast("Bağlı (WireGuard)", "Kernel WG");
            return;
        }
        Log.w(TAG, "Kernel WG baslatilamadi, userspace yedege dusuluyor");
        boolean wgOk = startUserspaceWg();
        boolean i2pOkW = startI2pdIfNeeded();
        if (wgProxy == null) wgProxy = new WgProxyServer();
        wgProxy.fallbackSocksPort = wgOk ? WG_GO_PORT : 0;
        wgProxy.i2pSocksPort = i2pOkW ? 4447 : 0;
        wgProxy.start();
        if (!wgOk) Log.w(TAG, "WireGuard baslatilamadi, direkt proxy ile devam");
        boolean dnsOk = false;
        try { dnsOk = startDnsCrypt(false); } catch (Exception ignored) { }
        int dnsPort = 0;
        if (dnsOk) {
            dnsPort = startDnsBlockProxy() ? BLOCK_PROXY_PORT : DNSCRYPT_PORT;
        }
        pan.alexander.tordnscrypt.vpn.service.ServiceVPN.dnsForwardPort = dnsPort;

        Builder builder = new Builder();
        builder.setSession(getString(R.string.app_name) + " WireGuard");
        builder.setMtu(1500);
        builder.addAddress("10.1.10.1", 32);
        builder.addRoute("0.0.0.0", 0);
        builder.addDnsServer("1.1.1.1");
        applyKillSwitch(builder);
        applyOptionalIpv6(builder);
        try { builder.addDisallowedApplication(getPackageName()); } catch (Exception ignored) { }
        // vpn_on olmayanlar tunelde degil (direkt)
        try {
            SharedPreferences prefs = getSharedPreferences("perde_prefs", MODE_PRIVATE);
            if (prefs.getBoolean("icons_migrated_v2", false)) {
                java.util.Set<String> on = prefs.getStringSet("app_vpn_on", new HashSet<>());
                android.content.pm.PackageManager pm = getPackageManager();
                java.util.Set<String> excl = new HashSet<>();
                for (android.content.pm.ApplicationInfo ai : pm.getInstalledApplications(0)) {
                    if ((ai.flags & android.content.pm.ApplicationInfo.FLAG_SYSTEM) != 0) continue;
                    if (ai.packageName.equals(getPackageName())) continue;
                    if (pm.getLaunchIntentForPackage(ai.packageName) == null) continue;
                    if (!on.contains(ai.packageName)) excl.add(ai.packageName);
                }
                applyExcludedApps(builder, excl);
            } else {
                applyExcludedApps(builder, offUnion("app_vpn_off", "excluded_apps"));
            }
        } catch (Exception ignored) {
        }
        try {
            tunnel = builder.establish();
        } catch (Exception e) {
            Log.e(TAG, "WG tüneli kurulamadı", e);
            tunnel = null;
        }
        if (tunnel == null) {
            sendTunnelStatusBroadcast("Bağlı değil", "VPN kurulamadı");
            return;
        }
        connected = true;
        applyBlockedApps();
        try {
            nativeVPN = new pan.alexander.tordnscrypt.vpn.service.ServiceVPN();
            nativeVPN.initWithContext(this);
            nativeContext = nativeVPN.jni_init(Build.VERSION.SDK_INT);
            nativeVPN.jni_start(nativeContext);
            pan.alexander.tordnscrypt.vpn.service.ServiceVPN.torSocksConfigured = false;
            nativeVPN.jni_socks5_for_proxy(LOOPBACK, WgProxyServer.PORT, "", "");
            pan.alexander.tordnscrypt.vpn.service.ServiceVPN.proxySocksConfigured = true;
            final int tunFd = tunnel.getFd();
            final long ctx = nativeContext;
            final pan.alexander.tordnscrypt.vpn.service.ServiceVPN vpn = nativeVPN;
            final boolean fDnsOk = dnsOk;
            nativeLoopRunning = true;
            packetThread = new Thread(() -> {
                try {
                    Log.i(TAG, "WG jni_run başladı, tun=" + tunFd);
                    vpn.jni_run(ctx, tunFd, fDnsOk, 0, false, true, true);
                } catch (Throwable t) {
                    Log.e(TAG, "WG jni_run hatası", t);
                } finally {
                    nativeLoopRunning = false;
                }
            });
            packetThread.setDaemon(true);
            packetThread.start();
        } catch (Throwable t) {
            Log.e(TAG, "WG native baslatilamadi", t);
            stopTor();
            closeTunnel();
            sendTunnelStatusBroadcast("Bağlı değil", t.getMessage());
            return;
        }
        sendTunnelStatusBroadcast("Bağlı (WireGuard)", dnsOk ? "DNSCrypt:5354" : "1.1.1.1");
    }

    /** İzleme tüneli: kanal (Tor/WG) kapalıyken de Bağlantılar dolsun diye
     *  trafiği SOCKS'siz direkt iletir; kayıtlar ServiceVPN callback'lerinden gelir.
     *  Engelli uygulamalar/global durdurma yine callback kararıyla uygulanır. */
    private void startMonitorTunnel() {
        pan.alexander.tordnscrypt.vpn.service.ServiceVPN.torSocksConfigured = false;
        pan.alexander.tordnscrypt.vpn.service.ServiceVPN.proxySocksConfigured = false;
        stopTor();
        closeTunnel();
        stopping = false;
        connected = false;

        // DNSCrypt + HaGeZi engeli izleme modunda da calissin (direkt cikis)
        boolean dnsOk = false;
        try { dnsOk = startDnsCrypt(false); } catch (Exception ignored) { }
        if (dnsOk) Log.i(TAG, "İzleme DNSCrypt hazır (5354)");

        Builder builder = new Builder();
        builder.setSession(getString(R.string.app_name) + " İzleme");
        builder.addAddress("10.2.0.2", 32);
        builder.addRoute("0.0.0.0", 0);
        builder.addDnsServer("1.1.1.1");
        applyKillSwitch(builder);
        applyOptionalIpv6(builder);
        // Izleme: tum uygulamalar yakalanir; kernel WG yonlendirmelileri haric
        if (kernelWgActive) {
            applyExcludedApps(builder, kernelRoutedApps());
        }
        // Kendi soketlerimiz (native direkt iletim) tunelden disari cikmali;
        // yoksa tünele geri donup kisir dongu olur. Diger uygulamalar yakalanir.
        try { builder.addDisallowedApplication(getPackageName()); } catch (Exception ignored) { }
        try {
            tunnel = builder.establish();
        } catch (Exception e) {
            Log.e(TAG, "İzleme tüneli kurulamadı", e);
            tunnel = null;
        }
        if (tunnel == null) {
            sendTunnelStatusBroadcast("Bağlı değil", "VPN kurulamadı");
            return;
        }
        connected = true;
        applyBlockedApps();
        try {
            nativeVPN = new pan.alexander.tordnscrypt.vpn.service.ServiceVPN();
            nativeVPN.initWithContext(this);
            nativeContext = nativeVPN.jni_init(Build.VERSION.SDK_INT);
            nativeVPN.jni_start(nativeContext);
            // SOCKS ayarı YOK: paketler direkt internete iletilir, sadece kayıt tutulur.
            // DNSCrypt açıksa DNS sorguları yerel 5354'e gider (engel listeleri uygulanır).
            final boolean fDnsOk = dnsOk;
            if (fDnsOk) {
                int monDnsPort = startDnsBlockProxy() ? BLOCK_PROXY_PORT : DNSCRYPT_PORT;
                pan.alexander.tordnscrypt.vpn.service.ServiceVPN.dnsForwardPort = monDnsPort;
                try { nativeVPN.jni_socks5_for_tor("", 0, "", "", false, monDnsPort); } catch (Throwable ignored) { }
            } else {
                pan.alexander.tordnscrypt.vpn.service.ServiceVPN.dnsForwardPort = 0;
            }
            final int tunFd = tunnel.getFd();
            final long ctx = nativeContext;
            final pan.alexander.tordnscrypt.vpn.service.ServiceVPN vpn = nativeVPN;
            nativeLoopRunning = true;
            packetThread = new Thread(() -> {
                try {
                    Log.i(TAG, "İzleme döngüsü başladı, tun=" + tunFd);
                    vpn.jni_run(ctx, tunFd, fDnsOk, 0, false, true, true);
                } catch (Throwable t) {
                    Log.e(TAG, "İzleme jni_run hatası", t);
                } finally {
                    nativeLoopRunning = false;
                }
            });
            packetThread.setDaemon(true);
            packetThread.start();
        } catch (Throwable t) {
            Log.e(TAG, "İzleme başlatılamadı", t);
            stopTor();
            closeTunnel();
            sendTunnelStatusBroadcast("Bağlı değil", t.getMessage());
            return;
        }
        sendTunnelStatusBroadcast("Bağlı (İzleme)", dnsOk ? "DNSCrypt:5354" : "1.1.1.1");
    }

    /** Varsayılan tünel (eski): izleme tüneline yönlendirilir. */
    private void startDefaultTunnel() {
        startMonitorTunnel();
    }

    // ==================================================================
    // Faz 2 — Tor kanalı
    // ==================================================================

    /** Tor kanalı: libtor.so çalıştır + libinvizible paket iletimi (tun2socks→SOCKS5). */
    private void startTorChannel() {
        // Önceki kanalları kapat
        stopTor();
        closeTunnel();
        stopping = false;
        connected = false;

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

        boolean ghost = getSharedPreferences("perde_prefs", MODE_PRIVATE).getBoolean("ghost_mode", false);
        if (ghost) {
            // Kernel WG ile userspace WG ayni kimligi kullanir; cakismayi onle
            try { if (kernelWgActive) stopKernelWg(); } catch (Exception ignored) { }
            try { pan.alexander.tordnscrypt.vpn.service.ServiceVPN.clearConnectionRecords(); } catch (Exception ignored) { }
            try {
                getSharedPreferences("perde_prefs", MODE_PRIVATE).edit()
                        .putString("widget_lines", "").putString("widget_down", "").putString("widget_up", "")
                        .putString("widget_exit_ip", "").putString("widget_exit_country", "")
                        .putString("widget_exit_city", "").putString("widget_exit_cc", "").apply();
            } catch (Exception ignored) { }
            try { runSu("logcat -c"); } catch (Exception ignored) { }
            // Tor'un tum baglantilari WG SOCKS uzerinden (Tor-over-VPN)
            try {
                boolean wgEarlyOk = startUserspaceWg();
                Log.i(TAG, "Ghost: Tor oncesi WG baslatma = " + wgEarlyOk);
                if (!wgEarlyOk) {
                    if (wgProxy == null) wgProxy = new WgProxyServer();
                    wgProxy.start();
                    Log.w(TAG, "Ghost: WG baslatilamadi, Tor direkt proxy ile gidecek");
                }
            } catch (Throwable ignored) {
            }
        }
        String torrc =
                "SocksPort " + LOOPBACK + ":" + TOR_SOCKS_PORT + "\n" +
                "SocksPolicy accept " + LOOPBACK + "\n" +
                "SocksPolicy reject *\n" +
                "DNSPort " + LOOPBACK + ":" + TOR_DNS_PORT + "\n" +
                "DataDirectory " + dataDir.getAbsolutePath() + "\n" +
                "PidFile " + pidFile.getAbsolutePath() + "\n" +
                "Log notice stderr\n" +
                "SafeLogging 1\n" +
                "ClientOnly 1\n" + (ghost ? "Socks5Proxy " + LOOPBACK + ":" + WgProxyServer.PORT + "\n" : "") + excludeNodesConfig();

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
                boolean ghostOff = getSharedPreferences("perde_prefs", MODE_PRIVATE).getBoolean("ghost_mode", false);
                while ((line = reader.readLine()) != null) {
                    if (!ghostOff) Log.i("Tor", line);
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

        // DNSCrypt: Tor SOCKS hazir; sifreli DNS + engel listeleri (varsa)
        boolean dnsCryptOk = startDnsCrypt(true);
        int dnsJniPort = dnsCryptOk ? (startDnsBlockProxy() ? BLOCK_PROXY_PORT : DNSCRYPT_PORT) : TOR_DNS_PORT;
        if (!ghost) {
            try {
                if (!vpnOnApps().isEmpty() && startKernelWg()) {
                    applyKernelRouting();
                    Log.i(TAG, "Kernel WG aktif (cift cikis Hazir)");
                }
            } catch (Throwable ignored) { }
        }
        pan.alexander.tordnscrypt.vpn.service.ServiceVPN.dnsForwardPort = dnsJniPort;

        // ---- 4. VPN tüneli ----
        Builder builder = new Builder();
        builder.setSession(getString(R.string.app_name) + " Tor");
        builder.addAddress("10.1.10.1", 32);      // VPN4 (InviZible tarzı)
        builder.addRoute("0.0.0.0", 0);           // tüm trafik
        builder.addDnsServer("1.1.1.1");          // DNS; libinvizible port53→Tor DNS (fwd53)
        applyKillSwitch(builder);
        applyOptionalIpv6(builder);
        // Tor'un kendi trafiğini VPN'den dışla (routing loop engeli)
        try {
            builder.addDisallowedApplication(getPackageName());
        } catch (Exception ignored) {
        }
        if (!ghost) {
            applyExcludedApps(builder, torExcluded());
        } else {
            Log.i(TAG, "Ghost: tum uygulamalar tunelde (istisnasiz)");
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
            nativeVPN.initWithContext(this);
            nativeContext = nativeVPN.jni_init(Build.VERSION.SDK_INT);
            nativeVPN.jni_start(nativeContext);
            nativeVPN.jni_socks5_for_tor(LOOPBACK, TOR_SOCKS_PORT, "", "", false, dnsJniPort);
            pan.alexander.tordnscrypt.vpn.service.ServiceVPN.torSocksConfigured = true;
            // Proxy = dagitici (9051): .i2p -> i2pd, diger -> WG(Go)/direkt
            try {
                boolean wgOk = startUserspaceWg();
                boolean i2pOk = startI2pdIfNeeded();
                if (wgProxy == null) wgProxy = new WgProxyServer();
                wgProxy.fallbackSocksPort = wgOk ? WG_GO_PORT : 0;
                wgProxy.i2pSocksPort = i2pOk ? 4447 : 0;
                wgProxy.start();
                Log.i(TAG, "Proxy dagitici: WG=" + wgOk + " I2P=" + i2pOk);
                nativeVPN.jni_socks5_for_proxy(LOOPBACK, WgProxyServer.PORT, "", "");
                pan.alexander.tordnscrypt.vpn.service.ServiceVPN.proxySocksConfigured = true;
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
                    notifyDisconnectedIfNeeded();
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

        connected = true;
        applyBlockedApps();
        sendTunnelStatusBroadcast("Bağlı (Tor)", dnsCryptOk ? "Tor + DNSCrypt:5354" : LOOPBACK + ":" + TOR_SOCKS_PORT);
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
        stopping = true;
        try { if (wgProxy != null) wgProxy.stop(); } catch (Exception ignored) { }
        try {
            if (i2pdProcess != null) {
                i2pdProcess.destroy();
                i2pdProcess.destroyForcibly();
                i2pdProcess = null;
            }
        } catch (Exception ignored) { }
        try {
            Intent wgi = new Intent(this, WgProxyService.class);
            wgi.setAction(WgProxyService.ACTION_STOP_WG);
            startService(wgi);
        } catch (Throwable ignored) { }
        stopDnsCrypt();
        clearBlockedApps();
        if (kernelWgActive && !kernelOwnedByChannel) {
            try { stopKernelWg(); } catch (Exception ignored) { }
        }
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

    /** Tor düğüm ayar satırları: ExcludeExitNodes / ExitNodes / ExcludeNodes / EntryNodes / StrictNodes. */
    private String excludeNodesConfig() {
        try {
            SharedPreferences p = getSharedPreferences("perde_prefs", MODE_PRIVATE);
            StringBuilder sb = new StringBuilder();
            appendTorNodeLine(sb, p, "tor_exclude_exit_enabled", "tor_exclude_exit_countries", "ExcludeExitNodes", false);
            appendTorNodeLine(sb, p, "tor_exit_enabled", "tor_exit_countries", "ExitNodes", false);
            appendTorNodeLine(sb, p, "tor_exclude_enabled", "tor_excluded_countries", "ExcludeNodes", true);
            appendTorNodeLine(sb, p, "tor_entry_enabled", "tor_entry_countries", "EntryNodes", false);
            if (p.getBoolean("tor_strict", false)) {
                sb.append("StrictNodes 1\n");
            }
            return sb.toString();
        } catch (Exception e) {
            return "";
        }
    }

    private void appendTorNodeLine(StringBuilder sb, SharedPreferences p, String enabledKey,
                                   String listKey, String directive, boolean defaultEnabled) {
        if (!p.getBoolean(enabledKey, defaultEnabled)) return;
        Set<String> set = p.getStringSet(listKey, null);
        if (set == null || set.isEmpty()) return;
        java.util.List<String> sorted = new ArrayList<>();
        for (String c : set) {
            if (c != null && !c.isEmpty()) sorted.add(c.toLowerCase(Locale.getDefault()));
        }
        if (sorted.isEmpty()) return;
        java.util.Collections.sort(sorted);
        sb.append(directive).append(' ');
        for (int i = 0; i < sorted.size(); i++) {
            if (i > 0) sb.append(',');
            sb.append('{').append(sorted.get(i)).append('}');
        }
        sb.append("\n");
    }

    /** Kill switch: tünel kurulumu sırasında trafik sızdırmayı engeller. */
    private void applyKillSwitch(Builder builder) {
        try {
            boolean ks = getSharedPreferences("perde_prefs", MODE_PRIVATE).getBoolean("killswitch", false);
            builder.setBlocking(ks);
        } catch (Exception ignored) {
        }
    }

    /** IPv6 tercihi aciksa tun adresi/rotasi ekler (varsayilan kapali). */
    private void applyOptionalIpv6(Builder builder) {
        try {
            boolean v6 = getSharedPreferences("perde_prefs", MODE_PRIVATE).getBoolean("ipv6", false);
            if (!v6) return;
            builder.addAddress("fd00:1:fd00:1:fd00:1:fd00:1", 128);
            builder.addRoute("::", 0);
        } catch (Exception ignored) {
        }
    }

    /** Engel listesi dosyasini asset'lerden uretir (hosts bicimi -> alan adi listesi). */
    private File generateBlockedNames(File dir, String category) {
        String[] assets;
        switch (category) {
            case "ads": assets = new String[]{"blocklists/normal.txt", "blocklists/custom-extra.txt"}; break;
            case "pro": assets = new String[]{"blocklists/pro.txt", "blocklists/custom-extra.txt"}; break;
            case "ultimate": assets = new String[]{"blocklists/ultimate.txt", "blocklists/custom-extra.txt"}; break;
            case "news": case "gambling": case "porn":
                assets = new String[]{"blocklists/pro.txt", "blocklists/custom-extra.txt"}; break;
            default: return null;
        }
        try {
            java.util.LinkedHashSet<String> domains = new java.util.LinkedHashSet<>();
            for (String asset : assets) {
                try (BufferedReader reader = new BufferedReader(new InputStreamReader(getAssets().open(asset), StandardCharsets.UTF_8))) {
                    String line;
                    while ((line = reader.readLine()) != null) {
                        String t = line.trim();
                        if (t.isEmpty() || t.startsWith("#")) continue;
                        String[] parts = t.split("\\s+");
                        String dom = parts.length >= 2 ? parts[1] : parts[0];
                        dom = dom.trim().toLowerCase(Locale.getDefault());
                        if (dom.startsWith("*.")) dom = dom.substring(2);
                        if (dom.contains(".") && dom.matches("[a-z0-9.-]+")) {
                            domains.add(dom);
                        }
                    }
                }
            }
            try {
                Set<String> custom = getSharedPreferences("perde_prefs", MODE_PRIVATE)
                        .getStringSet("custom_blocked_domains", null);
                if (custom != null) {
                    for (String d : custom) {
                        if (d == null) continue;
                        String dom = d.trim().toLowerCase(Locale.getDefault());
                        if (dom.startsWith("*.")) dom = dom.substring(2);
                        if (dom.contains(".") && dom.matches("[a-z0-9.-]+")) domains.add(dom);
                    }
                }
            } catch (Exception ignored) {
            }
            File f = new File(dir, "blocked-names.txt");
            Files.write(f.toPath(), String.join("\n", domains).getBytes(StandardCharsets.UTF_8));
            Log.i(TAG, "blocked-names uretildi: " + domains.size() + " kayit");
            return f;
        } catch (Exception e) {
            Log.e(TAG, "blocked-names uretilemedi", e);
            return null;
        }
    }

    /** vpn_on uygulamaları (migrasyon öncesi: tor_off/excluded olmayanlar). */
    private java.util.Set<String> vpnOnApps() {
        try {
            SharedPreferences prefs = getSharedPreferences("perde_prefs", MODE_PRIVATE);
            if (prefs.getBoolean("icons_migrated_v2", false)) {
                return new HashSet<>(prefs.getStringSet("app_vpn_on", new HashSet<>()));
            }
        } catch (Exception ignored) {
        }
        java.util.Set<String> off = offUnion("app_vpn_off", "excluded_apps");
        java.util.Set<String> out = new HashSet<>();
        try {
            android.content.pm.PackageManager pm = getPackageManager();
            for (android.content.pm.ApplicationInfo ai : pm.getInstalledApplications(0)) {
                if ((ai.flags & android.content.pm.ApplicationInfo.FLAG_SYSTEM) != 0) continue;
                if (ai.packageName.equals(getPackageName())) continue;
                if (pm.getLaunchIntentForPackage(ai.packageName) == null) continue;
                if (!off.contains(ai.packageName)) out.add(ai.packageName);
            }
        } catch (Exception ignored) {
        }
        return out;
    }

    /** Kernel WG'ye işaretlenecekler: vpn_on eksi tor_on. */
    private java.util.Set<String> kernelRoutedApps() {
        java.util.Set<String> routed = vpnOnApps();
        try {
            SharedPreferences prefs = getSharedPreferences("perde_prefs", MODE_PRIVATE);
            if (prefs.getBoolean("icons_migrated_v2", false)) {
                routed.removeAll(prefs.getStringSet("app_tor_on", new HashSet<>()));
            } else {
                routed.removeAll(offUnion("app_tor_off", "excluded_apps"));
            }
        } catch (Exception ignored) {
        }
        return routed;
    }

    private File ensureWgHelper() {
        try {
            File out = new File(getFilesDir(), "wghelper");
            if (!out.exists() || out.length() == 0 || !out.canExecute()) {
                try { out.delete(); } catch (Exception ignored) { }
                try (java.io.InputStream in = getAssets().open("wghelper");
                     java.io.OutputStream os = new java.io.FileOutputStream(out)) {
                    byte[] buf = new byte[8192];
                    int n;
                    while ((n = in.read(buf)) >= 0) {
                        if (n > 0) os.write(buf, 0, n);
                    }
                }
            }
            try { android.system.Os.chmod(out.getAbsolutePath(), 0755); } catch (Exception e) { Log.w(TAG, "wghelper chmod: " + e); }
            if (!out.canExecute()) {
                Log.e(TAG, "wghelper calistirilabilir degil: " + out.getAbsolutePath());
                return null;
            }
            return out;
        } catch (Exception e) {
            Log.e(TAG, "wghelper hazirlanamadi", e);
            return null;
        }
    }

    /** Kernel WireGuard cihazını root ile kurar. Başarılıysa true. */
    private boolean startKernelWg() {
        if (kernelWgActive) return true;
        try {
            String profilePath = getSharedPreferences("perde_prefs", MODE_PRIVATE)
                    .getString("wg_profile_path", null);
            if (profilePath == null || !new File(profilePath).exists()) return false;
            File helper = ensureWgHelper();
            if (helper == null) return false;
            com.wireguard.config.Config cfg;
            try (java.io.InputStream in = new FileInputStream(profilePath)) {
                cfg = com.wireguard.config.Config.parse(in);
            }
            StringBuilder cmd = new StringBuilder();
            cmd.append(helper.getAbsolutePath());
            cmd.append(" -iface perdewg");
            cmd.append(" -privatekey ").append(cfg.getInterface().getKeyPair().getPrivateKey().toBase64());
            com.wireguard.config.Peer peer = cfg.getPeers().isEmpty() ? null : cfg.getPeers().get(0);
            if (peer == null) return false;
            cmd.append(" -peerpub ").append(peer.getPublicKey().toBase64());
            if (peer.getPreSharedKey().isPresent()) {
                cmd.append(" -preshared ").append(peer.getPreSharedKey().get().toBase64());
            }
            if (!peer.getEndpoint().isPresent()) return false;
            com.wireguard.config.InetEndpoint ep = peer.getEndpoint().get();
            String epHost = ep.getHost();
            try { epHost = java.net.InetAddress.getByName(epHost).getHostAddress(); } catch (Exception ignored) { }
            cmd.append(" -endpoint ").append(epHost).append(":").append(ep.getPort());
            StringBuilder allowed = new StringBuilder();
            for (com.wireguard.config.InetNetwork ai : peer.getAllowedIps()) {
                if (allowed.length() > 0) allowed.append(",");
                allowed.append(ai.toString());
            }
            if (allowed.length() == 0) allowed.append("0.0.0.0/0,::/0");
            cmd.append(" -allowed ").append(allowed);
            int ka = peer.getPersistentKeepalive().orElse(25);
            cmd.append(" -keepalive ").append(ka);
            StringBuilder addrs = new StringBuilder();
            for (com.wireguard.config.InetNetwork a : cfg.getInterface().getAddresses()) {
                if (addrs.length() > 0) addrs.append(",");
                addrs.append(a.toString());
            }
            cmd.append(" -address ").append(addrs);
            boolean ok;
            String helperOut = "";
            try {
                Process pr = new ProcessBuilder("su", "-c", cmd.toString()).redirectErrorStream(true).start();
                helperOut = new String(pr.getInputStream().readAllBytes(), StandardCharsets.UTF_8);
                boolean done = pr.waitFor(20, java.util.concurrent.TimeUnit.SECONDS);
                ok = done && pr.exitValue() == 0;
            } catch (Exception e) {
                ok = false;
                helperOut = String.valueOf(e);
            }
            Log.i(TAG, "kernel WG wghelper sonucu: " + ok + " cikti=" + helperOut.trim());
            if (ok) kernelWgActive = true;
            return ok;
        } catch (Throwable e) {
            Log.e(TAG, "kernel WG baslatilamadi", e);
            return false;
        }
    }

    /** vpn_on (tor haric) uygulamalarini fwmark ile kernel WG'ye yonlendirir. */
    private void applyKernelRouting() {
        if (!kernelWgActive) return;
        final List<Integer> uids = uidsFor(kernelRoutedApps());
        new Thread(() -> {
            StringBuilder cmd = new StringBuilder();
            synchronized (appliedMarkUids) {
                for (int uid : appliedMarkUids) {
                    cmd.append("iptables -t mangle -D OUTPUT -m owner --uid-owner ").append(uid).append(" -j MARK --set-xmark 0x1000; ");
                    cmd.append("ip6tables -t mangle -D OUTPUT -m owner --uid-owner ").append(uid).append(" -j MARK --set-xmark 0x1000; ");
                }
            }
            cmd.append("ip route add default dev perdewg table 100 2>/dev/null; ");
            cmd.append("ip rule add fwmark 0x1000 table 100 2>/dev/null; ");
            for (int uid : uids) {
                cmd.append("iptables -t mangle -I OUTPUT -m owner --uid-owner ").append(uid).append(" -j MARK --set-xmark 0x1000; ");
                cmd.append("ip6tables -t mangle -I OUTPUT -m owner --uid-owner ").append(uid).append(" -j MARK --set-xmark 0x1000; ");
            }
            if (runSu(cmd.toString())) {
                synchronized (appliedMarkUids) {
                    appliedMarkUids.clear();
                    appliedMarkUids.addAll(uids);
                }
                Log.i(TAG, "kernel WG isaretleme: " + uids.size() + " uygulama");
            }
        }, "PerdeKernelRoute").start();
    }

    private void stopKernelWg() {
        if (!kernelWgActive) return;
        kernelWgActive = false;
        kernelOwnedByChannel = false;
        final List<Integer> old;
        synchronized (appliedMarkUids) {
            old = new ArrayList<>(appliedMarkUids);
            appliedMarkUids.clear();
        }
        new Thread(() -> {
            StringBuilder cmd = new StringBuilder();
            for (int uid : old) {
                cmd.append("iptables -t mangle -D OUTPUT -m owner --uid-owner ").append(uid).append(" -j MARK --set-xmark 0x1000; ");
                cmd.append("ip6tables -t mangle -D OUTPUT -m owner --uid-owner ").append(uid).append(" -j MARK --set-xmark 0x1000; ");
            }
            cmd.append("ip rule del fwmark 0x1000 table 100 2>/dev/null; ");
            cmd.append("ip route flush table 100 2>/dev/null; ");
            cmd.append("ip link del perdewg 2>/dev/null; true");
            runSu(cmd.toString());
            Log.i(TAG, "kernel WG durduruldu");
        }, "PerdeKernelStop").start();
    }

    private File ensureI2pdBinary() {
        try {
            File out = new File(getFilesDir(), "i2pd");
            if (!out.exists() || out.length() == 0 || !out.canExecute()) {
                try { out.delete(); } catch (Exception ignored) { }
                try (java.io.InputStream in = getAssets().open("i2pd");
                     java.io.OutputStream os = new java.io.FileOutputStream(out)) {
                    byte[] buf = new byte[8192];
                    int n;
                    while ((n = in.read(buf)) >= 0) {
                        if (n > 0) os.write(buf, 0, n);
                    }
                }
            }
            try { android.system.Os.chmod(out.getAbsolutePath(), 0755); } catch (Exception ignored) { }
            return out.canExecute() ? out : null;
        } catch (Exception e) {
            Log.w(TAG, "i2pd binary yok (asset eksik olabilir): " + e);
            return null;
        }
    }

    /** I2P isteyen uygulama varsa i2pd'yi baslatir (SOCKS :4447). */
    private boolean startI2pdIfNeeded() {
        try {
            SharedPreferences prefs = getSharedPreferences("perde_prefs", MODE_PRIVATE);
            if (!prefs.getBoolean("icons_migrated_v2", false)) return false;
            if (prefs.getStringSet("app_i2p_on", new HashSet<>()).isEmpty()) return false;
            if (i2pdProcess != null && i2pdProcess.isAlive()) return true;
            File bin = ensureI2pdBinary();
            if (bin == null) return false;
            File dataDir = new File(getFilesDir(), "i2pd-data");
            dataDir.mkdirs();
            ProcessBuilder pb = new ProcessBuilder(bin.getAbsolutePath(),
                    "--datadir=" + dataDir.getAbsolutePath(),
                    "--socksproxy.enabled=true",
                    "--socksproxy.port=4447",
                    "--http.enabled=false",
                    "--sam.enabled=false",
                    "--upnp.enabled=false",
                    "--log.level=warn");
            pb.redirectErrorStream(true);
            i2pdProcess = pb.start();
            final Process proc = i2pdProcess;
            new Thread(() -> {
                try (BufferedReader r = new BufferedReader(new InputStreamReader(proc.getInputStream()))) {
                    while (r.readLine() != null) {
                        // ciktiyi bosalt (log yok)
                    }
                } catch (Exception ignored) {
                }
            }, "PerdeI2pdDrain").start();
            long deadline = System.currentTimeMillis() + 25000;
            while (System.currentTimeMillis() < deadline) {
                if (!proc.isAlive()) {
                    Log.e(TAG, "i2pd sureci erken oldu");
                    return false;
                }
                try (java.net.Socket s = new java.net.Socket()) {
                    s.connect(new java.net.InetSocketAddress(LOOPBACK, 4447), 500);
                    Log.i(TAG, "i2pd SOCKS hazir (:4447)");
                    return true;
                } catch (Exception ignored) {
                    Thread.sleep(500);
                }
            }
            Log.e(TAG, "i2pd SOCKS zaman asimi");
            return false;
        } catch (Throwable e) {
            Log.e(TAG, "i2pd baslatilamadi", e);
            return false;
        }
    }

    /** Secili WireGuard profiliyle userspace WG baslatir (ayrı süreçte); basariliysa true. */
    private boolean startUserspaceWg() {
        try {
            String profilePath = getSharedPreferences("perde_prefs", MODE_PRIVATE)
                    .getString("wg_profile_path", null);
            if (profilePath == null || !new File(profilePath).exists()) return false;
            com.wireguard.config.Config cfg;
            try (java.io.InputStream in = new FileInputStream(profilePath)) {
                cfg = com.wireguard.config.Config.parse(in);
            }
            String ipc = buildWgIpc(cfg);
            StringBuilder locals = new StringBuilder();
            for (com.wireguard.config.InetNetwork a : cfg.getInterface().getAddresses()) {
                if (locals.length() > 0) locals.append(",");
                locals.append(a.getAddress().getHostAddress());
            }
            Intent i = new Intent(this, WgProxyService.class);
            i.setAction(WgProxyService.ACTION_START_WG);
            i.putExtra("ipc", ipc);
            i.putExtra("locals", locals.toString());
            i.putExtra("port", WG_GO_PORT);
            startService(i);
            long deadline = System.currentTimeMillis() + 8000;
            while (System.currentTimeMillis() < deadline) {
                try (java.net.Socket s = new java.net.Socket()) {
                    s.connect(new java.net.InetSocketAddress(LOOPBACK, WG_GO_PORT), 500);
                    Log.i(TAG, "userspace WG socks hazir (ayri surec)");
                    return true;
                } catch (Exception ignored) {
                    Thread.sleep(250);
                }
            }
            Log.e(TAG, "userspace WG socks zaman asimi");
            return false;
        } catch (Throwable e) {
            Log.e(TAG, "userspace WG baslatilamadi", e);
            return false;
        }
    }

    /** Config -> wireguard-go IPC bicimi (duz key=value satirlari). */
    private String buildWgIpc(com.wireguard.config.Config cfg) throws Exception {
        StringBuilder sb = new StringBuilder();
        sb.append("private_key=").append(cfg.getInterface().getKeyPair().getPrivateKey().toHex()).append("\n");
        sb.append("listen_port=0\n");
        sb.append("replace_peers=true\n");
        for (com.wireguard.config.Peer peer : cfg.getPeers()) {
            sb.append("public_key=").append(peer.getPublicKey().toHex()).append("\n");
            if (peer.getPreSharedKey().isPresent()) {
                sb.append("preshared_key=").append(peer.getPreSharedKey().get().toHex()).append("\n");
            }
            if (peer.getEndpoint().isPresent()) {
                com.wireguard.config.InetEndpoint ep = peer.getEndpoint().get();
                String host = ep.getHost();
                try {
                    host = java.net.InetAddress.getByName(host).getHostAddress();
                } catch (Exception ignored) {
                }
                sb.append("endpoint=").append(host).append(":").append(ep.getPort()).append("\n");
            }
            boolean anyAllowed = false;
            for (com.wireguard.config.InetNetwork ai : peer.getAllowedIps()) {
                sb.append("allowed_ip=").append(ai.toString()).append("\n");
                anyAllowed = true;
            }
            if (!anyAllowed) {
                sb.append("allowed_ip=0.0.0.0/0\n");
                sb.append("allowed_ip=::/0\n");
            }
            if (peer.getPersistentKeepalive().isPresent()) {
                sb.append("persistent_keepalive_interval=").append(peer.getPersistentKeepalive().get()).append("\n");
            }
        }
        return sb.toString();
    }

    /** DNSCrypt proxy baslat. viaTorSocks=true ise Tor SOCKS uzerinden,
     *  false ise direkt cikisla (izleme modu). Basariliysa port dinliyor. */
    private boolean startDnsCrypt(boolean viaTorSocks) {
        try {
            SharedPreferences p = getSharedPreferences("perde_prefs", MODE_PRIVATE);
            File dir = new File(getFilesDir(), "dnscrypt");
            if (!dir.exists()) dir.mkdirs();

            String blocklist = p.getString("dns_blocklist", "ads");
            File blockedFile = null;
            if (blocklist != null && !"off".equals(blocklist)) {
                blockedFile = generateBlockedNames(dir, blocklist);
            }
            boolean v6 = p.getBoolean("ipv6", false);

            StringBuilder toml = new StringBuilder();
            toml.append("listen_addresses = ['127.0.0.1:5354']\n");
            toml.append("ipv6_servers = ").append(v6 ? "true" : "false").append("\n");
            toml.append("server_names = ['dct-de', 'dct-de2', 'dnsforge.de-nofilter', 'nic.cz', 'doh.appliedprivacy.net', 'uncensoreddns-dk-ipv4']\n");
            if (viaTorSocks) {
                toml.append("proxy = 'socks5://127.0.0.1:9050'\n");
            }
            if (blockedFile != null) {
                toml.append("[blocked_names]\nblocked_names_file = 'blocked-names.txt'\n");
            }
            toml.append("[sources]\n");
            toml.append("  [sources.public-resolvers]\n");
            toml.append("  urls = ['https://download.dnscrypt.info/resolvers-list/v3/public-resolvers.md', 'https://raw.githubusercontent.com/DNSCrypt/dnscrypt-resolvers/master/v3/public-resolvers.md']\n");
            toml.append("  cache_file = 'public-resolvers.md'\n");
            toml.append("  minisign_key = 'RWQf6LRCGA9i53mlYecO4IzT51TGPpvWucNSCh1CBM0QTaLn73Y7GFO3'\n");
            toml.append("  refresh_delay = 72\n");
            toml.append("  prefix = ''\n");
            toml.append("  [sources.relays]\n");
            toml.append("  urls = ['https://raw.githubusercontent.com/DNSCrypt/dnscrypt-resolvers/master/v3/relays.md', 'https://download.dnscrypt.info/resolvers-list/v3/relays.md']\n");
            toml.append("  cache_file = 'relays.md'\n");
            toml.append("  minisign_key = 'RWQf6LRCGA9i53mlYecO4IzT51TGPpvWucNSCh1CBM0QTaLn73Y7GFO3'\n");
            toml.append("  refresh_delay = 72\n");
            toml.append("  prefix = ''\n");

            File confFile = new File(dir, "dnscrypt-proxy.toml");
            Files.write(confFile.toPath(), toml.toString().getBytes(StandardCharsets.UTF_8));

            String bin = getApplicationInfo().nativeLibraryDir + File.separator + "libdnscrypt-proxy.so";
            if (!new File(bin).exists()) {
                Log.e(TAG, "libdnscrypt-proxy.so bulunamadi");
                return false;
            }
            ProcessBuilder pb = new ProcessBuilder(bin, "-config", confFile.getAbsolutePath());
            pb.directory(dir);
            pb.redirectErrorStream(true);
            dnscryptProcess = pb.start();
            final Process proc = dnscryptProcess;
            Thread logThread = new Thread(() -> {
                try (BufferedReader reader = new BufferedReader(new InputStreamReader(proc.getInputStream()))) {
                    String line;
                    while ((line = reader.readLine()) != null) {
                        Log.i("DnsCrypt", line);
                    }
                } catch (Exception ignored) {
                }
            });
            logThread.setDaemon(true);
            logThread.start();
            return waitForPort(LOOPBACK, DNSCRYPT_PORT, 20_000);
        } catch (Exception e) {
            Log.e(TAG, "DNSCrypt baslatilamadi", e);
            return false;
        }
    }

    /** Engellenen alan adlarina aninda 0.0.0.0 donen + kayda dusen DNS proxy.
     *  Diger sorgular DNSCrypt'e (5354) iletilir. Basariliysa true. */
    private boolean startDnsBlockProxy() {
        stopDnsBlockProxy();
        try {
            File f = new File(new File(getFilesDir(), "dnscrypt"), "blocked-names.txt");
            if (!f.exists()) return false;
            final java.util.HashSet<String> blocked = new java.util.HashSet<>();
            try (BufferedReader br = new BufferedReader(new InputStreamReader(
                    new FileInputStream(f), StandardCharsets.UTF_8))) {
                String ln;
                while ((ln = br.readLine()) != null) {
                    String t = ln.trim().toLowerCase(Locale.ROOT);
                    if (!t.isEmpty()) blocked.add(t);
                }
            }
            if (blocked.isEmpty()) return false;
            final java.net.DatagramSocket sock = new java.net.DatagramSocket(null);
            sock.bind(new java.net.InetSocketAddress(java.net.InetAddress.getByName(LOOPBACK), BLOCK_PROXY_PORT));
            blockProxySocket = sock;
            blockProxyRun = true;
            activeDnsPort = BLOCK_PROXY_PORT;
            Thread t = new Thread(() -> {
                byte[] buf = new byte[4096];
                while (blockProxyRun) {
                    try {
                        java.net.DatagramPacket pkt = new java.net.DatagramPacket(buf, buf.length);
                        sock.receive(pkt);
                        final byte[] data = java.util.Arrays.copyOf(pkt.getData(), pkt.getLength());
                        final java.net.InetAddress from = pkt.getAddress();
                        final int fromPort = pkt.getPort();
                        new Thread(() -> handleBlockProxyQuery(sock, data, from, fromPort, blocked), "PerdeDnsProxy").start();
                    } catch (Exception e) {
                        if (!blockProxyRun) break;
                    }
                }
            }, "PerdeDnsProxyLoop");
            t.setDaemon(true);
            t.start();
            Log.i(TAG, "DNS engel proxy hazır: " + blocked.size() + " kayit");
            return true;
        } catch (Exception e) {
            Log.e(TAG, "DNS engel proxy baslatilamadi", e);
            return false;
        }
    }

    private void handleBlockProxyQuery(java.net.DatagramSocket sock, byte[] data,
                                       java.net.InetAddress from, int fromPort,
                                       java.util.HashSet<String> blocked) {
        try {
            if (data.length < 12) return;
            String qname = parseDnsQName(data);
            if (qname == null) return;
            int qtype = qnameQType(data);
            String match = null;
            String cand = qname;
            while (cand.contains(".")) {
                if (blocked.contains(cand)) { match = cand; break; }
                int dot = cand.indexOf('.');
                cand = cand.substring(dot + 1);
            }
            if (match != null) {
                try {
                    if (nativeVPN != null) nativeVPN.registerBlockedDns(qname);
                } catch (Exception ignored) {
                }
                byte[] resp = buildSinkholeResponse(data, qtype);
                if (resp != null) {
                    sock.send(new java.net.DatagramPacket(resp, resp.length, from, fromPort));
                }
                return;
            }
            // Engel yok: DNSCrypt'e ilet
            try (java.net.DatagramSocket up = new java.net.DatagramSocket()) {
                up.setSoTimeout(6000);
                up.send(new java.net.DatagramPacket(data, data.length,
                        java.net.InetAddress.getByName(LOOPBACK), DNSCRYPT_PORT));
                byte[] rbuf = new byte[4096];
                java.net.DatagramPacket rp = new java.net.DatagramPacket(rbuf, rbuf.length);
                up.receive(rp);
                sock.send(new java.net.DatagramPacket(rp.getData(), rp.getLength(), from, fromPort));
            }
        } catch (Exception ignored) {
        }
    }

    private String parseDnsQName(byte[] d) {
        try {
            if (d.length < 13) return null;
            StringBuilder sb = new StringBuilder();
            int i = 12;
            while (i < d.length) {
                int len = d[i] & 0xFF;
                if (len == 0) break;
                if ((len & 0xC0) != 0) return null;
                i++;
                if (i + len > d.length) return null;
                if (sb.length() > 0) sb.append('.');
                sb.append(new String(d, i, len, StandardCharsets.UTF_8));
                i += len;
            }
            String s = sb.toString().toLowerCase(Locale.ROOT);
            return s.isEmpty() ? null : s;
        } catch (Exception e) {
            return null;
        }
    }

    private int qnameQType(byte[] d) {
        try {
            int i = 12;
            while (i < d.length) {
                int len = d[i] & 0xFF;
                if (len == 0) break;
                i += 1 + len;
            }
            i++;
            if (i + 2 > d.length) return 1;
            return ((d[i] & 0xFF) << 8) | (d[i + 1] & 0xFF);
        } catch (Exception e) {
            return 1;
        }
    }

    private byte[] buildSinkholeResponse(byte[] q, int qtype) {
        try {
            int qend = 12;
            while (qend < q.length) {
                int len = q[qend] & 0xFF;
                if (len == 0) { qend++; break; }
                qend += 1 + len;
            }
            qend += 4;
            if (qend > q.length) return null;
            boolean isA = qtype == 1;
            boolean isAAAA = qtype == 28;
            java.io.ByteArrayOutputStream out = new java.io.ByteArrayOutputStream();
            out.write(q[0]); out.write(q[1]);
            int flags = isA || isAAAA ? 0x8180 : 0x8105;
            out.write((flags >> 8) & 0xFF); out.write(flags & 0xFF);
            out.write(0); out.write(1);
            int an = (isA || isAAAA) ? 1 : 0;
            out.write((an >> 8) & 0xFF); out.write(an & 0xFF);
            out.write(0); out.write(0);
            out.write(0); out.write(0);
            out.write(q, 12, qend - 12);
            if (an == 1) {
                out.write(0xC0); out.write(0x0C);
                out.write((qtype >> 8) & 0xFF); out.write(qtype & 0xFF);
                out.write(0); out.write(1);
                out.write(0); out.write(0); out.write(0); out.write(60);
                if (isA) {
                    out.write(0); out.write(4);
                    out.write(0); out.write(0); out.write(0); out.write(0);
                } else {
                    out.write(0); out.write(16);
                    for (int i = 0; i < 16; i++) out.write(0);
                }
            }
            return out.toByteArray();
        } catch (Exception e) {
            return null;
        }
    }

    private void stopDnsBlockProxy() {
        blockProxyRun = false;
        try {
            if (blockProxySocket != null) {
                blockProxySocket.close();
                blockProxySocket = null;
            }
        } catch (Exception ignored) {
        }
    }

    private void stopDnsCrypt() {
        stopDnsBlockProxy();
        if (dnscryptProcess != null) {
            try { dnscryptProcess.destroy(); } catch (Exception ignored) { }
            try { dnscryptProcess.destroyForcibly(); } catch (Exception ignored) { }
            dnscryptProcess = null;
        }
    }

    private boolean runSu(String cmd) {
        try {
            Process pr = new ProcessBuilder("su", "-c", cmd).redirectErrorStream(true).start();
            boolean done = pr.waitFor(15, java.util.concurrent.TimeUnit.SECONDS);
            if (!done) {
                pr.destroyForcibly();
                return false;
            }
            return pr.exitValue() == 0;
        } catch (Exception e) {
            return false;
        }
    }

    private List<Integer> uidsFor(java.util.Collection<String> pkgs) {
        List<Integer> out = new ArrayList<>();
        if (pkgs == null) return out;
        for (String pkg : pkgs) {
            try {
                out.add(getPackageManager().getApplicationInfo(pkg, 0).uid);
            } catch (Exception ignored) {
            }
        }
        return out;
    }

    private static void appendRule(StringBuilder cmd, String verb, int uid, String iface) {
        String spec = "OUTPUT -m owner --uid-owner " + uid + (iface != null ? " -o " + iface : "") + " -j DROP";
        cmd.append("iptables -").append(verb).append(" ").append(spec).append("; ");
        cmd.append("ip6tables -").append(verb).append(" ").append(spec).append("; ");
    }

    /** Uygulama kurallari: ağ engeli + WiFi/mobil arayüz kısıtları (root varsa). */
    private void applyBlockedApps() {
        final List<Integer> netUids;
        final List<Integer> wifiUids;
        final List<Integer> mobileUids;
        try {
            SharedPreferences prefs = getSharedPreferences("perde_prefs", MODE_PRIVATE);
            java.util.Set<String> netOff = new HashSet<>(prefs.getStringSet("blocked_apps", new HashSet<>()));
            java.util.Set<String> v = prefs.getStringSet("app_net_off", null);
            if (v != null) netOff.addAll(v);
            netUids = uidsFor(netOff);
            // Yeni model: app_wifi_only = yalnizca WiFi (mobilde engel -> rmnet),
            // app_mobile_only = yalnizca mobil (WiFi'de engel -> wlan).
            // Listeler appendRule'da arayuzleriyle eslesir: wifiUids=wlan engeli.
            wifiUids = uidsFor(prefs.getStringSet("app_mobile_only", new HashSet<>()));
            mobileUids = uidsFor(prefs.getStringSet("app_wifi_only", new HashSet<>()));
        } catch (Exception e) {
            return;
        }
        new Thread(() -> {
            StringBuilder cmd = new StringBuilder();
            synchronized (appliedBlockedUids) {
                for (int uid : appliedBlockedUids) appendRule(cmd, "D", uid, null);
                for (int uid : appliedWifiUids) appendRule(cmd, "D", uid, "wlan+");
                for (int uid : appliedMobileUids) appendRule(cmd, "D", uid, "rmnet+");
            }
            for (int uid : netUids) appendRule(cmd, "I", uid, null);
            for (int uid : wifiUids) appendRule(cmd, "I", uid, "wlan+");
            for (int uid : mobileUids) appendRule(cmd, "I", uid, "rmnet+");
            if (cmd.length() > 0 && runSu(cmd.toString())) {
                synchronized (appliedBlockedUids) {
                    appliedBlockedUids.clear(); appliedBlockedUids.addAll(netUids);
                    appliedWifiUids.clear(); appliedWifiUids.addAll(wifiUids);
                    appliedMobileUids.clear(); appliedMobileUids.addAll(mobileUids);
                }
                Log.i(TAG, "Uygulama kurallari: ag=" + netUids.size() + " wifi=" + wifiUids.size() + " mobil=" + mobileUids.size());
            }
        }, "PerdeBlocked").start();
    }

    private void clearBlockedApps() {
        final List<Integer> netOld;
        final List<Integer> wifiOld;
        final List<Integer> mobileOld;
        synchronized (appliedBlockedUids) {
            if (appliedBlockedUids.isEmpty() && appliedWifiUids.isEmpty() && appliedMobileUids.isEmpty()) return;
            netOld = new ArrayList<>(appliedBlockedUids);
            wifiOld = new ArrayList<>(appliedWifiUids);
            mobileOld = new ArrayList<>(appliedMobileUids);
            appliedBlockedUids.clear();
            appliedWifiUids.clear();
            appliedMobileUids.clear();
        }
        new Thread(() -> {
            StringBuilder cmd = new StringBuilder();
            for (int uid : netOld) appendRule(cmd, "D", uid, null);
            for (int uid : wifiOld) appendRule(cmd, "D", uid, "wlan+");
            for (int uid : mobileOld) appendRule(cmd, "D", uid, "rmnet+");
            runSu(cmd.toString());
        }, "PerdeUnblocked").start();
    }

    /** Beklenmedik kopmada bildirim (kullanici durdurmadiysa). */
    private void notifyDisconnectedIfNeeded() {
        if (!connected || stopping) return;
        connected = false;
        try {
            Notification n = new Notification.Builder(this, "perde_vpn_channel")
                    .setSmallIcon(android.R.drawable.ic_dialog_info)
                    .setContentTitle("Perde")
                    .setContentText("Bağlantı koptu")
                    .setAutoCancel(true)
                    .build();
            NotificationManager nm = (NotificationManager) getSystemService(NOTIFICATION_SERVICE);
            if (nm != null) nm.notify(77, n);
        } catch (Exception ignored) {
        }
    }

    /** Çıkış IP/ülke/şehir bilgisini arka planda çekip widget'a yazar. */
    public static void refreshExitGeo(android.content.Context ctx, String expectedChannel) {
        try {
            if (ctx.getSharedPreferences("perde_prefs", android.content.Context.MODE_PRIVATE)
                    .getBoolean("ghost_mode", false)) return; // Ghost: konum sorgusu yok
        } catch (Exception ignored) {
        }
        if (geoFetchRunning) return;
        geoFetchRunning = true;
        final android.content.Context appCtx = ctx.getApplicationContext();
        new Thread(() -> {
            try {
                HttpURLConnection c = (HttpURLConnection) new URL("http://ip-api.com/json/?fields=status,country,countryCode,city,query").openConnection();
                c.setConnectTimeout(8000);
                c.setReadTimeout(8000);
                c.setRequestProperty("User-Agent", "Perde-Mobile");
                String body = new String(c.getInputStream().readAllBytes(), StandardCharsets.UTF_8);
                c.disconnect();
                org.json.JSONObject o = new org.json.JSONObject(body);
                if (!"success".equals(o.optString("status"))) return;
                String cur = appCtx.getSharedPreferences("perde_prefs", android.content.Context.MODE_PRIVATE)
                        .getString("widget_channel", "none");
                if (expectedChannel != null && !expectedChannel.equals(cur)) return;
                appCtx.getSharedPreferences("perde_prefs", android.content.Context.MODE_PRIVATE).edit()
                        .putString("widget_exit_ip", o.optString("query"))
                        .putString("widget_exit_country", o.optString("country"))
                        .putString("widget_exit_city", o.optString("city"))
                        .putString("widget_exit_cc", o.optString("countryCode"))
                        .apply();
                PerdeStatusWidgetProvider.updateAll(appCtx);
            } catch (Exception ignored) {
            } finally {
                geoFetchRunning = false;
            }
        }, "PerdeGeo").start();
    }

    /** Tünel durumu değişince activity'e broadcast gönder */
    private Notification buildStatusNotification(String status) {
        Intent stopIntent = new Intent(this, PerdeVpnService.class);
        stopIntent.setAction("com.prt.perde.STOP_ALL");
        PendingIntent pi = PendingIntent.getService(this, 0, stopIntent,
                PendingIntent.FLAG_IMMUTABLE | PendingIntent.FLAG_UPDATE_CURRENT);
        return new Notification.Builder(this, "perde_vpn_channel")
                .setSmallIcon(android.R.drawable.ic_dialog_info)
                .setContentTitle("Perde")
                .setContentText(status)
                .setOngoing(true)
                .setAutoCancel(false)
                .addAction(new Notification.Action(android.R.drawable.ic_menu_close_clear_cancel, "Durdur", pi))
                .build();
    }

    private void sendTunnelStatusBroadcast(String status, String dns) {
        try {
            String ch;
            if (status.contains("durduruldu")) ch = "blockall";
            else if (status.startsWith("Bağlı değil")) ch = "none";
            else if (status.contains("WireGuard")) ch = "wireguard";
            else if (status.contains("Tor")) ch = "tor";
            else if (status.startsWith("Bağlı")) ch = "plain";
            else ch = "none";
            currentChannelState = ch;
            currentStatusText = status;
            currentDnsText = dns != null ? dns : "";
            SharedPreferences p = getSharedPreferences("perde_prefs", MODE_PRIVATE);
            SharedPreferences.Editor ed = p.edit().putString("widget_channel", ch);
            if (!"wireguard".equals(ch) && !"none".equals(ch) && !"blockall".equals(ch)) {
                ed.putString("last_channel", ch);
            }
            ed.apply();
            NotificationManager nm = (NotificationManager) getSystemService(NOTIFICATION_SERVICE);
            if ("none".equals(ch)) {
                if (nm != null) nm.cancel(78);
            } else if (nm != null) {
                nm.notify(78, buildStatusNotification(status));
            }
            boolean dnsActive = dns != null && dns.contains("DNSCrypt");
            boolean clearGeo = "none".equals(ch) || "blockall".equals(ch);
            SharedPreferences.Editor ed2 = p.edit().putBoolean("widget_dns", dnsActive);
            if (clearGeo) {
                ed2.putString("widget_exit_ip", "").putString("widget_exit_country", "")
                        .putString("widget_exit_city", "").putString("widget_exit_cc", "");
            }
            ed2.apply();
            PerdeWidgetProvider.updateAll(this);
            PerdeStatusWidgetProvider.updateAll(this);
            if (!clearGeo && !"wireguard".equals(ch)) {
                refreshExitGeo(this, ch);
            }
        } catch (Exception ignored) {
        }
        Intent intent = new Intent("com.prt.perde.TUNNEL_STATUS");
        intent.setPackage(getPackageName());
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
        clearBlockedApps();
        if (tunnel != null) {
            try {
                tunnel.close();
            } catch (IOException ignored) {
            }
            tunnel = null;
        }
    }
}
