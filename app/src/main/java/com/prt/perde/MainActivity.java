package com.prt.perde;

import android.app.Activity;
import android.content.BroadcastReceiver;
import android.content.Context;
import android.content.Intent;
import android.content.IntentFilter;
import android.content.SharedPreferences;
import android.content.pm.ApplicationInfo;
import android.content.pm.PackageManager;
import android.content.res.ColorStateList;
import android.graphics.Color;
import android.graphics.Typeface;
import android.graphics.drawable.Drawable;
import android.graphics.drawable.GradientDrawable;
import android.net.Uri;
import android.net.VpnService;
import android.os.Build;
import android.os.Bundle;
import android.view.View;
import android.widget.Button;
import android.widget.ImageView;
import android.widget.LinearLayout;
import android.widget.ScrollView;
import android.widget.Switch;
import android.widget.TextView;
import android.widget.Toast;

import java.io.File;
import java.io.FileOutputStream;
import java.io.InputStream;
import java.io.OutputStream;
import java.text.SimpleDateFormat;
import java.util.ArrayList;
import java.util.Collections;
import java.util.Date;
import java.util.HashSet;
import java.util.List;
import java.util.Locale;
import java.util.Set;

/**
 * Perde Mobile ana ekranı — Linux Perde masaüstü arayüzünün mobil karşılığı.
 *
 * Tasarım dili Linux Perde (ui/perde_gui.py) ile aynı: koyu zemin #23272f,
 * kartlar #2b303b (10dp köşe), metin #eceff4, soluk #9aa3b2, vurgu mavisi
 * #2f81f7, aktif yeşili #2ea043.
 *
 * Faz 0: Başlat/Durdur varsayılan tünel.
 * Faz 1: WireGuard profili (.conf) içe aktarma + kaydetme + GoBackend tüneli.
 * Faz 2: Tor kanalı (libtor + tun2socks→SOCKS5).
 * Kanal geçişi tek VPN kısıtı nedeniyle önceki kanalı kapatır.
 */
public class MainActivity extends Activity {
    private static final int VPN_REQUEST_CODE = 1001;
    private static final int PROFILE_IMPORT_CODE = 1002;

    // Linux Perde koyu tema renkleri
    private static final int C_BG = Color.parseColor("#23272F");
    private static final int C_CARD = Color.parseColor("#2B303B");
    private static final int C_TEXT = Color.parseColor("#ECEFF4");
    private static final int C_DIM = Color.parseColor("#9AA3B2");
    private static final int C_ACCENT = Color.parseColor("#2F81F7");
    private static final int C_GREEN = Color.parseColor("#2EA043");
    private static final int C_STOP = Color.parseColor("#3A3F4B");

    private SharedPreferences prefs;
    private TextView statusView;
    private TextView subStatusView;
    private TextView profileView;
    private TextView logView;
    private Button wgToggleBtn;
    private Button torToggleBtn;
    private LinearLayout appsList;

    private String currentProfilePath = null;
    private String pendingChannel = null;
    private String activeChannel = "none"; // none | wireguard | tor | plain
    private final List<String> logLines = new ArrayList<>();
    private final SimpleDateFormat timeFmt = new SimpleDateFormat("HH:mm:ss", Locale.getDefault());

    private final BroadcastReceiver statusReceiver = new BroadcastReceiver() {
        @Override
        public void onReceive(Context context, Intent intent) {
            String action = intent.getAction();
            if ("com.prt.perde.TUNNEL_STATUS".equals(action)) {
                String status = intent.getStringExtra("status");
                String dns = intent.getStringExtra("dns");
                if (status == null) status = "";
                if (status.contains("Tor")) {
                    activeChannel = "tor";
                    setStatus(status, "Çıkış: Tor (SOCKS 127.0.0.1:9050)");
                } else if (status.startsWith("Bağlı") && !"wireguard".equals(activeChannel)) {
                    activeChannel = "plain";
                    setStatus(status, dns != null && !dns.isEmpty() ? "DNS: " + dns : "");
                } else if (status.startsWith("Bağlı değil")) {
                    if (!"wireguard".equals(activeChannel)) activeChannel = "none";
                    setStatus(getString(R.string.status_stopped), "");
                } else {
                    setStatus(status, dns != null && !dns.isEmpty() ? "DNS: " + dns : "");
                }
                addLog(status);
                refreshToggles();
            } else if ("com.prt.perde.TUNNEL_CONNECTED".equals(action)) {
                String dns = intent.getStringExtra("dns");
                if (!"wireguard".equals(activeChannel)) activeChannel = "plain";
                setStatus(getString(R.string.status_connected, "varsayılan"), dns != null ? "DNS: " + dns : "");
                addLog("Tünel kuruldu");
                refreshToggles();
            } else if ("com.prt.perde.TUNNEL_FAILED".equals(action)) {
                if (!"wireguard".equals(activeChannel)) activeChannel = "none";
                setStatus(getString(R.string.status_stopped), "");
                addLog("Tünel kurulamadı");
                refreshToggles();
            }
        }
    };

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        prefs = getSharedPreferences("perde_prefs", MODE_PRIVATE);

        ScrollView scroll = new ScrollView(this);
        scroll.setFillViewport(true);
        scroll.setBackgroundColor(C_BG);

        LinearLayout root = new LinearLayout(this);
        root.setOrientation(LinearLayout.VERTICAL);
        root.setPadding(dp(16), dp(20), dp(16), dp(28));
        scroll.addView(root);

        // ---- Başlık (masaüstündeki gibi) ----
        TextView title = text(getString(R.string.app_name), 26, true, C_TEXT);
        root.addView(title);
        TextView subtitle = text("Linux Perde'nin mobil sürümü", 13, false, C_DIM);
        root.addView(subtitle);
        subtitle.setLayoutParams(topMargin(subtitle.getLayoutParams(), 2));

        // ---- Durum kartı ----
        LinearLayout statusCard = card(root);
        statusView = text(getString(R.string.status_stopped), 17, true, C_TEXT);
        statusCard.addView(statusView);
        subStatusView = text("", 13, false, C_DIM);
        statusCard.addView(subStatusView);

        // Kill switch satırı (masaüstündeki gibi; kalıcı tercih, etki Faz 5)
        LinearLayout ksRow = row(statusCard, 12);
        TextView ksLabel = text("Kill switch", 14, false, C_TEXT);
        ksLabel.setLayoutParams(weightParams(ksLabel));
        ksRow.addView(ksLabel);
        Switch ksSwitch = new Switch(this);
        ksSwitch.setChecked(prefs.getBoolean("killswitch", false));
        ksSwitch.setTrackTintList(ColorStateList.valueOf(C_ACCENT));
        ksSwitch.setOnCheckedChangeListener((b, checked) -> {
            prefs.edit().putBoolean("killswitch", checked).apply();
            addLog("Kill switch " + (checked ? "açık" : "kapalı"));
        });
        ksRow.addView(ksSwitch);
        TextView ksNote = text("VPN düşünce bağlantıyı keser (Faz 5)", 12, false, C_DIM);
        statusCard.addView(ksNote);

        // ---- Kanallar ----
        root.addView(sectionLabel("Kanallar"));

        // WireGuard kartı
        LinearLayout wgCard = card(root);
        LinearLayout wgRow = row(wgCard, 0);
        LinearLayout wgTexts = vertical(wgRow);
        wgTexts.addView(text("WireGuard", 16, true, C_TEXT));
        wgTexts.addView(text("Resmi WireGuard tüneli", 13, false, C_DIM));
        wgToggleBtn = toggleButton();
        wgToggleBtn.setOnClickListener(v -> onWireGuardToggle());
        wgRow.addView(wgToggleBtn);
        profileView = text("Profil yok", 13, false, C_DIM);
        wgCard.addView(withTopMargin(profileView, 10));
        Button importBtn = accentButton("Profil seç…");
        importBtn.setLayoutParams(topMargin(importBtn.getLayoutParams(), 8));
        importBtn.setOnClickListener(v -> importProfile());
        wgCard.addView(importBtn);

        // Tor kartı
        LinearLayout torCard = card(root);
        LinearLayout torRow = row(torCard, 0);
        LinearLayout torTexts = vertical(torRow);
        torTexts.addView(text("Tor", 16, true, C_TEXT));
        torTexts.addView(text("Tor ağı üzerinden (TCP; UDP uygulamaları çalışmayabilir)", 13, false, C_DIM));
        torToggleBtn = toggleButton();
        torToggleBtn.setOnClickListener(v -> onTorToggle());
        torRow.addView(torToggleBtn);

        // I2P kartı (Faz 4)
        LinearLayout i2pCard = card(root);
        i2pCard.addView(text("I2P", 16, true, C_DIM));
        i2pCard.addView(text("Yakında — Faz 4", 13, false, C_DIM));

        // DNS kartı (Faz 3)
        LinearLayout dnsCard = card(root);
        dnsCard.addView(text("DNS (DNSCrypt)", 16, true, C_TEXT));
        dnsCard.addView(text("Yerel DNSCrypt yakında — Faz 3. Şu an profil DNS'i kullanılır.", 13, false, C_DIM));

        // ---- Uygulamalar ----
        root.addView(sectionLabel("Uygulamalar"));
        LinearLayout appsCard = card(root);
        TextView appsNote = text("Anahtarı açık uygulama tünel dışında kalır (Tor'da aktif; WireGuard'da yakında).", 13, false, C_DIM);
        appsCard.addView(appsNote);
        appsList = new LinearLayout(this);
        appsList.setOrientation(LinearLayout.VERTICAL);
        ScrollView appsScroll = new ScrollView(this);
        appsScroll.setLayoutParams(topMargin(appsScroll.getLayoutParams(), 10));
        appsScroll.getLayoutParams().height = dp(260);
        appsScroll.addView(appsList);
        appsCard.addView(appsScroll);
        TextView appsLoading = text("Uygulama listesi yükleniyor…", 13, false, C_DIM);
        appsList.addView(appsLoading);

        // ---- Günlük ----
        root.addView(sectionLabel("Günlük"));
        LinearLayout logCard = card(root);
        logView = text("", 12, false, C_TEXT);
        logCard.addView(logView);

        setContentView(scroll);
        requestNotificationPermission();
        registerStatusReceiver();
        restoreProfile();
        refreshToggles();
        loadApps();
        addLog("Perde hazır");
    }

    @Override
    protected void onDestroy() {
        try {
            unregisterReceiver(statusReceiver);
        } catch (Exception ignored) {
        }
        super.onDestroy();
    }

    private void registerStatusReceiver() {
        IntentFilter filter = new IntentFilter();
        filter.addAction("com.prt.perde.TUNNEL_STATUS");
        filter.addAction("com.prt.perde.TUNNEL_CONNECTED");
        filter.addAction("com.prt.perde.TUNNEL_FAILED");
        if (Build.VERSION.SDK_INT >= 33) {
            registerReceiver(statusReceiver, filter, Context.RECEIVER_NOT_EXPORTED);
        } else {
            registerReceiver(statusReceiver, filter);
        }
    }

    // ================= UI yardımcıları (Linux Perde koyu teması) =================

    private int dp(int v) {
        return (int) (v * getResources().getDisplayMetrics().density);
    }

    private GradientDrawable roundedBg(int color, int radiusDp) {
        GradientDrawable d = new GradientDrawable();
        d.setColor(color);
        d.setCornerRadius(dp(radiusDp));
        return d;
    }

    private TextView text(String s, float sizeSp, boolean bold, int color) {
        TextView t = new TextView(this);
        t.setText(s);
        t.setTextSize(sizeSp);
        t.setTextColor(color);
        if (bold) t.setTypeface(Typeface.DEFAULT_BOLD);
        return t;
    }

    private LinearLayout vertical(LinearLayout parent) {
        LinearLayout l = new LinearLayout(this);
        l.setOrientation(LinearLayout.VERTICAL);
        l.setLayoutParams(weightParams(l));
        parent.addView(l);
        return l;
    }

    private LinearLayout row(LinearLayout parent, int topMarginDp) {
        LinearLayout l = new LinearLayout(this);
        l.setOrientation(LinearLayout.HORIZONTAL);
        l.setGravity(android.view.Gravity.CENTER_VERTICAL);
        LinearLayout.LayoutParams lp = new LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT, LinearLayout.LayoutParams.WRAP_CONTENT);
        if (topMarginDp > 0) lp.topMargin = dp(topMarginDp);
        l.setLayoutParams(lp);
        parent.addView(l);
        return l;
    }

    private LinearLayout card(LinearLayout parent) {
        LinearLayout c = new LinearLayout(this);
        c.setOrientation(LinearLayout.VERTICAL);
        c.setBackground(roundedBg(C_CARD, 10));
        int pad = dp(14);
        c.setPadding(pad, pad, pad, pad);
        LinearLayout.LayoutParams lp = new LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT, LinearLayout.LayoutParams.WRAP_CONTENT);
        lp.topMargin = dp(10);
        c.setLayoutParams(lp);
        parent.addView(c);
        return c;
    }

    private TextView sectionLabel(String s) {
        TextView t = text(s.toUpperCase(Locale.getDefault()), 12, true, C_DIM);
        t.setLetterSpacing(0.12f);
        LinearLayout.LayoutParams lp = new LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT, LinearLayout.LayoutParams.WRAP_CONTENT);
        lp.topMargin = dp(18);
        lp.bottomMargin = dp(2);
        t.setLayoutParams(lp);
        return t;
    }

    private Button accentButton(String label) {
        Button b = new Button(this);
        b.setText(label);
        b.setTextColor(Color.WHITE);
        b.setTextSize(14);
        b.setAllCaps(false);
        b.setBackground(roundedBg(C_ACCENT, 8));
        LinearLayout.LayoutParams lp = new LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT, dp(46));
        b.setLayoutParams(lp);
        return b;
    }

    private Button toggleButton() {
        Button b = new Button(this);
        b.setText("Başlat");
        b.setTextColor(Color.WHITE);
        b.setTextSize(14);
        b.setAllCaps(false);
        b.setBackground(roundedBg(C_STOP, 8));
        LinearLayout.LayoutParams lp = new LinearLayout.LayoutParams(dp(104), dp(42));
        lp.leftMargin = dp(10);
        b.setLayoutParams(lp);
        return b;
    }

    private void setToggle(Button b, boolean active) {
        b.setText(active ? "Durdur" : "Başlat");
        b.setBackground(roundedBg(active ? C_GREEN : C_STOP, 8));
    }

    private void refreshToggles() {
        if (wgToggleBtn != null) setToggle(wgToggleBtn, "wireguard".equals(activeChannel) || "plain".equals(activeChannel));
        if (torToggleBtn != null) setToggle(torToggleBtn, "tor".equals(activeChannel));
    }

    private LinearLayout.LayoutParams weightParams(View v) {
        return new LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f);
    }

    private LinearLayout.LayoutParams topMargin(android.view.ViewGroup.LayoutParams in, int dpMargin) {
        LinearLayout.LayoutParams lp;
        if (in instanceof LinearLayout.LayoutParams) {
            lp = (LinearLayout.LayoutParams) in;
        } else if (in != null) {
            lp = new LinearLayout.LayoutParams(in.width, in.height);
        } else {
            lp = new LinearLayout.LayoutParams(
                    LinearLayout.LayoutParams.MATCH_PARENT, LinearLayout.LayoutParams.WRAP_CONTENT);
        }
        lp.topMargin = dp(dpMargin);
        return lp;
    }

    private TextView withTopMargin(TextView t, int dpMargin) {
        LinearLayout.LayoutParams lp = new LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT, LinearLayout.LayoutParams.WRAP_CONTENT);
        lp.topMargin = dp(dpMargin);
        t.setLayoutParams(lp);
        return t;
    }

    private void setStatus(String main, String sub) {
        if (statusView != null) statusView.setText(main);
        if (subStatusView != null) subStatusView.setText(sub == null ? "" : sub);
    }

    private void addLog(String msg) {
        logLines.add(timeFmt.format(new Date()) + "  " + msg);
        while (logLines.size() > 10) logLines.remove(0);
        if (logView != null) logView.setText(String.join("\n", logLines));
    }

    private void requestNotificationPermission() {
        if (Build.VERSION.SDK_INT >= 33) {
            requestPermissions(new String[]{"android.permission.POST_NOTIFICATIONS"}, 1002);
        }
    }

    // ================= Uygulamalar listesi =================

    private void loadApps() {
        new Thread(() -> {
            PackageManager pm = getPackageManager();
            List<ApplicationInfo> all = pm.getInstalledApplications(0);
            List<ApplicationInfo> userApps = new ArrayList<>();
            String own = getPackageName();
            for (ApplicationInfo ai : all) {
                if ((ai.flags & ApplicationInfo.FLAG_SYSTEM) != 0) continue;
                if (ai.packageName.equals(own)) continue;
                if (pm.getLaunchIntentForPackage(ai.packageName) == null) continue;
                userApps.add(ai);
            }
            userApps.sort((a, b) -> String.CASE_INSENSITIVE_ORDER.compare(
                    a.loadLabel(pm).toString(), b.loadLabel(pm).toString()));
            runOnUiThread(() -> populateApps(userApps));
        }).start();
    }

    private void populateApps(List<ApplicationInfo> apps) {
        PackageManager pm = getPackageManager();
        Set<String> excluded = new HashSet<>(prefs.getStringSet("excluded_apps", new HashSet<>()));
        appsList.removeAllViews();
        for (ApplicationInfo ai : apps) {
            LinearLayout rowLayout = new LinearLayout(this);
            rowLayout.setOrientation(LinearLayout.HORIZONTAL);
            rowLayout.setGravity(android.view.Gravity.CENTER_VERTICAL);
            int padV = dp(6);
            rowLayout.setPadding(0, padV, 0, padV);

            ImageView icon = new ImageView(this);
            icon.setLayoutParams(new LinearLayout.LayoutParams(dp(38), dp(38)));
            try {
                Drawable d = ai.loadIcon(pm);
                if (d != null) icon.setImageDrawable(d);
            } catch (Exception ignored) {
            }
            rowLayout.addView(icon);

            TextView label = text(ai.loadLabel(pm).toString(), 14, false, C_TEXT);
            LinearLayout.LayoutParams lp = new LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f);
            lp.leftMargin = dp(10);
            label.setLayoutParams(lp);
            rowLayout.addView(label);

            Switch sw = new Switch(this);
            sw.setTrackTintList(ColorStateList.valueOf(C_ACCENT));
            sw.setChecked(excluded.contains(ai.packageName));
            String pkg = ai.packageName;
            sw.setOnCheckedChangeListener((buttonView, checked) -> {
                Set<String> cur = new HashSet<>(prefs.getStringSet("excluded_apps", new HashSet<>()));
                if (checked) cur.add(pkg); else cur.remove(pkg);
                prefs.edit().putStringSet("excluded_apps", cur).apply();
            });
            rowLayout.addView(sw);
            appsList.addView(rowLayout);
        }
        if (apps.isEmpty()) {
            appsList.addView(text("Uygulama bulunamadı", 13, false, C_DIM));
        }
    }

    // ================= Faz 1: WireGuard =================

    private void restoreProfile() {
        String path = prefs.getString("wg_profile_path", null);
        String name = prefs.getString("wg_profile_name", null);
        if (path != null && new File(path).exists()) {
            currentProfilePath = path;
            if (profileView != null) profileView.setText("Profil: " + (name != null ? name : new File(path).getName()));
        }
    }

    private void importProfile() {
        Intent intent = new Intent(Intent.ACTION_OPEN_DOCUMENT);
        intent.addCategory(Intent.CATEGORY_OPENABLE);
        intent.setType("*/*");
        startActivityForResult(intent, PROFILE_IMPORT_CODE);
    }

    private void handleImportedProfile(Uri uri) {
        try {
            File profilesDir = new File(getFilesDir(), "wireguard/profiles");
            if (!profilesDir.exists() && !profilesDir.mkdirs()) {
                // dizin oluşturulamadı
            }

            String name = deriveProfileName(uri);
            File dest = new File(profilesDir, name);

            try (InputStream in = getContentResolver().openInputStream(uri);
                 OutputStream out = new FileOutputStream(dest)) {
                if (in == null) {
                    throw new IllegalStateException("Dosya okunamadı");
                }
                byte[] buf = new byte[8192];
                int read;
                while ((read = in.read(buf)) != -1) {
                    out.write(buf, 0, read);
                }
            }

            // Profilin gerçekten WireGuard .conf formatında olduğunu doğrula
            try (java.io.BufferedReader reader = new java.io.BufferedReader(
                    new java.io.FileReader(dest))) {
                com.wireguard.config.Config.parse(reader);   // BadConfigException fırlatır
            }

            currentProfilePath = dest.getAbsolutePath();
            prefs.edit()
                    .putString("wg_profile_path", currentProfilePath)
                    .putString("wg_profile_name", name)
                    .apply();
            if (profileView != null) profileView.setText("Profil: " + name);
            setStatus(getString(R.string.status_stopped), "Profil hazır: " + name);
            addLog("Profil içe aktarıldı: " + name);
            Toast.makeText(this, R.string.profile_import_success, Toast.LENGTH_SHORT).show();
        } catch (Exception e) {
            e.printStackTrace();
            addLog("Profil içe aktarma başarısız");
            Toast.makeText(this, getString(R.string.profile_import_failed) + ": " + e.getMessage(),
                    Toast.LENGTH_LONG).show();
        }
    }

    /** Dosya adını WireGuard'ın kabul ettiği güvenli hâle getir. */
    private String deriveProfileName(Uri uri) {
        String raw = null;
        if (uri.getLastPathSegment() != null) {
            raw = uri.getLastPathSegment();
        }
        if (raw == null || raw.isEmpty()) {
            raw = "perde";
        }
        // Son / ayracından sonrası
        int slash = Math.max(raw.lastIndexOf('/'), raw.lastIndexOf(':'));
        if (slash >= 0 && slash + 1 < raw.length()) {
            raw = raw.substring(slash + 1);
        }
        if (raw.toLowerCase().endsWith(".conf")) {
            raw = raw.substring(0, raw.length() - 5);
        }
        // Geçersiz karakterleri temizle
        StringBuilder sb = new StringBuilder();
        for (char c : raw.toCharArray()) {
            if (Character.isLetterOrDigit(c) || c == '_' || c == '-' || c == '=' || c == '+' || c == '.') {
                sb.append(c);
            } else {
                sb.append('_');
            }
        }
        String name = sb.toString();
        if (name.isEmpty() || WireGuardChannel.isNameInvalid(name)) {
            name = "perde_profile";
        }
        return name + ".conf";
    }

    private void onWireGuardToggle() {
        if ("wireguard".equals(activeChannel) || "plain".equals(activeChannel)) {
            stopVpn();
        } else if (currentProfilePath != null) {
            startWireGuard();
        } else {
            importProfile();
        }
    }

    private void startWireGuard() {
        // Tek VPN: önceki kanalları kapat
        stopPerdeService();

        Intent prepare = VpnService.prepare(this);
        if (prepare != null) {
            pendingChannel = "wireguard";
            startActivityForResult(prepare, VPN_REQUEST_CODE);
        } else {
            doStartWireGuard();
        }
    }

    private void doStartWireGuard() {
        try {
            WireGuardChannel.start(this, currentProfilePath, "perde_wg");
            activeChannel = "wireguard";
            String pname = new File(currentProfilePath).getName();
            setStatus(getString(R.string.status_connected, "WireGuard"), "Profil: " + pname);
            addLog("WireGuard bağlandı: " + pname);
            refreshToggles();
        } catch (Exception e) {
            e.printStackTrace();
            activeChannel = "none";
            setStatus(getString(R.string.status_stopped), "");
            addLog("WireGuard bağlanamadı");
            refreshToggles();
            Toast.makeText(this, "WireGuard bağlantısı kurulamadı: " + e.getMessage(),
                    Toast.LENGTH_LONG).show();
        }
    }

    // ================= Faz 2: Tor =================

    private void onTorToggle() {
        if ("tor".equals(activeChannel)) {
            stopVpn();
        } else {
            startTorChannel();
        }
    }

    private void startTorChannel() {
        // Tek VPN: WireGuard'ı kapat
        WireGuardChannel.stop(this);

        Intent prepare = VpnService.prepare(this);
        if (prepare != null) {
            pendingChannel = "tor";
            startActivityForResult(prepare, VPN_REQUEST_CODE);
        } else {
            Intent serviceIntent = new Intent(this, PerdeVpnService.class);
            serviceIntent.setAction("com.prt.perde.START_TOR");
            startService(serviceIntent);
            addLog("Tor başlatılıyor…");
        }
    }

    // ================= Durdur / Sonuçlar =================

    private void stopVpn() {
        WireGuardChannel.stop(this);
        stopPerdeService();
        activeChannel = "none";
        setStatus(getString(R.string.status_stopped), "");
        addLog("Bağlantı kesildi");
        refreshToggles();
    }

    private void stopPerdeService() {
        stopService(new Intent(this, PerdeVpnService.class));
    }

    @Override
    protected void onActivityResult(int requestCode, int resultCode, Intent data) {
        super.onActivityResult(requestCode, resultCode, data);

        if (requestCode == VPN_REQUEST_CODE && resultCode == RESULT_OK) {
            String channel = pendingChannel;
            pendingChannel = null;
            if (channel == null) {
                channel = "plain";
            }
            switch (channel) {
                case "wireguard":
                    if (currentProfilePath != null) {
                        doStartWireGuard();
                    }
                    break;
                case "tor":
                    Intent torIntent = new Intent(this, PerdeVpnService.class);
                    torIntent.setAction("com.prt.perde.START_TOR");
                    startService(torIntent);
                    addLog("Tor başlatılıyor…");
                    break;
                default:
                    startService(new Intent(this, PerdeVpnService.class));
                    addLog("Tünel başlatılıyor…");
                    break;
            }
        }

        if (requestCode == PROFILE_IMPORT_CODE && resultCode == RESULT_OK && data != null) {
            Uri uri = data.getData();
            if (uri != null) {
                handleImportedProfile(uri);
            }
        }
    }
}
