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

import android.app.Activity;
import android.app.AlertDialog;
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
import android.view.ViewGroup;
import android.widget.AdapterView;
import android.widget.ArrayAdapter;
import android.widget.Button;
import android.widget.ImageView;
import android.widget.LinearLayout;
import android.widget.Spinner;
import android.widget.ScrollView;
import android.widget.Switch;
import android.widget.TextView;
import android.widget.Toast;

import com.google.mlkit.vision.codescanner.GmsBarcodeScanner;
import com.google.mlkit.vision.codescanner.GmsBarcodeScannerOptions;
import com.google.mlkit.vision.codescanner.GmsBarcodeScanning;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.FileOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.InputStreamReader;
import java.io.OutputStream;
import java.nio.charset.StandardCharsets;
import java.util.zip.ZipEntry;
import java.util.zip.ZipInputStream;
import java.text.SimpleDateFormat;
import java.util.ArrayList;
import java.util.Collections;
import java.util.Date;
import java.util.HashMap;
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
    private static final int C_RED = Color.parseColor("#B62324");

    private SharedPreferences prefs;
    private TextView statusView;
    private TextView subStatusView;
    private TextView profileView;
    private TextView logView;
    private LinearLayout connList;
    private String activeConnFilter = "all";
    private String activeDirFilter = "all";
    private Button[] dirFilterBtns;
    private Button[] connFilterBtns;
    private final java.util.ArrayList<String> lastConnLines = new ArrayList<>();
    private final java.util.ArrayList<String> lastConnPkgs = new ArrayList<>();
    private final java.util.ArrayList<String> lastConnDests = new ArrayList<>();
    private LinearLayout logCardRef;
    private final HashMap<String, TextView> nodeValueViews = new HashMap<>();
    private List<ApplicationInfo> lastApps = new ArrayList<>();
    private ScrollView contentScrollView;
    private LinearLayout pageChannels;
    private LinearLayout pageApps;
    private LinearLayout pageLog;
    private Button navChannelsBtn;
    private Button navAppsBtn;
    private Button navLogBtn;
    private Switch gbSwitch = null;

    private static class RowViews {
        TextView[] icons;
        View section;
        Switch fbSwitch;
    }

    // Uygulama simgeleri: ag / wifi / mobil / dnscrypt / vpn / tor (yanik = izinli/etkin)
    private static final String[] APP_ICONS = {"🌐", "🛜", "📱", "🔒", "🛡️", "🧅", "🧄"};
    private static final String[] APP_ICON_KEYS = {"app_net_off", "app_wifi_only", "app_mobile_only", "app_dns_on", "app_vpn_on", "app_tor_on", "app_i2p_on"};
    private static final String[] APP_ICON_NAMES = {"Ağ", "WiFi", "Mobil veri", "DNSCrypt", "VPN", "Tor", "I2P"};

    private final HashMap<String, RowViews> rowViews = new HashMap<>();
    private Button wgToggleBtn;
    private TextView[] headerIconViews;
    private Button torToggleBtn;
    private LinearLayout appsList;

    private String currentProfilePath = null;
    private String pendingChannel = null;
    private boolean monitorUserStopped = false;
    private final android.os.Handler mainHandler = new android.os.Handler(android.os.Looper.getMainLooper());
    private Runnable pendingTunnelRestart = null;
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
                if (status.contains("durduruldu")) {
                    activeChannel = "blockall";
                    setStatus(status, "Tüm bağlantılar engelli");
                    addLog(status);
                    refreshToggles();
                } else if (status.contains("WireGuard")) {
                    activeChannel = "wireguard";
                    setStatus(status, dns != null && !dns.isEmpty() ? "DNS: " + dns : "");
                } else if (status.contains("Tor")) {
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
            } else if ("com.prt.perde.CONNECTIONS".equals(action)) {
                java.util.ArrayList<String> lines = intent.getStringArrayListExtra("lines");
                java.util.ArrayList<String> pkgs = intent.getStringArrayListExtra("pkgs");
                java.util.ArrayList<String> dests = intent.getStringArrayListExtra("dests");
                synchronized (lastConnLines) {
                    lastConnLines.clear();
                    if (lines != null) lastConnLines.addAll(lines);
                }
                synchronized (lastConnPkgs) {
                    lastConnPkgs.clear();
                    if (pkgs != null) lastConnPkgs.addAll(pkgs);
                }
                synchronized (lastConnDests) {
                    lastConnDests.clear();
                    if (dests != null) lastConnDests.addAll(dests);
                }
                renderConnList();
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

        // Sabit ust bolum: baslik + durum bari
        LinearLayout fixedRoot = new LinearLayout(this);
        fixedRoot.setOrientation(LinearLayout.VERTICAL);
        fixedRoot.setBackgroundColor(C_BG);

        LinearLayout headerBox = new LinearLayout(this);
        headerBox.setOrientation(LinearLayout.VERTICAL);
        headerBox.setPadding(dp(16), dp(16), dp(16), 0);
        fixedRoot.addView(headerBox);

        TextView title = text(getString(R.string.app_name), 21, true, C_TEXT);
        headerBox.addView(title);
        TextView subtitle = text("Linux Perde'nin mobil sürümü", 12, false, C_DIM);
        headerBox.addView(subtitle);
        subtitle.setLayoutParams(topMargin(subtitle.getLayoutParams(), 2));

        LinearLayout statusBar = new LinearLayout(this);
        statusBar.setOrientation(LinearLayout.VERTICAL);
        statusBar.setBackground(roundedBg(C_CARD, 10));
        int sbPad = dp(12);
        statusBar.setPadding(sbPad, dp(10), sbPad, dp(10));
        LinearLayout.LayoutParams sbLp = new LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT, LinearLayout.LayoutParams.WRAP_CONTENT);
        sbLp.setMargins(dp(12), dp(10), dp(12), 0);
        statusBar.setLayoutParams(sbLp);
        fixedRoot.addView(statusBar);
        statusView = text(getString(R.string.status_stopped), 15, true, C_TEXT);
        statusBar.addView(statusView);
        subStatusView = text("", 13, false, C_DIM);
        statusBar.addView(subStatusView);

        // Kaydirilabilir sayfalar
        contentScrollView = new ScrollView(this);
        contentScrollView.setFillViewport(true);
        contentScrollView.setBackgroundColor(C_BG);
        LinearLayout.LayoutParams scrollLp = new LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT, 0, 1f);
        contentScrollView.setLayoutParams(scrollLp);
        fixedRoot.addView(contentScrollView);

        LinearLayout pagesRoot = new LinearLayout(this);
        pagesRoot.setOrientation(LinearLayout.VERTICAL);
        pagesRoot.setPadding(dp(12), dp(4), dp(12), dp(16));
        contentScrollView.addView(pagesRoot);

        pageChannels = new LinearLayout(this);
        pageChannels.setOrientation(LinearLayout.VERTICAL);
        pagesRoot.addView(pageChannels);
        pageApps = new LinearLayout(this);
        pageApps.setOrientation(LinearLayout.VERTICAL);
        pageApps.setVisibility(View.GONE);
        pagesRoot.addView(pageApps);
        pageLog = new LinearLayout(this);
        pageLog.setOrientation(LinearLayout.VERTICAL);
        pageLog.setVisibility(View.GONE);
        pagesRoot.addView(pageLog);

        // ---- Genel karti (Kanallar sayfasi) ----
        LinearLayout genelCard = card(pageChannels);
        genelCard.addView(text("Genel", 14, true, C_TEXT));
        // Kill switch satırı (masaüstündeki gibi; kalıcı tercih, etki Faz 5)
        LinearLayout ksRow = row(genelCard, 8);
        TextView ksLabel = text("Kill switch", 12, false, C_TEXT);
        ksLabel.setLayoutParams(weightParams(ksLabel));
        ksRow.addView(ksLabel);
        Switch ksSwitch = new Switch(this);
        ksSwitch.setChecked(prefs.getBoolean("killswitch", false));
        ksSwitch.setTrackTintList(ColorStateList.valueOf(C_ACCENT));
        ksSwitch.setOnCheckedChangeListener((b, checked) -> {
            prefs.edit().putBoolean("killswitch", checked).apply();
            addLog("Kill switch " + (checked ? "açık" : "kapalı"));
            scheduleTunnelRestartForExclusions("Kill switch");
        });
        ksRow.addView(ksSwitch);
        TextView ksNote = text("Tünel kesintisinde trafik sızmaz", 11, false, C_DIM);
        genelCard.addView(ksNote);
        // Ghost Mode: tum veri once VPN (WireGuard), sonra Tor uzerinden
        LinearLayout ghostRow = row(genelCard, 8);
        TextView ghostLabel = text("Ghost Mode", 13, true, C_TEXT);
        ghostLabel.setLayoutParams(weightParams(ghostLabel));
        ghostRow.addView(ghostLabel);
        Switch ghostSwitch = new Switch(this);
        ghostSwitch.setChecked(prefs.getBoolean("ghost_mode", false));
        ghostSwitch.setTrackTintList(ColorStateList.valueOf(C_ACCENT));
        ghostSwitch.setOnCheckedChangeListener((b, checked) -> {
            prefs.edit().putBoolean("ghost_mode", checked).apply();
            if (checked) {
                // Ghost: gecmis kayitlar da silinir, yenisi tutulmaz
                try { pan.alexander.tordnscrypt.vpn.service.ServiceVPN.clearConnectionRecords(); } catch (Exception ignored) { }
                synchronized (lastConnLines) {
                    lastConnLines.clear();
                    lastConnPkgs.clear();
                    lastConnDests.clear();
                }
                renderConnList();
                logLines.clear();
                if (logView != null) logView.setText("");
                prefs.edit().putString("widget_lines", "").putString("widget_down", "").putString("widget_up", "")
                        .putString("widget_exit_ip", "").putString("widget_exit_country", "")
                        .putString("widget_exit_city", "").putString("widget_exit_cc", "").apply();
                try { PerdeTrafficWidgetProvider.updateAll(this); } catch (Exception ignored) { }
                try { PerdeStatusWidgetProvider.updateAll(this); } catch (Exception ignored) { }
                try {
                    Intent ci = new Intent(this, PerdeVpnService.class);
                    ci.setAction("com.prt.perde.GHOST_CLEAN");
                    startService(ci);
                } catch (Exception ignored) { }
            }
            addLog("Ghost Mode " + (checked ? "açık: tüm veri VPN → Tor, kayıtlar silindi" : "kapalı"));
            if (checked) {
                if (prefs.getString("wg_profile_path", null) == null) {
                    addLog("Uyari: Ghost icin WireGuard profili secili degil; Tor direkt gidecek");
                }
                startTorChannel();
            } else if ("tor".equals(activeChannel)) {
                scheduleTorRestartIfActive("Ghost kapatıldı");
            }
        });
        ghostRow.addView(ghostSwitch);
        TextView ghostNote = text("İstisnasız tüm veri önce WireGuard, sonra Tor", 11, false, C_DIM);
        genelCard.addView(ghostNote);
        // Ghost otomatik yeniden baslatma suresi (Graphene tarzi fuzuli sure)
        LinearLayout grRow = row(genelCard, 8);
        TextView grLabel = text("Otomatik yeniden başlatma", 12, false, C_TEXT);
        grLabel.setLayoutParams(weightParams(grLabel));
        grRow.addView(grLabel);
        Spinner grSpinner = new Spinner(this);
        grSpinner.setBackground(roundedBg(C_STOP, 8));
        String[] grLabels = {"Kapalı", "1 saat", "12 saat", "24 saat", "48 saat"};
        int[] grValues = {0, 1, 12, 24, 48};
        ArrayAdapter<String> grAdapter = new ArrayAdapter<String>(this, android.R.layout.simple_spinner_item, grLabels) {
            @Override public View getView(int position, View convertView, ViewGroup parent) {
                TextView tv = (TextView) super.getView(position, convertView, parent);
                tv.setTextColor(C_TEXT); tv.setTextSize(13); return tv;
            }
            @Override public View getDropDownView(int position, View convertView, ViewGroup parent) {
                TextView tv = (TextView) super.getDropDownView(position, convertView, parent);
                tv.setTextColor(C_TEXT); tv.setBackgroundColor(C_CARD); tv.setTextSize(13); return tv;
            }
        };
        grAdapter.setDropDownViewResource(android.R.layout.simple_spinner_dropdown_item);
        grSpinner.setAdapter(grAdapter);
        int curGr = prefs.getInt("ghost_reboot_hours", 24);
        for (int gi = 0; gi < grValues.length; gi++) {
            if (grValues[gi] == curGr) grSpinner.setSelection(gi);
        }
        grSpinner.setOnItemSelectedListener(new AdapterView.OnItemSelectedListener() {
            @Override public void onItemSelected(AdapterView<?> parent, View view, int position, long id) {
                int prev = prefs.getInt("ghost_reboot_hours", 24);
                int nv = grValues[position];
                if (nv != prev) {
                    prefs.edit().putInt("ghost_reboot_hours", nv).apply();
                    addLog("Otomatik yeniden başlatma: " + grLabels[position]);
                }
            }
            @Override public void onNothingSelected(AdapterView<?> parent) { }
        });
        grSpinner.setLayoutParams(new LinearLayout.LayoutParams(dp(150), dp(40)));
        grRow.addView(grSpinner);
        TextView grNote = text("Süre dolunca cihaz yeniden başlar (root ile); kilit açılınca sayaç sıfırlanır", 11, false, C_DIM);
        genelCard.addView(grNote);
        Button vpnSettingsBtn = accentButton("Android VPN ayarları");
        vpnSettingsBtn.setLayoutParams(topMargin(vpnSettingsBtn.getLayoutParams(), 8));
        vpnSettingsBtn.setOnClickListener(v -> openVpnSettings());
        genelCard.addView(vpnSettingsBtn);

        // IPv6 anahtari (masaustundeki gibi; varsayilan kapali)
        LinearLayout v6Row = row(genelCard, 8);
        TextView v6Label = text("IPv6", 13, false, C_TEXT);
        v6Label.setLayoutParams(weightParams(v6Label));
        v6Row.addView(v6Label);
        Switch v6Switch = new Switch(this);
        v6Switch.setChecked(prefs.getBoolean("ipv6", false));
        v6Switch.setTrackTintList(ColorStateList.valueOf(C_ACCENT));
        v6Switch.setOnCheckedChangeListener((b, checked) -> {
            prefs.edit().putBoolean("ipv6", checked).apply();
            addLog("IPv6 " + (checked ? "açık" : "kapalı"));
            scheduleTunnelRestartForExclusions("IPv6");
        });
        v6Row.addView(v6Switch);

        // Tum trafigi durdur ana anahtari (kara delik tunel)
        LinearLayout gbRow = row(genelCard, 8);
        TextView gbLabel = text("Tüm trafiği durdur", 13, false, C_TEXT);
        gbLabel.setLayoutParams(weightParams(gbLabel));
        gbRow.addView(gbLabel);
        gbSwitch = new Switch(this);
        gbSwitch.setChecked(prefs.getBoolean("global_block", false));
        gbSwitch.setTrackTintList(ColorStateList.valueOf(C_RED));
        gbSwitch.setOnCheckedChangeListener((b, checked) -> {
            prefs.edit().putBoolean("global_block", checked).apply();
            if (checked) {
                stopVpn();
                Intent blockIntent = new Intent(this, PerdeVpnService.class);
                blockIntent.setAction("com.prt.perde.BLOCK_ALL");
                startService(blockIntent);
                activeChannel = "blockall";
                setStatus("Trafik durduruldu", "Tüm bağlantılar engelli");
                addLog("Tüm trafik durduruldu");
                refreshToggles();
            } else {
                stopPerdeService();
                if ("blockall".equals(activeChannel)) activeChannel = "none";
                setStatus(getString(R.string.status_stopped), "");
                addLog("Trafik durdurma kapatıldı");
                refreshToggles();
                mainHandler.postDelayed(this::maybeStartMonitor, 1500);
            }
        });
        gbRow.addView(gbSwitch);

        // ---- DNS karti ----
        // DNS kartı (Faz 3)
        LinearLayout dnsCard = card(pageChannels);
        dnsCard.addView(text("DNS (DNSCrypt)", 14, true, C_TEXT));
        Spinner blocklistSpinner = new Spinner(this);
        blocklistSpinner.setBackground(roundedBg(C_STOP, 8));
        String[] blLabels = {"Kapalı", "Reklam", "Reklam + İzleyiciler", "Kapsamlı"};
        String[] blValues = {"off", "ads", "pro", "ultimate"};
        ArrayAdapter<String> blAdapter = new ArrayAdapter<String>(this, android.R.layout.simple_spinner_item, blLabels) {
            @Override
            public View getView(int position, View convertView, ViewGroup parent) {
                TextView tv = (TextView) super.getView(position, convertView, parent);
                tv.setTextColor(C_TEXT);
                tv.setTextSize(13);
                return tv;
            }
            @Override
            public View getDropDownView(int position, View convertView, ViewGroup parent) {
                TextView tv = (TextView) super.getDropDownView(position, convertView, parent);
                tv.setTextColor(C_TEXT);
                tv.setBackgroundColor(C_CARD);
                tv.setTextSize(13);
                return tv;
            }
        };
        blAdapter.setDropDownViewResource(android.R.layout.simple_spinner_dropdown_item);
        blocklistSpinner.setAdapter(blAdapter);
        String curBl = prefs.getString("dns_blocklist", "ads");
        if ("news".equals(curBl) || "gambling".equals(curBl) || "porn".equals(curBl)) curBl = "pro";
        for (int bi = 0; bi < blValues.length; bi++) {
            if (blValues[bi].equals(curBl)) blocklistSpinner.setSelection(bi);
        }
        blocklistSpinner.setOnItemSelectedListener(new AdapterView.OnItemSelectedListener() {
            @Override public void onItemSelected(AdapterView<?> parent, View view, int position, long id) {
                String prev = prefs.getString("dns_blocklist", "ads");
                if ("news".equals(prev) || "gambling".equals(prev) || "porn".equals(prev)) prev = "pro";
                if (prev == null) prev = "ads";
                if (!blValues[position].equals(prev)) {
                    prefs.edit().putString("dns_blocklist", blValues[position]).apply();
                    addLog("Engel listesi: " + blLabels[position]);
                    reloadBlocklistLive();
                }
            }
            @Override public void onNothingSelected(AdapterView<?> parent) { }
        });
        LinearLayout.LayoutParams blLp = new LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT, dp(42));
        blLp.topMargin = dp(8);
        blocklistSpinner.setLayoutParams(blLp);
        dnsCard.addView(blocklistSpinner);

        pageChannels.addView(sectionLabel("Kanallar"));
        // WireGuard kartı
        LinearLayout wgCard = card(pageChannels);
        LinearLayout wgRow = row(wgCard, 0);
        LinearLayout wgTexts = vertical(wgRow);
        wgTexts.addView(text("WireGuard", 14, true, C_TEXT));
        wgTexts.addView(text("🛡️ simgesi yanan uygulamalar kernel WireGuard kullanır", 12, false, C_DIM));
        profileView = text("Profil yok", 12, false, C_DIM);
        wgCard.addView(withTopMargin(profileView, 4));
        profileView.setOnClickListener(v -> showProfileDialog());
        LinearLayout profileBtnRow = row(wgCard, 8);
        Button selectProfileBtn = accentButton("Profil seç…");
        selectProfileBtn.setLayoutParams(new LinearLayout.LayoutParams(0, dp(40), 1f));
        selectProfileBtn.setOnClickListener(v -> showProfileDialog());
        profileBtnRow.addView(selectProfileBtn);
        Button importBtn = accentButton("Profil ekle…");
        LinearLayout.LayoutParams impLp = new LinearLayout.LayoutParams(0, dp(40), 1f);
        impLp.leftMargin = dp(8);
        importBtn.setLayoutParams(impLp);
        importBtn.setOnClickListener(v -> showImportChoices());
        profileBtnRow.addView(importBtn);
        // Tor kartı
        LinearLayout torCard = card(pageChannels);
        LinearLayout torRow = row(torCard, 0);
        LinearLayout torTexts = vertical(torRow);
        torTexts.addView(text("Tor", 14, true, C_TEXT));
        torTexts.addView(text("🧅 simgesi yanan uygulamalar Tor kullanır (TCP; UDP çalışmayabilir)", 12, false, C_DIM));
        TextView nodesTitle = text("Düğümler  +", 13, true, C_ACCENT);
        LinearLayout.LayoutParams ntLp = new LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT, LinearLayout.LayoutParams.WRAP_CONTENT);
        ntLp.topMargin = dp(8);
        nodesTitle.setLayoutParams(ntLp);
        torCard.addView(nodesTitle);
        LinearLayout nodesBox = new LinearLayout(this);
        nodesBox.setOrientation(LinearLayout.VERTICAL);
        nodesBox.setVisibility(View.GONE);
        torCard.addView(nodesBox);
        nodesTitle.setOnClickListener(v -> {
            boolean show = nodesBox.getVisibility() != View.VISIBLE;
            nodesBox.setVisibility(show ? View.VISIBLE : View.GONE);
            nodesTitle.setText(show ? "Düğümler  −" : "Düğümler  +");
        });
        addNodeRow(nodesBox, "Hariç Çıkış Düğümleri",
                "Çıkış düğümü olarak kullanılmayacak ülke kodları",
                "tor_exclude_exit_enabled", "tor_exclude_exit_countries", false);
        addNodeRow(nodesBox, "Çıkış Düğümleri",
                "Çıkış düğümü olarak kullanılacak ülke kodları",
                "tor_exit_enabled", "tor_exit_countries", false);
        addNodeRow(nodesBox, "Hariç Düğümler",
                "Devre oluştururken kaçınılacak ülke kodları",
                "tor_exclude_enabled", "tor_excluded_countries", true);
        addNodeRow(nodesBox, "Giriş Düğümleri",
                "İlk atlama için kullanılacak düğümlerin ülke kodları",
                "tor_entry_enabled", "tor_entry_countries", false);
        // Strict Nodes satiri
        LinearLayout strictRow = row(nodesBox, 10);
        LinearLayout strictTexts = vertical(strictRow);
        strictTexts.addView(text("Strict Nodes", 13, true, C_TEXT));
        strictTexts.addView(text("Yalnızca yukarıdaki seçimlere uyulur; bağlantı zorlaşabilir.", 11, false, C_DIM));
        Switch strictSwitch = new Switch(this);
        strictSwitch.setChecked(prefs.getBoolean("tor_strict", false));
        strictSwitch.setTrackTintList(ColorStateList.valueOf(C_ACCENT));
        strictSwitch.setOnCheckedChangeListener((b, checked) -> {
            prefs.edit().putBoolean("tor_strict", checked).apply();
            addLog("Strict Nodes " + (checked ? "açık" : "kapalı"));
            scheduleTorRestartIfActive("Strict Nodes");
        });
        strictRow.addView(strictSwitch);
        // ---- Uygulamalar sayfasi ----
        pageApps.addView(sectionLabel("Uygulamalar"));
        LinearLayout appsCard = card(pageApps);
        TextView appsNote = text("🌐 Ağ: sönükse engelli · 🛜 WiFi: yanık=yalnızca WiFi · 📱 Mobil: yanık=yalnızca mobil veri · 🔒 DNS: yanık=engel korumalı DNS · 🛡️ VPN: yanık=WireGuard\u0027dan geçer · 🧅 Tor: yanık=Tor\u0027dan geçer. Örn: yalnız 🧅 yanan uygulama, Tor kapalıyken direkt çıkar.", 12, false, C_DIM);
        appsCard.addView(appsNote);
        appsList = new LinearLayout(this);
        appsList.setOrientation(LinearLayout.VERTICAL);
        android.widget.EditText searchField = new android.widget.EditText(this);
        searchField.setHint("Uygulama ara…");
        searchField.setSingleLine(true);
        searchField.setTextColor(C_TEXT);
        searchField.setHintTextColor(C_DIM);
        searchField.setBackground(roundedBg(C_STOP, 8));
        searchField.setPadding(dp(12), dp(10), dp(12), dp(10));
        searchField.setLayoutParams(topMargin(searchField.getLayoutParams(), 8));
        searchField.addTextChangedListener(new android.text.TextWatcher() {
            @Override public void beforeTextChanged(CharSequence s, int a, int b, int c) { }
            @Override public void onTextChanged(CharSequence s, int a, int b, int c) {
                filterApps(s == null ? "" : s.toString());
            }
            @Override public void afterTextChanged(android.text.Editable s) { }
        });
        appsCard.addView(searchField);

        LinearLayout bulkRow = row(appsCard, 10);
        headerIconViews = new TextView[APP_ICONS.length];
        for (int hi = 0; hi < APP_ICONS.length; hi++) {
            TextView hiv = text(APP_ICONS[hi], 16, false, C_TEXT);
            hiv.setPadding(dp(5), dp(4), dp(5), dp(4));
            hiv.setMinimumWidth(dp(36));
            hiv.setGravity(android.view.Gravity.CENTER);
            final int hIdx = hi;
            hiv.setOnClickListener(v -> toggleAllIcon(hIdx));
            bulkRow.addView(hiv);
            headerIconViews[hi] = hiv;
        }

        ScrollView appsScroll = new ScrollView(this);
        appsScroll.setLayoutParams(topMargin(appsScroll.getLayoutParams(), 10));
        appsScroll.getLayoutParams().height = dp(420);
        appsScroll.addView(appsList);
        appsCard.addView(appsScroll);

        // ---- Gunluk sayfasi ----
        LinearLayout connCard = card(pageLog);
        LinearLayout connHeadRow = row(connCard, 0);
        TextView connTitle = text("Bağlantılar", 14, true, C_TEXT);
        connTitle.setLayoutParams(weightParams(connTitle));
        connHeadRow.addView(connTitle);
        LinearLayout filterRow = new LinearLayout(this);
        filterRow.setOrientation(LinearLayout.HORIZONTAL);
        LinearLayout.LayoutParams frLp = new LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT, LinearLayout.LayoutParams.WRAP_CONTENT);
        frLp.topMargin = dp(8);
        filterRow.setLayoutParams(frLp);
        connCard.addView(filterRow);
        String[] filterLabels = {"Tümü", "Engellenen", "İzinli", "Reklam"};
        String[] filterKeys = {"all", "blocked", "allowed", "ads"};
        connFilterBtns = new Button[4];
        for (int fi = 0; fi < filterLabels.length; fi++) {
            Button chip = new Button(this);
            chip.setText(filterLabels[fi]);
            chip.setAllCaps(false);
            chip.setTextColor(Color.WHITE);
            chip.setTextSize(10);
            chip.setAutoSizeTextTypeWithDefaults(android.widget.TextView.AUTO_SIZE_TEXT_TYPE_UNIFORM);
            LinearLayout.LayoutParams clp = new LinearLayout.LayoutParams(0, dp(36), 1f);
            if (fi > 0) clp.leftMargin = dp(6);
            chip.setLayoutParams(clp);
            final String fKey = filterKeys[fi];
            chip.setOnClickListener(v -> {
                activeConnFilter = fKey;
                styleConnFilters();
                renderConnList();
            });
            filterRow.addView(chip);
            connFilterBtns[fi] = chip;
        }
        styleConnFilters();
        connList = new LinearLayout(this);
        connList.setOrientation(LinearLayout.VERTICAL);
        connList.setLayoutParams(topMargin(connList.getLayoutParams(), 6));
        connList.addView(text("Henüz bağlantı yok — kanalı başlatınca burada görünecek.", 12, false, C_DIM));
        TextView connHint = text("İpucu: Bir bağlantıya dokun → engelle / izin ver seçenekleri açılır.", 11, false, C_DIM);
        connCard.addView(withTopMargin(connHint, 4));
        LinearLayout dirRow = new LinearLayout(this);
        dirRow.setOrientation(LinearLayout.HORIZONTAL);
        LinearLayout.LayoutParams drLp = new LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT, LinearLayout.LayoutParams.WRAP_CONTENT);
        drLp.topMargin = dp(8);
        dirRow.setLayoutParams(drLp);
        connCard.addView(dirRow);
        String[] dirLabels = {"Tümü", "Giden", "Gelen"};
        String[] dirKeys = {"all", "out", "in"};
        dirFilterBtns = new Button[3];
        for (int di = 0; di < dirLabels.length; di++) {
            Button dchip = new Button(this);
            dchip.setText(dirLabels[di]);
            dchip.setAllCaps(false);
            dchip.setTextColor(Color.WHITE);
            dchip.setTextSize(11);
            dchip.setAutoSizeTextTypeWithDefaults(android.widget.TextView.AUTO_SIZE_TEXT_TYPE_UNIFORM);
            LinearLayout.LayoutParams dlp = new LinearLayout.LayoutParams(0, dp(36), 1f);
            if (di > 0) dlp.leftMargin = dp(6);
            dchip.setLayoutParams(dlp);
            final String dKey = dirKeys[di];
            dchip.setOnClickListener(v -> {
                activeDirFilter = dKey;
                styleDirFilters();
                renderConnList();
            });
            dirRow.addView(dchip);
            dirFilterBtns[di] = dchip;
        }
        styleDirFilters();
        connCard.addView(connList);
        pageLog.addView(sectionLabel("Günlük"));
        LinearLayout logToggleRow = row(pageLog, 8);
        TextView logToggleLabel = text("Olay günlüğünü göster", 13, false, C_TEXT);
        logToggleLabel.setLayoutParams(weightParams(logToggleLabel));
        logToggleRow.addView(logToggleLabel);
        Switch logToggle = new Switch(this);
        logToggle.setChecked(prefs.getBoolean("show_event_log", false));
        logToggle.setTrackTintList(ColorStateList.valueOf(C_ACCENT));
        logToggle.setOnCheckedChangeListener((bv, checked) -> {
            prefs.edit().putBoolean("show_event_log", checked).apply();
            if (logCardRef != null) logCardRef.setVisibility(checked ? View.VISIBLE : View.GONE);
        });
        logToggleRow.addView(logToggle);

        LinearLayout logCard = card(pageLog);
        logCardRef = logCard;
        if (!prefs.getBoolean("show_event_log", false)) logCard.setVisibility(View.GONE);
        logView = text("", 12, false, C_TEXT);
        logCard.addView(logView);
        Button exportBtn = accentButton("Günlüğü dışa aktar");
        exportBtn.setLayoutParams(topMargin(exportBtn.getLayoutParams(), 8));
        exportBtn.setOnClickListener(v -> exportLog());
        logCard.addView(exportBtn);

        // ---- Hakkinda / Telif bildirimi ----
        LinearLayout aboutCard = card(pageLog);
        aboutCard.addView(text("Hakkında", 14, true, C_TEXT));
        TextView aboutTv = text("", 11, false, C_DIM);
        aboutTv.setText("Perde — Android VPN / gizlilik uygulaması\n"
                + "Copyright © 2026 Ulaş Çavuşoğlu. Tüm hakları saklıdır.\n\n"
                + "Bu uygulama GNU GPL-3.0 lisanslıdır (LICENSE). Kapalı kaynaklı "
                + "ticari kullanım, lisans almadan marka/logo kullanımı veya bu kodu "
                + "üçüncü taraf model eğitimi için veri seti olarak kullanmak "
                + "telif hakkı ihlalidir; hak sahibi yasal haklarını kullanır.\n\n"
                + "Ticari lisans: github.com/ulas2205/issues\n"
                + "Uygulama sürümü: " + appVersion());
        aboutCard.addView(aboutTv);
        Button licenseBtn = accentButton("Lisans koşullarını göster");
        licenseBtn.setLayoutParams(topMargin(licenseBtn.getLayoutParams(), 8));
        licenseBtn.setOnClickListener(v -> showLicenseDialog());
        aboutCard.addView(licenseBtn);

        // Alt sekme cubugu
        LinearLayout bottomNav = new LinearLayout(this);
        bottomNav.setOrientation(LinearLayout.HORIZONTAL);
        bottomNav.setBackgroundColor(C_CARD);
        bottomNav.setLayoutParams(new LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT, dp(56)));
        fixedRoot.addView(bottomNav);
        navChannelsBtn = navButton("Kanallar");
        navAppsBtn = navButton("Uygulamalar");
        navLogBtn = navButton("Günlük");
        navChannelsBtn.setOnClickListener(v -> showPage(0));
        navAppsBtn.setOnClickListener(v -> showPage(1));
        navLogBtn.setOnClickListener(v -> showPage(2));
        bottomNav.addView(navChannelsBtn);
        bottomNav.addView(navAppsBtn);
        bottomNav.addView(navLogBtn);

        setContentView(fixedRoot);
        requestNotificationPermission();
        registerStatusReceiver();
        if (!prefs.getBoolean("tor_nodes_v2_migrated", false)) {
            Set<String> cur = prefs.getStringSet("tor_excluded_countries", null);
            boolean legacy = cur == null || (cur.size() == 1 && cur.contains("tr"));
            if (legacy) {
                // Varsayilan: Bes Goz ulkeleri haric tutulur (ABD, Ingiltere, Kanada, Avustralya, Yeni Zelanda)
                Set<String> fiveEyes = new HashSet<>(java.util.Arrays.asList("us", "gb", "ca", "au", "nz"));
                prefs.edit().putStringSet("tor_excluded_countries", fiveEyes).apply();
            }
            prefs.edit().putBoolean("tor_nodes_v2_migrated", true).apply();
        }
        if (!prefs.getBoolean("icons_migrated_v1", false)) {
            Set<String> blk0 = prefs.getStringSet("blocked_apps", new HashSet<>());
            Set<String> exc0 = prefs.getStringSet("excluded_apps", new HashSet<>());
            prefs.edit()
                    .putStringSet("app_net_off", new HashSet<>(blk0))
                    .putStringSet("app_tor_off", new HashSet<>(exc0))
                    .putStringSet("app_vpn_off", new HashSet<>(exc0))
                    .putStringSet("blocked_apps", new HashSet<>())
                    .putStringSet("excluded_apps", new HashSet<>())
                    .putBoolean("icons_migrated_v1", true).apply();
        }
        if (!prefs.contains("tor_exclude_enabled")) {
            prefs.edit().putBoolean("tor_exclude_enabled", true).apply();
        }
        restoreProfile();
        refreshToggles();
        loadApps();
        showPage(0);
        // Ekran yeniden acildiyssa arka plandaki servisin gercek durumunu goster
        String stChannel = PerdeVpnService.currentChannelState;
        if (stChannel != null && !"none".equals(stChannel)) {
            activeChannel = stChannel;
            setStatus(PerdeVpnService.currentStatusText != null && !PerdeVpnService.currentStatusText.isEmpty()
                    ? PerdeVpnService.currentStatusText
                    : getString(R.string.status_connected, stChannel),
                    "DNS: " + (PerdeVpnService.currentDnsText != null ? PerdeVpnService.currentDnsText : ""));
            refreshToggles();
            addLog("Servis durumu geri yüklendi: " + stChannel);
        }
        addLog("Perde hazır");
        maybeStartMonitor();
        // Kurulum adimlari: once root izni, sonra Ghost secimi
        if (!prefs.getBoolean("root_granted", false) && !prefs.getBoolean("root_setup_asked", false)) {
            checkRootAsync(() -> {
                if (prefs.getBoolean("root_granted", false)) {
                    addLog("Root hazır");
                    if (!prefs.getBoolean("ghost_setup_asked", false)) showGhostSetupDialog();
                } else {
                    showRootSetupDialog();
                }
            });
        } else {
            checkRootAsync(null);
            if (!prefs.getBoolean("ghost_setup_asked", false)) showGhostSetupDialog();
        }
    }

    /** su ile root denetimi; sonuc prefs'e yazilir, onDone UI thread'de cagrilir. */
    private void checkRootAsync(Runnable onDone) {
        new Thread(() -> {
            boolean ok = false;
            try {
                Process pr = new ProcessBuilder("su", "-c", "id").redirectErrorStream(true).start();
                String out = new String(pr.getInputStream().readAllBytes(), java.nio.charset.StandardCharsets.UTF_8);
                boolean done = pr.waitFor(25, java.util.concurrent.TimeUnit.SECONDS);
                ok = done && out.contains("uid=0");
            } catch (Exception ignored) {
            }
            prefs.edit().putBoolean("root_granted", ok).apply();
            if (onDone != null) runOnUiThread(onDone);
        }, "PerdeRootCheck").start();
    }

    private void showRootSetupDialog() {
        new AlertDialog.Builder(this)
                .setTitle("Root izni gerekli")
                .setMessage("Uygulama kuralları (ağ/WiFi/mobil engelleri) ve Ghost sistem temizliği için Magisk root izni ister. "
                        + "\u0027İzin ver\u0027 düğmesine basınca Magisk ekranı gelecek — orada onaylayın. "
                        + "Vermezseniz uygulama yine çalışır; sadece root isteyen kurallar etkisiz kalır.")
                .setPositiveButton("İzin ver", (d, w) -> {
                    prefs.edit().putBoolean("root_setup_asked", true).apply();
                    addLog("Root izni isteniyor (Magisk'te onaylayın)…");
                    checkRootAsync(() -> {
                        boolean ok = prefs.getBoolean("root_granted", false);
                        addLog(ok ? "Root hazır" : "Root alınamadı");
                        if (!prefs.getBoolean("ghost_setup_asked", false)) showGhostSetupDialog();
                    });
                })
                .setNegativeButton("Şimdilik geç", (d, w) -> {
                    prefs.edit().putBoolean("root_setup_asked", true).apply();
                    if (!prefs.getBoolean("ghost_setup_asked", false)) showGhostSetupDialog();
                })
                .show();
    }

    private void showGhostSetupDialog() {
        new AlertDialog.Builder(this)
                .setTitle("Ghost Mode ile mi başlayalım?")
                .setMessage("Ghost Mode: tüm veri önce WireGuard (VPN), sonra Tor üzerinden gider — istisnasız. "
                        + "Daha yavaş olabilir ama iz takibi en zor hâldir. "
                        + "Sonradan Genel kartındaki anahtardan değiştirilebilir. "
                        + "Not: WireGuard profili seçili olmalıdır.")
                .setPositiveButton("Ghost ile başlat", (d, w) -> {
                    prefs.edit().putBoolean("ghost_mode", true).putBoolean("ghost_setup_asked", true).apply();
                    addLog("Ghost Mode ilk kurulumda açıldı");
                    startTorChannel();
                })
                .setNegativeButton("Normal başlat", (d, w) -> {
                    prefs.edit().putBoolean("ghost_mode", false).putBoolean("ghost_setup_asked", true).apply();
                    addLog("Ghost Mode ilk kurulumda kapalı seçildi");
                })
                .show();
    }

    /** Kanal kapalıyken Bağlantılar dolsun diye izleme tünelini başlatır. */
    private void maybeStartMonitor() {
        if (!prefs.getBoolean("monitor_always", true)) return;
        if (monitorUserStopped) return;
        String cur = PerdeVpnService.currentChannelState;
        if (cur != null && !"none".equals(cur)) return;
        if (!"none".equals(activeChannel)) return;
        Intent prepare = VpnService.prepare(this);
        if (prepare != null) {
            pendingChannel = "monitor";
            try { startActivityForResult(prepare, VPN_REQUEST_CODE); } catch (Exception ignored) { }
        } else {
            Intent i = new Intent(this, PerdeVpnService.class);
            i.setAction("com.prt.perde.START_MONITOR");
            startService(i);
        }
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
        filter.addAction("com.prt.perde.CONNECTIONS");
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
        int pad = dp(11);
        c.setPadding(pad, pad, pad, pad);
        LinearLayout.LayoutParams lp = new LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT, LinearLayout.LayoutParams.WRAP_CONTENT);
        lp.topMargin = dp(6);
        c.setLayoutParams(lp);
        parent.addView(c);
        return c;
    }

    private TextView sectionLabel(String s) {
        TextView t = text(s.toUpperCase(Locale.getDefault()), 12, true, C_DIM);
        t.setLetterSpacing(0.12f);
        LinearLayout.LayoutParams lp = new LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT, LinearLayout.LayoutParams.WRAP_CONTENT);
        lp.topMargin = dp(10);
        lp.bottomMargin = dp(2);
        t.setLayoutParams(lp);
        return t;
    }

    private Button accentButton(String label) {
        Button b = new Button(this);
        b.setText(label);
        b.setTextColor(Color.WHITE);
        b.setTextSize(13);
        b.setAllCaps(false);
        b.setBackground(roundedBg(C_ACCENT, 8));
        LinearLayout.LayoutParams lp = new LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT, dp(40));
        b.setLayoutParams(lp);
        return b;
    }

    private Button toggleButton() {
        Button b = new Button(this);
        b.setText("Başlat");
        b.setTextColor(Color.WHITE);
        b.setTextSize(13);
        b.setAllCaps(false);
        b.setBackground(roundedBg(C_STOP, 8));
        LinearLayout.LayoutParams lp = new LinearLayout.LayoutParams(dp(88), dp(36));
        lp.leftMargin = dp(10);
        b.setLayoutParams(lp);
        return b;
    }

    private void setToggle(Button b, boolean active) {
        b.setText(active ? "Durdur" : "Başlat");
        b.setBackground(roundedBg(active ? C_GREEN : C_STOP, 8));
    }

    private void refreshToggles() {
        if (wgToggleBtn != null) setToggle(wgToggleBtn, "wireguard".equals(activeChannel));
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
        // Ghost Mode: olay gunlugu de tutulmaz (anahtar degisim satirlari haric)
        if (prefs.getBoolean("ghost_mode", false) && !msg.startsWith("Ghost Mode")) return;
        logLines.add(timeFmt.format(new Date()) + "  " + msg);
        while (logLines.size() > 10) logLines.remove(0);
        if (logView != null) logView.setText(String.join("\n", logLines));
    }

    // ================= Linux Perde uyarlamalari =================

    private static final String[] COUNTRY_CODES = {
            "tr", "us", "gb", "ca", "au", "nz", "de", "fr", "nl", "ch", "se", "no",
            "dk", "fi", "at", "cz", "pl", "es", "it", "jp", "sg", "ru", "cn", "in",
            "br", "za", "is", "ie", "be", "lu", "hu", "gr", "pt", "kr", "mx", "ar"
    };
    private static final String[] COUNTRY_LABELS = {
            "Türkiye", "ABD", "Birleşik Krallık", "Kanada", "Avustralya", "Yeni Zelanda",
            "Almanya", "Fransa", "Hollanda", "İsviçre", "İsveç", "Norveç",
            "Danimarka", "Finlandiya", "Avusturya", "Çekya", "Polonya", "İspanya",
            "İtalya", "Japonya", "Singapur", "Rusya", "Çin", "Hindistan",
            "Brezilya", "Güney Afrika", "İzlanda", "İrlanda", "Belçika", "Lüksemburg",
            "Macaristan", "Yunanistan", "Portekiz", "Güney Kore", "Meksika", "Arjantin"
    };

    private void showProfileDialog() {
        File dir = new File(getFilesDir(), "wireguard/profiles");
        File[] files = dir.listFiles((d, n) -> n.toLowerCase(Locale.getDefault()).endsWith(".conf"));
        if (files == null || files.length == 0) {
            Toast.makeText(this, "Profil yok — önce ZIP/.conf içe aktarın", Toast.LENGTH_SHORT).show();
            return;
        }
        java.util.Arrays.sort(files, (a, b) -> String.CASE_INSENSITIVE_ORDER.compare(a.getName(), b.getName()));
        String[] names = new String[files.length];
        int checked = -1;
        for (int i = 0; i < files.length; i++) {
            names[i] = files[i].getName();
            if (files[i].getAbsolutePath().equals(currentProfilePath)) checked = i;
        }
        final int checkedIdx = checked;
        new AlertDialog.Builder(this)
                .setTitle("WireGuard profili seç")
                .setSingleChoiceItems(names, checkedIdx, (dialog, which) -> {
                    File chosen = files[which];
                    currentProfilePath = chosen.getAbsolutePath();
                    prefs.edit()
                            .putString("wg_profile_path", currentProfilePath)
                            .putString("wg_profile_name", chosen.getName())
                            .apply();
                    if (profileView != null) profileView.setText("Profil: " + chosen.getName());
                    setStatus(getString(R.string.status_stopped), "Profil hazır: " + chosen.getName());
                    addLog("Profil seçildi: " + chosen.getName());
                    if ("wireguard".equals(activeChannel)) {
                        doStartWireGuard();
                        addLog("WireGuard yeni profille yeniden başlatıldı");
                    }
                    dialog.dismiss();
                })
                .setNegativeButton("İptal", null)
                .show();
    }

    private String formatCountrySummary(Set<String> sel) {
        if (sel == null || sel.isEmpty()) return "Seçili yok";
        String first = null;
        for (int i = 0; i < COUNTRY_CODES.length; i++) {
            if (sel.contains(COUNTRY_CODES[i])) { first = COUNTRY_LABELS[i]; break; }
        }
        if (first == null) first = sel.iterator().next();
        return sel.size() > 1 ? first + " (+" + (sel.size() - 1) + " ülke)" : first;
    }

    private void addNodeRow(LinearLayout parent, String title, String desc,
                            String enabledKey, String listKey, boolean defaultEnabled) {
        LinearLayout rowLayout = row(parent, 8);
        LinearLayout texts = vertical(rowLayout);
        texts.addView(text(title, 13, true, C_TEXT));
        texts.addView(text(desc, 11, false, C_DIM));
        TextView valueView = text(formatCountrySummary(prefs.getStringSet(listKey, new HashSet<>())), 11, false, C_ACCENT);
        texts.addView(valueView);
        nodeValueViews.put(listKey, valueView);
        Switch sw = new Switch(this);
        sw.setChecked(prefs.getBoolean(enabledKey, defaultEnabled));
        sw.setTrackTintList(ColorStateList.valueOf(C_ACCENT));
        sw.setOnCheckedChangeListener((b, checked) -> {
            prefs.edit().putBoolean(enabledKey, checked).apply();
            addLog(title + " " + (checked ? "açık" : "kapalı"));
            scheduleTorRestartIfActive(title);
        });
        rowLayout.addView(sw);
        rowLayout.setOnClickListener(v -> showCountryPickerDialog(title, listKey, valueView));
    }

    private void showCountryPickerDialog(String title, String prefKey, TextView valueView) {
        // Tek liste: isaretli = listedeki ulke (orn. Hariç Düğümler satirindan acilinca
        // bolme: isaretlenenler haric tutulur). Iki sutun yok; gorev satirdan belli.
        Set<String> temp = new HashSet<>(prefs.getStringSet(prefKey, new HashSet<>()));

        LinearLayout list = new LinearLayout(this);
        list.setOrientation(LinearLayout.VERTICAL);
        int pad = dp(16);
        list.setPadding(pad, pad, pad, pad);
        for (int i = 0; i < COUNTRY_CODES.length; i++) {
            final String code = COUNTRY_CODES[i];
            android.widget.CheckBox cb = new android.widget.CheckBox(this);
            cb.setText(COUNTRY_LABELS[i]);
            cb.setTextColor(C_TEXT);
            cb.setTextSize(14);
            cb.setButtonTintList(ColorStateList.valueOf(C_ACCENT));
            cb.setChecked(temp.contains(code));
            cb.setOnCheckedChangeListener((b, checked) -> {
                if (checked) temp.add(code);
                else temp.remove(code);
            });
            list.addView(cb);
        }

        ScrollView scroll = new ScrollView(this);
        scroll.setLayoutParams(new LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT, dp(420)));
        scroll.addView(list);

        new AlertDialog.Builder(this)
                .setTitle(title)
                .setView(scroll)
                .setPositiveButton("Tamam", (dialog, which) -> {
                    prefs.edit().putStringSet(prefKey, temp).apply();
                    if (valueView != null) valueView.setText(formatCountrySummary(temp));
                    addLog(title + " güncellendi: " + temp.size() + " ülke");
                    scheduleTorRestartIfActive(title);
                })
                .setNegativeButton("İptal", null)
                .show();
    }

    private void styleModeButton(Button b, int mode) {
        if (mode == 1) {
            b.setText("Direkt");
            b.setBackground(roundedBg(C_ACCENT, 8));
        } else if (mode == 2) {
            b.setText("Engelli");
            b.setBackground(roundedBg(C_RED, 8));
        } else {
            b.setText("Tünel");
            b.setBackground(roundedBg(C_STOP, 8));
        }
    }

    private void applyBulkMode(int mode) {
        SharedPreferences.Editor ed = prefs.edit();
        if (mode == 1) {
            Set<String> all = new HashSet<>();
            for (ApplicationInfo ai : lastApps) all.add(ai.packageName);
            ed.putStringSet("app_net_off", all)
                    .putStringSet("app_wifi_only", new HashSet<>())
                    .putStringSet("app_mobile_only", new HashSet<>())
                    .putStringSet("app_dns_on", new HashSet<>())
                    .putStringSet("app_tor_on", new HashSet<>())
                    .putStringSet("app_vpn_on", new HashSet<>())
                    .apply();
            addLog("Tüm uygulamalar engellendi");
        } else {
            ed.putStringSet("app_net_off", new HashSet<>())
                    .putStringSet("app_wifi_only", new HashSet<>())
                    .putStringSet("app_mobile_only", new HashSet<>())
                    .putStringSet("app_dns_on", new HashSet<>())
                    .putStringSet("app_tor_on", new HashSet<>())
                    .putStringSet("app_vpn_on", new HashSet<>())
                    .apply();
            addLog("Tüm uygulamalar açıldı (internet açık, yönlendirme yok)");
        }
        populateApps(lastApps);
        reloadAppRulesLive();
        scheduleTorRestartIfActive("toplu");
        if ("wireguard".equals(activeChannel)) restartWireGuardLive("toplu");
    }

    private void exportLog() {
        try {
            Intent send = new Intent(Intent.ACTION_SEND);
            send.setType("text/plain");
            send.putExtra(Intent.EXTRA_SUBJECT, "Perde günlük");
            send.putExtra(Intent.EXTRA_TEXT, logView != null ? logView.getText().toString() : "");
            startActivity(Intent.createChooser(send, "Günlüğü paylaş"));
        } catch (Exception e) {
            Toast.makeText(this, "Dışa aktarılamadı", Toast.LENGTH_SHORT).show();
        }
    }

    /** Uygulama surumu (PaketManager'dan; buildConfig'a guvenilmez). */
    private String appVersion() {
        try {
            return getPackageManager().getPackageInfo(getPackageName(), 0).versionName + " ("
                    + getPackageManager().getPackageInfo(getPackageName(), 0).versionCode + ")";
        } catch (Exception e) {
            return "bilinmiyor";
        }
    }

    /** Lisans koşullari penceresi: GPL-3.0 + ticari lisans ozeti. */
    private void showLicenseDialog() {
        String body = "Perde — Copyright © 2026 Ulaş Çavuşoğlu\n\n"
                + "LİSANS (GPL-3.0)\n"
                + "Bu yazılım GNU Genel Kamu Lisansı sürüm 3 kapsamında lisanslıdır. "
                + "Tam metin: LICENSE dosyası.\n\n"
                + "TİCARİ LİSANS\n"
                + "Kapalı kaynaklı ticari kullanım için ticari lisans gerekir "
                + "(COMMERCIAL-LICENSE.md). İletişim: github.com/ulas2205/issues\n\n"
                + "YASAL HAKLAR\n"
                + "Lisanssız kapalı kaynaklı ticari kullanım, lisans almadan marka/logo "
                + "kullanımı veya bu kodu üçüncü taraf model eğitimi için veri seti "
                + "olarak kullanmak telif hakkı ihlali ve ticari sır ihlali sayılır. "
                + "Telif hakkı sahibi; telif hakkı, marka, ticari sır, sözleşme ve "
                + "haksız rekabet davaları dahil tüm yasal haklarını kullanır.\n\n"
                + "GARANTİ REDDİ\n"
                + "Program \"AS IS\" esasıyla, hiçbir garanti verilmeksizin sunulur.";
        try {
            ScrollView sv = new ScrollView(this);
            TextView tv = text(body, 12, false, C_TEXT);
            tv.setPadding(dp(20), dp(20), dp(20), dp(20));
            sv.addView(tv);
            new AlertDialog.Builder(this)
                    .setTitle("Lisans ve yasal koşullar")
                    .setView(sv)
                    .setPositiveButton("Kapat", null)
                    .show();
        } catch (Exception e) {
            Toast.makeText(this, "Lisans metni gösterilemedi", Toast.LENGTH_SHORT).show();
        }
    }

    private void showAppNotification(String text) {
        try {
            Intent stopIntent = new Intent(this, PerdeVpnService.class);
            stopIntent.setAction("com.prt.perde.STOP_ALL");
            android.app.PendingIntent pi = android.app.PendingIntent.getService(this, 0, stopIntent,
                    android.app.PendingIntent.FLAG_IMMUTABLE | android.app.PendingIntent.FLAG_UPDATE_CURRENT);
            android.app.Notification n = new android.app.Notification.Builder(this, "perde_vpn_channel")
                    .setSmallIcon(android.R.drawable.ic_dialog_info)
                    .setContentTitle("Perde")
                    .setContentText(text)
                    .setOngoing(true)
                    .setAutoCancel(false)
                    .addAction(new android.app.Notification.Action(android.R.drawable.ic_menu_close_clear_cancel, "Durdur", pi))
                    .build();
            android.app.NotificationManager nm = (android.app.NotificationManager) getSystemService(NOTIFICATION_SERVICE);
            if (nm != null) nm.notify(78, n);
        } catch (Exception ignored) {
        }
    }

    private void styleConnFilters() {
        if (connFilterBtns == null) return;
        String[] keys = {"all", "blocked", "allowed", "ads"};
        for (int i = 0; i < connFilterBtns.length && i < keys.length; i++) {
            Button btn = connFilterBtns[i];
            if (btn == null) continue;
            boolean sel = keys[i].equals(activeConnFilter);
            btn.setBackground(roundedBg(sel ? C_ACCENT : C_STOP, 8));
            btn.setTypeface(sel ? Typeface.DEFAULT_BOLD : Typeface.DEFAULT);
        }
    }

    private void styleDirFilters() {
        if (dirFilterBtns == null) return;
        String[] keys = {"all", "out", "in"};
        for (int i = 0; i < dirFilterBtns.length && i < keys.length; i++) {
            Button btn = dirFilterBtns[i];
            if (btn == null) continue;
            boolean sel = keys[i].equals(activeDirFilter);
            btn.setBackground(roundedBg(sel ? C_ACCENT : C_STOP, 8));
            btn.setTypeface(sel ? Typeface.DEFAULT_BOLD : Typeface.DEFAULT);
        }
    }

    private boolean matchesConnFilter(int idx) {
        String filter = activeConnFilter != null ? activeConnFilter : "all";
        if ("all".equals(filter)) return true;
        String line = idx < lastConnLines.size() ? lastConnLines.get(idx) : "";
        String pkg = idx < lastConnPkgs.size() ? lastConnPkgs.get(idx) : "";
        String dest = idx < lastConnDests.size() ? lastConnDests.get(idx) : "";
        String dirF = activeDirFilter != null ? activeDirFilter : "all";
        if (!"all".equals(dirF)) {
            boolean isOut = line.contains(" giden \u2192");
            boolean isIn = line.contains(" gelen \u2192");
            if ("out".equals(dirF) && !isOut) return false;
            if ("in".equals(dirF) && !isIn) return false;
        }
        switch (filter) {
            case "blocked":
                return line.startsWith("⛔");
            case "allowed":
                // Izinli = engellenmeyen her baglanti (Direkt/Tunel fark etmez)
                return !line.startsWith("\u26d4");
            case "ads":
                return isAdOrTrackerDest(dest);
            default:
                return true;
        }
    }

    private boolean isAdOrTrackerDest(String dest) {
        if (dest == null || dest.isEmpty()) return false;
        String d = dest.toLowerCase(Locale.getDefault());
        if (d.startsWith("*.")) d = d.substring(2);
        Set<String> custom = prefs.getStringSet("custom_blocked_domains", new HashSet<>());
        if (custom != null) {
            for (String c : custom) {
                if (c != null && (d.equals(c) || d.endsWith("." + c))) return true;
            }
        }
        String[] keys = {
                "doubleclick", "googlesyndication", "google-analytics", "googletagmanager",
                "analytics", "tracker", "telemetry", "metric", "metrics",
                "ads.", ".ads", "adservice", "adsystem", "amazon-adsystem",
                "scorecardresearch", "quantserve", "taboola", "outbrain",
                "criteo", "pubmatic", "rubicon", "smartadserver", "adnxs",
                "moatads", "chartbeat", "parsely", "newrelic", "sentry",
                "bugsnag", "crashlytics", "firebase", "adjust.com", "appsflyer",
                "branch.io", "singular", "amplitude", "mixpanel", "segment"
        };
        for (String k : keys) {
            if (d.contains(k)) return true;
        }
        return false;
    }

    private void renderConnList() {
        if (connList == null) return;
        connList.removeAllViews();
        boolean any = false;
        synchronized (lastConnLines) {
            for (int li = 0; li < lastConnLines.size(); li++) {
                if (!matchesConnFilter(li)) continue;
                any = true;
                String line = lastConnLines.get(li);
                TextView row = text(line, 12, false, line.startsWith("⛔") ? C_RED : C_TEXT);
                row.setTypeface(android.graphics.Typeface.MONOSPACE);
                row.setPadding(dp(8), dp(7), dp(8), dp(7));
                row.setBackground(roundedBg(C_STOP, 8));
                LinearLayout.LayoutParams rlp = new LinearLayout.LayoutParams(
                        LinearLayout.LayoutParams.MATCH_PARENT, LinearLayout.LayoutParams.WRAP_CONTENT);
                rlp.topMargin = dp(4);
                row.setLayoutParams(rlp);
                final String fpkg = li < lastConnPkgs.size() ? lastConnPkgs.get(li) : "";
                final String fdest = li < lastConnDests.size() ? lastConnDests.get(li) : "";
                row.setOnClickListener(v -> showConnectionActions(fpkg, fdest));
                connList.addView(row);
            }
        }
        if (!any) {
            connList.addView(text("Bu filtrede kayıt yok.", 12, false, C_DIM));
        }
    }

    /** Alan adı engeli değişince proxy kümesini canlı yeniler (tünel kesilmez). */
    private void reloadBlocklistLive() {
        if ("none".equals(activeChannel)) return;
        Intent i = new Intent(this, PerdeVpnService.class);
        i.setAction("com.prt.perde.RELOAD_BLOCKLIST");
        startService(i);
    }

    private void showConnectionActions(String pkg, String dest) {
        java.util.List<String> labels = new ArrayList<>();
        java.util.List<Runnable> actions = new ArrayList<>();
        String title = (dest != null && !dest.isEmpty()) ? dest : "Bağlantı";
        boolean hasPkg = pkg != null && !pkg.isEmpty();
        String appName = title;
        if (hasPkg) {
            try {
                appName = getPackageManager().getApplicationLabel(
                        getPackageManager().getApplicationInfo(pkg, 0)).toString();
            } catch (Exception ignored) {
                appName = pkg;
            }
            title = appName;
            final String fAppName = appName;
            int mode = appModeOf(pkg);
            if (mode != 2) {
                labels.add("Uygulamayı engelle");
                actions.add(() -> setAppMode(pkg, 2, fAppName));
            }
            if (mode != 1) {
                labels.add("Tünelden çıkar (Direkt)");
                actions.add(() -> setAppMode(pkg, 1, fAppName));
            }
            if (mode != 0) {
                labels.add("Tünele al (normal)");
                actions.add(() -> setAppMode(pkg, 0, fAppName));
            }
            boolean allowNow = prefs.getStringSet("allow_when_blocked_apps", new HashSet<>()).contains(pkg);
            labels.add(allowNow ? "Trafik durdurulunca izni kaldır" : "Trafik durdurulunca izin ver");
            actions.add(() -> {
                Set<String> allow = new HashSet<>(prefs.getStringSet("allow_when_blocked_apps", new HashSet<>()));
                if (allow.contains(pkg)) allow.remove(pkg); else allow.add(pkg);
                prefs.edit().putStringSet("allow_when_blocked_apps", allow).apply();
                if (gbSwitch != null && gbSwitch.isChecked()) {
                    Intent bi = new Intent(this, PerdeVpnService.class);
                    bi.setAction("com.prt.perde.BLOCK_ALL");
                    startService(bi);
                }
                addLog(fAppName + ": trafik durdurma izni " + (allow.contains(pkg) ? "açık" : "kapalı"));
            });
        }
        boolean domainLike = dest != null && dest.contains(".") && dest.matches("[a-zA-Z0-9.*-]+");
        if (domainLike) {
            String dom = dest.toLowerCase(Locale.getDefault());
            if (dom.startsWith("*.")) dom = dom.substring(2);
            final String fDom = dom;
            Set<String> custom = prefs.getStringSet("custom_blocked_domains", new HashSet<>());
            if (custom != null && custom.contains(dom)) {
                labels.add("Alan adı engelini kaldır (" + dom + ")");
                actions.add(() -> {
                    Set<String> c2 = new HashSet<>(prefs.getStringSet("custom_blocked_domains", new HashSet<>()));
                    c2.remove(fDom);
                    prefs.edit().putStringSet("custom_blocked_domains", c2).apply();
                    addLog(fDom + " engeli kaldırıldı");
                    reloadBlocklistLive();
                });
            } else {
                labels.add("Bu alan adını engelle (" + dom + ")");
                actions.add(() -> {
                    Set<String> c2 = new HashSet<>(prefs.getStringSet("custom_blocked_domains", new HashSet<>()));
                    c2.add(fDom);
                    prefs.edit().putStringSet("custom_blocked_domains", c2).apply();
                    addLog(fDom + " engellendi");
                    reloadBlocklistLive();
                });
            }
        }
        if (labels.isEmpty()) {
            Toast.makeText(this, "Bu bağlantı için seçenek yok", Toast.LENGTH_SHORT).show();
            return;
        }
        new AlertDialog.Builder(this)
                .setTitle(title)
                .setItems(labels.toArray(new String[0]), (d, w) -> actions.get(w).run())
                .setNegativeButton("İptal", null)
                .show();
    }

    private void openVpnSettings() {
        try {
            startActivity(new Intent("android.settings.VPN_SETTINGS"));
        } catch (Exception e) {
            Toast.makeText(this, "VPN ayarları açılamadı", Toast.LENGTH_SHORT).show();
        }
    }

    private Button navButton(String label) {
        Button b = new Button(this);
        b.setText(label);
        b.setAllCaps(false);
        b.setTextSize(13);
        b.setLayoutParams(new LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.MATCH_PARENT, 1f));
        return b;
    }

    private void styleNavBtn(Button b, boolean selected) {
        if (b == null) return;
        b.setTextColor(selected ? Color.WHITE : C_DIM);
        b.setTypeface(selected ? Typeface.DEFAULT_BOLD : Typeface.DEFAULT);
        b.setBackgroundColor(selected ? C_ACCENT : Color.TRANSPARENT);
    }

    private void showPage(int idx) {
        if (pageChannels != null) pageChannels.setVisibility(idx == 0 ? View.VISIBLE : View.GONE);
        if (pageApps != null) pageApps.setVisibility(idx == 1 ? View.VISIBLE : View.GONE);
        if (pageLog != null) pageLog.setVisibility(idx == 2 ? View.VISIBLE : View.GONE);
        styleNavBtn(navChannelsBtn, idx == 0);
        styleNavBtn(navAppsBtn, idx == 1);
        styleNavBtn(navLogBtn, idx == 2);
        if (contentScrollView != null) {
            contentScrollView.post(() -> contentScrollView.scrollTo(0, 0));
        }
    }

    private void requestNotificationPermission() {
        if (Build.VERSION.SDK_INT >= 33) {
            requestPermissions(new String[]{"android.permission.POST_NOTIFICATIONS"}, 1002);
        }
    }

    // ================= Uygulamalar listesi =================

    /** Simge modeline gecis: eski modlardan yeni kumelelere tasima.
     *  Daha once tunelde olan uygulama yeni modelde Tor+Vpn+DNS yanik gelir;
     *  hicbir sey yoksa tum simgeler sonuk (internet acik/direkt) baslar. */
    private void migrateIconsV2(java.util.List<ApplicationInfo> apps) {
        if (prefs.getBoolean("icons_migrated_v2", false)) return;
        java.util.Set<String> all = new HashSet<>();
        for (ApplicationInfo ai : apps) all.add(ai.packageName);
        java.util.Set<String> torOn = new HashSet<>(all);
        torOn.removeAll(prefs.getStringSet("app_tor_off", new HashSet<>()));
        torOn.removeAll(prefs.getStringSet("excluded_apps", new HashSet<>()));
        java.util.Set<String> vpnOn = new HashSet<>(all);
        vpnOn.removeAll(prefs.getStringSet("app_vpn_off", new HashSet<>()));
        vpnOn.removeAll(prefs.getStringSet("excluded_apps", new HashSet<>()));
        java.util.Set<String> dnsOn = new HashSet<>(all);
        dnsOn.removeAll(prefs.getStringSet("app_dns_off", new HashSet<>()));
        java.util.Set<String> netOff = new HashSet<>(prefs.getStringSet("blocked_apps", new HashSet<>()));
        java.util.Set<String> v = prefs.getStringSet("app_net_off", null);
        if (v != null) netOff.addAll(v);
        java.util.Set<String> wifiOnly = new HashSet<>(prefs.getStringSet("app_mobile_off", new HashSet<>()));
        java.util.Set<String> mobileOnly = new HashSet<>(prefs.getStringSet("app_wifi_off", new HashSet<>()));
        prefs.edit()
                .putStringSet("app_tor_on", torOn)
                .putStringSet("app_vpn_on", vpnOn)
                .putStringSet("app_dns_on", dnsOn)
                .putStringSet("app_net_off", netOff)
                .putStringSet("app_wifi_only", wifiOnly)
                .putStringSet("app_mobile_only", mobileOnly)
                .putStringSet("blocked_apps", new HashSet<>())
                .putStringSet("excluded_apps", new HashSet<>())
                .putStringSet("app_tor_off", new HashSet<>())
                .putStringSet("app_vpn_off", new HashSet<>())
                .putStringSet("app_dns_off", new HashSet<>())
                .putStringSet("app_wifi_off", new HashSet<>())
                .putStringSet("app_mobile_off", new HashSet<>())
                .putBoolean("icons_migrated_v2", true).apply();
    }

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
            migrateIconsV2(userApps);
            runOnUiThread(() -> populateApps(userApps));
        }).start();
    }

    private void populateApps(List<ApplicationInfo> apps) {
        lastApps = apps;
        renderApps(apps);
    }

    private void filterApps(String query) {
        String q = query.trim().toLowerCase(Locale.getDefault());
        if (q.isEmpty()) {
            renderApps(lastApps);
            return;
        }
        java.util.List<ApplicationInfo> filtered = new ArrayList<>();
        for (ApplicationInfo ai : lastApps) {
            if (ai.loadLabel(getPackageManager()).toString().toLowerCase(Locale.getDefault()).contains(q)) {
                filtered.add(ai);
            }
        }
        renderApps(filtered);
    }

    private void renderApps(List<ApplicationInfo> apps) {
        rowViews.clear();
        PackageManager pm = getPackageManager();
        Set<String> allowWhenBlocked = new HashSet<>(prefs.getStringSet("allow_when_blocked_apps", new HashSet<>()));
        appsList.removeAllViews();
        // "Trafik durdurulunca izin ver" isaretli uygulamalar en ustte
        java.util.List<ApplicationInfo> sorted = new ArrayList<>(apps);
        sorted.sort((a, b) -> {
            boolean aa = allowWhenBlocked.contains(a.packageName);
            boolean bb = allowWhenBlocked.contains(b.packageName);
            if (aa != bb) return aa ? -1 : 1;
            return 0;
        });
        for (ApplicationInfo ai : sorted) {
            String pkg = ai.packageName;
            String label = ai.loadLabel(pm).toString();

            LinearLayout block = new LinearLayout(this);
            block.setOrientation(LinearLayout.VERTICAL);
            block.setLayoutParams(new LinearLayout.LayoutParams(
                    LinearLayout.LayoutParams.MATCH_PARENT, LinearLayout.LayoutParams.WRAP_CONTENT));

            LinearLayout headerRow = new LinearLayout(this);
            headerRow.setOrientation(LinearLayout.HORIZONTAL);
            headerRow.setGravity(android.view.Gravity.CENTER_VERTICAL);
            headerRow.setPadding(0, dp(4), 0, dp(4));
            block.addView(headerRow);

            ImageView icon = new ImageView(this);
            icon.setLayoutParams(new LinearLayout.LayoutParams(dp(32), dp(32)));
            try {
                Drawable d = ai.loadIcon(pm);
                if (d != null) icon.setImageDrawable(d);
            } catch (Exception ignored) {
            }
            headerRow.addView(icon);

            TextView labelView = text(label, 13, false, C_TEXT);
            LinearLayout.LayoutParams lp = new LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f);
            lp.leftMargin = dp(10);
            labelView.setLayoutParams(lp);
            headerRow.addView(labelView);

            LinearLayout iconsRow = new LinearLayout(this);
            iconsRow.setOrientation(LinearLayout.HORIZONTAL);
            iconsRow.setGravity(android.view.Gravity.CENTER_VERTICAL | android.view.Gravity.END);
            TextView[] iconViews = new TextView[APP_ICONS.length];
            for (int ii = 0; ii < APP_ICONS.length; ii++) {
                TextView iv = text(APP_ICONS[ii], 16, false, C_TEXT);
                iv.setPadding(dp(5), dp(4), dp(5), dp(4));
                iv.setMinimumWidth(dp(34));
                iv.setGravity(android.view.Gravity.CENTER);
                final int iconIdx = ii;
                iv.setOnClickListener(v -> toggleAppIcon(pkg, label, iconIdx));
                iconsRow.addView(iv);
                iconViews[ii] = iv;
            }
            headerRow.addView(iconsRow);

            // Acilir bolum: mod secimi + tunel durunca izin
            LinearLayout section = new LinearLayout(this);
            section.setOrientation(LinearLayout.VERTICAL);
            section.setVisibility(View.GONE);
            section.setPadding(dp(42), dp(4), 0, dp(10));
            block.addView(section);

            LinearLayout fbRow = row(section, 8);
            TextView fbLabel = text("Trafik durdurulunca izin ver", 12, false, C_TEXT);
            fbLabel.setLayoutParams(weightParams(fbLabel));
            fbRow.addView(fbLabel);
            Switch fbSwitch = new Switch(this);
            fbSwitch.setTrackTintList(ColorStateList.valueOf(C_ACCENT));
            fbSwitch.setChecked(allowWhenBlocked.contains(pkg));
            fbSwitch.setOnCheckedChangeListener((b, checked) -> {
                Set<String> allow = new HashSet<>(prefs.getStringSet("allow_when_blocked_apps", new HashSet<>()));
                if (checked) allow.add(pkg); else allow.remove(pkg);
                prefs.edit().putStringSet("allow_when_blocked_apps", allow).apply();
                addLog(label + ": trafik durdurulunca " + (checked ? "izin var" : "engel"));
                if (gbSwitch != null && gbSwitch.isChecked()) {
                    Intent blockIntent = new Intent(this, PerdeVpnService.class);
                    blockIntent.setAction("com.prt.perde.BLOCK_ALL");
                    startService(blockIntent);
                }
            });
            fbRow.addView(fbSwitch);

            headerRow.setOnClickListener(v -> {
                section.setVisibility(section.getVisibility() == View.VISIBLE ? View.GONE : View.VISIBLE);
            });

            RowViews rv = new RowViews();
            rv.icons = iconViews;
            rv.section = section;
            rv.fbSwitch = fbSwitch;
            rowViews.put(pkg, rv);
            styleAppIcons(rv, pkg);

            appsList.addView(block);
        }
        if (apps.isEmpty()) {
            appsList.addView(text("Uygulama bulunamadı", 13, false, C_DIM));
        }
        styleHeaderIcons();
    }

    private boolean iconOff(String key, String pkg) {
        return prefs.getStringSet(key, new HashSet<>()).contains(pkg);
    }

    /** Simge yanik mi? Ag simgesi ters mantikta (off kumesi), digerleri dogrudan. */
    private boolean iconOn(String key, String pkg) {
        if ("app_net_off".equals(key)) return !iconOff(key, pkg);
        return iconOff(key, pkg);
    }

    private void setMembership(String key, String pkg, boolean present) {
        Set<String> set = new HashSet<>(prefs.getStringSet(key, new HashSet<>()));
        if (present) set.add(pkg); else set.remove(pkg);
        prefs.edit().putStringSet(key, set).apply();
    }

    private void applyOffSet(String key, String pkg, boolean off) {
        Set<String> set = new HashSet<>(prefs.getStringSet(key, new HashSet<>()));
        if (off) set.add(pkg); else set.remove(pkg);
        prefs.edit().putStringSet(key, set).apply();
    }

    private int appModeOf(String pkg) {
        if (iconOff("app_net_off", pkg) || iconOff("blocked_apps", pkg)) return 2;
        if (!iconOn("app_tor_on", pkg) && !iconOn("app_vpn_on", pkg)) return 1;
        return 0;
    }

    private void setAppMode(String pkg, int mode, String label) {
        int prevMode = appModeOf(pkg);
        setMembership("app_net_off", pkg, mode == 2);
        setMembership("app_tor_on", pkg, mode == 0);
        setMembership("app_vpn_on", pkg, mode == 0);
        RowViews rv = rowViews.get(pkg);
        if (rv != null) styleAppIcons(rv, pkg);
        addLog(label + ": mod = " + (mode == 1 ? "Direkt" : mode == 2 ? "Engelli" : "Tünel"));
        reloadAppRulesLive();
        if (prevMode != mode) {
            scheduleTorRestartIfActive(label);
            if ("wireguard".equals(activeChannel)) restartWireGuardLive(label);
        }
        evaluateChannels();
    }

    private void styleAppIcons(RowViews rv, String pkg) {
        if (rv == null || rv.icons == null) return;
        for (int i = 0; i < rv.icons.length && i < APP_ICON_KEYS.length; i++) {
            TextView iv = rv.icons[i];
            if (iv == null) continue;
            boolean on = iconOn(APP_ICON_KEYS[i], pkg);
            iv.setAlpha(on ? 1f : 0.32f);
            iv.setBackground(on ? roundedBg(C_ACCENT, 10) : null);
        }
    }

    private void reloadAppRulesLive() {
        Intent i = new Intent(this, PerdeVpnService.class);
        i.setAction("com.prt.perde.RELOAD_APP_RULES");
        startService(i);
    }

    /** Tor kanali acikken VPN simgesi degistiyse kernel WG'yi canli senkronla. */
    private void syncKernelWgLive() {
        if (!"tor".equals(activeChannel)) return;
        Intent i = new Intent(this, PerdeVpnService.class);
        i.setAction("com.prt.perde.SYNC_KERNEL_WG");
        startService(i);
    }

    private void restartWireGuardLive(String reason) {
        doStartWireGuard();
        addLog("WireGuard yenilendi (" + reason + ")");
    }

    private void styleHeaderIcons() {
        if (headerIconViews == null || lastApps == null || lastApps.isEmpty()) return;
        for (int i = 0; i < headerIconViews.length && i < APP_ICON_KEYS.length; i++) {
            TextView iv = headerIconViews[i];
            if (iv == null) continue;
            String key = APP_ICON_KEYS[i];
            int onCount = 0;
            for (ApplicationInfo ai : lastApps) {
                if (iconOn(key, ai.packageName)) onCount++;
            }
            float alpha = onCount == lastApps.size() ? 1f : (onCount == 0 ? 0.35f : 0.65f);
            iv.setAlpha(alpha);
            iv.setBackground(onCount == lastApps.size() ? roundedBg(C_ACCENT, 10) : null);
        }
    }

    /** Baslik simgesi: boyutu tum uygulamalar icin tersine cevirir. */
    private void toggleAllIcon(int idx) {
        if (idx < 0 || idx >= APP_ICON_KEYS.length) return;
        String key = APP_ICON_KEYS[idx];
        boolean allOn = true;
        for (ApplicationInfo ai : lastApps) {
            if (!iconOn(key, ai.packageName)) { allOn = false; break; }
        }
        boolean targetOn = !allOn;
        for (ApplicationInfo ai : lastApps) {
            boolean present;
            if ("app_net_off".equals(key)) {
                present = !targetOn;
            } else {
                present = targetOn;
            }
            setMembership(key, ai.packageName, present);
        }
        if (idx == 1 && targetOn) {
            for (ApplicationInfo ai : lastApps) setMembership("app_mobile_only", ai.packageName, false);
        }
        if (idx == 2 && targetOn) {
            for (ApplicationInfo ai : lastApps) setMembership("app_wifi_only", ai.packageName, false);
        }
        populateApps(lastApps);
        addLog("Toplu: " + APP_ICON_NAMES[idx] + " " + (targetOn ? "açık" : "kapalı"));
        switch (idx) {
            case 0:
            case 1:
            case 2:
                reloadAppRulesLive();
                break;
            case 3:
                break;
            case 4:
                reloadAppRulesLive();
                syncKernelWgLive();
                if ("wireguard".equals(activeChannel)) restartWireGuardLive("toplu");
                break;
            case 5:
                scheduleTorRestartIfActive("toplu");
                break;
            case 6: // I2P: proxy zinciri degisir
                scheduleTorRestartIfActive("toplu");
                break;
            default:
                break;
        }
        evaluateChannels();
    }

    /** Secimlere gore kanallari otomatik yonetir: Tor/VPN simgesi yanan
     *  uygulama varsa ilgili kanal acilir, hicbiri yoksa izlemeye donulur. */
    private void evaluateChannels() {
        try {
            if ("blockall".equals(activeChannel)) return;
            boolean ghost = prefs.getBoolean("ghost_mode", false);
            boolean anyTor = !prefs.getStringSet("app_tor_on", new HashSet<>()).isEmpty();
            boolean anyVpn = !prefs.getStringSet("app_vpn_on", new HashSet<>()).isEmpty();
            boolean wantTor = ghost || anyTor;
            boolean wantWg = anyVpn && !ghost;

            // Tor kanalinda kernel WG de ayakta kalabilir (cift cikis).
            if (wantTor) {
                if (!"tor".equals(activeChannel)) {
                    startTorChannel();
                } else {
                    syncKernelWgLive();
                }
            }
            if (wantWg && !"tor".equals(activeChannel)) {
                if (!"wireguard".equals(activeChannel)) startWireGuard();
            }
            if (!wantTor && !wantWg) {
                if ("tor".equals(activeChannel) || "wireguard".equals(activeChannel)) {
                    stopVpn();
                    monitorUserStopped = false;
                    mainHandler.postDelayed(this::maybeStartMonitor, 1500);
                }
            }
        } catch (Exception ignored) {
        }
    }

    /** Simge dokunmasi: durumu tersine cevirir, etkisini canli uygular. */
    private void toggleAppIcon(String pkg, String label, int idx) {
        if (idx < 0 || idx >= APP_ICON_KEYS.length) return;
        String key = APP_ICON_KEYS[idx];
        boolean nowOn = !iconOn(key, pkg);
        if ("app_net_off".equals(key)) {
            setMembership(key, pkg, !nowOn);
        } else {
            setMembership(key, pkg, nowOn);
        }
        if (idx == 1 && nowOn) setMembership("app_mobile_only", pkg, false);
        if (idx == 2 && nowOn) setMembership("app_wifi_only", pkg, false);
        RowViews rv = rowViews.get(pkg);
        if (rv != null) styleAppIcons(rv, pkg);
        addLog(label + ": " + APP_ICON_NAMES[idx] + " " + (nowOn ? "açık" : "kapalı"));
        switch (idx) {
            case 0:
            case 1:
            case 2:
                reloadAppRulesLive();
                break;
            case 3:
                break;
            case 4:
                reloadAppRulesLive();
                syncKernelWgLive();
                if ("wireguard".equals(activeChannel)) restartWireGuardLive(label);
                break;
            case 5:
                scheduleTorRestartIfActive(label);
                break;
            case 6: // I2P: Tor kanalinda proxy zinciri; kanal durumu evaluate'de
                scheduleTorRestartIfActive(label);
                break;
            default:
                break;
        }
        evaluateChannels();
    }

    /** Tor ayarı değişince Tor aktifse yeniler (yapılandırma açılışta yazılır). */
    private void scheduleTorRestartIfActive(String reason) {
        if (!"tor".equals(activeChannel)) return;
        if (pendingTunnelRestart != null) mainHandler.removeCallbacks(pendingTunnelRestart);
        pendingTunnelRestart = () -> {
            Intent i = new Intent(this, PerdeVpnService.class);
            i.setAction("com.prt.perde.START_TOR");
            startService(i);
            addLog("Tor ayarları uygulandı (" + reason + "), Tor yenileniyor…");
        };
        mainHandler.postDelayed(pendingTunnelRestart, 800);
    }

    /** Direkt listesi degisince aktif tuneli (Tor/izleme/karadelik) yeniler. */
    private void scheduleTunnelRestartForExclusions(String reason) {
        String ch = activeChannel;
        if (!"tor".equals(ch) && !"plain".equals(ch) && !"blockall".equals(ch)) return;
        final String act = "tor".equals(ch) ? "com.prt.perde.START_TOR"
                : "blockall".equals(ch) ? "com.prt.perde.BLOCK_ALL"
                : "com.prt.perde.START_MONITOR";
        if (pendingTunnelRestart != null) mainHandler.removeCallbacks(pendingTunnelRestart);
        pendingTunnelRestart = () -> {
            Intent i = new Intent(this, PerdeVpnService.class);
            i.setAction(act);
            startService(i);
            addLog("Direkt listesi uygulandı (" + reason + "), tünel yenileniyor…");
        };
        mainHandler.postDelayed(pendingTunnelRestart, 800);
    }

    private void styleChips(Button[] chips, int mode) {
        if (chips == null) return;
        int[] selColors = {C_GREEN, C_ACCENT, C_RED};
        for (int i = 0; i < chips.length; i++) {
            if (chips[i] != null) {
                chips[i].setBackground(roundedBg(i == mode ? selColors[i] : C_STOP, 8));
            }
        }
    }

    private void restoreProfile() {
        String path = prefs.getString("wg_profile_path", null);
        String name = prefs.getString("wg_profile_name", null);
        if (path != null && new File(path).exists()) {
            currentProfilePath = path;
            if (profileView != null) profileView.setText("Profil: " + (name != null ? name : new File(path).getName()));
        }
    }

    private void pickFile() {
        Intent intent = new Intent(Intent.ACTION_OPEN_DOCUMENT);
        intent.addCategory(Intent.CATEGORY_OPENABLE);
        intent.setType("*/*");
        startActivityForResult(intent, PROFILE_IMPORT_CODE);
    }

    private void showImportChoices() {
        String[] options = {
                "ZIP / .conf dosyasından içe aktar",
                "Elle yapıştır",
                "QR kod ile tara"
        };
        new AlertDialog.Builder(this)
                .setTitle("Profil ekle")
                .setItems(options, (dialog, which) -> {
                    if (which == 0) {
                        pickFile();
                    } else if (which == 1) {
                        showManualAddDialog("", "");
                    } else {
                        scanQrCode();
                    }
                })
                .setNegativeButton("İptal", null)
                .show();
    }

    private void finishImportedProfile(String path, String name, String label) {
        currentProfilePath = path;
        prefs.edit()
                .putString("wg_profile_path", path)
                .putString("wg_profile_name", name)
                .apply();
        if (profileView != null) profileView.setText("Profil: " + label);
        setStatus(getString(R.string.status_stopped), "Profil hazır: " + label);
        addLog("Profil hazır: " + label);
        if ("wireguard".equals(activeChannel)) {
            doStartWireGuard();
            addLog("WireGuard yeni profille yeniden başlatıldı");
        }
    }

    private void showManualAddDialog(String initialContent, String initialName) {
        LinearLayout box = new LinearLayout(this);
        box.setOrientation(LinearLayout.VERTICAL);
        int pad = dp(16);
        box.setPadding(pad, pad, pad, 0);

        android.widget.EditText nameField = new android.widget.EditText(this);
        nameField.setHint("Profil adı (örn. ev)");
        nameField.setText(initialName);
        nameField.setSingleLine(true);
        box.addView(nameField);

        android.widget.EditText contentField = new android.widget.EditText(this);
        contentField.setHint("[Interface]\nPrivateKey = ...\nAddress = ...\n\n[Peer]\nPublicKey = ...\nEndpoint = ...\nAllowedIPs = 0.0.0.0/0");
        contentField.setText(initialContent);
        contentField.setGravity(android.view.Gravity.TOP);
        contentField.setMinLines(8);
        contentField.setTypeface(android.graphics.Typeface.MONOSPACE);
        LinearLayout.LayoutParams clp = new LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT, LinearLayout.LayoutParams.WRAP_CONTENT);
        clp.topMargin = dp(8);
        contentField.setLayoutParams(clp);
        box.addView(contentField);

        new AlertDialog.Builder(this)
                .setTitle("Profili elle ekle")
                .setView(box)
                .setPositiveButton("Kaydet", (dialog, which) -> {
                    String name = nameField.getText().toString().trim();
                    String content = contentField.getText().toString().trim();
                    if (content.isEmpty()) {
                        Toast.makeText(this, "Profil içeriği boş", Toast.LENGTH_SHORT).show();
                        return;
                    }
                    try {
                        File dir = new File(getFilesDir(), "wireguard/profiles");
                        if (!dir.exists()) dir.mkdirs();
                        String saved = saveProfile(dir, name.isEmpty() ? "elle_profil.conf" : name + ".conf",
                                content.getBytes(StandardCharsets.UTF_8));
                        if (saved == null) {
                            Toast.makeText(this, "Geçersiz profil", Toast.LENGTH_LONG).show();
                            return;
                        }
                        finishImportedProfile(new File(dir, saved).getAbsolutePath(), saved, saved);
                        Toast.makeText(this, R.string.profile_import_success, Toast.LENGTH_SHORT).show();
                    } catch (Exception e) {
                        Toast.makeText(this, "Kaydedilemedi: " + e.getMessage(), Toast.LENGTH_LONG).show();
                    }
                })
                .setNegativeButton("İptal", null)
                .show();
    }

    private void scanQrCode() {
        try {
            GmsBarcodeScannerOptions options = new GmsBarcodeScannerOptions.Builder()
                    .enableAutoZoom()
                    .build();
            GmsBarcodeScanner scanner = GmsBarcodeScanning.getClient(this, options);
            scanner.startScan()
                    .addOnSuccessListener(result -> handleScannedText(result.getRawValue()))
                    .addOnFailureListener(e -> {
                        addLog("QR taranamadı");
                        Toast.makeText(this, "QR taranamadı: " + e.getMessage(), Toast.LENGTH_LONG).show();
                    })
                    .addOnCanceledListener(() -> addLog("QR tarama iptal edildi"));
        } catch (Exception e) {
            Toast.makeText(this, "QR tarayıcı açılamadı: " + e.getMessage(), Toast.LENGTH_LONG).show();
        }
    }

    private void handleScannedText(String raw) {
        if (raw == null || raw.trim().isEmpty()) return;
        String trimmed = raw.trim();
        try {
            if (trimmed.startsWith("wireguard://") || trimmed.startsWith("wg://")) {
                Uri uri = Uri.parse(trimmed);
                String suggested = uri.getHost();
                if (suggested == null || suggested.isEmpty()) suggested = "qr_profil";
                showManualAddDialog(wgUriToConf(uri), suggested);
            } else {
                // Ham .conf metni bekleniyor
                showManualAddDialog(trimmed, "qr_profil");
            }
        } catch (Exception e) {
            Toast.makeText(this, "QR okunamadı: " + e.getMessage(), Toast.LENGTH_LONG).show();
        }
    }

    private String wgUriToConf(Uri uri) {
        String privateKey = uri.getQueryParameter("privatekey");
        String address = uri.getQueryParameter("address");
        String dns = uri.getQueryParameter("dns");
        String publicKey = uri.getQueryParameter("publickey");
        String preshared = uri.getQueryParameter("presharedkey");
        String endpoint = uri.getQueryParameter("endpoint");
        String keepalive = uri.getQueryParameter("persistentkeepalive");
        java.util.List<String> allowed = uri.getQueryParameters("allowedip");

        StringBuilder sb = new StringBuilder();
        sb.append("[Interface]\n");
        if (privateKey != null && !privateKey.isEmpty()) sb.append("PrivateKey = ").append(privateKey).append("\n");
        if (address != null && !address.isEmpty()) sb.append("Address = ").append(address).append("\n");
        if (dns != null && !dns.isEmpty()) sb.append("DNS = ").append(dns).append("\n");
        sb.append("\n[Peer]\n");
        if (publicKey != null && !publicKey.isEmpty()) sb.append("PublicKey = ").append(publicKey).append("\n");
        if (preshared != null && !preshared.isEmpty()) sb.append("PresharedKey = ").append(preshared).append("\n");
        if (endpoint != null && !endpoint.isEmpty()) sb.append("Endpoint = ").append(endpoint).append("\n");
        if (allowed != null && !allowed.isEmpty()) {
            sb.append("AllowedIPs = ").append(String.join(", ", allowed)).append("\n");
        } else {
            sb.append("AllowedIPs = 0.0.0.0/0, ::/0\n");
        }
        if (keepalive != null && !keepalive.isEmpty()) sb.append("PersistentKeepalive = ").append(keepalive).append("\n");
        return sb.toString();
    }

    private void handleImportedProfile(Uri uri) {
        try {
            File profilesDir = new File(getFilesDir(), "wireguard/profiles");
            if (!profilesDir.exists() && !profilesDir.mkdirs()) {
                // dizin oluşturulamadı
            }

            byte[] data;
            try (InputStream in = getContentResolver().openInputStream(uri)) {
                if (in == null) throw new IllegalStateException("Dosya okunamadı");
                data = readAll(in);
            }

            List<String> imported = new ArrayList<>();
            String firstPath = null;
            String firstName = null;

            boolean isZip = data.length >= 2 && data[0] == 'P' && data[1] == 'K';
            if (isZip) {
                // ZIP içindeki her .conf profili ayrı ayrı içe aktarılır
                try (ZipInputStream zin = new ZipInputStream(new ByteArrayInputStream(data))) {
                    ZipEntry entry;
                    while ((entry = zin.getNextEntry()) != null) {
                        if (entry.isDirectory()) continue;
                        String entryName = entry.getName();
                        if (!entryName.toLowerCase(Locale.getDefault()).endsWith(".conf")) continue;
                        byte[] bytes = readAll(zin);
                        String saved = saveProfile(profilesDir, entryName, bytes);
                        if (saved != null) {
                            imported.add(saved);
                            if (firstPath == null) {
                                firstPath = new File(profilesDir, saved).getAbsolutePath();
                                firstName = saved;
                            }
                        }
                    }
                }
                if (imported.isEmpty()) {
                    throw new IllegalStateException("ZIP içinde .conf profili bulunamadı");
                }
            } else {
                String saved = saveProfile(profilesDir, uri.getLastPathSegment(), data);
                if (saved == null) throw new IllegalStateException("Geçersiz WireGuard profili");
                imported.add(saved);
                firstPath = new File(profilesDir, saved).getAbsolutePath();
                firstName = saved;
            }

            String label = imported.size() > 1
                    ? firstName + " (+" + (imported.size() - 1) + " profil daha)"
                    : firstName;
            finishImportedProfile(firstPath, firstName, label);
        } catch (Exception e) {
            e.printStackTrace();
            addLog("Profil içe aktarma başarısız");
            Toast.makeText(this, getString(R.string.profile_import_failed) + ": " + e.getMessage(),
                    Toast.LENGTH_LONG).show();
        }
    }

    private static byte[] readAll(InputStream in) throws IOException {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        byte[] buf = new byte[8192];
        int n;
        while ((n = in.read(buf)) != -1) out.write(buf, 0, n);
        return out.toByteArray();
    }

    /** Profil baytlarını doğrula + kaydet; kaydedilen dosya adı veya geçersizse null. */
    private String saveProfile(File dir, String rawName, byte[] bytes) {
        File dest = null;
        try {
            String name = sanitizeProfileFileName(rawName);
            dest = new File(dir, name);
            try (OutputStream out = new FileOutputStream(dest)) {
                out.write(bytes);
            }
            try (java.io.BufferedReader reader = new java.io.BufferedReader(
                    new InputStreamReader(new ByteArrayInputStream(bytes), StandardCharsets.UTF_8))) {
                com.wireguard.config.Config.parse(reader);   // BadConfigException fırlatır
            }
            return name;
        } catch (Exception e) {
            if (dest != null && dest.exists()) {
                // geçersiz profili bırakma
                try { dest.delete(); } catch (Exception ignored) { }
            }
            addLog("Atlandı (geçersiz profil): " + rawName);
            return null;
        }
    }

    /** Ham dosya/adı girdisinden WireGuard'ın kabul ettiği güvenli dosya adı üretir. */
    private String sanitizeProfileFileName(String raw) {
        if (raw == null || raw.isEmpty()) raw = "perde";
        int slash = Math.max(raw.lastIndexOf('/'), raw.lastIndexOf(':'));
        if (slash >= 0 && slash + 1 < raw.length()) {
            raw = raw.substring(slash + 1);
        }
        if (raw.toLowerCase(Locale.getDefault()).endsWith(".conf")) {
            raw = raw.substring(0, raw.length() - 5);
        }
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
        if ("wireguard".equals(activeChannel)) {
            stopVpn();
        } else if (currentProfilePath != null) {
            startWireGuard();
        } else {
            showImportChoices();
        }
    }

    private void startWireGuard() {
        if (gbSwitch != null && gbSwitch.isChecked()) gbSwitch.setChecked(false);
        // Tek VPN: önceki kanalları kapat; eski tünelin kapanmasını bekle
        // (yoksa GoBackend setState zaman aşımına uğruyor)
        stopPerdeService();
        mainHandler.postDelayed(() -> {
            Intent prepare = VpnService.prepare(this);
            if (prepare != null) {
                pendingChannel = "wireguard";
                startActivityForResult(prepare, VPN_REQUEST_CODE);
            } else {
                doStartWireGuard();
            }
        }, 2500);
    }

    private void doStartWireGuard() {
        // WireGuard kanalı: tek tünel PerdeVpnService'te, çıkış userspace WG'de
        try {
            activeChannel = "wireguard";
            PerdeVpnService.currentChannelState = "wireguard";
            PerdeVpnService.currentStatusText = getString(R.string.status_connected, "WireGuard");
            PerdeVpnService.currentDnsText = "";
            prefs.edit().putString("widget_channel", "wireguard").putString("last_channel", "wireguard")
                    .putBoolean("widget_dns", false)
                    .putString("widget_exit_ip", "").putString("widget_exit_country", "")
                    .putString("widget_exit_city", "").putString("widget_exit_cc", "").apply();
            showAppNotification(getString(R.string.status_connected, "WireGuard"));
            PerdeWidgetProvider.updateAll(this);
            PerdeStatusWidgetProvider.updateAll(this);
            PerdeVpnService.refreshExitGeo(this, "wireguard");
            Intent i = new Intent(this, PerdeVpnService.class);
            i.setAction("com.prt.perde.START_WG");
            startService(i);
            String pname = currentProfilePath != null ? new File(currentProfilePath).getName() : "";
            setStatus(getString(R.string.status_connected, "WireGuard"), "Profil: " + pname);
            addLog("WireGuard bağlandı: " + pname);
            refreshToggles();
        } catch (Exception e) {
            e.printStackTrace();
            addLog("WireGuard başlatılamadı: " + e.getMessage());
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
        if (gbSwitch != null && gbSwitch.isChecked()) gbSwitch.setChecked(false);
        // NOT: kernel WG (perdewg) Tor kanalinin icinde yasar; burada durdurulmaz.
        // Yalnizca eski userspace GoBackend kapatilir (cift Go runtime sorunu).
        try { WireGuardChannel.stop(this); } catch (Exception ignored) { }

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
        monitorUserStopped = true;
        WireGuardChannel.stop(this);
        stopPerdeService();
        PerdeVpnService.currentChannelState = "none";
        PerdeVpnService.currentStatusText = "";
        PerdeVpnService.currentDnsText = "";
        prefs.edit().putString("widget_channel", "none").putBoolean("widget_dns", false)
                .putString("widget_exit_ip", "").putString("widget_exit_country", "")
                .putString("widget_exit_city", "").putString("widget_exit_cc", "").apply();
        try {
            android.app.NotificationManager nm = (android.app.NotificationManager) getSystemService(NOTIFICATION_SERVICE);
            if (nm != null) nm.cancel(78);
        } catch (Exception ignored) {
        }
        PerdeWidgetProvider.updateAll(this);
        PerdeStatusWidgetProvider.updateAll(this);
        activeChannel = "none";
        setStatus(getString(R.string.status_stopped), "");
        addLog("Bağlantı kesildi");
        refreshToggles();
    }

    private void stopPerdeService() {
        // stopService bagli VPN servisini oldurmez; STOP_ALL tuneli kapatip durdurur
        try {
            Intent i = new Intent(this, PerdeVpnService.class);
            i.setAction("com.prt.perde.STOP_ALL");
            startService(i);
        } catch (Exception ignored) {
            try { stopService(new Intent(this, PerdeVpnService.class)); } catch (Exception ignored2) { }
        }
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
                case "monitor": {
                    Intent monIntent = new Intent(this, PerdeVpnService.class);
                    monIntent.setAction("com.prt.perde.START_MONITOR");
                    startService(monIntent);
                    addLog("İzleme tüneli başlatılıyor…");
                    break;
                }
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
