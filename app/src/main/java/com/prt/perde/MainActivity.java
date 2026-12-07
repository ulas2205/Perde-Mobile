package com.prt.perde;

import android.app.Activity;
import android.content.Intent;
import android.net.Uri;
import android.net.VpnService;
import android.os.Build;
import android.os.Bundle;
import android.widget.Button;
import android.widget.LinearLayout;
import android.widget.TextView;
import android.widget.Toast;

import java.io.File;
import java.io.FileOutputStream;
import java.io.InputStream;
import java.io.OutputStream;

/**
 * Perde Mobile ana ekranı.
 *
 * Faz 0: Başlat/Durdur varsayılan tünel.
 * Faz 1: WireGuard profili (.conf) içe aktarma + kaydetme + GoBackend tüneli.
 * Faz 2: Tor kanalı (libtor + tun2socks→SOCKS5).
 * Kanal geçişi tek VPN kısıtı nedeniyle önceki kanalı kapatır.
 */
public class MainActivity extends Activity {
    private static final int VPN_REQUEST_CODE = 1001;
    private static final int PROFILE_IMPORT_CODE = 1002;

    private TextView statusView;
    private String currentProfilePath = null;   // kaydedilen .conf profil dosyası
    private String pendingChannel = null;       // VPN izni bekleyen kanal: "wireguard"|"tor"|"plain"

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);

        LinearLayout root = new LinearLayout(this);
        root.setOrientation(LinearLayout.VERTICAL);
        int pad = (int) (24 * getResources().getDisplayMetrics().density);
        root.setPadding(pad, pad, pad, pad);

        TextView title = new TextView(this);
        title.setText(R.string.app_name);
        title.setTextSize(28);
        root.addView(title);

        statusView = new TextView(this);
        statusView.setText(R.string.status_stopped);
        root.addView(statusView);

        // ---- Faz 1: WireGuard profil yönetimi ----
        TextView profileLabel = new TextView(this);
        profileLabel.setText(R.string.import_profile);
        profileLabel.setTextSize(16);
        profileLabel.setPadding(pad, 0, 0, 8);
        root.addView(profileLabel);

        Button importBtn = new Button(this);
        importBtn.setText("...");
        importBtn.setWidth(40);
        importBtn.setOnClickListener(v -> importProfile());
        root.addView(importBtn);

        // ---- Kanal seçimi ----
        Button start = new Button(this);
        start.setText(R.string.start);                       // Faz1 WG / Faz0 varsayılan
        start.setOnClickListener(v -> startWireGuardOrPlain());
        root.addView(start);

        Button torStart = new Button(this);
        torStart.setText("Tor ile Başlat");                  // Faz2
        torStart.setOnClickListener(v -> startTorChannel());
        root.addView(torStart);

        Button stop = new Button(this);
        stop.setText(R.string.stop);
        stop.setOnClickListener(v -> stopVpn());
        root.addView(stop);

        setContentView(root);
        requestNotificationPermission();
    }

    private void requestNotificationPermission() {
        if (Build.VERSION.SDK_INT >= 33) {
            requestPermissions(new String[]{"android.permission.POST_NOTIFICATIONS"}, 1002);
        }
    }

    // ================= Faz 1: WireGuard =================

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
            statusView.setText(getString(R.string.status_stopped) + " — profil: " + name);
            Toast.makeText(this, R.string.profile_import_success, Toast.LENGTH_SHORT).show();
        } catch (Exception e) {
            e.printStackTrace();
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

    private void startWireGuardOrPlain() {
        if (currentProfilePath != null) {
            startWireGuard();
        } else {
            startPlainTunnel();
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
            statusView.setText(getString(R.string.status_connected, "WireGuard"));
        } catch (Exception e) {
            e.printStackTrace();
            statusView.setText(R.string.status_stopped);
            Toast.makeText(this, "WireGuard bağlantısı kurulamadı: " + e.getMessage(),
                    Toast.LENGTH_LONG).show();
        }
    }

    // ================= Faz 0 =================

    private void startPlainTunnel() {
        WireGuardChannel.stop(this);
        Intent prepare = VpnService.prepare(this);
        if (prepare != null) {
            pendingChannel = "plain";
            startActivityForResult(prepare, VPN_REQUEST_CODE);
        } else {
            Intent serviceIntent = new Intent(this, PerdeVpnService.class);
            startService(serviceIntent);
        }
    }

    // ================= Faz 2: Tor =================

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
        }
    }

    // ================= Durdur / Sonuçlar =================

    private void stopVpn() {
        WireGuardChannel.stop(this);
        stopPerdeService();
        statusView.setText(R.string.status_stopped);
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
                    break;
                default:
                    startService(new Intent(this, PerdeVpnService.class));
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
