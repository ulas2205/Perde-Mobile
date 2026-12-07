package com.prt.perde;

import android.app.Activity;
import android.content.Intent;
import android.net.VpnService;
import android.os.Build;
import android.os.Bundle;
import android.widget.Button;
import android.widget.LinearLayout;
import android.widget.TextView;
import android.widget.Toast;
import java.io.File;
import java.util.regex.Pattern;

/**
 * Perde Mobile ana ekranı (Faz 1: WireGuard profil entegrasyonu).
 * Profil içe/dışa aktarma ve tunnel kurulumu PLAN.md Faz 1 ile uygulanmıştır.
 */
public class MainActivity extends Activity {
    private static final int VPN_REQUEST_CODE = 1001;
    private static final int PROFILE_IMPORT_CODE = 1002;
    private TextView statusView;
    private String currentProfile = null;
    private String pendingVpnAction = null;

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

        // Profil yönetimi satırı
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

        TextView note = new TextView(this);
        note.setText(R.string.status_skeleton);
        root.addView(note);

        Button start = new Button(this);
        start.setText(R.string.start);
        start.setOnClickListener(v -> startVpn());
        root.addView(start);

        Button stop = new Button(this);
        stop.setText(R.string.stop);
        stop.setOnClickListener(v -> stopVpn());
        root.addView(stop);

        // Faz 2: Tor kanalı
        Button torStart = new Button(this);
        torStart.setText("Tor ile Başlat");
        torStart.setOnClickListener(v -> startTorChannel());
        root.addView(torStart);

        setContentView(root);
        requestNotificationPermission();
    }

    private void requestNotificationPermission() {
        if (Build.VERSION.SDK_INT >= 33) {
            requestPermissions(new String[]{"android.permission.POST_NOTIFICATIONS"}, 1002);
        }
    }

    private void importProfile() {
        // Sistem dosya seçici ile .conf dosyası seçme
        Intent intent = new Intent(Intent.ACTION_OPEN_DOCUMENT);
        intent.addCategory(Intent.CATEGORY_OPENABLE);
        intent.setType("text/plain");
        startActivityForResult(intent, PROFILE_IMPORT_CODE);
    }

    private void handleImportedProfile(android.net.Uri uri) {
        try {
            // Dosyayı oku ve WireGuard profili parse et
            File file = new File(uri.getPath());
            if (!file.exists()) {
                Toast.makeText(this, R.string.profile_import_failed, Toast.LENGTH_SHORT).show();
                return;
            }

            String content = new String(java.nio.file.Files.readAllBytes(file.toPath()));
            if (content == null || content.isEmpty()) {
                Toast.makeText(this, R.string.profile_import_failed, Toast.LENGTH_SHORT).show();
                return;
            }

            // Basit WireGuard profili parsleme (PublicKey, Endpoint, Address)
            String publicKey = null;
            String endpoint = null;
            String dns = null;

            // Satır satır parsing
            String[] lines = content.split("\\r?\\n");
            for (String line : lines) {
                line = line.trim();
                if (line.startsWith("[Interface]")) {
                    // Interface section başlıyor
                } else if (line.startsWith("PrivateKey") || line.startsWith("Address") || line.startsWith("DNS") || line.startsWith("PublicKey")) {
                    String[] parts = line.split("=", 2);
                    if (parts.length == 2) {
                        String key = parts[0].trim();
                        String value = parts[1].trim();
                        if (key.equals("PrivateKey")) {
                            // PrivateKey yeterli, PublicKey çıkarılabilir veya farklı yerden
                        } else if (key.equals("Address")) {
                            // IP adresi
                        } else if (key.equals("DNS")) {
                            dns = value;
                        } else if (key.equals("PublicKey")) {
                            publicKey = value;
                        }
                    }
                } else if (line.startsWith("[Peer]")) {
                    // Peer section - Endpoint ve OtherPrivateKey
                } else if (line.startsWith("Endpoint")) {
                    String[] parts = line.split("=", 2);
                    if (parts.length == 2) {
                        endpoint = parts[1].trim();
                    }
                }
            }

            if (publicKey == null || endpoint == null) {
                Toast.makeText(this, "Geçersiz WireGuard profili: PublicKey veya Endpoint bulunamadı", Toast.LENGTH_SHORT).show();
                return;
            }

            // Profilı kaydet ve tüneli yapılandır
            currentProfile = publicKey + "|" + endpoint + "|" + (dns != null ? dns : "1.1.1.1");
            // PerdeVpnService'e profil gönder
            Intent serviceIntent = new Intent(this, PerdeVpnService.class);
            serviceIntent.setAction("com.prt.perde.SET_PROFILE");
            serviceIntent.putExtra("profile", currentProfile);
            startService(serviceIntent);

            statusView.setText(R.string.status_connecting);
            Toast.makeText(this, R.string.profile_import_success, Toast.LENGTH_SHORT).show();
        } catch (Exception e) {
            e.printStackTrace();
            Toast.makeText(this, R.string.profile_import_failed, Toast.LENGTH_SHORT).show();
        }
    }

        private void startVpn() {
        if (currentProfile != null) {
            // Profil bazlı bağlan
            Intent serviceIntent = new Intent(this, PerdeVpnService.class);
            serviceIntent.setAction("com.prt.perde.CONNECT_WITH_PROFILE");
            startService(serviceIntent);
        } else {
            // Varsayılan bağlan (sadece tünel kur, hiçbir trafiği iletme)
            startService(new Intent(this, PerdeVpnService.class));
        }
    }

    /** Faz 2: Tor kanalı başlat */
    private void startTorChannel() {
        // VPN izni kontrolü
        Intent prepare = VpnService.prepare(this);
        if (prepare != null) {
            pendingVpnAction = "com.prt.perde.START_TOR";
            startActivityForResult(prepare, VPN_REQUEST_CODE);
        } else {
            Intent serviceIntent = new Intent(this, PerdeVpnService.class);
            serviceIntent.setAction("com.prt.perde.START_TOR");
            startService(serviceIntent);
        }
    }

    private void stopVpn() {
        stopService(new Intent(this, PerdeVpnService.class));
        statusView.setText(R.string.status_stopped);
        currentProfile = null;
    }

    @Override
    protected void onActivityResult(int requestCode, int resultCode, Intent data) {
        super.onActivityResult(requestCode, resultCode, data);
        if (requestCode == VPN_REQUEST_CODE && resultCode == RESULT_OK) {
            Intent serviceIntent = new Intent(this, PerdeVpnService.class);
            if (pendingVpnAction != null) {
                serviceIntent.setAction(pendingVpnAction);
                pendingVpnAction = null;
            }
            startService(serviceIntent);
        }
        if (requestCode == PROFILE_IMPORT_CODE && resultCode == RESULT_OK && data != null) {
            android.net.Uri uri = data.getData();
            if (uri != null) {
                handleImportedProfile(uri);
            }
        }
    }
}
