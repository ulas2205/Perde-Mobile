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

import android.content.Context;
import android.util.Log;

import com.wireguard.android.backend.GoBackend;
import com.wireguard.android.backend.Tunnel;
import com.wireguard.config.Config;

import java.io.BufferedReader;
import java.io.File;
import java.io.ByteArrayInputStream;
import java.io.FileInputStream;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.util.Collection;
import java.io.InputStreamReader;

/**
 * Faz 1 — WireGuard kanalı: resmi `com.wireguard.android:tunnel` GoBackend
 * ile tek WireGuard tüneli. .conf profili `Config.parse` ile doğru parslanır
 * (PrivateKey, Address, DNS, [Peer] PublicKey/PresharedKey, AllowedIPs,
 * Endpoint, PersistentKeepalive vb.).
 */
public final class WireGuardChannel {
    private static final String TAG = "WireGuardChannel";

    private static GoBackend backend = null;
    private static Tunnel tunnel = null;

    private WireGuardChannel() {
    }

    /** Basit Tunnel implementasyonu. */
    private static final class SimpleTunnel implements Tunnel {
        private final String name;

        SimpleTunnel(String name) {
            this.name = name;
        }

        @Override
        public String getName() {
            return name;
        }

        @Override
        public void onStateChange(State newState) {
            Log.i(TAG, "Tünel durumu: " + newState);
        }
    }

    /** İsim doğrulama - WireGuard NAME_PATTERN kullan. */
    public static boolean isNameInvalid(String name) {
        return Tunnel.isNameInvalid(name);
    }

    /** Profili (.conf) okuyup WireGuard tünelini kur. */
    public static synchronized void start(Context context, String profilePath, String name) throws Exception {
        start(context, profilePath, name, null);
    }

    /** excludedApps: tünel dışında bırakılacak paketler (VPN simgesi kapalı olanlar). */
    public static synchronized void start(Context context, String profilePath, String name,
                                          Collection<String> excludedApps) throws Exception {
        // Önceki kanalları kapat
        stop(context);

        Context appContext = context.getApplicationContext();

        if (backend == null) {
            backend = new GoBackend(appContext);
        }
        if (tunnel == null) {
            tunnel = new SimpleTunnel(name);
        }

        Config config;
        if (excludedApps != null && !excludedApps.isEmpty()) {
            String text = new String(Files.readAllBytes(new File(profilePath).toPath()), StandardCharsets.UTF_8);
            StringBuilder excl = new StringBuilder();
            for (String pkg : excludedApps) {
                if (excl.length() > 0) excl.append(", ");
                excl.append(pkg);
            }
            String lower = text.toLowerCase(java.util.Locale.ROOT);
            int idx = lower.indexOf("[interface]");
            if (idx >= 0) {
                int eol = text.indexOf("\n", idx);
                int insertAt = eol >= 0 ? eol + 1 : text.length();
                text = text.substring(0, insertAt) + "ExcludedApplications = " + excl + "\n" + text.substring(insertAt);
            }
            config = Config.parse(new ByteArrayInputStream(text.getBytes(StandardCharsets.UTF_8)));
        } else {
            try (InputStream in = new FileInputStream(profilePath)) {
                config = Config.parse(in);
            }
        }

        Tunnel.State state;
        try {
            state = backend.setState(tunnel, Tunnel.State.UP, config);
        } catch (Exception e) {
            // Onceki VPN henuz kapanmamis olabilir; bir kez daha dene
            Log.w(TAG, "setState ilk deneme basarisiz, tekrar deneniyor: " + e);
            try { backend.setState(tunnel, Tunnel.State.DOWN, null); } catch (Exception ignored) { }
            Thread.sleep(1500);
            state = backend.setState(tunnel, Tunnel.State.UP, config);
        }
        Log.i(TAG, "WireGuard tüneli kuruldu: " + state);
    }

    /** WireGuard tünelini kapat. */
    public static synchronized void stop(Context context) {
        if (backend != null && tunnel != null) {
            try {
                backend.setState(tunnel, Tunnel.State.DOWN, null);
            } catch (Exception e) {
                Log.w(TAG, "WireGuard kapatma hatası", e);
            }
        }
    }

    /** WireGuard sürümü. */
    public static String getVersion() {
        try {
            return backend != null ? backend.getVersion() : "unknown";
        } catch (Exception e) {
            return "unknown";
        }
    }

    /** Arayüz kullanımını kolaylaştırmak için satır satır okuma. */
    public static Config parse(BufferedReader reader) throws Exception {
        return Config.parse(reader);
    }

    /** Satır satır okuma helper'ı. */
    public static BufferedReader readerFromStream(InputStream in) {
        return new BufferedReader(new InputStreamReader(in));
    }
}
