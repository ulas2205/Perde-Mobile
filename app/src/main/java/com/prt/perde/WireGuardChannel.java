package com.prt.perde;

import android.content.Context;
import android.util.Log;

import com.wireguard.android.backend.GoBackend;
import com.wireguard.android.backend.Tunnel;
import com.wireguard.config.Config;

import java.io.BufferedReader;
import java.io.FileInputStream;
import java.io.InputStream;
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
        try (InputStream in = new FileInputStream(profilePath)) {
            config = Config.parse(in);
        }

        Tunnel.State state = backend.setState(tunnel, Tunnel.State.UP, config);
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
