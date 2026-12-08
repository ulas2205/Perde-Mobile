package com.prt.perde;

/**
 * Kullanıcı-alanı WireGuard (libwgproxy.so, Go/wireguard-go netstack).
 * SOCKS5 çıkışını 127.0.0.1:9051'den sunar; libinvizible'ın
 * jni_socks5_for_proxy çıkışı buraya bağlanır (🛡️ yanan uygulamalar).
 */
public final class WgNative {
    private static final boolean LOADED;

    static {
        boolean ok = false;
        try {
            System.loadLibrary("wgproxy");
            ok = true;
        } catch (Throwable ignored) {
        }
        LOADED = ok;
    }

    private WgNative() {
    }

    public static native int nativeStart(String ipcConfig, String localAddrsComma, int socksPort);

    public static native void nativeStop();

    public static native String nativeStats();

    public static boolean isAvailable() {
        return LOADED;
    }
}
