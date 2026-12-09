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

import android.app.Service;
import android.content.Intent;
import android.os.IBinder;
import android.util.Log;

/**
 * Kullanıcı-alanı WireGuard SOCKS sunucusunu AYRI süreçte (:wgproxy) çalıştırır.
 * Sebep: libwgproxy.so (Go) ile GoBackend'in Go kütüphanesi aynı süreçte
 * yüklendiğinde Go runtime çakışıyor (setState timeout). Süreç ayrımı bunu çözer.
 */
public class WgProxyService extends Service {
    private static final String TAG = "WgProxySvc";
    public static final String ACTION_START_WG = "com.prt.perde.START_WG";
    public static final String ACTION_STOP_WG = "com.prt.perde.STOP_WG";

    @Override
    public int onStartCommand(Intent intent, int flags, int startId) {
        String action = intent != null ? intent.getAction() : null;
        if (ACTION_STOP_WG.equals(action)) {
            try { WgNative.nativeStop(); } catch (Throwable ignored) { }
            stopSelf();
            return START_NOT_STICKY;
        }
        if (ACTION_START_WG.equals(action)) {
            final String ipc = intent.getStringExtra("ipc");
            final String locals = intent.getStringExtra("locals");
            final int port = intent.getIntExtra("port", WgProxyServer.PORT);
            new Thread(() -> {
                int rc = -1;
                try {
                    rc = WgNative.nativeStart(ipc, locals, port);
                } catch (Throwable e) {
                    Log.e(TAG, "nativeStart hata", e);
                }
                Log.i(TAG, "userspace WG nativeStart rc=" + rc);
                try { Log.i(TAG, "stats=" + WgNative.nativeStats()); } catch (Throwable ignored) { }
                if (rc == 0) {
                    try { Thread.sleep(15000); } catch (Exception ignored) { }
                    try { Log.i(TAG, "userspace WG +15sn stats=" + WgNative.nativeStats()); } catch (Throwable ignored) { }
                }
            }, "WgSvcStart").start();
            return START_STICKY;
        }
        return START_NOT_STICKY;
    }

    @Override
    public void onDestroy() {
        try { WgNative.nativeStop(); } catch (Throwable ignored) { }
        super.onDestroy();
    }

    @Override
    public IBinder onBind(Intent intent) {
        return null;
    }
}
