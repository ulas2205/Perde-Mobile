package com.prt.perde;

import android.net.VpnService;
import android.os.ParcelFileDescriptor;

import java.io.FileInputStream;
import java.io.IOException;

/**
 * Perde Mobile tünel servisi (Faz 0 iskeleti).
 *
 * Faz 1: WireGuard tunnel kütüphanesi bu tun fd'sini devralacak.
 * Faz 2: Tor kanalı için tun2socks paket döngüsü buraya gelecek.
 * Şimdilik arayüz kuruluyor; paket döngüsü bilinçli olarak pasif
 * (bkz. PLAN.md Faz 1-2). Bu iskelette tünel kurulsa bile trafik
 * henüz iletilmez.
 */
public class PerdeVpnService extends VpnService {
    private ParcelFileDescriptor tunnel;

    @Override
    public void onCreate() {
        super.onCreate();
    }

    @Override
    public int onStartCommand(android.content.Intent intent, int flags, int startId) {
        // Tünel burada kurulur (VpnService'te onEstablish geri çağrısı yoktur).
        Builder builder = new Builder();
        builder.setSession(getString(R.string.app_name));
        builder.addAddress("10.2.0.2", 32);
        builder.addRoute("0.0.0.0", 0);
        // TODO Faz 3: DNS, yerel DNSCrypt (127.0.0.1:5354) olacak.
        builder.addDnsServer("1.1.1.1");
        try {
            tunnel = builder.establish();
        } catch (Exception e) {
            tunnel = null;
        }
        if (tunnel != null) {
            startPacketLoopPlaceholder(tunnel);
        }
        return START_STICKY;
    }

    private void startPacketLoopPlaceholder(ParcelFileDescriptor fd) {
        // Faz 1/2'de gerçek iletim döngüsü buraya gelecek (PLAN.md §4).
        // İskelette döngü yok: fd açık kalır, paket okunmaz.
        if (fd == null) {
            return;
        }
    }

    @Override
    public void onRevoke() {
        closeTunnel();
        super.onRevoke();
    }

    @Override
    public void onDestroy() {
        closeTunnel();
        super.onDestroy();
    }

    private void closeTunnel() {
        if (tunnel != null) {
            try {
                tunnel.close();
            } catch (IOException ignored) {
            }
            tunnel = null;
        }
    }
}
