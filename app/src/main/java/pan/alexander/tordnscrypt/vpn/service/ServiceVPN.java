package pan.alexander.tordnscrypt.vpn.service;

import android.content.Intent;
import android.net.VpnService;
import android.util.Log;

import pan.alexander.tordnscrypt.vpn.Allowed;
import pan.alexander.tordnscrypt.vpn.Packet;
import pan.alexander.tordnscrypt.vpn.ResourceRecord;
import pan.alexander.tordnscrypt.vpn.Usage;

/**
 * JNI köprü sınıfı - libinvizible.so'nun paket iletimi için gerekli native metodlar.
 *
 * Perde Mobile Faz 2 için minimal sürüm; orijinal InviZible ServiceVPN'i
 * değiştirmez, yalnızca native sembolleri (Java_pan_alexander_...) sağlar.
 *
 * VpnService'ten türer: native kod `protect()` gibi VpnService metotlarını
 * bu nesne üzerinden çağırır (midProtect); düz sınıfta metot bulunamaması
 * native tarafta abort'a yol açıyordu (cihazda görülen çökme).
 * Not: Bu nesne sistem servisi olarak bağlanmaz, yalnızca JNI alıcısıdır;
 * asıl tünel PerdeVpnService üzerindedir ve kendi paketini dışladığı için
 * protect() sonucu kritik değildir.
 */
public class ServiceVPN extends VpnService {
    private static final String TAG = "PerdeServiceVPN";

    static {
        System.loadLibrary("invizible");
    }

    public native long jni_init(int sdk);

    public native void jni_start(long context);

    public native void jni_run(
            long context,
            int tun,
            boolean fwd53,
            int rcode,
            boolean compatibilityMode,
            boolean canFilterSynchronous,
            boolean bypassLanAddresses
    );

    public native void jni_stop(long context);

    public native void jni_clear(long context, boolean preserveUidCaches);

    public native int jni_get_mtu();

    public native void jni_socks5_for_tor(
            String addr,
            int port,
            String username,
            String password,
            boolean isolateUid,
            int dnsPort
    );

    public native void jni_socks5_for_proxy(
            String addr,
            int port,
            String username,
            String password
    );

    public native void jni_validate_socks5(
            String addr,
            String username,
            String password
    );

    public native void jni_internet_is_available(boolean available);

    public native void jni_done(long context);

    // ---- libinvizible.so geri-çağrıları (JNI_OnLoad bunları önbelleğe alır;
    //      eksik olursa kütüphane JNI_ERR döner ve hiç yüklenmez) ----

    /** Native kodundan çağrılabilir callback. */
    public void nativeExit(String reason) {
        Log.w(TAG, "nativeExit: " + reason);
        try {
            Intent i = new Intent("com.prt.perde.TUNNEL_STATUS");
            i.putExtra("status", "Bağlı değil");
            i.putExtra("dns", reason != null ? reason : "");
            sendBroadcast(i);
        } catch (Exception ignored) {
        }
    }

    /** Native kodundan çağrılabilir callback. */
    public void nativeError(int error, String message) {
        Log.e(TAG, "nativeError " + error + ": " + message);
    }

    /** Native kodundan çağrılabilir callback (paket kaydı; Perde'de no-op). */
    public void logPacket(Packet packet) {
    }

    /** Native kodundan çağrılabilir callback (DNS çözüm kaydı; Perde'de no-op). */
    public void dnsResolved(ResourceRecord rr) {
    }

    /** Native kodundan çağrılabilir callback (kullanım sayacı; Perde'de no-op). */
    public void accountUsage(Usage usage) {
    }

    /** Native kodundan çağrılabilir callback (DNS yeniden-bağlama koruması). */
    public boolean isDomainBlocked(String name) {
        return false;
    }

    /**
     * Native kodundan çağrılabilir callback (paket yönlendirme kararı).
     * Varsayılan Allowed: yönlendirme yok, paket yapılandırılan SOCKS
     * üzerinden hedefe normal iletilir (filtre yok).
     */
    public Allowed isAddressAllowed(Packet packet) {
        return new Allowed();
    }
}
