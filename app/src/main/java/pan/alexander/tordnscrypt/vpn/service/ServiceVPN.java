package pan.alexander.tordnscrypt.vpn.service;

import android.util.Log;

/**
 * JNI köprü sınıfı - libinvizible.so'nun paket iletimi için gerekli native metodlar.
 *
 * Perde Mobile Faz 2 için minimal sürüm; orijinal InviZible ServiceVPN'i
 * değiştirmez, yalnızca native sembolleri (Java_pan_alexander_...) sağlar.
 */
public class ServiceVPN {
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

    /** Native kodundan çağrılabilir callback. */
    public void nativeExit(String reason) {
        Log.w(TAG, "nativeExit: " + reason);
    }
}
