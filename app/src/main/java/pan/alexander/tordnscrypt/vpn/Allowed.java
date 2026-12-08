package pan.alexander.tordnscrypt.vpn;

/*
 * libinvizible.so JNI geri-çağrı veri sınıfı (alanlar özgün
 * InviZible Pro Allowed ile birebir, GPLv3 kökenli).
 * Varsayılan (raddr=null, rport=0): yönlendirme yok, paketin
 * hedefi yapılandırılan SOCKS üzerinden normal iletilir.
 */
public class Allowed {
    public String raddr;
    public int rport;
    public boolean udpProxy;

    public Allowed() {
        this.raddr = null;
        this.rport = 0;
    }

    public Allowed(String raddr, int rport) {
        this.raddr = raddr;
        this.rport = rport;
    }
}
