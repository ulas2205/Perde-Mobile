package pan.alexander.tordnscrypt.vpn;

/*
 * libinvizible.so JNI geri-çağrı veri sınıfı.
 * Alan adları/tipleri, kütüphanenin JNI ile okuyup yazdığı özgün
 * InviZible Pro (GPLv3) Packet sınıfıyla birebir aynıdır; bu yüzden
 * alanlar birebir korundu. Perde Mobile'da yalnızca JNI sözleşmesi
 * için kullanılır.
 */
public class Packet {
    public long time;
    public int version;
    public int protocol;
    public String flags;
    public String saddr;
    public int sport;
    public String daddr;
    public int dport;
    public String data;
    public int uid;
    public boolean allowed;
}
