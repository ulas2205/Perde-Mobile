package pan.alexander.tordnscrypt.vpn;

/*
 * libinvizible.so JNI geri-çağrı veri sınıfı (alanlar özgün
 * InviZible Pro ResourceRecord ile birebir, GPLv3 kökenli).
 */
public class ResourceRecord {
    public long Time;
    public String QName = "";
    public String AName = "";
    public String CName = "";
    public String HInfo = "";
    public String Resource = "";
    public int Rcode;
}
