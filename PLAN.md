# Perde Mobile — Geliştirme Planı

> Durum: **Plan + iskelet** (07.12.2026). Fork değildir; kod sıfırdan yazılır,
> hazır kütüphaneler ve üst akım (upstream) bileşenler kullanılır — Perde
> masaüstünün `third_party/` yaklaşımıyla aynı.
>
> Uygulama adı: **Perde** · Paket: `com.prt.perde`
> Hedef: Android 8.0+ (API 26+), öncelik arm64.

## 1. Neden ayrı mimari?

Android'de sistemde aynı anda **tek** `VpnService` çalışabilir. Bu yüzden
masaüstündeki "her uygulamaya ayrı kanal (Tor/WG/I2P) aynı anda" modeli
mobilde birebir uygulanamaz. Mobil Perde'nin modeli:

- **Tek aktif kanal** seçilir: WireGuard / Tor / I2P / Kapalı.
- Uygulama bazlı seçim = **tünel dışında bırakma** (hariç tutulan uygulama
  VPN'siz doğrudan çıkar) veya yalnız tünelden geçirme (android 10+
  `addAllowedApplication`).
- Kanal üst üste zincirleme (VPN üstünde Tor vb.) mobilde de PC'deki
  sınırlarla aynı: UDP WG, Tor üstünden geçemez.
- Kök (root) varsa iptables ile gelişmiş yönlendirme **sonraki fazda**
  opsiyonel olarak ele alınabilir; köksüz temel sürüm her cihazda çalışır.

## 2. Bileşenler ve kaynakları

| İhtiyaç | Çözüm adayları | Not |
|---|---|---|
| Tünel çekirdeği | `android.net.VpnService` + tun arayüzü | Sistem API'si |
| Paket iletim (tun2socks) | gVisor netstack tabanlı bir tun2socks kütüphanesi (gomobile ile AAR) **veya** kendi TCP iletim döngüsü | Faz 2 kararı; bkz. §4 |
| WireGuard | Resmi `wireguard-android` tunnel kütüphanesi (GoBackend) | Kütüphane kullanımı, fork değil |
| Tor | Resmi tor binary'si (asset) + kontrol soketi; veya `tor-android` kütüphanesi | Faz 2 denemesiyle kesinleşir |
| DNSCrypt | `dnscrypt-proxy` arm64 binary (asset, exec) — masaüstüyle aynı bileşen | 127.0.0.1:5354 dinler, tun DNS'i buraya |
| I2P | i2pd Android build'i (.so/JNI) | En ağır bileşen, son faz |
| Arayüz | Yerel Android View'ları (programatik, bağımlılıksız) | PC arayüzüyle tutarlı sade ekranlar |

## 3. Ekranlar

1. **Ana ekran:** Durum özeti (bağlı değil / kanal adı / çıkış IP'si),
   Başlat/Durdur, kanal seçimi (WG profili listesi, Tor, I2P).
2. **Uygulamalar:** Kurulabilir uygulamalar listesi (paket görünürlüğü
   izinleri içinde), her satırda "tünelde / tünel dışında" anahtarı.
   Yasaklananlar (bu ekranda gizlilik için "tamamen engelle" isteyen olursa)
   listenin en üstünde — masaüstüyle aynı davranış.
3. **Ayarlar:** Always-on VPN + "VPN'siz bağlantıları engelle" (kill switch
   karşılığı) kısayolları, DNS seçimi, Tor ülke dışlama, güncelleme kontrol
   aralığı (PC sürümüyle aynı mantık).
4. **Günlük:** Basit bağlantı kaydı (zaman, uygulama, hedef).

## 4. Fazlar ve kabul kriterleri

### Faz 0 — İskelet (bu teslim)
- [x] Gradle projesi, `Perde` adlı uygulama, boş ana ekran.
- [x] `PerdeVpnService` iskeleti: tünel kurulumu, başlat/durdur akışı.
- Kabul: `assembleDebug` başarılı, APK kuruluyor, ana ekran açılıyor.

### Faz 1 — WireGuard tek tünel (MVP)
- Profil içe aktarma (.conf dosyası seçimi / yapıştırma), profil kaydetme.
- Resmi WG tunnel kütüphanesi ile tüneli kurma; DNS'i profil/ayardan verme.
- Kabul: gerçek cihazda (Mi 9T) profil ile bağlanıp çıkış IP'sinin
  sunucu IP'si olduğu doğrulandı, bağlantı kesilince trafik duruyor veya
  doğrudan çıkıyor (ayar).

**Durum (07.12.2026):** Implementasyon tamamlandı.
- [x] `.conf` profil içe aktarma + kaydetme (`MainActivity` → `wireguard/profiles/`)
- [x] `com.wireguard.android:tunnel:1.0.20260102` **GoBackend** entegrasyonu
      (resmi WireGuard tunnel kütüphanesi); `Config.parse` tam WireGuard
      `.conf` parsleme (PrivateKey/Address/DNS/[Peer]/AllowedIPs/Endpoint/…)
- [x] `WireGuardChannel` - `GoBackend.setState(UP/DOWN, Config)`
- [x] Kanal geçişi tek VPN kısıtı; DNS ayarı profil/ayar
- [ ] Kabul testi **gerçek cihazda yapılamadı** (cihaz ADB ile erişilemedi,
      07.12.2026); çıkış IP'si / kill davranışı koşulmadı, sadece
      `assembleDebug` + manifest + APK içerik doğrulandı.

### Faz 2 — Tor kanalı
- Tor binary çalıştırmak (asset'ten çıkarıp exec), kontrolü başlatmak.
- tun2socks ile TCP trafiğini Tor SOCKS'e taşımak. **Bilinen sınır:**
  Tor UDP taşımaz; UDP uygulamaları bu kanalda çalışmayabilir — arayüzde
  dürüstçe belirtilir, DNS her zaman DNSCrypt üzerinden.
- Kabul: Tor kanalıyla tarama çalışıyor, çıkış Tor IP'si, DNS sızıntısı yok.

**Durum (07.12.2026):** Implementasyon tamamlandı.
- [x] `libtor.so` (arm64-v8a, Android PIE; InviZible 1.0.20260102'den)
      `nativeLibraryDir`'den exec; minimal `tor.conf` (SocksPort 9050,
      DNSPort 5400, DataDirectory, ClientOnly, SafeLogging)
- [x] tun2socks paket iletimi: `libinvizible.so` (InviZible; arm64-v8a)
      `jni_init/jni_start/jni_socks5_for_tor(127.0.0.1,9050,…,5400)`
      + `jni_run(tunFd, fwd53=true, …)`; JNI köprüsü
      `pan.alexander.tordnscrypt.vpn.service.ServiceVPN`
- [x] VPN tüneli `10.1.10.1/32`, route-all, DNS, `addDisallowedApplication`
      (Tor kendi trafiği; routing loop engeli); `START_TOR`/`STOP_TOR`;
      kanal geçişleri kapatıp açar
- [x] `packagingOptions.jniLibs.useLegacyPackaging=true`
- [x] Bilinen sınır: Tor UDP taşımaz; DNS her zaman DNSCrypt (Faz 3);
      arayüzde dürüstçe belirtilecek
- [ ] Kabul testi **gerçek cihazda yapılamadı** (cihaz ADB ile erişilemedi,
      07.12.2026); Tor SOCKS kurulumu, çıkış IP'si, DNS sızıntısı
      koşulmadı; sadece `assembleDebug` + APK içerik doğrulandı

### Faz 3 — DNSCrypt + uygulama ayrımı
- dnscrypt-proxy'yi yerel çözücü yapmak (5354), engel listeleri (masaüstüyle aynı listeler).
- Uygulama listesi: tünel dışında bırakma anahtarları + yasaklılar üstte.
- Kabul: reklam domaini engelleniyor; hariç tutulan uygulama VPN'siz çıkıyor.

### Faz 4 — I2P kanalı
- i2pd Android build'ini entegre etme (en ağır adım; upstream build sistemiyle).
- HTTP proxy üzerinden .i2p + clearnet (masaüstüyle aynı outproxy yaklaşımı).
- Kabul: .i2p sitesi açılıyor, clearnet outproxy çalışıyor.

### Faz 5 — Olgunlaştırma
- Always-on/lockdown yönlendirmeleri, pil/önplan servisi bildirimleri.
- Günlük ekranı, güncelleme kontrolü (PC ile aynı mantık; APK kurulumu
  kullanıcı onayıyla), çeviriler (tr/en/de).
- Kök opsiyonu: Magisk'li cihazlarda iptables ile gelişmiş kanal ayrımı (araştır).

## 5. Mimari kararlar ve riskler

- **Tek VPN kısıtı:** Aynı anda Tor+WG çalışmaz; kanal değişimi tüneli
  yeniden kurar. Arayüz bunu açıkça gösterir.
- **Play politikası:** VPN uygulamaları beyan ister; kişisel kullanım/F-Droid
  hedefiyle yayınlamak bu yükü azaltır. Paket adı sabit: `com.prt.perde`.
- **İzinler:** `POST_NOTIFICATIONS`, ön plan servisi bildirimi. Uygulama
  listesi için `QUERY_ALL_PACKAGES` kullanılmaz; görünür paketler üzerinden
  gidilir, yetersiz kalırsa kullanıcıya açıklama gösterilir.
- **Performans:** tun2socks + Tor/WG çift şifreleme pil tüketir; metrikler
  gerçek cihazda ölçülür, uydurulmaz.
- **Güncelleme:** Masaüstü gibi repo'dan derleme yerine APK güncellemesi;
  sürüm damgası APK içindedir.

## 6. Test ortamı

- Birincil cihaz: Xiaomi Mi 9T (`davinci`, Android 16, root'lu) — kablosuz ADB.
- Emülatör sadece arayüz/iskele testleri için; VPN testleri gerçek cihazda.
- Her fazda: bağlantı, çıkış IP'si (BrowserLeaks/torproject), DNS ve
  (varsa) reklam engeli testleri kayıtlara geçirilir.

---

## 9. Nihai durum (08.12.2026)

**Tamamlananlar:**
- ✅ **Çift kanal** — Android'de tek VpnService sınırı, root + `fwmark` ile aşıldı:
  🧅 Tor işaretli uygulamalar Tor SOCKS'dan, 🛡️ VPN işaretliler kernel
  WireGuard'dan (`perdewg` arayüzü, `wgctrl` tabanlı `wghelper`),
  ikisi de işaretli değilse direkt. Tor kanalı ayakta + WG aynı anda ayakta.
- ✅ **Ghost Mode** — istisnasız tüm veri userspace WireGuard → Tor
  (Tor `Socks5Proxy`), kayıt tutulmaz, açılışta root + Ghost izni sorulur,
  24 saat varsayılan otomatik reboot (kilit açılınca sayaç sıfırlanır).
- ✅ **AFWall tarzı simge sistemi** — her uygulama satırı ve başlıkta 7 simge:
  🌐 Ağ · 🛜 WiFi · 📱 Mobil · 🔒 DNSCrypt · 🛡️ VPN · 🧅 Tor · 🧄 I2P.
  Başlıktaki simgeye dokunmak tüm uygulamalara uygular.
- ✅ **Kanal düğmeleri kaldırıldı** — simge seçimi kanalı otomatik açıyor.
- ✅ **HaGeZi + özel DNS engel proxy'si (5355)**, DoH/DoT baypas engeli,
  kırmızı ⛔ engelli bağlantı satırları, canlı widget'lar.
- ✅ **Root kuralları** — ağ/WiFi/mobil iptables, doğrulandı.

**Kalan / sonraki oturum:**
- ⏳ **I2P binary'si** — 🧄 simgesi ve `.i2p` yönlendirme (SOCKS :4447)
  hazır; i2pd Android NDK derlemesi sunucu yeniden başlatmasında kayboldu.
  Yeniden derlenip `assets/i2pd` olarak gömülmeli; o zaman kanal gerçekten
  çalışır (şimdilik simge seçiliyse i2pd yok uyarısı düşer).
- ⏳ **Play yayını** — kapalı kaynak sürüm ve çift lisans (GPL + ticari)
  dosyaları hazır; 25$ geliştirici hesabı/testçi aşaması bekleniyor.

**Not:** Tüm değişiklikler yerel git'te (`cfe28bf` başı), GitHub'a push YOK.
