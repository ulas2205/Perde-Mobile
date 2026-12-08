# Perde Mobile

Perde'nin Android sürümü. Masaüstü Perde (Linux/Windows) ile aynı aile:
Tor / WireGuard / I2P / DNSCrypt tek uygulamada.

**Durum:** Faz 0 iskeleti + geliştirme planı. Ayrıntılar: [PLAN.md](PLAN.md)

## Derleme (iskelet)

```bash
./gradlew assembleDebug
# APK: app/build/outputs/apk/debug/app-debug.apk
```

Ortam: JDK 17+, Android SDK 36. Kendi makinenizdeki SDK yolu için
`local.properties` içine `sdk.dir=` yazın (dosya repoya girmez).

## Support / Destek

If Perde is useful to you, you can buy me a coffee:

**Bitcoin (BTC):**

```
bc1qwldk2dzlvxc6xqyvtxqz6ade90srvlxkvxfazs
```

**IBAN (bank transfer):**

```
TR22 0003 2000 0000 0090 2780 07
Ulaş Çavuşoğlu
```

## Licensing

GPL-3.0 (see `LICENSE`). For closed-source commercial use, see
`COMMERCIAL-LICENSE.md`.
