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
