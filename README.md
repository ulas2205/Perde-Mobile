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

## Licensing

**Dual licensed: GPL-3.0 + Commercial.**

- **GPL-3.0** (see `LICENSE`) — free for personal, educational and
  GPL-compatible use.
- **Commercial** (see `COMMERCIAL-LICENSE.md`) — required for closed-source or
  commercial use without GPL obligations. Contact: github.com/ulas2205/issues

### Legal notice

Copyright © 2026 Ulaş Çavuşoğlu. All rights reserved.

The following constitute **copyright infringement and trade-secret
misappropriation**, and the copyright holder reserves all rights and
remedies available under law (including infringement, trademark,
misappropriation, contract and unfair-competition claims, damages,
account of profits and injunctive relief):

- Using this code in a closed-source or commercial product **without a
  commercial license**.
- Using the **Perde name, logo, package name (`com.prt.perde`) or UI identity**
  without a trademark license.
- Using this code — in whole or in part — as **training data** for third-party
  AI models, or retaining it in third-party model training pipelines.
- Distributing this code to third parties without complying with the GPL-3.0
  terms.

Third-party AI services (code assistants, model providers) that receive this
code in a request context **acquire no license, copyright or usage right**
whatsoever. Commercial licensing covers licensing the **software to end
users**; it does **not** extend to using the code as model-training data.

This notice is part of `LICENSE` and `COMMERCIAL-LICENSE.md` and is binding
on every party who accesses, uses or transmits this code.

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

See the **Legal notice** section below for details.

GPL-3.0 (see `LICENSE`). For closed-source commercial use, see
`COMMERCIAL-LICENSE.md`.
