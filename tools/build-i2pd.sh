#!/bin/bash
# i2pd binary'sini Android arm64 icin derler ve app/src/main/assets/i2pd olarak koyar.
# Gerekli: ANDROID_NDK_HOME (orn. ~/Android/Sdk/ndk/28.2.13676358)
# Kaynak: https://github.com/PurpleI2P/i2pd-android.git
set -e
BASE="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
WORK="${I2PD_WORK:-/tmp/opencode/i2pd-android}"
NDK="${ANDROID_NDK_HOME:-$HOME/Android/Sdk/ndk/28.2.13676358}"
OUT="$BASE/app/src/main/assets/i2pd"

if [ ! -d "$WORK" ]; then
    echo ">> i2pd kaynagi klonlaniyor..."
    git clone --depth 1 https://github.com/PurpleI2P/i2pd-android.git "$WORK"
    git -C "$WORK" submodule update --init --depth 1 binary/jni/i2pd
fi

# Sadece arm64 derle (4 ABI cok yavaş)
sed -i 's/^APP_ABI := .*/APP_ABI := arm64-v8a/' "$WORK/binary/jni/Application.mk"

echo ">> derleniyor (arm64-v8a)..."
ANDROID_NDK_HOME="$NDK" bash "$WORK/binary/jni/build.sh" -b

SRC="$WORK/binary/libs/arm64-v8a/i2pd"
[ -s "$SRC" ] || { echo "HATA: i2pd uretilmedi"; exit 1; }
cp "$SRC" "$OUT"
chmod +x "$OUT"
echo ">> hazir: $OUT ($(stat -c%s "$OUT") bayt)"
sha256sum "$OUT"
