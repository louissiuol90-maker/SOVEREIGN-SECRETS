#!/bin/bash
# Manual build (Gradle daemon won't run in this VM) — same pattern as Sovereign.
set -euo pipefail
cd "$(dirname "$0")"
export JAVA_HOME="$HOME/workspace/.toolchains/jdk-17.0.21.1+2"
export PATH="$JAVA_HOME/bin:$PATH"
SDK="$HOME/workspace/.toolchains/android-sdk"
BT="$SDK/build-tools/35.0.0"
ANDROID_JAR="$SDK/platforms/android-35/android.jar"
KOTLINC="$HOME/workspace/.toolchains/kotlinc/bin/kotlinc"
KOTLIN_STDLIB="$HOME/workspace/.toolchains/kotlinc/lib/kotlin-stdlib.jar"
OUT=build-manual
rm -rf "$OUT"; mkdir -p "$OUT/res" "$OUT/classes" "$OUT/dex"

# aapt2 needs package attr in manifest for manual link.
# Package stays com.arlo.veil (invisible to users) so v0.2 installs over v0.1.
sed 's/<manifest /<manifest package="com.arlo.veil" /' app/src/main/AndroidManifest.xml > "$OUT/AndroidManifest.xml"

"$BT/aapt2" compile --dir app/src/main/res -o "$OUT/res.zip"
"$BT/aapt2" link -o "$OUT/unsigned.apk" -I "$ANDROID_JAR" \
  --manifest "$OUT/AndroidManifest.xml" \
  -A app/src/main/assets \
  --min-sdk-version 26 --target-sdk-version 35 \
  --version-code 2 --version-name 0.2 \
  "$OUT/res.zip"

# Vendored ZXing subset (Java)
find app/src/main/java/com/google -name '*.java' > "$OUT/java-sources.txt"
javac -source 17 -target 17 -d "$OUT/classes" @"$OUT/java-sources.txt"

"$KOTLINC" -classpath "$ANDROID_JAR:$OUT/classes" -d "$OUT/classes" \
  app/src/main/java/com/arlo/veil/Crypto.kt \
  app/src/main/java/com/arlo/veil/Ratchet.kt \
  app/src/main/java/com/arlo/veil/MainActivity.kt

# d8 needs jar/dex inputs; jar the classes first
(cd "$OUT/classes" && jar cf ../classes.jar .)
"$BT/d8" --lib "$ANDROID_JAR" --min-api 26 --output "$OUT/dex" "$OUT/classes.jar" "$KOTLIN_STDLIB"

cp "$OUT/unsigned.apk" "$OUT/with-dex.apk"
(cd "$OUT/dex" && zip -q ../with-dex.apk classes*.dex)
"$BT/zipalign" -f 4 "$OUT/with-dex.apk" "$OUT/aligned.apk"

KS="$HOME/workspace/veil-signing/veil-release.jks"
"$BT/apksigner" sign --ks "$KS" --ks-key-alias veil \
  --ks-pass "file:$HOME/workspace/veil-signing/keystore-password.txt" \
  --key-pass "file:$HOME/workspace/veil-signing/key-password.txt" \
  --out SovereignSecrets-v0.2.apk "$OUT/aligned.apk"

"$BT/apksigner" verify --verbose SovereignSecrets-v0.2.apk
ls -l SovereignSecrets-v0.2.apk
sha256sum SovereignSecrets-v0.2.apk
