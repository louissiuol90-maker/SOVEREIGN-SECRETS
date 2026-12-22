#!/bin/bash
set -euo pipefail
cd "$(dirname "$0")"
export JAVA_HOME="$HOME/workspace/.toolchains/jdk-17.0.21.1+2"
export PATH="$JAVA_HOME/bin:$PATH"
T=$(mktemp -d); mkdir -p "$T/classes"
find app/src/main/java/com/google -name '*.java' > "$T/sources.txt"
javac -d "$T/classes" @"$T/sources.txt"
"$HOME/workspace/.toolchains/kotlinc/bin/kotlinc" -classpath "$T/classes" -d "$T/classes" \
  app/src/main/java/com/arlo/veil/Ratchet.kt tests/RatchetTest.kt
java -cp "$T/classes:$HOME/workspace/.toolchains/kotlinc/lib/kotlin-stdlib.jar" com.arlo.veil.RatchetTestKt
python3 tests/relay_test.py
