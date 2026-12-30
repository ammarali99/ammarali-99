#!/bin/bash
# The engines as the phone loads them: the real library and the app's Engine.java, in an ordinary Java program.
# Needs a JDK and no Android.
#   rust/tests/phone/engine.sh [a file with the phone's facts, for one real check]
set -euo pipefail
rust=$(cd "$(dirname "$0")/../.." && pwd)
java=$rust/../android/app/src/main/java/io/github/ammarali99/networkapp
library=$(cd "$rust" && cargo build --locked --lib --no-default-features --features phone --message-format=json |
  python3 -c 'import json, sys
print([f for l in sys.stdin if (m := json.loads(l)).get("target", {}).get("name") == "phone" for f in m.get("filenames") or []][-1])')
out=$(mktemp -d)
trap 'rm -rf "$out"' EXIT
javac -Xlint:all -Werror -d "$out" "$java/Engine.java" "$rust/tests/phone/Harness.java"
# Xcheck looks for mistakes in how the library uses Java.
java -Xcheck:jni -Dstdout.encoding=UTF-8 --enable-native-access=ALL-UNNAMED -Djava.library.path="$(dirname "$library")" -cp "$out" \
  io.github.ammarali99.networkapp.Harness "$out/data" "$@" 2>&1 | tee "$out/log"
! grep -E "^(WARNING|FATAL)" "$out/log"
