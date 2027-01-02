#!/bin/bash
# Compiles the Java part of the Android app without the Android SDK, against the Android 17 classes that Robolectric
# publishes on Maven Central. Finds typing errors before GitHub does.
#   rust/tests/phone/shell_compiles.sh [the jar, or a folder to keep the download in (231 MB)]
set -euo pipefail
app=$(cd "$(dirname "$0")/../../../android/app/src/main" && pwd)
version=17-robolectric-16653203
jar=${1:-${XDG_CACHE_HOME:-$HOME/.cache}/network-app}
if [ ! -f "$jar" ]; then
  mkdir -p "$jar"
  jar=$jar/android-all-$version.jar
  if [ ! -f "$jar" ]; then
    curl -fsSL -o "$jar.part" "https://repo1.maven.org/maven2/org/robolectric/android-all/$version/android-all-$version.jar"
    mv "$jar.part" "$jar"
  fi
fi
out=$(mktemp -d)
trap 'rm -rf "$out"' EXIT
# The real R class is made from the resources; this one has the same names.
{
  echo "package io.github.ammarali99.networkapp; final class R {"
  for kind in string color; do
    echo "static final class $kind {"
    sed -n "s/.*<$kind name=\"\([a-z_]*\)\".*/static final int \1 = 0;/p" "$app"/res/values/*.xml
    echo "}"
  done
  echo "static final class drawable {"
  for picture in "$app"/res/drawable/*.xml; do echo "static final int $(basename "$picture" .xml) = 0;"; done
  echo "}"
  echo "}"
} > "$out/R.java"
javac -Xlint:all,-options,-classfile -Werror --release 17 -cp "$jar" -d "$out" "$out/R.java" "$app"/java/io/github/ammarali99/networkapp/*.java
echo "ok    the Java part compiles"
python3 - "$app" <<'END'
import sys, xml.dom.minidom, pathlib
files = list(pathlib.Path(sys.argv[1]).rglob("*.xml"))
for file in files:
    xml.dom.minidom.parse(str(file))
print(f"ok    {len(files)} XML files can be read")
END
