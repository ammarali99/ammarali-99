#!/bin/bash
# Checks a finished APK: what it may do, how big it is, and that it fits phones with 16 KB memory pages (Android 15 and newer).
#   check_apk.sh app.apk
# Needs ANDROID_HOME, and the NDK in ANDROID_NDK_HOME.
set -euo pipefail
apk=$1
tools=$(printf '%s\n' "$ANDROID_HOME"/build-tools/3[67].* | sort -V | tail -1)
bad=0
say() { echo "$1    $2"; [ "$1" = ok ] || bad=1; }

wanted='ACCESS_COARSE_LOCATION ACCESS_FINE_LOCATION ACCESS_NETWORK_STATE ACCESS_WIFI_STATE CHANGE_NETWORK_STATE CHANGE_WIFI_MULTICAST_STATE CHANGE_WIFI_STATE INTERNET'
found=$("$tools"/aapt2 dump permissions "$apk" | sed -n "s/^uses-permission: name='android\.permission\.\([A-Z_]*\)'.*/\1/p;t;s/^uses-permission: \(.*\)/?\1/p" | LC_ALL=C sort | xargs)
[ "$found" = "$wanted" ] && say ok "permissions: $found" || say FAIL "permissions are: $found"

exported=$("$tools"/aapt2 dump xmltree --file AndroidManifest.xml "$apk" | grep -c 'exported.*=true' || true)
[ "$exported" = 1 ] && say ok "one door for other apps: the launcher" || say FAIL "$exported exported parts"

# The app that people get opens no door for looking inside. Only the test build may.
debuggable=$("$tools"/aapt2 dump badging "$apk" | grep -c '^application-debuggable' || true)
case $(basename "$apk") in
  *test*) wanted=1 ;;
  *) wanted=0 ;;
esac
[ "$debuggable" = "$wanted" ] && say ok "debuggable: $debuggable" || say FAIL "debuggable is $debuggable, not $wanted"

size=$(stat -c %s "$apk")
[ "$size" -lt 15000000 ] && say ok "size: $((size / 1000)) kB" || say FAIL "size: $((size / 1000)) kB is too much"

"$tools"/zipalign -c -P 16 4 "$apk" && say ok "aligned" || say FAIL "not aligned"

folder=$(mktemp -d)
trap 'rm -rf "$folder"' EXIT
unzip -q "$apk" 'lib/*' -d "$folder"
readelf=$(printf '%s\n' "$ANDROID_NDK_HOME"/toolchains/llvm/prebuilt/*/bin/llvm-readelf | head -1)
for lib in "$folder"/lib/*/*.so; do
  name=${lib#"$folder"/lib/}
  # A 32-bit phone never has the bigger pages.
  small=$("$readelf" -lW "$lib" | awk '$1 == "LOAD" && $NF != "0x4000" && $NF != "0x10000"' | wc -l)
  case $name in
    armeabi-v7a/*) say ok "$name $(stat -c %s "$lib") bytes" ;;
    *) [ "$small" = 0 ] && say ok "$name $(stat -c %s "$lib") bytes, 16 KB pages" || say FAIL "$name isn't made for 16 KB pages" ;;
  esac
done
sha256sum "$apk" | sed "s|$apk|$(basename "$apk")|"
exit $bad
