#!/bin/bash
# Checks a finished APK: what it may do, how big it is, and that it fits phones with 16 KB memory pages (Android 15 and newer).
# And that nobody gets an app that listens to the pretend server of our own tests, or has their door for an open Wi-Fi.
#   check_apk.sh app.apk
# Needs ANDROID_HOME, and the NDK in ANDROID_NDK_HOME. If the app was built with A7_SERVER and A7_KEYS, both have to be
# set here too. The file's name says what it is: *test* is for testers, emulator-debug* for the tests on an emulator.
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
  *test* | emulator-debug*) wanted=1 ;;
  *) wanted=0 ;;
esac
[ "$debuggable" = "$wanted" ] && say ok "debuggable: $debuggable" || say FAIL "debuggable is $debuggable, not $wanted"

size=$(stat -c %s "$apk")
[ "$size" -lt 15000000 ] && say ok "size: $((size / 1000)) kB" || say FAIL "size: $((size / 1000)) kB is too much"

"$tools"/zipalign -c -P 16 4 "$apk" && say ok "aligned" || say FAIL "not aligned"

folder=$(mktemp -d)
trap 'rm -rf "$folder"' EXIT
unzip -q "$apk" -d "$folder"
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

# With the feature test-server the app also takes cards over plain http, and from a key that anybody can read here. And it
# has a door through which it would send a router's password over an emulator's open Wi-Fi (phone.rs). Only the app for the
# emulator may have these. That one is checked too, so that a search that finds nothing any more is noticed.
holds() { grep -rqaiF -e "$1" "$folder"; }
key=$(python3 "$(dirname "$0")/pretend_server.py" --public)
[ ${#key} = 64 ] || { echo "FAIL    pretend_server.py doesn't tell its key"; exit 1; }
marker=no; ! holds test-server-build || marker=yes
door=no; ! holds test-door-closed-wifi || door=yes
known=no; ! holds "$key" || known=yes
case $(basename "$apk") in
  emulator-debug*) wanted=yes ;;
  *) wanted=no ;;
esac
[ "$marker" = "$wanted" ] && say ok "test-server-build is in it: $marker" || say FAIL "test-server-build is in it: $marker, not $wanted"
[ "$door" = "$wanted" ] && say ok "the door for an open Wi-Fi is in it: $door" || say FAIL "the door for an open Wi-Fi is in it: $door, not $wanted"
[ "$known" = "$wanted" ] && say ok "the public key of the tests is in it: $known" || say FAIL "the public key of the tests is in it: $known, not $wanted"
if [ "$wanted" = no ]; then
  if [ -z "${A7_SERVER:-}" ]; then
    say ok "built without our server: A7 is off"
  elif holds "${A7_SERVER%/}" && holds "${A7_KEYS:-no keys}"; then
    say ok "asks $A7_SERVER for new cards"
  else
    say FAIL "it was built without $A7_SERVER or its keys"
  fi
fi
sha256sum "$apk" | sed "s|$apk|$(basename "$apk")|"
exit $bad
