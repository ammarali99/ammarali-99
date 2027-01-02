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

wanted='ACCESS_COARSE_LOCATION ACCESS_FINE_LOCATION ACCESS_NETWORK_STATE ACCESS_WIFI_STATE CHANGE_NETWORK_STATE CHANGE_WIFI_MULTICAST_STATE CHANGE_WIFI_STATE FOREGROUND_SERVICE FOREGROUND_SERVICE_DATA_SYNC INTERNET POST_NOTIFICATIONS WAKE_LOCK'
found=$("$tools"/aapt2 dump permissions "$apk" | sed -n "s/^uses-permission: name='android\.permission\.\([A-Z_]*\)'.*/\1/p;t;s/^uses-permission: \(.*\)/?\1/p" | LC_ALL=C sort | xargs)
[ "$found" = "$wanted" ] && say ok "permissions: $found" || say FAIL "permissions are: $found"

exported=$("$tools"/aapt2 dump xmltree --file AndroidManifest.xml "$apk" | grep -c 'exported.*=true' || true)
[ "$exported" = 2 ] && say ok "two doors: the launcher, and the hand for Android alone" || say FAIL "$exported exported parts"
# The model's service in a process of its own, and the one that goes on loading, both only for the app itself. And the hand
# that taps in the settings: only Android may bind it.
service=$("$tools"/aapt2 dump xmltree --file AndroidManifest.xml "$apk" | grep -A8 'E: service' || true)
if [ "$(grep -c 'E: service' <<< "$service")" = 3 ] && grep -q 'AiService' <<< "$service" && grep -q 'LoadService' <<< "$service" &&
  grep -q 'process.*":ai"' <<< "$service" && [ "$(grep -c 'exported.*=false' <<< "$service")" = 2 ] &&
  grep -A8 'networkapp.Hand' <<< "$service" | grep -q 'permission.*BIND_ACCESSIBILITY_SERVICE'; then
  say ok "three services: the model's and the one that loads it, closed to other apps, and the hand, only for Android"
else
  say FAIL "the services are: $service"
fi

# The app that people get opens no door for looking inside. Only the test build may.
debuggable=$("$tools"/aapt2 dump badging "$apk" | grep -c '^application-debuggable' || true)
case $(basename "$apk") in
  *test* | emulator-debug*) wanted=1 ;;
  *) wanted=0 ;;
esac
[ "$debuggable" = "$wanted" ] && say ok "debuggable: $debuggable" || say FAIL "debuggable is $debuggable, not $wanted"

"$tools"/zipalign -c -P 16 4 "$apk" && say ok "aligned" || say FAIL "not aligned"

folder=$(mktemp -d)
trap 'rm -rf "$folder"' EXIT
unzip -q "$apk" -d "$folder"

# The library for the model is either the very one that was tried (see litert.sh), or not there at all.
size=$(stat -c %s "$apk")
most=15000000
for lib in "$folder"/lib/*/liblitert-lm.so; do
  [ -e "$lib" ] || continue
  most=27000000
  case $(sha256sum "$lib" | cut -d' ' -f1) in
    80d172456009e3a29515b3100c9f40f0509d9ebbcc3aedcc81229b19313c4791) say ok "LiteRT-LM 0.21.0 for arm64-v8a" ;;
    ec355d29386ef8c907f9f27e38ded50320a1c116a65eccfbf131a4ac28fe36fe) say ok "LiteRT-LM 0.21.0 for x86_64" ;;
    *) say FAIL "$lib isn't the library that was tried" ;;
  esac
done
case $(basename "$apk") in
  *test* | emulator-debug*) [ "$most" = 27000000 ] && say ok "the library for the model is in it" || say FAIL "the library for the model isn't in it" ;;
esac
[ "$size" -lt "$most" ] && say ok "size: $((size / 1000)) kB" || say FAIL "size: $((size / 1000)) kB is too much"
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
pretend=no; ! holds test-models.json || pretend=yes
case $(basename "$apk") in
  emulator-debug*) wanted=yes ;;
  *) wanted=no ;;
esac
[ "$pretend" = "$wanted" ] && say ok "takes a pretend model: $pretend" || say FAIL "takes a pretend model: $pretend, not $wanted"
[ "$marker" = "$wanted" ] && say ok "test-server-build is in it: $marker" || say FAIL "test-server-build is in it: $marker, not $wanted"
[ "$door" = "$wanted" ] && say ok "the door for an open Wi-Fi is in it: $door" || say FAIL "the door for an open Wi-Fi is in it: $door, not $wanted"
[ "$known" = "$wanted" ] && say ok "the public key of the tests is in it: $known" || say FAIL "the public key of the tests is in it: $known, not $wanted"
# Only testers see a model that hasn't shown yet that it's good enough.
testers=no; ! holds build-for-testers || testers=yes
case $(basename "$apk") in
  *test*) meant=yes ;;
  *) meant=no ;;
esac
[ "$testers" = "$meant" ] && say ok "shows models for testers: $testers" || say FAIL "shows models for testers: $testers, not $meant"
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
