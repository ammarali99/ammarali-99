#!/bin/bash
# The engines as the phone loads them: the real library and the app's Engine.java, in an ordinary Java program.
# Needs a JDK and no Android.
#   rust/tests/phone/engine.sh [a file with the phone's facts, for one real check]
# With LITERT=.../liblitert-lm.so (see litert.sh, for linux) it also asks the tiny model of tests/ai.
set -euo pipefail
rust=$(cd "$(dirname "$0")/../.." && pwd)
java=$rust/../android/app/src/main/java/io/github/ammarali99/networkapp
library=$(cd "$rust" && cargo build --locked --lib --no-default-features --features phone --message-format=json |
  python3 -c 'import json, sys
print([f for l in sys.stdin if (m := json.loads(l)).get("target", {}).get("name") == "phone" for f in m.get("filenames") or []][-1])')
export MODEL=$rust/tests/ai/tiny.litertlm
out=$(mktemp -d)
trap 'rm -rf "$out"' EXIT
javac -Xlint:all -Werror -d "$out" "$java/Engine.java" "$rust/tests/phone/Harness.java"
# Xcheck looks for mistakes in how the library uses Java.
java -Xcheck:jni -Dstdout.encoding=UTF-8 --enable-native-access=ALL-UNNAMED -Djava.library.path="$(dirname "$library")" -cp "$out" \
  io.github.ammarali99.networkapp.Harness "$out/data" "$@" 2>&1 | tee "$out/log"
if grep -E "^(WARNING|FATAL)" "$out/log"; then exit 1; fi
[ $# -eq 0 ] || exit 0

# The restart of a router, in a network of its own where there's nothing but that router.
if ! unshare -rn true 2>/dev/null; then
  echo "note  not tried: the restart of a router (this computer doesn't let us make a network)"
  exit 0
fi
cat > "$out/facts" <<'END'
{"api": 36, "lang": "en", "airplane": false, "wifi_on": true, "auto_time": true, "checked": "wifi", "default": "wifi",
 "network": "7", "vpn": false, "metered": false, "data_saver": false, "blocked": false, "validated": false, "captive": false,
 "link": {"interface": "lo", "address": "10.99.0.2", "prefix": 24, "gateway": "10.99.0.1", "dns": ["10.99.0.1"],
          "dhcp_server": "10.99.0.1", "fixed_address": false, "mtu": 1500, "private_dns_name": null, "proxy": null},
 "wifi": {"ssid": null, "rssi": -50, "frequency": 5180, "open": false}, "networks": [], "location": "ask"}
END
# As "ip address add 10.99.0.1/24 dev lo" and so on would do, which not every computer has.
cat > "$out/network.py" <<'END'
import ctypes, fcntl, socket, struct
ask = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
for name, address in ((b"lo:1", "10.99.0.1"), (b"lo:2", "10.99.0.2")):
    for what, value in ((0x8916, address), (0x891C, "255.255.255.0")):  # SIOCSIFADDR, SIOCSIFNETMASK
        fcntl.ioctl(ask, what, struct.pack("16sH2x4s8x", name, socket.AF_INET, socket.inet_aton(value)))
fcntl.ioctl(ask, 0x8914, struct.pack("16sH14x", b"lo", 0x1041))  # SIOCSIFFLAGS: up, running, multicast
# Over UPnP the router says which one it is. Without that the app doesn't keep its password. SIOCADDRT: 239.0.0.0/8 goes to lo.
to = lambda address: struct.pack("H2x4s8x", socket.AF_INET, socket.inet_aton(address))
name = ctypes.create_string_buffer(b"lo")
fcntl.ioctl(ask, 0x890B, struct.pack("@L16s16s16sHhLPhPLLH", 0, to("239.0.0.0"), to("0.0.0.0"), to("255.0.0.0"), 1, 0, 0, 0, 0,
                                     ctypes.addressof(name), 0, 0, 0))
END
export out library rust
for family in tenda tplink; do
  export family
  echo "      a router of $family"
  unshare -rn bash -euo pipefail -c '
    python3 "$out/network.py"
    python3 "$rust/tests/phone/pretend_router.py" --port 80 --password "Zq7!geheim" --away 6 --upnp --family $family \
      --log "$out/router-$family" > /dev/null &
    router=$!
    trap "kill $router" EXIT
    until [ -s "$out/router-$family" ]; do sleep 0.1; done
    java -Xcheck:jni -Dstdout.encoding=UTF-8 --enable-native-access=ALL-UNNAMED -Djava.library.path="$(dirname "$library")" -cp "$out" \
      io.github.ammarali99.networkapp.Harness "$out/restart-$family" "$out/facts" "$out/router-$family" 2>&1
  ' | tee "$out/log"
  if grep -E "^(WARNING|FATAL)" "$out/log"; then exit 1; fi
done
