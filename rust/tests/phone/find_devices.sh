#!/bin/bash
# Lets the phone's way of finding devices loose on a small pretend network, which only exists while this runs:
#   10.9.0.2 and .3 refuse connections, .4 takes them but ignores pings, .5 is there but stays silent, the rest is empty.
#   In 10.8.0.0/24 one device answers for every address, as some routers do.
# Changes nothing on this computer. Needs Linux and root.
#   rust/tests/phone/find_devices.sh
set -euo pipefail
if [ -z "${INSIDE:-}" ]; then
  cd "$(dirname "$0")/../.."
  test=$(cargo test --no-default-features --lib --no-run --message-format=json |
    python3 -c 'import json, sys; print([e for l in sys.stdin if (e := json.loads(l).get("executable"))][-1])')
  INSIDE=1 exec unshare -n "$0" "$test"
fi

ip link set lo up
# As on a phone, where every app may send pings.
echo "0 2147483647" > /proc/sys/net/ipv4/ping_group_range
others=()
trap 'kill "${others[@]}"' EXIT

# device <number> <addresses...>: a network of its own at the other end of a cable
device() {
  unshare -n sleep 100 &
  others+=($!)
  while [ "$(readlink "/proc/$!/ns/net")" = "$(readlink /proc/self/ns/net)" ]; do sleep .05; done
  ip link add "v$1" type veth peer name eth0 netns "$!"
  ip link set "v$1" up
  nsenter -t "$!" -n ip link set eth0 up
  nsenter -t "$!" -n ip link set lo up
  for address in "${@:2}"; do nsenter -t "$!" -n ip addr add "$address" dev eth0; done
}
within() { nsenter -t "${others[-1]}" -n "$@"; }

ip link add home type bridge
ip addr add 10.9.0.1/24 dev home
ip link set home up
device 1 10.9.0.2/24 10.9.0.3/24 10.9.0.4/24 10.9.0.5/24
ip link set v1 master home
within iptables -A INPUT -d 10.9.0.4 -p icmp -j DROP
within iptables -A INPUT -d 10.9.0.5 -j DROP
nsenter -t "${others[-1]}" -n python3 -m http.server --bind 10.9.0.4 80 > /dev/null 2>&1 &
others+=($!)
device 2 10.8.0.2/24
ip addr add 10.8.0.1/24 dev v2
within sh -c 'echo 1 > /proc/sys/net/ipv4/conf/eth0/proxy_arp; echo 0 > /proc/sys/net/ipv4/neigh/eth0/proxy_delay
  echo 1 > /proc/sys/net/ipv4/ip_forward; ip route add 10.8.0.0/16 dev lo; iptables -A INPUT -j DROP; iptables -A FORWARD -j DROP
  ip route del 10.8.0.0/24 dev eth0; ip route add 10.8.0.1 dev eth0'
sleep 1
"$1" --ignored --nocapture finds_the_devices_of_the_script
