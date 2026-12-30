"""
Gives thousands of made-up scans, covering every rule firing and not firing,
to the Python A2 and the Rust A2, and fails on any difference in the findings.

    cargo build --examples
    python3 tests/a2/compare.py

The intended differences are left out of the comparison and checked on their
own in FIXED below.
"""
import ast
import importlib.util
import json
import random
import subprocess
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
RUST = HERE.parents[1] / "target" / "debug" / "examples" / "parity_a2"
R = random.Random(20261229)
SCANS = 6000


def load_python_a2():
    path = max(HERE.parents[2].glob("a2_rule_engine_v*.py"))
    spec = importlib.util.spec_from_file_location("a2", path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def pick(*options):
    return R.choice(options)


def some(make, most=3):
    return [make() for _ in range(R.randint(0, most))]


def interface(name):
    return {"name": name, "type": "wifi", "admin_enabled": pick(True, True, False),
            "connected": pick(True, True, False, None), "mtu": 1500}


def firewall_rule():
    service = pick("DNS", "HTTP", "HTTPS", "ICMP", "DHCP (server)", "DHCP (client)", "ALL")
    return {"name": pick("Block it", "r2"), "direction": pick("out", None), "protocol": pick("tcp", "all"),
            "port": pick(None, 53), "service": service, "action": "block"}


FIELDS = {
    "gateway": lambda: pick("192.168.1.1", "192.168.1.1", None, ""),
    "gateway_latency": lambda: {
        "target": pick("192.168.1.1", "192.168.1.1", None), "sent": 5, "received": pick(0, 3, 5),
        "loss_percent": pick(0.0, 19.9, 20.0, 40.0, 100.0, 100, None),
        "avg_ms": pick(None, 1.5, 100.0, 100.1, 250), "jitter_ms": pick(None, 0.4, 30.0, 30.1, 50.0, 50.1)},
    "dns_servers": lambda: pick(["192.168.1.1"], []),
    "dns_scan_errors": lambda: pick([], ["ipconfig failed: 'x'"]),
    "interfaces": lambda: [interface(n) for n in ("Wi-Fi", "Ethernet", "شبكة") if R.random() < 0.7],
    "interface_network_config": lambda: {
        name: {"dns_servers": pick([], ["8.8.8.8"]), "ip_assignment_mode": pick("static", "dhcp", "unknown"),
               "ip_address": "192.168.1.5", "subnet_mask": "255.255.255.0", "gateway": None}
        for name in ("Wi-Fi", "Ethernet", "gone") if R.random() < 0.6},
    "wifi_radio_state": lambda: {"hardware": pick("on", "off", None), "software": pick("on", "off", None)},
    "pool_usage": lambda: {"subnet": "192.168.1.0/24", "total_usable": 254, "used": 230,
                           "percent_used": pick(3.1, 89.9, 90.0, 99.6)},
    "devices": lambda: some(lambda: {"ip": pick("192.168.1.7", "192.168.1.8"), "vendor": pick("Tenda", None, ""),
                                     "open_ports": pick([], [23], [22, 23, 80], [80])}),
    "wifi_networks": lambda: some(lambda: {"ssid": pick("Shop", "مقهى", None), "wps_enabled": pick(True, False)}),
    "wifi_connection": lambda: {"ssid": pick("Shop", "مقهى", None), "signal_dbm": pick(None, -80, -60, -70.5),
                                "noise_dbm": pick(None, -90, -75, -95.2)},
    "channel_recommendation": lambda: pick({}, {"2.4ghz": {"recommended_channel": 6, "congestion_by_channel":
                                                           {"1": 1.5, "6": 0}}}),
    "internet": lambda: {"reachable": pick(True, False, None), "checks": []},
    "dns_resolution": lambda: {"any_working": pick(True, False, None),
                               "servers_tested": pick([], [{"server": "1.1.1.1"}, {"server": "8.8.8.8"}])},
    "firewall_rules": lambda: some(firewall_rule),
    "upnp_gateway": lambda: pick({}, {"external_ip": "10.0.0.2", "notes": ["double NAT", "it's odd"]}),
    "vpn_interfaces": lambda: some(lambda: {"name": pick("tun0", "wg0"), "type": "other"}, 2),
    "routing_table": lambda: some(lambda: {"family": pick("ipv4", "ipv4", "ipv6"), "gateway": "192.168.1.1",
                                           "destination": pick("default", "0.0.0.0", "0.0.0.0/0", "10.0.0.0/8")}),
    "wifi_power_save": lambda: pick("on", "off", None),
    "hosts_file": lambda: some(lambda: {
        "ip": pick("127.0.0.1", "0.0.0.0", "::1", "203.0.113.9", "fe80::1"), "active": pick(True, True, False),
        "hostnames": pick(["example.com"], ["ads.example", "speed.cloudflare.com"], ["printer"])}),
    "system_proxy_config": lambda: pick({}, {"proxy_enabled": True, "proxy_server": "1.2.3.4:80"},
                                        {"proxy_enabled": None}, {"http_proxy": None, "https_proxy": "http://p:1"},
                                        {"http_proxy": "", "https_proxy": None}),
    "duplicate_ip": lambda: {"note": "best effort", "conflicts": some(
        lambda: {"ip": pick("192.168.1.7", "192.168.1.9"), "macs": ["A", "B"]}, 2)},
    "rogue_dhcp_servers": lambda: pick({"count": 0, "responding_servers": []}, {"count": 2, "responding_servers": []},
                                       {"count": 2, "responding_servers": ["192.168.1.1", "192.168.1.2"]}),
    "pmtu_check": lambda: {"blackhole_suspected": pick(True, False, None)},
    "captive_portal": lambda: {"portal_detected": pick(True, False), "status_code": 302},
    "throughput": lambda: {"mbps": pick(None, 0.4, 0.99, 1.0, 55)},
    "clock_drift": lambda: {"synchronized": pick(True, False, None), "source": "time.windows.com"},
}


def scan():
    # Leave fields out now and then, as an older A1 export would.
    return {name: make() for name, make in FIELDS.items() if R.random() < 0.93}


def rust(scans):
    text = "\n".join(json.dumps(s) for s in scans)
    out = subprocess.run([RUST], input=text, capture_output=True, encoding="utf-8", check=True).stdout
    return [json.loads(line) for line in out.splitlines()]


def comparable(finding):
    f = {k: v for k, v in finding.items() if k != "detected_at"}
    # The technical detail is the raw data: Python's notation there, JSON here.
    for parse in (ast.literal_eval, json.loads):
        try:
            f["detail"] = parse(f["detail"])
            break
        except (ValueError, SyntaxError):
            pass
    return f


BROKEN = {"gateway": "1.1.1.1", "dns_servers": ["x"], "internet": {"reachable": False}}


def expect_note(finding, scan):
    """Rust: a silent router is only a note when the internet works."""
    if finding["rule_id"] == "gateway_unreachable" and scan.get("internet", {}).get("reachable") is True:
        note = " The internet works, so this router just ignores pings."
        return {**finding, "severity": "info", "summary": finding["summary"] + note}
    return finding


def expect_firewall(finding, scan):
    """Rust: nor does it make a firewall rule worth a warning. None if Rust reports nothing."""
    silent = "the router isn't responding to pings"
    if finding["rule_id"] != "firewall_blocking_connectivity" or not finding["summary"].endswith(silent + "."):
        return finding
    if scan.get("internet", {}).get("reachable") is not True:
        return finding
    dns_broken = (scan.get("dns_resolution") or {}).get("any_working") is False
    if finding["evidence"]["firewall_rule"]["service"] == "ALL" and dns_broken:
        return {**finding, "summary": finding["summary"].replace(silent, "DNS isn't resolving")}
    return None


def blocked(**rule):
    return {**BROKEN, "firewall_rules": [{"name": "r", "protocol": "tcp", **rule}]}


# (what changed, scan, rule, found by Python, found by Rust)
FIXED = [
    ("incoming rule blamed for no internet", blocked(service="HTTPS", direction="in"),
     "firewall_blocking_connectivity", 1, 0),
    ("incoming default policy blamed as 'all outbound'", blocked(service="ALL", direction="in"),
     "firewall_blocking_connectivity", 1, 0),
    ("HTTP/3-only rule blamed for no internet", blocked(service="HTTPS", direction="out", protocol="udp"),
     "firewall_blocking_connectivity", 1, 0),
    ("Mac proxy not noticed", {**BROKEN, "system_proxy_config": {"HTTPEnable": "1"}}, "proxy_configured", 0, 1),
]


def main():
    a2 = load_python_a2()
    scans = [json.loads(json.dumps(scan())) for _ in range(SCANS)] + [{}]
    failed, seen = 0, {}
    for data, result in zip(scans, rust(scans), strict=True):
        expected, errors = a2.evaluate(data)
        if errors:
            sys.exit(f"the Python A2 failed on a made-up scan: {errors}")
        for f in expected:
            key = (f["rule_id"], f["severity"])
            seen[key] = seen.get(key, 0) + 1
        expected = [expect_note(comparable(f), data) for f in json.loads(json.dumps(expected))]
        expected = [f for f in (expect_firewall(f, data) for f in expected) if f]
        actual = [comparable(f) for f in result["findings"]]
        if expected != actual or result["errors"]:
            failed += 1
            if failed <= 3:
                for a, b in zip(expected, actual):
                    if a != b:
                        print(f"DIFFERENT\n  python: {a}\n  rust:   {b}")
                        break
                else:
                    print(f"DIFFERENT number of findings: {len(expected)} and {len(actual)}, {result['errors']}")
    rules = {rule for rule, _ in seen}
    print(f"{len(scans)} scans, {sum(seen.values())} findings from {len(rules)} kinds: {failed} scans differ")

    for (what, data, rule, python_count, rust_count), result in zip(FIXED, rust([f[1] for f in FIXED])):
        counts = [sum(f["rule_id"] == rule for f in found) for found in (a2.evaluate(data)[0], result["findings"])]
        if counts != [python_count, rust_count]:
            failed += 1
            print(f"FIXED entry doesn't hold: {what}: {counts}")
    odd = rust([{"interfaces": {"not": "a list"}}, ["not a scan"]])
    if not all(r["errors"] for r in odd):
        failed += 1
        print("a scan with unreadable data must be reported")
    print("FAILED" if failed else "OK")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
