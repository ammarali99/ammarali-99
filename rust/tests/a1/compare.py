"""
Runs the Python A1 and the Rust A1 against the same recorded OS tool output
(see fixtures/) and checks that they agree, for Windows, Linux and macOS.

Differences are allowed only where Rust fixes a Python bug. Each one is
listed in FIXED below with the reason; any other difference fails.

    cargo build --examples
    python3 tests/a1/compare.py          (needs Linux or macOS)
"""
import importlib.util
import json
import os
import subprocess
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
REPO = HERE.parents[2]
RUST = HERE.parents[1] / "target" / "debug" / "examples" / "parity_a1"
LOCAL_IP, GATEWAY = "192.168.1.5", "192.168.1.1"

# (fixture set, path into the result): why Rust is right to differ.
FIXED = {
    ("windows", "gateway"): "IPv4 gateway listed below an IPv6 one was missed",
    ("windows", "network_config.0.Wi-Fi.gateway"): "same",
    ("windows", "ip_assignment_mode.0"): "read the first adapter's DHCP setting, not the one in use",
    ("windows", "wifi_networks.0.0.channel"): "Windows 11's 'Channel Utilization' line overwrote the channel",
    ("windows", "channel_advice.2.4ghz"): "follows from the missing channel",
    ("windows", "firewall"): "outbound rules use the remote port; one-address rules aren't 'block all'; "
                             "the profile default is read from today's 'Firewall Policy' line",
    ("windows", "dns_cache.0.0.type"): "dotted labels were never matched",
    ("windows", "dns_cache.0.0.ttl"): "same",
    ("linux", "ip_assignment_mode"): "192.168.1.5 also matched another adapter's 192.168.1.50",
    ("linux-nft", "ipv6.0.stack_type"): "left empty when the IPv6 tool failed",
    **{("linux-nft", f"firewall.0.{i}.direction"): "read from the chain, so a computer that lets nothing in isn't taken "
                                                   "for one that lets nothing out" for i in range(3)},
    ("macos", "interfaces"): "ifconfig has no blank lines between adapters, so none were found",
    ("macos", "vpn"): "follows from finding no interfaces",
    ("macos", "link_info"): "same",
    ("macos", "dhcp_leases"): "same",
    ("macos", "ipv6"): "same",
    ("macos", "ip_assignment_mode"): "same",
    ("macos", "network_config.0.en1.ip_assignment_mode"): "networksetup says 'Manual', not 'Manually'",
    ("macos", "arp.192.168.1.1"): "macOS drops leading zeros in MAC addresses",
    ("macos", "wifi_link.0.tx_rate_mbps"): "newer macOS says 'Transmit Rate'",
}


def load_python_a1():
    path = max(REPO.glob("network_discovery_v*.py"))
    spec = importlib.util.spec_from_file_location("a1", path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def python_results(a1, system):
    a1.SYSTEM = system
    interfaces = a1.get_interface_status()
    extra, extra_errors = a1.get_windows_ipconfig_extra()
    networks = a1.scan_wifi_networks()
    return {
        "gateway": a1.get_default_gateway(),
        "dns_servers": a1.get_dns_servers(),
        "ip_assignment_mode": a1.get_ip_assignment_mode(LOCAL_IP),
        "network_config": a1.get_interface_network_config(),
        "vpn": a1.detect_vpn_adapters(interfaces[0])[0],
        "link_info": a1.get_interface_link_info(),
        "driver_info": a1.get_driver_info(),
        "dhcp_leases": a1.get_dhcp_lease_info(extra),
        "dns_suffixes": a1.get_dns_suffix_search_list(extra),
        "ipv6": a1.get_ipv6_status(True, extra),
        "interfaces": interfaces,
        "extra_errors": extra_errors,
        "routes": a1.get_routing_table(),
        "clock": a1.check_clock_drift(),
        "dns_cache": a1.dump_dns_cache(),
        "radio": a1.get_wifi_radio_state(),
        "wifi_link": a1.get_wifi_connection_details(),
        "wifi_networks": networks,
        "channel_advice": a1.suggest_best_channel(networks[0]),
        "power_save": a1.get_wifi_power_management() if system == "Linux" else None,
        "firewall": a1.check_firewall_rules(),
        "latency": a1.check_gateway_latency(GATEWAY),
        "trace": a1.traceroute_to_gateway(GATEWAY),
        "pmtu": a1.check_pmtu_blackhole(),
        "arp": a1.get_arp_table(),
    }


def make_fake_tools(fixtures, folder):
    """One small script per OS tool, answering with the recorded output."""
    for tool in {p.name.split()[0].removesuffix(".txt") for p in fixtures.glob("*.txt")}:
        script = folder / tool
        script.write_text(
            "#!/bin/sh\n"
            'f=$(printf "%s" "${0##*/}${*:+ $*}" | /usr/bin/tr "/:" "__")\n'
            f'f="{fixtures}/$f"\n'
            'if [ -f "$f.txt" ]; then /bin/cat "$f.txt"; [ ! -f "$f.rc" ] || exit "$(/bin/cat "$f.rc")"; exit 0; fi\n'
            'echo "no fixture for: $f" >&2; exit 1\n'
        )
        script.chmod(0o755)


def differences(a, b, path=""):
    if isinstance(a, dict) and isinstance(b, dict):
        for key in [*a, *(k for k in b if k not in a)]:
            yield from differences(a.get(key, "<absent>"), b.get(key, "<absent>"), f"{path}.{key}".lstrip("."))
    elif isinstance(a, list) and isinstance(b, list) and len(a) == len(b):
        for i, (x, y) in enumerate(zip(a, b)):
            yield from differences(x, y, f"{path}.{i}")
    elif a != b:
        yield path, a, b


def wording_only(path, a, b):
    """Error messages and notes may be phrased differently, as long as both
    versions report a problem in the same place."""
    text = isinstance(a, str) and isinstance(b, str)
    return text and (path.endswith(".note") or ".errors." in path or path.split(".")[1:2] == ["1"])


def main():
    a1 = load_python_a1()
    real_path, failed, used = os.environ["PATH"], 0, set()
    for name, system in [("windows", "Windows"), ("linux", "Linux"), ("linux-nft", "Linux"), ("macos", "Darwin")]:
        with tempfile.TemporaryDirectory() as folder:
            make_fake_tools(HERE / "fixtures" / name, Path(folder))
            os.environ["PATH"] = folder
            expected = json.loads(json.dumps(python_results(a1, system)))
            rust_os = {"Darwin": "macos"}.get(system, system.lower())
            out = subprocess.run([RUST, rust_os, LOCAL_IP, GATEWAY], capture_output=True, text=True, check=True)
            os.environ["PATH"] = real_path
        actual = json.loads(out.stdout)
        fixed = wording = 0
        for path, py, rs in differences(expected, actual):
            reason = next((k for k in FIXED if k[0] == name and (path + ".").startswith(k[1] + ".")), None)
            if reason:
                used.add(reason)
                fixed += 1
                if "-v" in sys.argv:
                    print(f"  fixed  {path}\n    python: {py}\n    rust:   {rs}")
            elif wording_only(path, py, rs):
                wording += 1
            else:
                failed += 1
                print(f"  DIFFERENT  {name}: {path}\n    python: {py}\n    rust:   {rs}")
        print(f"{name}: {len(expected)} checks compared, {fixed} known fixes, {wording} messages worded differently")
    for stale in FIXED.keys() - used:
        failed += 1
        print(f"  STALE  {stale} is listed as fixed but the two versions agree")
    print("FAILED" if failed else "OK")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
