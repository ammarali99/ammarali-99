"""
Runs the Python A1 and the Rust A1 on this machine, one after the other, and
shows where their results differ. Then has A2 judge both scans.

    python compare_live.py path/to/a1_discovery(.exe)

Checks that change from second to second (ping times, devices seen, nearby
Wi-Fi) are left out. Some differences are expected: rust/README.md lists the
Python bugs the Rust version fixes.
"""
import json
import os
import subprocess
import sys
import tempfile
import time
from pathlib import Path

REPO = Path(__file__).resolve().parents[3]
SKIP = ["--no-traceroute", "--no-pmtu", "--no-throughput", "--no-nat-type", "--no-captive-portal",
        "--no-mdns", "--no-dhcp-probe", "--no-upnp", "--no-wifi", "--no-ports"]
CHECKS = [
    "local_ip", "ip_assignment_mode", "subnet", "gateway", "dns_servers", "interfaces",
    "interface_network_config", "wifi_radio_state", "firewall_rules", "interface_link_info", "dhcp_leases",
    "dns_suffix_search_list", "vpn_interfaces", "driver_info", "routing_table", "hosts_file",
    "system_proxy_config", "ipv6_status", "clock_drift",
]
# Keys that only the Rust version has, at the end: why.
NEW = {"router": "which router this is; built after the Python version was finished"}


def newest(pattern):
    return max(REPO.glob(pattern))


def run(command, output):
    env = {**os.environ, "PYTHONIOENCODING": "utf-8"}
    start = time.monotonic()
    try:
        done = subprocess.run([*map(str, command), "--json", str(output)], capture_output=True, env=env, timeout=480)
    except subprocess.TimeoutExpired as e:
        last = (e.stdout or b"").decode(errors="replace").strip().splitlines()[-5:]
        print(f"{Path(command[-len(SKIP) - 1]).name} was stopped after 8 minutes. Its last lines:", *last, sep="\n  ")
        return None
    print(f"{Path(command[0]).name} finished in {time.monotonic() - start:.0f} s")
    if done.returncode != 0:
        sys.exit(f"{command[0]} failed:\n{done.stderr.decode(errors='replace')}")
    return json.loads(output.read_text())


def main():
    if len(sys.argv) != 2:
        sys.exit(__doc__)
    a2 = newest("a2_rule_engine_v*.py")
    with tempfile.TemporaryDirectory() as folder:
        folder = Path(folder)
        scans = {
            "rust": run([sys.argv[1], *SKIP], folder / "rust.json"),
            "python": run([sys.executable, newest("network_discovery_v*.py"), *SKIP], folder / "python.json"),
        }
        if scans["rust"] is None:
            sys.exit("FAILED: the Rust version took too long")
        if scans["python"] is None:
            print("Nothing to compare: the Python version is too slow on this network")
            return
        verdicts = {}
        for name in scans:
            result = run([sys.executable, a2, "--input", folder / f"{name}.json"], folder / f"{name}_a2.json")
            findings = result if isinstance(result, list) else result["findings"]
            verdicts[name] = sorted(f"{f['severity']}: {f['rule_id']} ({f['target']})" for f in findings)

    python, rust = scans["python"], scans["rust"]
    for scan in (python, rust):
        scan["clock_drift"].pop("note")  # an explanation, worded differently
    if [*python, *NEW] != list(rust):
        sys.exit("FAILED: the two exports don't have the same keys")
    same = [c for c in CHECKS if python[c] == rust[c]]
    print(f"{len(same)} of {len(CHECKS)} checks identical")
    for check in CHECKS:
        if check not in same:
            print(f"DIFFERENT {check}\n  python: {json.dumps(python[check])}\n  rust:   {json.dumps(rust[check])}")
    if verdicts["python"] == verdicts["rust"]:
        print(f"A2 reaches the same {len(verdicts['rust'])} finding(s) from both")
    else:
        print(f"A2 findings differ\n  python: {verdicts['python']}\n  rust:   {verdicts['rust']}")


if __name__ == "__main__":
    main()
