"""
Gives the Python A4 and the Rust A4 the same live settings and the same saved
scans, for Windows, Linux and macOS, and checks that they find the same
differences and run the same commands to put them back.

The OS tools are fakes that answer with A1's recorded output and log every
other command, so nothing on this computer changes. Intended differences are
handled in python_case() and expected_commands(), with the reason.

    cargo build --examples
    python3 tests/a4/compare.py          (needs Linux or macOS)
"""
import copy
import importlib.util
import json
import os
import random
import subprocess
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
RUST_DIR = HERE.parents[1]
FIXTURES = RUST_DIR / "tests" / "a1" / "fixtures"
RUST = RUST_DIR / "target" / "debug" / "examples" / "parity_a4"
CASES = 60
R = random.Random(4)

EXTRA_FIXTURES = {
    "macos": {
        "networksetup -listallnetworkservices":
            "An asterisk (*) denotes that a network service is disabled.\nWi-Fi\n*Thunderbolt Ethernet\n",
        "scutil --proxy": "<dictionary> {\n  HTTPEnable : 1\n  HTTPPort : 8080\n  HTTPProxy : 10.0.0.9\n}\n",
    },
}


def load_python_a4():
    path = max(RUST_DIR.parent.glob("a4_snapshot_rollback_v*.py"))
    spec = importlib.util.spec_from_file_location("a4", path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def make_fake_tools(name, folder):
    """Answers with the recorded output if there is any. Otherwise logs the
    command, one argument per line, and succeeds."""
    recorded = folder / "recorded"
    recorded.mkdir()
    for f in (FIXTURES / name).iterdir():
        (recorded / f.name).write_bytes(f.read_bytes())
    for command, output in EXTRA_FIXTURES.get(name, {}).items():
        (recorded / f"{command}.txt").write_text(output)
    tools = {"netsh", "ip", "nmcli", "rfkill", "iw", "networksetup", "next-case"}
    for tool in tools | {f.name.split()[0].removesuffix(".txt") for f in recorded.glob("*.txt")}:
        script = folder / tool
        script.write_text(
            "#!/bin/sh\n"
            'f=$(printf "%s" "${0##*/}${*:+ $*}" | /usr/bin/tr "/:" "__")\n'
            f'f="{recorded}/$f"\n'
            'if [ -f "$f.txt" ]; then /bin/cat "$f.txt"; [ ! -f "$f.rc" ] || exit "$(/bin/cat "$f.rc")"; exit 0; fi\n'
            f'{{ echo "== ${{0##*/}}"; for a in "$@"; do echo "$a"; done; }} >> "{folder}/log"\n'
        )
        script.chmod(0o755)


def read_log(folder):
    log = folder / "log"
    commands = [c.strip("\n").split("\n") for c in log.read_text().split("== ")[1:]] if log.exists() else []
    log.unlink(missing_ok=True)
    return commands


def changed(live):
    """A saved scan that differs from the live settings in random ways."""
    scan = copy.deepcopy(live)
    for iface in scan["interfaces"]:
        if R.random() < 0.3:
            iface["admin_enabled"] = not iface["admin_enabled"]
        if R.random() < 0.3:
            iface["mtu"] = R.choice([1400, 9000, None])
        if R.random() < 0.1:
            iface["name"] += " 2"
    for config in scan["interface_network_config"].values():
        if R.random() < 0.5:
            config["dns_servers"] = R.choice([[], ["9.9.9.9"], ["9.9.9.9", "1.0.0.1", "8.8.4.4"],
                                              list(reversed(config["dns_servers"]))])
        if R.random() < 0.5:
            config["ip_assignment_mode"] = R.choice(["dhcp", "static", "unknown"])
            config["ip_address"] = R.choice(["10.0.0.5", None])
            config["subnet_mask"] = R.choice(["255.255.255.0", "255.255.240.0"])
            config["gateway"] = "10.0.0.1"
    scan["wifi_radio_state"] = R.choice([{"software": "on"}, {"software": "off"}, {"software": None}, None])
    scan["hosts_file"] = [e for e in scan["hosts_file"] if R.random() < 0.7]
    for key in list(scan["system_proxy_config"] or {}):
        if R.random() < 0.3:
            del scan["system_proxy_config"][key]
    scan["wifi_power_save"] = R.choice(["on", "off", None])
    return scan


def python_case(a4, name, scan, live):
    class A1:
        get_interface_status = staticmethod(lambda: (copy.deepcopy(live["interfaces"]), []))
        get_interface_network_config = staticmethod(lambda: (copy.deepcopy(live["interface_network_config"]), []))
        get_wifi_radio_state = staticmethod(lambda: (live["wifi_radio_state"] or {}, []))
        read_hosts_file = staticmethod(lambda: (live["hosts_file"], []))
        get_system_proxy_config = staticmethod(lambda: (live["system_proxy_config"] or {}, []))
        get_wifi_power_management = staticmethod(lambda: (live["wifi_power_save"], []))
        _linux_wifi_interface = staticmethod(lambda errors: "wlp2s0")

        def __getattr__(self, name):
            return getattr(REAL_A1, name)

    class Cache:
        __enter__ = lambda self: self
        __exit__ = lambda self, *a: None
        get_scans = staticmethod(lambda **k: [{"id": 1, "discovery": scan}])
        write_snapshot = staticmethod(lambda **k: 1)

    a4._load_a1 = A1
    a4._load_a6_cache = lambda *a: Cache()
    a4._set_hosts_file_entries = lambda entries: (True, "")
    differences = a4.rollback()["differences"]
    out = []
    for d in differences:
        kind = d["category"]
        # Can't be read now: Python called that a change, Rust says it wasn't compared.
        if kind == "wifi_radio" and d["current"] is None:
            continue
        if kind == "hosts_file_entries" or d["action"] == "skipped-not-revertible":
            d.pop("action")
        # Rust says beforehand what Python only finds out by failing, and
        # treats a Mac proxy that is off the same as one never set.
        if kind == "system_proxy_config":
            continue
        d.pop("message", None)
        if d.get("connection_name") is None:
            d.pop("connection_name", None)
        out.append(d)
    return out


def expected_commands(commands):
    out = []
    for c in commands:
        # Going back to DHCP must also clear the fixed address, or
        # NetworkManager keeps both.
        if c[:3] == ["nmcli", "con", "mod"] and c[4:] == ["ipv4.method", "auto"]:
            c = c + ["ipv4.addresses", "", "ipv4.gateway", ""]
        # So that a server which doesn't answer right now can still be put back.
        if c[:3] == ["netsh", "interface", "ip"] and c[4] == "dns" and c[-1] != "dhcp":
            c = c + ["validate=no"]
        # The Mac proxy is compared differently, see python_case().
        if "webproxystate" in c[1]:
            continue
        out.append(c)
    return out


def static_changes(differences):
    """Python didn't notice a fixed address that changed to another one."""
    return [d for d in differences if d["category"] == "interface_ip_mode"
            and d["baseline"]["mode"] == d["current"]["mode"] == "static"]


def main():
    global REAL_A1
    a4 = load_python_a4()
    REAL_A1 = a4._import_a1()
    real_path, failed = os.environ["PATH"], 0
    for name, system in [("windows", "Windows"), ("linux", "Linux"), ("macos", "Darwin")]:
        with tempfile.TemporaryDirectory() as folder:
            folder = Path(folder)
            make_fake_tools(name, folder)
            a4.SYSTEM = REAL_A1.SYSTEM = system
            env = {**os.environ, "PATH": str(folder), "http_proxy": "http://10.0.0.9:80"}

            def rust(*args):
                out = subprocess.run([RUST, name, *args], capture_output=True, text=True, check=True, env=env)
                return out.stdout

            live = json.loads(rust())
            cases = [changed(live) for _ in range(CASES)]
            (folder / "cases.json").write_text(json.dumps(cases))
            read_log(folder)
            actual = [json.loads(line) for line in rust(str(folder / "cases.json")).splitlines()]
            logs = [[]]
            for command in read_log(folder):
                if command[0] == "next-case":
                    logs.append([])
                else:
                    logs[-1].append(command)
            os.environ["PATH"] = str(folder)
            kinds, ran, before = {}, 0, failed
            for scan, rs, rust_log in zip(cases, actual, logs):
                py = python_case(a4, name, scan, live)
                py_log = expected_commands(read_log(folder))
                extra = static_changes(rs)
                rs = [d for d in rs if d not in extra and d["category"] != "system_proxy_config"]
                rust_log = [c for c in rust_log if "webproxystate" not in c[1]]
                for d in extra:
                    # Its commands come from the same code as the other
                    # address changes, which are compared.
                    ip = d["baseline"]["ip_address"]
                    rust_log = drop_static(rust_log, d, ip)
                ran += len(rust_log)
                for d in rs:
                    kinds[d["category"]] = kinds.get(d["category"], 0) + 1
                if json.loads(json.dumps(py)) != rs or py_log != rust_log:
                    failed += 1
                    if failed <= 3:
                        print("DIFFERS on", name)
                        for a, b in zip(py + [None] * 9, rs + [None] * 9):
                            if a != b:
                                print("  python:", a, "\n  rust:  ", b)
                                break
                        print("  python ran:", [c for c in py_log if c not in rust_log])
                        print("  rust ran:  ", [c for c in rust_log if c not in py_log])
            os.environ["PATH"] = real_path
        print(f"{name}: {CASES} saved scans, {ran} commands, {failed - before} differ. {kinds}")
    print("FAILED" if failed else "OK")
    return 1 if failed else 0


def drop_static(log, d, ip):
    if not d["revertible"]:
        return log
    name = d.get("connection_name") or d["target"]
    out, skip_up = [], False
    for c in log:
        if any(ip in a.split("/")[0] for a in c) and (name in c or d["target"] in c):
            skip_up = c[0] == "nmcli"
            continue
        if skip_up and c[:3] == ["nmcli", "con", "up"]:
            skip_up = False
            continue
        out.append(c)
    return out


if __name__ == "__main__":
    sys.exit(main())
