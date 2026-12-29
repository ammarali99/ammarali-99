"""
Changes real settings on this computer, then checks that A4 finds each change
and puts it back. For throwaway machines only (CI): a failure can leave the
network broken.

    python3 tests/a4/real_change.py target/release --change-this-computer

Needs Administrator or root.
"""
import json
import platform
import re
import subprocess
import sys
import tempfile
from pathlib import Path

SYSTEM = platform.system()
FAST = ["--no-traceroute", "--no-pmtu", "--no-throughput", "--no-nat-type", "--no-captive-portal", "--no-mdns",
        "--no-dhcp-probe", "--no-ports", "--no-upnp"]
HOSTS = Path(r"C:\Windows\System32\drivers\etc\hosts" if SYSTEM == "Windows" else "/etc/hosts")
PROXY = r"HKCU\Software\Microsoft\Windows\CurrentVersion\Internet Settings"
failures = []


def sh(*argv):
    done = subprocess.run(argv, capture_output=True, text=True, errors="replace")
    if done.returncode:
        print(f"  setup command failed: {' '.join(argv)}: {(done.stdout + done.stderr).strip()}")
    return done.returncode == 0


def check(what, ok, output=""):
    print(f"{'ok    ' if ok else 'FAILED'} {what}")
    if not ok:
        failures.append(what)
        print("  " + output.strip().replace("\n", "\n  "))


def add_hosts_line():
    with HOSTS.open("ab") as f:
        f.write(b"\n203.0.113.7 a4-test.example\n")  # The first \n in case the last line has none.
    return True


def changes(scan):
    """(category, what makes the change) for this system."""
    configs = scan["interface_network_config"]
    main = next((n for n, c in configs.items() if c["ip_address"] == scan["local_ip"]), None)
    yield "hosts_file_entries", add_hosts_line
    if SYSTEM == "Linux":
        yield "interface_mtu", lambda: sh("ip", "link", "set", "a4test", "mtu", "1400")
        yield "interface_admin_state", lambda: sh("ip", "link", "set", "a4test", "down")
        return
    print(f"adapter in use: {main}, DNS {configs.get(main)}")
    if SYSTEM == "Darwin":
        service = configs[main]["connection_name"]
        yield "interface_mtu", lambda: sh("networksetup", "-setMTU", main, "1400")
        yield "interface_dns", lambda: sh("networksetup", "-setdnsservers", service, "1.1.1.1")
        yield "system_proxy_config", lambda: sh("networksetup", "-setwebproxy", service, "203.0.113.7", "8080")
        return
    netsh = ("netsh", "interface")
    yield "interface_mtu", lambda: sh(*netsh, "ipv4", "set", "subinterface", main, "mtu=1400", "store=persistent")
    yield "interface_dns", lambda: sh(*netsh, "ip", "set", "dns", main, "static", "1.1.1.1")
    yield "system_proxy_config", lambda: (
        sh("reg", "add", PROXY, "/v", "ProxyEnable", "/t", "REG_DWORD", "/d", "1", "/f")
        and sh("reg", "add", PROXY, "/v", "ProxyServer", "/d", "203.0.113.7:8080", "/f"))
    spare = next((i["name"] for i in scan["interfaces"] if i["name"] != main and i["admin_enabled"]
                  and "Loopback" not in i["name"]), None)
    if spare:
        yield "interface_admin_state", lambda: sh(*netsh, "set", "interface", spare, "admin=disable")
    else:
        print("no spare adapter, so switching one off isn't tested")


def main():
    if "--change-this-computer" not in sys.argv:
        return "This changes real network settings. Read the top of the file first."
    folder = Path(sys.argv[1]).resolve()
    work = tempfile.mkdtemp()
    cache = ["--cache-db", f"{work}/c.db", "--cache-key", f"{work}/c.key"]

    def app(name, *args):
        exe = folder / (name + (".exe" if SYSTEM == "Windows" else ""))
        where = [a.replace("--cache-", "--") for a in cache] if name == "a6_cache" else cache
        done = subprocess.run([exe, *args, *where], capture_output=True, text=True, encoding="utf-8",
                              timeout=240)
        return done.returncode, done.stdout + done.stderr

    def scan():
        code, out = app("a1_discovery", "--cache", "--json", f"{work}/scan.json", *FAST)
        check("A1 saves a scan", code == 0, out)
        return json.loads(Path(f"{work}/scan.json").read_text(encoding="utf-8"))

    if SYSTEM == "Linux":
        sh("ip", "link", "add", "a4test", "type", "veth", "peer", "name", "a4peer")
        sh("ip", "link", "set", "a4test", "up")
    hosts_before = HOSTS.read_bytes()

    code, out = app("a4_rollback", "--diff")
    check("A4 explains an empty cache", code == 1 and "no scans yet" in out, out)
    baseline = scan()
    code, out = app("a4_rollback", "--diff")
    check("nothing changed: no differences", "No differences" in out, out)

    made = [category for category, change in changes(baseline) if change()]
    print("changed:", ", ".join(made))
    code, out = app("a4_rollback", "--rollback", "--dry-run")
    for category in made:
        check(f"finds {category}", re.search(rf"^  {category} .*\[skipped-dry-run\]", out, re.M), out)
    code, out = app("a4_rollback", "--rollback")
    print(out)
    for category in made:
        check(f"puts back {category}", re.search(rf"^  {category} .*\[reverted\]", out, re.M), out)
    check("rollback reports success", code == 0, out)
    code, out = app("a4_rollback", "--diff")
    check("afterwards: no differences", "No differences" in out, out)
    check("hosts file is as before", HOSTS.read_bytes().rstrip() == hosts_before.rstrip())
    code, out = app("a4_rollback", "--list-events")
    check("both runs are recorded", len(re.findall(r"^\[\d+\]", out, re.M)) == 2, out)
    code, out = app("a4_rollback", "--verify-and-rollback")
    check("internet works: no rollback", code == 0 and "no rollback needed" in out, out)

    if SYSTEM == "Windows":
        firewall(app, scan)
    for flag in ["--flush-dns-cache", "--sync-clock"]:
        code, out = app("a4_rollback", flag)
        # Whether it can work depends on the machine; a failure must be explained.
        check(f"{flag}: {out.strip()[:200]}", (code == 0) != out.startswith("!"), out)
    HOSTS.write_bytes(hosts_before)
    if SYSTEM == "Linux":
        sh("ip", "link", "del", "a4test")
    print(f"{len(failures)} failed" if failures else "OK")
    return 1 if failures else 0


def firewall(app, scan):
    """A rule that blocks DNS, found by A1, blamed by A2, switched off by A4.
    A second rule with the same name must be left alone,
    and so must a rule that blocks everything for one program only."""
    rule = ["netsh", "advfirewall", "firewall", "add", "rule", "name=A4 test"]
    sh("netsh", "advfirewall", "set", "allprofiles", "state", "on")
    sh(*rule, "dir=in", "action=block", "protocol=udp", "localport=5999")
    sh(*rule, "dir=out", "action=block", "protocol=udp", "remoteport=53")
    sh("netsh", "advfirewall", "firewall", "add", "rule", "name=A4 one program", "dir=out", "action=block",
       "program=C:\\a4-test\\app.exe")
    try:
        scan()
        code, out = app("a2_rules", "--cache")
        code, listing = app("a6_cache", "--list-findings")
        found = re.search(r"^.*firewall.*$", listing, re.M)
        finding_id = found and re.search(r"\b[0-9a-f]{12}\b", found[0])
        check("A2 blames the firewall rule", finding_id and "A4 test" in found[0], out + listing)
        check("a rule for one program isn't blamed", "A4 one program" not in out + listing, out + listing)
        if not finding_id:
            return
        code, out = app("a4_rollback", "--fix-firewall-finding", finding_id[0])
        print(out)
        check("A4 switches the rule off", code == 0 and "enable=yes" in out, out)
        code, out = app("a4_rollback", "--fix-firewall-finding", finding_id[0])
        check("a second time changes nothing", code == 0 and "nothing was changed" in out, out)
        shown = subprocess.run(["netsh", "advfirewall", "firewall", "show", "rule", "name=A4 test"],
                               capture_output=True, text=True).stdout
        check("the other rule is still on", len(re.findall(r"Enabled:\s+Yes", shown)) == 1, shown)
    finally:
        sh("netsh", "advfirewall", "firewall", "delete", "rule", "name=A4 test")
        sh("netsh", "advfirewall", "firewall", "delete", "rule", "name=A4 one program")


if __name__ == "__main__":
    sys.exit(main())
