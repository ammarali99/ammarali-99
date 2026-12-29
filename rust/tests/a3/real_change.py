"""
Breaks real settings on this computer, then checks that A3 repairs each one,
that the repair can be undone, and that nothing happens without a yes. For
throwaway machines only (CI): a failure can leave the network broken.

    python3 tests/a3/real_change.py target/release --change-this-computer

Needs Administrator or root.
"""
import json
import platform
import re
import subprocess
import sys
import tempfile
import time
from pathlib import Path

SYSTEM = platform.system()
FAST = ["--no-traceroute", "--no-pmtu", "--no-throughput", "--no-nat-type", "--no-captive-portal", "--no-mdns",
        "--no-dhcp-probe", "--no-ports", "--no-upnp", "--no-wifi"]
HOSTS = Path(r"C:\Windows\System32\drivers\etc\hosts" if SYSTEM == "Windows" else "/etc/hosts")
PROXY = r"HKCU\Software\Microsoft\Windows\CurrentVersion\Internet Settings"
DEAD = "203.0.113.7"  # Reserved for examples, so nothing ever answers there.
HIJACK = f"{DEAD} example.com"
failures = []
START = time.monotonic()
# After this, only put things back. The time limit in rust.yml must be longer:
# being killed halfway would leave the network broken.
MINUTES = 25
work = tempfile.mkdtemp()


def sh(*argv):
    done = subprocess.run(argv, capture_output=True, text=True, errors="replace")
    if done.returncode:
        print(f"  command failed: {' '.join(argv)}: {(done.stdout + done.stderr).strip()}")
    return done.stdout if done.returncode == 0 else ""


def check(what, ok, output=""):
    print(f"{'ok    ' if ok else 'FAILED'} {time.monotonic() - START:4.0f}s {what}")
    if not ok:
        failures.append(what)
        print("  " + str(output).strip().replace("\n", "\n  "))


def app(name, *args):
    left = MINUTES * 60 - (time.monotonic() - START)
    if left < 1:
        raise TimeoutError("out of time")
    exe = Path(sys.argv[1]).resolve() / (name + (".exe" if SYSTEM == "Windows" else ""))
    where = ["--cache-db", f"{work}/c.db", "--cache-key", f"{work}/c.key"]
    done = subprocess.run([exe, *args, *where], capture_output=True, text=True, encoding="utf-8", timeout=min(left, 240),
                          stdin=subprocess.DEVNULL)
    return done.returncode, done.stdout + done.stderr


def diagnose():
    """A new scan and its findings, as {rule: [finding, ...]}."""
    code, out = app("a1_discovery", "--cache", "--json", f"{work}/scan.json", *FAST)
    code2, out2 = app("a2_rules", "--cache", "--json", f"{work}/findings.json")
    if code or code2:
        check("A1 and A2 run", False, out + out2)
    found = {}
    for f in json.loads(Path(f"{work}/findings.json").read_text(encoding="utf-8"))["findings"]:
        found.setdefault(f["rule_id"], []).append(f)
    return json.loads(Path(f"{work}/scan.json").read_text(encoding="utf-8")), found


def scenario(name, rule, target, state, broken):
    """Fix, fix again, undo. `state()` reads the real setting without the app."""
    _, found = diagnose()
    finding = next((f for f in found.get(rule, []) if target in (None, f["target"])), None)
    check(f"{name}: A2 reports {rule}", finding, list(found))
    if not finding:
        return
    before = state()
    check(f"{name}: broken to begin with", broken(before), before)
    code, out = app("a3_fix", "--fix", finding["finding_id"])
    check(f"{name}: nothing changes without a yes", "[needs-yes]" in out and state() == before, out)
    code, out = app("a3_fix", "--fix", finding["finding_id"], "--yes")
    print(out)
    check(f"{name}: fixed", code == 0 and "[fixed]" in out and not broken(state()), f"{out}\n{state()}")
    code, out = app("a3_fix", "--fix", finding["finding_id"], "--yes")
    check(f"{name}: a second time changes nothing", code == 0 and "[already-gone]" in out, out)
    code, out = app("a3_fix", "--undo")
    check(f"{name}: undone, back as it was", code == 0 and state() == before, f"{out}\n{state()}\nwas {before}")


def main():
    if "--change-this-computer" not in sys.argv:
        return "This changes real network settings. Read the top of the file first."
    code, out = app("a3_fix", "--list")
    check("explains an empty cache", code == 1 and "no saved scan" in out, out)
    scan, _ = diagnose()
    adapter, config = next(((n, c) for n, c in scan["interface_network_config"].items()
                            if c["ip_address"] == scan["local_ip"]), (None, {}))
    print(f"adapter in use: {adapter} {config}; internet {scan['internet']['reachable']}")

    hosts_before = HOSTS.read_bytes()
    try:
        with HOSTS.open("ab") as f:
            f.write(f"\n{HIJACK}\n".encode())
        scenario("hosts file", "hosts_file_hijack", "example.com",
                 lambda: sorted(HOSTS.read_text(errors="replace").split("\n")), lambda lines: HIJACK in lines)
    finally:
        HOSTS.write_bytes(hosts_before)

    try:
        {"Linux": linux, "Darwin": macos, "Windows": windows}[SYSTEM](adapter, config)
    except (TimeoutError, subprocess.TimeoutExpired) as e:
        check("finishes in time", False, e)
        return 1

    code, out = app("a3_fix", "--auto")
    print(out)
    check("--auto only does what's harmless", "needs-yes" in out or not re.search(r"\[(fixed|failed)\] (?!Set|Clear)", out),
          out)
    code, out = app("a3_fix", "--history")
    check("everything is recorded", code == 0 and out.count("undone") >= 2, out)
    print(out)
    print(f"{len(failures)} failed" if failures else "OK")
    return 1 if failures else 0


def linux(*_):
    sh("ip", "link", "add", "a3test", "type", "veth", "peer", "name", "a3peer")
    sh("ip", "link", "set", "a3test", "down")

    def flags():
        return re.search(r"<(.*?)>", sh("ip", "-o", "link", "show", "a3test"))[1].split(",")
    try:
        scenario("adapter", "interface_disabled", "a3test", flags, lambda f: "UP" not in f)
        breaker(lambda: sh("ip", "link", "set", "a3test", "down"), "a3test")
    finally:
        sh("ip", "link", "del", "a3test")


def breaker(break_it, target):
    """Something that keeps switching the adapter off again."""
    _, found = diagnose()
    finding = next(f for f in found["interface_disabled"] if f["target"] == target)["finding_id"]
    outs = []
    for _ in range(4):
        outs.append(app("a3_fix", "--fix", finding, "--yes"))
        break_it()
    check("a fix that keeps repeating is stopped the 4th time",
          all("[fixed]" in o for _, o in outs[:3]) and outs[3][0] == 1 and "[stopped]" in outs[3][1], outs)
    app("a3_fix", "--try-again", finding)
    code, out = app("a3_fix", "--fix", finding, "--yes")
    check("and runs again after --try-again", "[fixed]" in out, out)


def macos(_, config):
    service = config["connection_name"]

    def dns():
        return sh("networksetup", "-getdnsservers", service)

    def proxy():
        return sh("networksetup", "-getwebproxy", service)
    dns_before = [w for w in dns().split() if re.fullmatch(r"[\d.]+", w)]
    try:
        sh("networksetup", "-setdnsservers", service, DEAD)
        scenario_dns(dns, lambda text: DEAD in text)
    finally:
        sh("networksetup", "-setdnsservers", service, *(dns_before or ["empty"]))
    try:
        sh("networksetup", "-setwebproxy", service, DEAD, "8080")
        scenario("proxy", "proxy_configured", None, proxy, lambda text: "Enabled: Yes" in text)
    finally:
        sh("networksetup", "-setwebproxystate", service, "off")


def scenario_dns(state, broken):
    scenario("DNS", "dns_not_resolving", None, state, broken)


def windows(adapter, _):
    netsh = ("netsh", "interface", "ip")
    firewall = ("netsh", "advfirewall", "firewall")

    def dns():
        return sh(*netsh, "show", "dnsservers", adapter)

    def proxy():
        return sh("reg", "query", PROXY, "/v", "ProxyEnable") + sh("reg", "query", PROXY, "/v", "ProxyServer")

    def rule():
        return re.findall(r"Enabled:\s+(\w+)", sh(*firewall, "show", "rule", "name=A3 test"))

    sh("netsh", "advfirewall", "set", "allprofiles", "state", "on")
    try:
        sh(*firewall, "add", "rule", "name=A3 test", "dir=out", "action=block", "protocol=udp", "remoteport=53")
        scenario("firewall", "firewall_blocking_connectivity", "A3 test", rule, lambda enabled: enabled == ["Yes"])
    finally:
        sh(*firewall, "delete", "rule", "name=A3 test")
    try:
        sh("reg", "add", PROXY, "/v", "ProxyEnable", "/t", "REG_DWORD", "/d", "1", "/f")
        sh("reg", "add", PROXY, "/v", "ProxyServer", "/d", f"{DEAD}:8080", "/f")
        scenario("proxy", "proxy_configured", None, proxy, lambda text: "0x1" in text)
    finally:
        sh("reg", "add", PROXY, "/v", "ProxyEnable", "/t", "REG_DWORD", "/d", "0", "/f")
        sh("reg", "delete", PROXY, "/v", "ProxyServer", "/f")
    # Last, because this machine needs DNS to report its results.
    # The A4 test leaves the servers typed in; at a customer's they're automatic.
    sh(*netsh, "set", "dns", adapter, "dhcp")
    time.sleep(5)
    print(dns())
    automatic = "configured through DHCP" in dns()
    servers = re.findall(r"\d+\.\d+\.\d+\.\d+", dns())
    try:
        if automatic:
            # The router's own servers stop answering. Undo has to go back to
            # "automatic", not to the same servers typed in.
            sh(*firewall, "add", "rule", "name=A3 dead DNS", "dir=out", "action=block", "protocol=udp",
               "remoteport=53", f"remoteip={','.join(servers)}")
            scenario_dns(dns, lambda text: "configured through DHCP" in text)
            sh(*firewall, "delete", "rule", "name=A3 dead DNS")
        else:
            print("DNS isn't automatic here, so going back to automatic isn't tested")
        sh(*netsh, "set", "dns", adapter, "static", DEAD, "validate=no")
        scenario("typed-in DNS", "dns_not_resolving", None, dns, lambda text: DEAD in text)
    finally:
        sh(*firewall, "delete", "rule", "name=A3 dead DNS")
        if automatic:
            sh(*netsh, "set", "dns", adapter, "dhcp")
        elif servers:
            sh(*netsh, "set", "dns", adapter, "static", servers[0], "validate=no")
    code, out = app("a4_rollback", "--renew-address", adapter)
    check(f"--renew-address: {out.strip()[:200]}", code == 0, out)


if __name__ == "__main__":
    sys.exit(main())
