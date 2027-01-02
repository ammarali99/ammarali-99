"""
Runs the real manager program at bad moments: no network at all, killed in the
middle, two copies at once, a folder it can't write in, a very large network, and
a planted program with the name of a system tool.

    cargo build --release --bins && cargo build --bins
    sudo python3 tests/manager/bad_moments.py target/release [CASE]

Linux only. It runs in a network of its own (unshare), so nothing on this
computer is changed. The cases that need a pretend tool use the debug build: what
customers get doesn't take tools from PATH as root, which planted_tool checks.
"""
import os
import re
import signal
import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path

PROGRAMS = Path(sys.argv[1]).resolve()
DEBUG = PROGRAMS.parent / "debug"


def manager(data, *args, programs=PROGRAMS, **more):
    return subprocess.Popen([programs / "manager", "--quick", "--data", data, *args], stdout=subprocess.PIPE,
                            stderr=subprocess.STDOUT, text=True, **more)


def pretend(data, name, script):
    """Puts a pretend tool first in PATH. Returns a file with a line for each use."""
    uses = data.parent / f"{name}-uses"
    uses.touch()
    (data.parent / f"tools/{name}").write_text(f"#!/bin/sh\necho >> {uses}\n{script}\n")
    (data.parent / f"tools/{name}").chmod(0o755)
    return uses


def done(process, seconds=60):
    try:
        out = process.communicate(timeout=seconds)[0]
    except subprocess.TimeoutExpired:
        process.kill()
        raise AssertionError(f"not finished in {seconds} s: {process.communicate()[0][-300:]}")
    assert "panicked" not in out, out
    return process.returncode, out


def scans(data):
    out = subprocess.run([PROGRAMS / "a6_cache", "--list-scans", "--db", data / "network_cache.db", "--key",
                          data / "network_cache.key"], capture_output=True, text=True)
    assert out.returncode == 0, out.stdout + out.stderr
    return len(re.findall(r"^\s*\[?#?\d+", out.stdout, re.M)), out.stdout


def no_network(data):
    code, english = done(manager(data))
    assert code == 0 and "network" in english.lower(), (code, english)
    code, arabic = done(manager(data, "--lang", "ar"))
    assert code == 0 and re.search("[\u0600-\u06ff]{3}", arabic), (code, arabic)
    assert scans(data)[0] == 2, scans(data)


def killed(data):
    """Killed at a different moment each time; the next start must just work."""
    for wait in (0.005, 0.02, 0.05, 0.1, 0.2, 0.4, 0.8, 1.2, 1.6, 2.0):
        process = manager(data)
        time.sleep(wait)
        process.send_signal(signal.SIGKILL)
        process.communicate()
        code, out = done(manager(data))
        assert code == 0, f"after a kill at {wait} s: {out}"
        assert not list(data.glob("damaged*")), f"after a kill at {wait} s the history was set aside: {out}"


def two_at_once(data):
    done(manager(data))
    results = [done(p) for p in [manager(data) for _ in range(4)]]
    assert all(code == 0 for code, _ in results), [(code, out[-400:]) for code, out in results if code]
    assert scans(data)[0] == 5, scans(data)


def read_only_folder(data):
    done(manager(data))
    before = {p.name: p.read_bytes() for p in data.iterdir() if p.is_file()}
    os.chmod(data.parent, 0o755)
    for path in [data, *data.iterdir()]:
        os.chmod(path, 0o555 if path.is_dir() else 0o444)
    # An ordinary user may not be allowed into the folder the program was built in.
    shutil.copy(PROGRAMS / "manager", data.parent / "manager")
    code, out = done(manager(data, programs=data.parent, user=65534, group=65534, extra_groups=[]))
    assert code != 0 and out.strip(), (code, out)
    assert before == {p.name: p.read_bytes() for p in data.iterdir() if p.is_file()}, "files changed"
    print("  it says:", out.strip().splitlines()[-1][:200])


def narrow_firewall_rule(data):
    """Rules that stop one address, or only broken packets, don't explain why the
    internet is down. The firewall tool here is a stand-in."""
    def lines_about_it(rule):
        uses = pretend(data, "iptables", "cat <<E\nChain OUTPUT (policy ACCEPT)\ntarget     prot opt source               "
                                         f"destination\nDROP       all  --  {rule}\nE")
        code, out = done(manager(data, programs=DEBUG))
        assert code == 0, out
        assert uses.stat().st_size, "the pretend iptables wasn't used"
        return [f"DROP all {rule}: {line.strip()}" for line in out.splitlines() if "firewall" in line.lower() and not line.startswith("Checking")][:1]

    anyone = "0.0.0.0/0            "
    blamed = lines_about_it(f"{anyone}10.9.9.9") + lines_about_it(f"{anyone}{anyone}ctstate INVALID")
    assert not blamed, "\n  ".join(blamed)
    assert lines_about_it(anyone * 2), "a rule that blocks everything should be blamed"


def large_network(data):
    """A /16, as in some larger buildings: only the part around this computer and
    the router is searched, and it says so. Ping is played by a tool that takes
    its full second."""
    ip = lambda *a: subprocess.run(["ip", *a], check=True)
    ip("link", "add", "big", "type", "veth", "peer", "name", "bigpeer")
    ip("addr", "add", "10.5.0.1/16", "dev", "big")
    ip("link", "set", "big", "up")
    ip("link", "set", "bigpeer", "up")
    ip("route", "add", "default", "via", "10.5.9.2")
    uses = pretend(data, "ping", "sleep 1\nexit 1")
    start = time.monotonic()
    code, out = done(manager(data, programs=DEBUG), 120)
    pings = uses.stat().st_size
    assert code == 0 and "This network is very large" in out, out
    assert 508 <= pings < 600, f"{pings} pings"
    print(f"  {pings} pings, {time.monotonic() - start:.0f} s")


def planted_tool(data):
    """The app has admin rights, so a program that somebody put in PATH under the
    name of a system tool must not run."""
    uses = [pretend(data, name, "exit 1") for name in ("ip", "ping", "iptables", "nmcli", "id")]
    code, out = done(manager(data, programs=DEBUG))
    assert code == 0 and any(u.stat().st_size for u in uses), "the trap doesn't work in the debug build"
    for u in uses:
        u.write_text("")
    code, out = done(manager(data))
    assert code == 0, out
    ran = [u.name for u in uses if u.stat().st_size]
    assert not ran, f"{ran}: ran as root in {PROGRAMS}"


def main():
    if "--inside" not in sys.argv:
        inside = 'ip link set lo up; exec "$0" "$@" --inside'
        return subprocess.run(["unshare", "-n", "sh", "-c", inside, sys.executable, "-u", *sys.argv]).returncode
    wanted = sys.argv[2] if len(sys.argv) > 3 else None
    failed, usual_path = 0, os.environ["PATH"]
    for case in [no_network, killed, two_at_once, read_only_folder, narrow_firewall_rule, large_network, planted_tool]:
        if wanted and case.__name__ != wanted:
            continue
        with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as folder:
            data = Path(folder) / "data"
            data.mkdir()
            (Path(folder) / "tools").mkdir()
            os.environ["PATH"] = f"{folder}/tools:{usual_path}"
            try:
                case(data)
                print(f"{case.__name__}: OK")
            except AssertionError as e:
                failed += 1
                print(f"{case.__name__}: FAILED\n  {str(e)[:900]}")
    return 1 if failed else 0


sys.exit(main())
