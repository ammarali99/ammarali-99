"""
Runs the real manager program at bad moments: no network at all, killed in the
middle, two copies at once, a folder it can't write in, and a very large network.

    cargo build --release --bins
    sudo python3 tests/manager/bad_moments.py target/release [CASE]

Linux only. It runs in a network of its own (unshare), so nothing on this
computer is changed.
"""
import os
import re
import signal
import subprocess
import sys
import tempfile
import time
from pathlib import Path

PROGRAMS = Path(sys.argv[1]).resolve()


def manager(data, *args, **more):
    return subprocess.Popen([PROGRAMS / "manager", "--quick", "--data", data, *args], stdout=subprocess.PIPE,
                            stderr=subprocess.STDOUT, text=True, **more)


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
    assert all(code == 0 for code, _ in results), results
    assert scans(data)[0] == 5, scans(data)


def read_only_folder(data):
    done(manager(data))
    before = {p.name: p.read_bytes() for p in data.iterdir() if p.is_file()}
    os.chmod(data.parent, 0o755)
    for path in [data, *data.iterdir()]:
        os.chmod(path, 0o555 if path.is_dir() else 0o444)
    code, out = done(manager(data, user=65534, group=65534, extra_groups=[]))
    assert code != 0 and out.strip(), (code, out)
    assert before == {p.name: p.read_bytes() for p in data.iterdir() if p.is_file()}, "files changed"
    print("  it says:", out.strip().splitlines()[-1][:200])


def narrow_firewall_rule(data):
    """Rules that stop one address, or only broken packets, don't explain why the
    internet is down. The firewall tool here is a stand-in."""
    blamed = []
    for rule in ("0.0.0.0/0            10.9.9.9", "0.0.0.0/0            0.0.0.0/0            ctstate INVALID"):
        (data.parent / "tools/iptables").write_text(
            "#!/bin/sh\ncat <<E\nChain OUTPUT (policy ACCEPT)\ntarget     prot opt source               destination\n"
            f"DROP       all  --  {rule}\nE\n")
        (data.parent / "tools/iptables").chmod(0o755)
        code, out = done(manager(data))
        assert code == 0, out
        blamed += [f"DROP all {rule}: {line.strip()}" for line in out.splitlines() if "firewall" in line.lower() and not line.startswith("Checking")][:1]
    assert not blamed, "\n  ".join(blamed)


def large_network(data):
    """A /16, as in some larger buildings: 65 thousand addresses must fit in the
    manager's 10 minutes. Ping is played by a tool that takes its full second."""
    ip = lambda *a: subprocess.run(["ip", *a], check=True)
    ip("link", "add", "big", "type", "veth", "peer", "name", "bigpeer")
    ip("addr", "add", "10.5.0.1/16", "dev", "big")
    ip("link", "set", "big", "up")
    ip("link", "set", "bigpeer", "up")
    ip("route", "add", "default", "via", "10.5.0.2")
    count = data.parent / "count"
    (data.parent / "tools/ping").write_text(f"#!/bin/sh\necho >> {count}\nsleep 1\nexit 1\n")
    (data.parent / "tools/ping").chmod(0o755)
    process = manager(data, start_new_session=True)
    try:
        time.sleep(5)
        first = count.stat().st_size
        time.sleep(20)
        pings = (count.stat().st_size - first) / 20
    finally:
        os.killpg(process.pid, signal.SIGKILL)
        process.communicate()
    minutes = 65534 / pings / 60
    assert minutes < 10, f"{pings:.0f} addresses a second, so {minutes:.0f} minutes"


def main():
    if "--inside" not in sys.argv:
        inside = 'ip link set lo up; exec "$0" "$@" --inside'
        return subprocess.run(["unshare", "-n", "sh", "-c", inside, sys.executable, "-u", *sys.argv]).returncode
    wanted = sys.argv[2] if len(sys.argv) > 3 else None
    failed, usual_path = 0, os.environ["PATH"]
    for case in [no_network, killed, two_at_once, read_only_folder, narrow_firewall_rule, large_network]:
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
