"""
Opens the real window in unusual situations: names on the network that try to be
code, a damaged history, a check by itself that fails, two copies at once, and a
repair that was killed halfway.

    cargo build --bins --features self-test
    sudo xvfb-run -a python3 tests/app/odd_cases.py target/debug [CASE]

Linux only. It runs in a network of its own (unshare), with an adapter made for
it, so nothing on this computer is changed.
"""
import json
import os
import sqlite3
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path

PROGRAMS = Path(sys.argv[1]).resolve()
EVIL = "<img src=x onerror=window.hacked=1><script>window.hacked=1</script>\u202e'\"&"

# What each script may use: the page's own functions, and these.
HELPERS = """
(async () => {
  const log = []; let ok = true;
  const check = (what, good, detail = "") => {
    log.push(`${good ? "ok    " : "FAILED"} ${what}${good ? "" : ` -- ${detail}`}`); ok &&= Boolean(good);
  };
  const until = async (what, test, seconds) => {
    const end = Date.now() + seconds * 1000;
    while (!test() && Date.now() < end) await new Promise((r) => setTimeout(r, 50));
    check(what, test(), `not within ${seconds} s. The page says: ${document.querySelector("main").innerText.trim().slice(0, 300)}`);
  };
  addEventListener("error", (e) => { log.push(`script error: ${e.message}`); ok = false; });
  try { BODY } catch (e) { log.push(`FAILED ${e.message} ${e.stack}`); ok = false; }
  send({ do: "test_done", ok, log: log.join("\\n") });
})();
"""


def tool(name, *args, data, check=True):
    data.mkdir(exist_ok=True)
    argv = [PROGRAMS / name, *args]
    files = ["--db", data / "network_cache.db", "--key", data / "network_cache.key"] if name == "a6_cache" else [
        "--cache-db", data / "network_cache.db", "--cache-key", data / "network_cache.key"]
    return subprocess.run(argv + files, capture_output=True, text=True, check=check)


def start(data, body):
    script = data.parent / f"{time.monotonic_ns()}.js"
    script.write_text(HELPERS.replace("BODY", body), encoding="utf-8")
    argv = [PROGRAMS / "network_app", "--no-admin", "--data", data, "--script", script]
    return subprocess.Popen(argv, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True, errors="replace")


def result(app, seconds=60):
    """The script's own lines, and whether all was well."""
    try:
        out = app.communicate(timeout=seconds)[0]
    except subprocess.TimeoutExpired:
        app.kill()
        return False, "FAILED the app didn't finish\n" + app.communicate()[0][-300:]
    lines = [line for line in out.splitlines() if line.startswith(("ok    ", "FAILED", "script error"))]
    return app.returncode == 0, "\n".join(lines) or out[-300:]


def hostile_names(data):
    devices = [{"ip": f"192.168.1.{i}", "hostname": EVIL, "vendor": EVIL, "mac": EVIL, "open_ports": [23]} for i in range(2, 40)]
    scan = {
        "local_ip": "192.168.1.5", "gateway": "192.168.1.1", "internet": {"reachable": False},
        "dns_servers": ["192.168.1.1"], "devices": [{"ip": "192.168.1.1", "hostname": EVIL, "open_ports": []}, *devices],
        "interfaces": [{"name": EVIL, "admin_enabled": False, "connected": False}],
        "upnp_gateway": {"external_ip": "10.0.0.1", "notes": [EVIL]}, "vpn_interfaces": [{"name": EVIL}],
        "wifi_connection": {"ssid": EVIL, "signal_dbm": -80, "noise_dbm": -85},
        "wifi_networks": [{"ssid": EVIL, "wps_enabled": True}],
    }
    (data.parent / "scan.json").write_text(json.dumps(scan))
    tool("a6_cache", "--import-scan", data.parent / "scan.json", data=data)
    tool("a2_rules", "--cache", data=data)
    return result(start(data, """
    await until("the report is shown", () => state && document.querySelectorAll(".problem").length > 30, 20);
    const clean = () => !window.hacked && !document.querySelector("main img, main script, svg script");
    check("no name became code", clean());
    const nodes = () => document.querySelectorAll("#map .node").length;
    const before = nodes();
    [...document.querySelectorAll("#map .node")].at(-1).dispatchEvent(new MouseEvent("click"));
    check("the map shows the rest when asked", nodes() > before && nodes() >= 39, `${before} then ${nodes()}`);
    const device = [...document.querySelectorAll("#map .node[role=button]")].at(-1);
    device.dispatchEvent(new KeyboardEvent("keydown", { key: "Enter", bubbles: true }));
    check("a device opens with the keyboard", !$("device").hidden && $("device").innerText.includes("onerror"));
    for (const node of document.querySelectorAll("details")) node.open = true;
    $("language").click();
    await until("Arabic", () => document.documentElement.dir === "rtl", 10);
    check("still no code", clean());
    check("no empty cards", [...document.querySelectorAll(".problem h3")].every((h) => h.innerText.trim().length > 3));
    """))


def damaged_history(data):
    """One old repair in the history can't be read any more; the newest one can."""
    tool("a6_cache", "--list-scans", data=data)
    (data.parent / "scan.json").write_text(json.dumps({"clock_drift": {"synchronized": False}, "gateway": "x", "dns_servers": ["x"]}))
    tool("a6_cache", "--import-scan", data.parent / "scan.json", data=data)
    db = sqlite3.connect(data / "network_cache.db")
    # A scan's own encrypted text stands in for a repair that can be read.
    good = db.execute("SELECT payload FROM scans").fetchone()[0]
    for payload in (b"\0", good):
        db.execute("INSERT INTO fixes (started_at, finding_id, rule_id, action, status, payload) "
                   "VALUES ('2026-01-01T00:00:00', 'x', 'x', 'x', 'fixed', ?)", (payload,))
    db.commit()
    db.close()
    return result(start(data, """
    await until("the page isn't empty", () => $("status").querySelector("h1").innerText.trim() || !$("notes").hidden, 10);
    await until("the Check button has a name", () => $("check").innerText.trim(), 1);
    """))


def failing_check_by_itself(data):
    """The clock starts a check, and the result can't be saved."""
    data.mkdir(exist_ok=True)
    (data / "settings.json").write_text('{"check_every_hours": 1}')
    app = start(data, """
    await until("the first screen", () => state, 20);
    await until("a check starts by itself", () => stage !== null, 90);
    await until("it ends on the screen too", () => !isBusy() && stage === null, 45);
    check("the Check button works again", !$("check").disabled);
    """)
    seen = []

    def watch():
        db = None  # Kept locked long enough for the save to give up.
        for line in app.stdout:
            seen.append(line)
            if "Reading hosts file" in line and not db:
                db = sqlite3.connect(data / "network_cache.db", isolation_level=None, check_same_thread=False)
                db.execute("BEGIN EXCLUSIVE")
                threading.Timer(25, db.rollback).start()

    reader = threading.Thread(target=watch)
    reader.start()
    try:
        app.wait(200)
    except subprocess.TimeoutExpired:
        app.kill()
    reader.join()
    lines = [line.rstrip() for line in seen if line.startswith(("ok    ", "FAILED", "script error"))]
    return app.returncode == 0, "\n".join(lines)


def two_first_starts(data):
    failed = []
    for i in range(5):
        folder = data.parent / f"both{i}"
        both = [start(folder, 'await until("the first screen", () => state, 20); check("no complaint", !state.notice);') for _ in range(2)]
        failed += [text for ok, text in map(result, both) if not ok]
    return not failed, "\n".join(failed) or "ok     5 times two copies at once"


def nothing_to_show(data):
    """The saved data can't be read while the app is open."""
    return result(start(data, """
    await until("the first screen", () => state, 20);
    state = null; waiting = true; stage = "rules";
    receive({ type: "idle" });
    check("the Check button works", $("check").innerText.trim() && !$("check").disabled, $("check").outerHTML);
    check("every button has a name", [...document.querySelectorAll("#home button")].every((b) => b.hidden || b.textContent.trim()));
    check("and there's a headline", $("status").querySelector("h1").innerText.trim() && $("stages").hidden);
    """))


def second_copy(data):
    """Only one window at a time: the second copy says so and ends."""
    first = start(data, 'await until("the first screen", () => state, 20); await new Promise((r) => setTimeout(r, 9000)); check("still there", true);')
    time.sleep(3)
    second = subprocess.run([PROGRAMS / "network_app", "--no-admin", "--data", data], capture_output=True, text=True, timeout=30)
    ok, text = result(first)
    says = "already open" in second.stderr and "مفتوح" in second.stderr and second.returncode != 0
    return ok and says, f"{text}\n{'ok    ' if says else 'FAILED'} the second one says: {second.stderr.strip()[-200:]}"


def killed_repair(data):
    data.mkdir(exist_ok=True)
    ip = lambda *a: subprocess.run(["ip", "link", *a], check=True, capture_output=True, text=True).stdout
    ip("add", "apptest", "type", "veth", "peer", "name", "apppeer")
    is_on = lambda: ",UP" in ip("show", "apptest") or "<UP" in ip("show", "apptest")
    quick = ["--no-ports", "--no-wifi", "--no-upnp", "--no-dhcp-probe", "--no-mdns", "--no-traceroute", "--no-pmtu",
             "--no-captive-portal", "--no-throughput", "--no-nat-type"]
    tool("a1_discovery", "--cache", *quick, data=data)
    tool("a2_rules", "--cache", data=data)
    findings = tool("a6_cache", "--list-findings", data=data).stdout.splitlines()
    finding = next(f for f in findings if "'apptest' is disabled" in f).rsplit("(id ", 1)[1].rstrip(")")
    argv = [PROGRAMS / "a3_fix", "--fix", finding, "--yes", "--cache-db", data / "network_cache.db", "--cache-key", data / "network_cache.key"]
    repair = subprocess.Popen(argv, stdout=subprocess.DEVNULL)
    while not is_on() and repair.poll() is None:
        time.sleep(0.001)
    repair.kill()
    repair.wait()
    if not is_on():
        return False, "FAILED the test didn't get to kill it halfway"
    ok, text = result(start(data, """
    await until("the first screen", () => state, 20);
    document.querySelector("[data-tab=history]").click();
    check("it says the repair was cut off", $("changes").innerText.includes("Interrupted"), $("changes").innerText);
    check("and at the top", $("notes").innerText.includes("interrupted"), $("notes").innerText);
    $("changes").querySelector("button").click();
    await until("Undo asks first", () => $("question").open, 30);
    $("question").querySelector("[value=yes]").click();
    await until("undone", () => !isBusy() && state.history[0].status === "undone", 60);
    check("no errors", !errors.length, JSON.stringify(errors));
    """))
    return ok and not is_on(), text + ("\nFAILED the adapter is still on" if is_on() else "\nok     the adapter is off again")


def main():
    if "--inside" not in sys.argv:
        inside = 'ip link set lo up; exec "$0" "$@" --inside'
        return subprocess.run(["unshare", "-n", "sh", "-c", inside, sys.executable, "-u", *sys.argv]).returncode
    wanted = sys.argv[2] if len(sys.argv) > 3 else None
    failed, usual_path = 0, os.environ["PATH"]
    for case in [hostile_names, damaged_history, two_first_starts, nothing_to_show, second_copy, killed_repair, failing_check_by_itself]:
        if wanted and case.__name__ != wanted:
            continue
        with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as folder:
            # A slow tool, so that a check with no network isn't over at once.
            tools = Path(folder) / "tools"
            tools.mkdir()
            (tools / "nmcli").write_text("#!/bin/sh\nsleep 1\nexit 1\n")
            (tools / "nmcli").chmod(0o755)
            os.environ["PATH"] = f"{tools}:{usual_path}"
            ok, text = case(Path(folder) / "data")
            print(f"{case.__name__}: {'OK' if ok else 'FAILED'}\n  " + text.replace("\n", "\n  "))
            failed += not ok
    return 1 if failed else 0


sys.exit(main())
