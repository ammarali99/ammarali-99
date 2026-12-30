"""
Opens the real app window and uses it like a person: changes the language, runs
a check, says no to a repair and then yes, undoes it, compares with the earlier
check, and saves a login.

It breaks something harmless first, so that there is something to repair: a
network adapter made for this on Linux, and the proxy setting on Windows. Both
are put back. For throwaway machines (CI).

    cargo build --features self-test
    python3 tests/app/click_through.py target/debug --change-this-computer

Needs Administrator or root. On Linux without a screen, start it with xvfb-run.
"""
import platform
import subprocess
import sys
import tempfile
from pathlib import Path

SYSTEM = platform.system()
PROXY = r"HKCU\Software\Microsoft\Windows\CurrentVersion\Internet Settings"


def sh(*argv):
    subprocess.run(argv, check=True, capture_output=True)


def main():
    # The window also shows Arabic, which Windows can't print by default.
    sys.stdout.reconfigure(encoding="utf-8")
    if "--change-this-computer" not in sys.argv:
        return "This changes a network setting for a moment. Read the top of the file first."
    app = Path(sys.argv[1]).resolve() / ("network_app.exe" if SYSTEM == "Windows" else "network_app")
    rule, target, undo = "none", "", []
    try:
        if SYSTEM == "Linux":
            sh("ip", "link", "add", "apptest", "type", "veth", "peer", "name", "apppeer")
            undo = ["ip", "link", "del", "apptest"]
            sh("ip", "link", "set", "apppeer", "up")
            rule, target = "interface_disabled", "apptest"
        elif SYSTEM == "Windows":
            sh("reg", "add", PROXY, "/v", "ProxyServer", "/t", "REG_SZ", "/d", "127.0.0.1:9", "/f")
            sh("reg", "add", PROXY, "/v", "ProxyEnable", "/t", "REG_DWORD", "/d", "1", "/f")
            undo = ["reg", "add", PROXY, "/v", "ProxyEnable", "/t", "REG_DWORD", "/d", "0", "/f"]
            rule = "proxy_configured"
        with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as folder:
            script = Path(folder) / "script.js"
            source = (Path(__file__).parent / "click_through.js").read_text(encoding="utf-8")
            script.write_text(source.replace("RULE_TO_FIX", rule).replace("TARGET_TO_FIX", target), encoding="utf-8")
            done = subprocess.run([app, "--no-admin", "--data", Path(folder) / "data", "--script", script], capture_output=True,
                                  encoding="utf-8", errors="replace", timeout=600, stdin=subprocess.DEVNULL)
            # The engines print their own progress first.
            print(done.stdout[done.stdout.find("ok     the first screen"):].strip())
            if done.returncode:
                print(f"exit code {done.returncode}\n{done.stdout[-1500:]}\n{done.stderr[-1500:]}")
            for crash in Path(folder).glob("data/crash.log"):
                print(crash.read_text())
            return done.returncode
    except subprocess.TimeoutExpired as e:
        print("FAILED the app didn't finish in 10 minutes", str(e.stdout)[-1500:])
        return 1
    finally:
        if undo:
            sh(*undo)


sys.exit(main())
