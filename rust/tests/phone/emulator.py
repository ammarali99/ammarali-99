"""
Uses the real Android app on an emulator like a person: runs checks, turns the phone around, leaves and comes back,
goes through each repair. For that it really breaks the emulator's network and puts it back.

    python3 tests/phone/emulator.py FOLDER [release|tenda|tplink]     (with emulator-debug.apk and emulator-release.apk)

With "release" it tries only what customers get, on an emulator with an Android as it is on phones in shops.
With "tenda" or "tplink" it tries the restart of such a router, which pretend_router.py plays. An emulator's Wi-Fi has no
password, and there the app restarts nothing. So these runs open a door that only emulator-debug.apk has: that Wi-Fi then
counts as one with a password. The usual run leaves it shut, and tries that the app asks for no password there. The
pictures of the screen go into FOLDER/screens. The router's password is in none of them.

Whatever an emulator can't show is listed after "NOT TRIED" in the last line, so "all passed" really means all.

It talks to the app's page through the WebView's own test door, which only the debug build opens, and to Android through
adb. One line per thing that was tried. Needs nothing but Python and adb.

Google's own services on the emulator die now and then, and Android then ends the apps that use a part of them, such as
the letters that a WebView asks for. If Android's log names exactly that as the reason, the test it happened in runs once
more, with a note. A crash of our own always counts.
"""
import base64
import contextlib
import hashlib
import json
import os
import re
import socket
import struct
import subprocess
import sys
import tempfile
import time
import urllib.request
import zlib
from pathlib import Path
from xml.etree import ElementTree

import pretend_server
import sync_stories

APP = "io.github.ammarali99.networkapp"
WINDOW = f"{APP}/.MainActivity"
OLDEST_WEBVIEW = 113
PORT = 9322
# When the page and the engines have nothing to do. A state alone doesn't tell: it can be from before the last tap.
FREE = "!isBusy() && !now"
# Our own rules in the emulator's firewall, all in one place, so that they can be taken out together.
CUT = "zajil_test"
# Of the pretend router, whose address in the emulator is 10.0.2.2.
SECRET = "Zq7!geheim"
# With this file the emulator's Wi-Fi counts as one with a password (phone.rs, only with the feature test-server).
DOOR = "no_backup/data/test-door-closed-wifi"
failed = []
# Where the pictures of the screen go.
screens = Path("screens")
# What couldn't be tried here, and why.
untried = []
pids = set()
# Android 17's emulator needs more time for everything.
patience = 1


class AppDied(Exception):
    pass


def adb(*argv, timeout=60, check=False):
    done = subprocess.run(["adb", *argv], capture_output=True, encoding="utf-8", errors="replace", timeout=timeout)
    if check and done.returncode:
        raise RuntimeError(f"adb {' '.join(argv)}: {done.stdout[-300:]} {done.stderr[-300:]}")
    return (done.stdout + done.stderr).strip()


def sh(command, timeout=60):
    return adb("shell", command, timeout=timeout)


def say(ok, name, detail=""):
    print(f"{'ok  ' if ok else 'FAIL'}  {name}{f': {detail}' if detail != '' else ''}"[:900], flush=True)
    if not ok:
        failed.append(name)
    return ok


def not_tried(what, reason):
    """The last line repeats it, because that's what people read."""
    print(f"NOT TRIED  {what}: {reason}"[:900], flush=True)
    untried.append(f"{what} ({reason})")


def until(what, seconds, ask, every=0.5):
    """Asks until the answer is something, and returns it."""
    seconds *= patience
    end = time.time() + seconds
    while True:
        answer = ask()
        if answer:
            return answer
        if time.time() > end:
            raise TimeoutError(f"{what}: not within {seconds} s")
        time.sleep(every)


def android():
    """Android's number, such as 36."""
    return number(sh("getprop ro.build.version.sdk"))


def number(text):
    """The number that a text begins with. 0 if there's none, such as when Android didn't answer."""
    found = re.match(r"[\d.]+", text)
    return int(float(found[0])) if found else 0


def pid():
    """The app's process, or an empty text."""
    found = sh(f"pidof {APP}").split()
    pids.update(found)
    return found[0] if found else ""


def crashes_of_ours():
    """What Android's log says about the app's own crashes and hangs."""
    text = adb("logcat", "-d", "-b", "main,system,crash", "-v", "threadtime")
    return [line for line in text.splitlines() if APP in line and re.search(r"Process: |ANR in |>>> ", line)]


def ends_from_outside():
    """Each time that Android ended our app only because Google's services died: in its log, with this reason and no other."""
    reason = re.compile(rf"am_kill\s*: \[\d+,(\d+),{re.escape(APP)},-?\d+,"
                        r"depends on provider com\.google\.android\.gms/\S+ in dying proc com\.google\.")
    text = adb("logcat", "-d", "-b", "events", "-v", "threadtime")
    return {line for line in text.splitlines() if (found := reason.search(line)) and found[1] in pids}


def hangs(before=()):
    """What Android wrote down when our app didn't answer in time: the reason, how busy the phone was, and where the app's
    main thread and the one that draws stood. Only code and numbers, no names. `before` holds the notes seen earlier."""
    lines = []
    for line in adb("logcat", "-d", "-b", "main,system", "-v", "threadtime").splitlines():
        part = line.split(None, 6)
        if len(part) == 7 and (APP in line and re.search(r"ANR in|Reason:", line)
                               or part[5].startswith("ActivityManager") and re.match(r"(Reason|Load|CPU usage|\s*\+?\d+(\.\d+)?%)", part[6])):
            lines.append(f"{part[1]} {part[6]}")
    for line in lines[:14]:
        print(f"      {line[:260]}")
    # Newest first. Only root may read them.
    for file in sh("su 0 ls -t /data/anr").split()[:3]:
        if file in before or not re.fullmatch(r"[\w.-]+", file):
            continue
        # Android writes the threads of several programs into one file, each between "----- pid" and "----- end".
        text = sh(f"su 0 cat /data/anr/{file}", timeout=90)
        ours = next((part for part in text.split("----- pid ")[1:] if f"Cmd line: {APP}" in part[:400]), "")
        print(f"      {file}: {len(text)} letters, {'our threads' if ours else 'nothing about our app'}")
        for thread in ("main", "RenderThread"):
            stack = re.search(rf'^"{thread}".*?(?=^$|\Z)', ours, re.M | re.S)
            steps = [line.strip() for line in stack[0].splitlines()] if stack else ["not there"]
            shown = [line for line in steps if not line.startswith("|") or "utm=" in line or "state=" in line]
            print("".join(f"        {line[:190]}\n" for line in shown[:22 if thread == "main" else 9]), end="")


def wifi_state():
    """What Android itself says about its Wi-Fi, in short."""
    text = sh("cmd wifi status") if android() >= 30 else sh("dumpsys wifi | grep -m 3 -E 'Wi-Fi is|mNetworkInfo'")
    return " / ".join(line.strip()[:200] for line in text.splitlines()[:4])


def notes_of_hangs():
    return set(sh("su 0 ls /data/anr").split())


def why():
    """After a failure: what is in front, and the last words about our app. Nothing about others."""
    print(f"      in front: {on_top()} / {focus()}; process: {pid() or 'none'}")
    if not on_top():
        lost = [line for line in adb("logcat", "-d", "-b", "crash,system").splitlines() if re.search(r"FATAL|Fatal signal|died|Watchdog", line)]
        print(f"      Android itself: up {sh('cut -d. -f1 /proc/uptime')} s, system {sh('pidof system_server') or 'gone'}")
        print("".join(f"      {line[:200]}\n" for line in lost[-6:]), end="")
    print(f"      Wi-Fi: {wifi_state()}")
    try:
        # Without the reports: only what kind of events came, and the errors among them in full.
        print(f"      the page heard: {page.ask('JSON.stringify([state && state.settings, state && state.busy, ...heard.slice(-12).map((e) => e.type === `error` ? e : e.type)])')[:700]}")
    except Exception as e:
        print(f"      the page doesn't answer: {type(e).__name__}")
    crash = sh(f"run-as {APP} find . -name crash.log -exec tail -c 400 {{}} +")
    if crash and "not debuggable" not in crash:
        print(f"      crash.log: {crash}")
    if not page.socket:
        print(f"      on the screen: {screen_text()[:300] or 'no text'}")
    lines = []
    for line in adb("logcat", "-d", "-b", "main,system,crash,events", "-v", "threadtime").splitlines():
        part = line.split(None, 6)
        ours = len(part) == 7 and part[2] in pids and (part[4] in "EF" or part[5].startswith(("NetworkApp", "AndroidRuntime")))
        about = APP in line and re.search(r"(?:am|wm)_\w*(?:crash|anr|died|kill|relaunch|restart)\w*|ANR in|Force finishing", line)
        if ours or about:
            lines.append(line[:220])
    for line in lines[-14:]:
        print(f"      {line}")


# ---- The page, through the WebView's test door (a WebSocket) ----
class Page:
    def __init__(self):
        self.socket = None
        self.number = 0
        self.pid = ""

    def connect(self, seconds=30):
        """Finds the page of the app that runs now, and starts writing down the events it gets."""
        self.close()
        until("the page", seconds, self.try_connect)
        until("the page's script", seconds, lambda: self.ask("typeof receive === 'function' && typeof state === 'object' && Boolean(state)"))
        self.ask("""if (!window.heard) { window.heard = []; const old = window.receive;
                   window.receive = (e) => { heard.push(e); old(e); }; }""")

    def try_connect(self):
        self.pid = pid()
        if not self.pid:
            return False
        try:
            adb("forward", f"tcp:{PORT}", f"localabstract:webview_devtools_remote_{self.pid}", check=True)
            with urllib.request.urlopen(f"http://127.0.0.1:{PORT}/json", timeout=5) as answer:
                pages = json.load(answer)
            path = next(p["webSocketDebuggerUrl"] for p in pages if p["type"] == "page").split("/", 3)[3]
            self.socket = socket.create_connection(("127.0.0.1", PORT), timeout=30)
            key = base64.b64encode(os.urandom(16)).decode()
            self.socket.sendall(f"GET /{path} HTTP/1.1\r\nHost: 127.0.0.1:{PORT}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n"
                                f"Sec-WebSocket-Key: {key}\r\nSec-WebSocket-Version: 13\r\n\r\n".encode())
            head = b""
            while b"\r\n\r\n" not in head:
                head += self.exactly(1)
            return b" 101 " in head.split(b"\r\n")[0]
        except (OSError, StopIteration, RuntimeError, ValueError, KeyError):
            self.close()
            return False

    def close(self):
        if self.socket:
            self.socket.close()
            self.socket = None

    def exactly(self, count):
        data = b""
        while len(data) < count:
            part = self.socket.recv(count - len(data))
            if not part:
                raise ConnectionError("the page is gone")
            data += part
        return data

    def frame(self):
        """One whole message. The other side may cut it into parts."""
        message = b""
        while True:
            first, length = self.exactly(2)
            if length == 126:
                length = int.from_bytes(self.exactly(2), "big")
            elif length == 127:
                length = int.from_bytes(self.exactly(8), "big")
            data = self.exactly(length)
            if first & 15 == 8:
                raise ConnectionError("the page is gone")
            if first & 15 in (0, 1, 2):
                message += data
                if first & 128:
                    return message

    def command(self, method, **params):
        self.number += 1
        data = json.dumps({"id": self.number, "method": method, "params": params}).encode()
        size = len(data)
        length = [0x80 | size] if size < 126 else [0x80 | 126, *size.to_bytes(2, "big")] if size < 65536 else [0x80 | 127, *size.to_bytes(8, "big")]
        head = bytes([0x81, *length])
        mask = os.urandom(4)
        self.socket.sendall(head + mask + bytes(b ^ mask[i % 4] for i, b in enumerate(data)))
        while True:
            answer = json.loads(self.frame())
            if answer.get("id") == self.number:
                return answer.get("result", answer)

    def js(self, code):
        """Like ask, but looks for the page once more if it went away while the app lives on."""
        try:
            return self.ask(code)
        except OSError as e:
            self.close()
            if pid() != self.pid:
                raise AppDied(f"the app ended or was started anew ({e})") from e
            time.sleep(2)
            print(f"      note: looking for the page again ({e})")
            self.connect()
            return self.ask(code)

    def ask(self, code):
        result = self.command("Runtime.evaluate", expression=code, returnByValue=True, awaitPromise=True)
        if "exceptionDetails" in result:
            raise RuntimeError(f"{code[:80]}: {result['exceptionDetails']}"[:400])
        return result.get("result", {}).get("value")

    def send(self, **command):
        self.js(f"window.ipc.postMessage({json.dumps(json.dumps(command))})")

    def wait(self, what, seconds, code):
        return until(what, seconds, lambda: self.js(code))


page = Page()


# ---- What a person does ----
def start(connect=True):
    text = sh(f"am start -W -n {WINDOW}")
    nudged = time.time()

    def in_front():
        nonlocal nudged
        front = focus()
        if on_top() == APP and front.startswith(APP):
            return True
        # When Android has just started, its own home screen sometimes doesn't answer in time, and a message about that lies
        # over everything. About our own app it stays, and this fails.
        hung = re.match(r"Application Not Responding: ([\w.]+)", front)
        if hung and hung[1] != APP:
            print(f"      note: {hung[1]} didn't answer in time, and is closed with Android's message about it")
            sh(f"am force-stop {hung[1]}")
        if on_top() != APP or time.time() - nudged > 15:
            nudged = time.time()
            # Something of a phone that has just been started lies over it: the lock, the first set-up.
            sh("input keyevent KEYCODE_WAKEUP; wm dismiss-keyguard; am broadcast -a android.intent.action.CLOSE_SYSTEM_DIALOGS")
        if on_top() != APP:
            sh(f"am start -W -n {WINDOW}")
        # Ours is on top. Now it has to get the keys by itself: on a phone nobody helps it.
        return False

    try:
        until("our window in front", 150, in_front, every=2)
    except TimeoutError:
        who_has_the_keys()
        raise
    if connect:
        page.connect()
    return text


def who_has_the_keys():
    """Our window doesn't get the keys and the taps. This decides whose fault it is: whether ours is drawn at all, what
    Android waits for, and whether an app of Android's own gets them."""
    def show(what, command):
        print("".join(f"      {what}: {line.strip()[:240]}\n" for line in sh(command).splitlines() if line.strip()), end="")

    show("windows", "dumpsys window displays | grep -E 'mCurrentFocus|mFocusedApp'")
    show("input", "dumpsys input | grep -A 2 -E 'FocusedApplications|FocusedWindows|FocusRequests'")
    for window in sh("dumpsys window windows").split("Window #"):
        if f"{APP}/" in window.split("\n")[0]:
            told = re.findall(r"mHasSurface=\w+|mDrawState=\w+|isVisible=\w+|isOnScreen=\w+|mViewVisibility=\w+|\bfl=[A-Z_ ]+", window)
            print(f"      our window: {', '.join(dict.fromkeys(told)) or 'nothing is said about it'}")
    show("last hang", "dumpsys window lastanr | grep -E 'no ANR|ANR time|at fault|Reason'")
    sh("am start -W -a android.settings.SETTINGS")
    try:
        print(f"      Android's settings get the keys: {until('the settings', 20, lambda: 'settings' in focus().lower() and focus())}")
    except TimeoutError:
        print(f"      Android's settings don't get the keys either: {focus() or 'nobody has them'}")


def on_top():
    """The app whose window is in front."""
    text = sh("dumpsys activity activities")
    found = re.search(r"(?:topResumedActivity|mResumedActivity|ResumedActivity)[=:]\s*\S*\s*\S+ \S+ ([\w.]+)/", text)
    return found[1] if found else ""


def come_back():
    for _ in range(4):
        if on_top() == APP:
            return
        sh("input keyevent KEYCODE_BACK")
        time.sleep(1.5)
    start(connect=False)


def check(quick=True, during=None, goal=None, seconds=240):
    """Runs a check and returns the report. `during` is done in the middle of it. `goal` is what the person wants to work."""
    page.js("heard.length = 0")
    before = page.js("state.report && state.report.scan_id") or 0
    page.send(do="check", quick=quick, **({"goal": goal} if goal else {}))
    page.wait("the check starts", 15, "heard.some((e) => e.type === 'check')")
    if during:
        during()
    page.wait("the check ends", seconds, f"{FREE} && state.report && state.report.scan_id > {before}")
    return page.js("state.report")


def rules(report, *severities):
    return sorted(p["rule_id"] for p in report["problems"] if p["severity"] in severities and not p["solved"])


def verdict(report):
    """Who is at fault, if the report says so. It always comes first."""
    return next((p["verdict"] for p in report["problems"][:1] if p.get("verdict")), {})


def judged(name, report, *cards, who=None):
    """Whether it comes to one of these verdicts. `who` is who gets the blame for it."""
    found = verdict(report)
    good = found.get("card") in cards and (found.get("who"), found.get("sure")) == (who or (None, "unsure"))
    say(good, name, f"{found['card']}, {found['who'] or 'nobody'}, {found['sure']}" if good else describe(report))
    return found


def answer(question, reply, card):
    """Answers the app's question, or takes the answer back. Returns the report once it says this (None: no verdict)."""
    page.send(do="tell", scan_id=page.js("state.report.scan_id"), question=question, answer=reply)
    page.wait(f"the verdict {card}", 20, f"{FREE} && (state.report.problems[0]?.verdict?.card ?? null) === {json.dumps(card)}")
    return page.js("state.report")


def describe(report):
    found = [f"{p['rule_id']} ({p['severity']}: {p['technical']})" for p in report["problems"]]
    if judge := verdict(report):
        found.insert(0, f"verdict {judge['card']} ({judge['who']}, {judge['sure']})")
    return f"{report['status']}; {report['facts']}; {'; '.join(found) or 'no findings'}"[:900]


def healthy(name, report):
    good = not rules(report, "critical", "warning") and report["facts"]["internet"] is True
    return say(good, name, "good" if good else describe(report))


def network(kind, seconds=60):
    """Waits until the app itself has noticed this kind of connection."""
    page.wait(f"connection {kind}", seconds, f"phone && phone.connection === '{kind}'")


def focus():
    """The window that has the keys. Not from the whole of "dumpsys window": after a program hung, that begins for two hours
    with how everything was at that moment, and so with the window that had the keys then."""
    found = re.search(r"mCurrentFocus=Window\{\S+ \S+ ([^}]+)\}", sh("dumpsys window displays"))
    return found[1] if found else ""


def healthy_again():
    """Android needs a moment to join the Wi-Fi and to test it."""
    network("wifi", 90)
    try:
        page.wait("Android finds the internet", 90, "phone.internet === true")
    except TimeoutError as late:
        # If Android's own test failed at first, it waits longer and longer before the next one. Joining the Wi-Fi again
        # makes it test at once. Only if Android itself knows of no internet: if it does and our app doesn't, that's our fault.
        if trusted_by_android():
            raise TimeoutError(f"{late}, although Android itself has found it") from None
        print("      note: Android itself hasn't found the internet, and joins the Wi-Fi once more")
        sh("svc wifi disable")
        time.sleep(3)
        sh("svc wifi enable")
        network("wifi", 90)
        page.wait("Android finds the internet", 90, "phone.internet === true")
    time.sleep(2)


def trusted_by_android():
    """Whether Android says of its Wi-Fi that the internet can be reached there."""
    agents = sh("dumpsys connectivity").split("NetworkAgentInfo{")[1:]
    return any("Transports: WIFI" in agent[:4000] and "&VALIDATED" in agent[:4000] for agent in agents)


# ---- The tests ----
def first_picture():
    """How long our first picture took, from Android's log. If the start was disturbed, "am" doesn't tell it."""
    found = re.search(rf"Displayed {re.escape(APP)}/\S+.*?: \+(?=\d)(?:(\d+)m(?!s))?(?:(\d+)s)?(?:(\d+)ms)?", adb("logcat", "-d", "-b", "system,main"))
    if not found:
        return None
    minutes, seconds, rest = (int(part or 0) for part in found.groups())
    return (minutes * 60 + seconds) * 1000 + rest


def first_start():
    text = start()
    took = re.search(r"TotalTime: (\d+)", text)
    ms = int(took[1]) if took else first_picture()
    say(ms is not None and ms < 15000, "starts", f"{ms} ms on a cold emulator" + ("" if took else f" ({' / '.join(text.splitlines())[:300]})"))
    title = page.wait("a title", 20, "document.querySelector('main:not([hidden]) h1')?.textContent.replaceAll('\\u2060', '')")
    say(bool(title), "shows the welcome", title)
    began = time.time()
    page.send(do="settings", lang="en", welcomed=True)
    page.wait("the setting", 60, "state.settings.welcomed === true && state.settings.lang === 'en'")
    took = time.time() - began
    say(took < 10, "a setting is taken quickly", f"{took:.1f} s")
    state = page.js("state")
    say(state["platform"] == "android" and state["features"]["logins"] is False, "says it's a phone", state["features"])
    healthy_again()
    event = page.js("phone")
    say(event["internet"] is True and event["airplane"] is False and event["vpn"] is False, "the live line", event)


def checks():
    report = check(quick=False)
    healthy("a whole check of a healthy network", report)
    facts = report["facts"]
    say(str(facts["local_ip"]).startswith("10.0.2."), "its own address", facts["local_ip"])
    say(facts["dns_working"] is True and facts["connection"] == "wifi", "names and connection", facts)
    say(all(v == "good" for v in facts["path"].values()), "the way to the internet", facts["path"])
    stages = page.js("heard.filter((e) => e.type === 'check').map((e) => e.stage)")
    say(stages[:1] == ["computer"] and "firewall" not in stages, "the stages", stages)
    healthy("a quick check", check())


def arabic():
    page.send(do="settings", lang="ar")
    page.wait("Arabic", 10, "document.documentElement.dir === 'rtl'")
    say(page.js("/[\\u0600-\\u06ff]/.test(document.querySelector('main:not([hidden]) h1').textContent)"), "Arabic, from right to left")
    page.send(do="settings", lang="en")
    page.wait("English", 10, "document.documentElement.dir === 'ltr'")


def turned():
    page.js("window.mark = 1")
    count = page.js("state.checks.length")
    sh("settings put system accelerometer_rotation 0; settings put system user_rotation 1")
    try:
        wide = page.wait("the screen turns", 15, "innerWidth > innerHeight")
        sh("settings put system user_rotation 0")
        report = check(during=lambda: (time.sleep(1), sh("settings put system user_rotation 1")))
        healthy("turned in the middle of a check", report)
        say(wide and page.js("window.mark === 1") and page.js("state.checks.length") == count + 1, "the same page, one report more")
    finally:
        sh("settings put system user_rotation 0")


def left():
    def leave():
        sh("input keyevent KEYCODE_HOME")
        time.sleep(15)
        start(connect=False)

    healthy("left for 15 seconds in the middle of a check", check(during=leave))
    stages = page.js("heard.filter((e) => e.type === 'check').map((e) => e.stage)")
    say(True, "its stages", stages)


def dark():
    sh("cmd uimode night yes")
    try:
        time.sleep(3)
        page.connect()
        look = page.wait("dark", 15, "matchMedia('(prefers-color-scheme: dark)').matches")
        say(look and page.js("Boolean(state.report)"), "dark, with the report still there")
    finally:
        sh("cmd uimode night no")
        time.sleep(3)
        page.connect()


def killed():
    count = page.js("state.checks.length")
    sh(f"am force-stop {APP}")
    start()
    say(page.js("state.checks.length") == count and page.js("Boolean(state.report)"), "the report survives the end of the app")


def back():
    page.js("document.querySelector('[data-k=\"nav-more\"]').click()")
    page.wait("another tab", 5, "tab === 'more'")
    time.sleep(0.5)
    sh("input keyevent KEYCODE_BACK")
    page.wait("Back in the page", 10, "tab === 'home'")
    time.sleep(1)
    say(on_top() == APP, "Back stays in the app while something is open")
    sh("input keyevent KEYCODE_BACK")
    time.sleep(2)
    say(on_top() != APP, "Back then leaves the app", on_top())
    start()


def closed_door():
    """The page can't reach anything but the engines."""
    tries = {
        "fetch": "fetch('https://example.com/').then(() => 'open', () => 'closed')",
        "our own address": "fetch('/other').then(() => 'open', () => 'closed')",
        "a picture": "new Promise((r) => { const i = new Image(); i.onload = () => r('open'); i.onerror = () => r('closed'); i.src = 'https://example.com/a.png'; })",
        "a script": "new Promise((r) => { const s = document.createElement('script'); s.src = 'https://example.com/a.js'; s.onload = () => r('open'); s.onerror = () => r('closed'); document.head.append(s); })",
        # Android may answer with a window, which it closes at once or which is the page's own. What counts is that nothing
        # from outside is in it. When something is, its address can't be read.
        "a window": "(async () => { const w = window.open('https://example.com/'); if (!w) return 'closed';"
                    " await new Promise((r) => setTimeout(r, 2000)); if (w.closed) return 'closed'; let at;"
                    " try { at = w.location.href; } catch { at = 'somewhere else'; }"
                    " return w === window && at === location.href ? 'closed' : `open: ${at}, ${w === window ? 'our own' : 'another one'}`; })()",
        "cookies": "(() => { document.cookie = 'a=1'; return document.cookie ? 'open' : 'closed'; })()",
    }
    for name, code in tries.items():
        result = page.js(code)
        say(result == "closed", f"the page can't use {name}", result)
    page.js("location.href = 'https://example.com/'; 1")
    time.sleep(2)
    say(page.js("location.href") == "https://appassets.androidplatform.net/", "the page can't be replaced")


def visit(name, rule, damage, repair, severities=("critical", "warning"), kind=None, goal=None, card=None, after=lambda: None):
    """Breaks something, looks for exactly this problem, takes the app's way to the settings, repairs it, comes back.
    `after` puts back what the repair doesn't."""
    try:
        damage()
        if kind:
            network(kind)
        time.sleep(3)
        report = check(goal=goal)
        found = rules(report, *severities)
        if not say(found == [rule], f"{name}: only {rule}", found if found == [rule] else describe(report)):
            return
        if card:
            judged(f"{name}: the phone itself", report, card, who=("phone", "certain"))
        problem = next(p for p in report["problems"] if p["rule_id"] == rule)
        page.js("heard.length = 0")
        page.send(do="fix", finding_id=problem["finding_id"])
        page.wait("the question", 60, "heard.some((e) => e.type === 'question' && e.kind === 'visit' && e.steps.length)")
        page.send(do="answer", yes=True)
        # A panel can lie over the app without being the front activity.
        there = until("the settings", 20, lambda: on_top() != APP and on_top() or "Settings" in focus() and focus())
        say(True, f"{name}: opened", there)
        repair()
        time.sleep(4)
        come_back()
        try:
            event = page.wait("the visit's end", 120, "heard.find((e) => e.type === 'visited')")
        except TimeoutError as e:
            raise TimeoutError(f"{e}; since the tap: {page.js('heard.map((e) => e.stage || e.status || (e.text && e.text.en) || e.type)')}") from e
        say(event["status"] == "fixed", f"{name}: solved", event["status"])
        page.wait("the check afterwards", 240, f"{FREE} && state.report.scan_id > {report['scan_id']}")
        healthy(f"{name}: afterwards", page.js("state.report"))
    finally:
        try:
            repair()
        finally:
            after()
        come_back()
        page.wait("the app is free", 120, FREE)
        healthy_again()


def clock(shift):
    """Sets the clock this many seconds off."""
    now = int(time.time()) + shift
    text = sh(f"su 0 date @{now}")
    if abs(int(sh("date +%s") or 0) - now) > 60:
        raise RuntimeError(f"the clock can't be set here: {text}")


def airplane_mode():
    airplane = "cmd connectivity airplane-mode {}"
    visit("airplane mode", "phone_airplane_mode", lambda: sh(airplane.format("enable")), lambda: sh(airplane.format("disable")),
          kind="none", card="airplane")


def wrong_address():
    """An address set by hand that belongs to another network. The app's own hand puts it right in Android's Wi-Fi settings:
    the person has switched it on, and only says yes. Android reads its list of Wi-Fis when it starts, so the wrong address
    is written there while Android's upper half is stopped."""
    hand = f"{APP}/.Hand"
    store = until("the list of Wi-Fis", 20, lambda: next((f for f in (
        "/data/misc/apexdata/com.android.wifi/WifiConfigStore.xml", "/data/misc/wifi/WifiConfigStore.xml")
        if "AndroidWifi" in sh(f"su 0 cat {f}")), None))
    kept = sh(f"su 0 cat {store}")
    fixed = ('<string name="IpAssignment">STATIC</string>\n<string name="LinkAddress">192.168.77.50</string>\n'
             '<int name="LinkPrefixLength" value="24" />\n<string name="GatewayAddress">192.168.77.1</string>\n'
             '<string-array name="DNSServers" num="1">\n<item value="192.168.77.1" />\n</string-array>')
    broken, count = re.subn(r'<string name="IpAssignment">DHCP</string>', fixed, kept, count=1)
    if not count:
        not_tried("a wrong address", "this Android writes its Wi-Fis in another way")
        return
    file = Path(tempfile.mkdtemp()) / "store.xml"
    file.write_text(broken + "\n", encoding="utf-8", newline="\n")
    adb("push", str(file), "/data/local/tmp/store.xml", check=True)
    sh("svc data disable")
    sh("su 0 stop")
    time.sleep(3)
    sh(f"su 0 sh -c 'cat /data/local/tmp/store.xml > {store}'")
    sh("su 0 setprop sys.boot_completed 0; su 0 start")
    booted()
    sh("wm dismiss-keyguard; svc power stayon true; svc data disable")
    settled()
    if "192.168.77.50" not in until("an address", 60, lambda: re.findall(r"inet (\S+)/", sh("ip -4 addr show wlan0")), every=2):
        not_tried("a wrong address", f"Android didn't take it: {sh('ip -4 addr show wlan0')[-200:]}")
        sh("svc data enable")
        start()
        return
    sh(f"settings put secure enabled_accessibility_services {hand}; settings put secure accessibility_enabled 1")
    try:
        start()
        network("wifi", 90)
        report = check(goal="home")
        say("phone_fixed_address" in rules(report, "critical"), "a wrong address: found", describe(report))
        problem = next(p for p in report["problems"] if p["rule_id"] == "phone_fixed_address")
        say(problem["button"]["kind"] == "hand", "a wrong address: the app offers to do it", problem["button"])
        page.js("heard.length = 0")
        page.send(do="fix", finding_id=problem["finding_id"])
        question = page.wait("the question", 60, "heard.find((e) => e.type === 'question' && e.kind === 'hand')")
        say(question["allowed"] is True, "a wrong address: the hand is switched on")
        page.send(do="answer", yes=True)
        # From here on nobody touches the phone.
        event = page.wait("the end of it", 180, "heard.find((e) => e.type === 'visited')")
        log = [line[-60:] for line in adb("logcat", "-d", "-s", "NetworkApp").splitlines() if "The hand:" in line]
        if not say(event["status"] == "fixed", "a wrong address: repaired without a tap of the person", [event["status"], log]):
            return
        say(on_top() == APP, "a wrong address: the app is in front again", on_top())
        say("192.168.77.50" not in sh("ip -4 addr show wlan0"), "a wrong address: it's gone")
    finally:
        picture("wrong-address")
        sh("settings delete secure enabled_accessibility_services; settings put secure accessibility_enabled 0; svc data enable")
        adb("push", "/dev/null", "/data/local/tmp/store.xml")


def wifi_off():
    # Without a goal the app would first ask what should work, because there's a SIM card.
    visit("Wi-Fi off", "wifi_radio_software_off", lambda: sh("svc data disable; svc wifi disable"), lambda: sh("svc wifi enable"),
          kind="none", goal="home", card="home_wifi_off", after=lambda: sh("svc data enable"))


def mobile_data_off():
    visit("mobile data off", "phone_mobile_data_off", lambda: sh("svc wifi disable; svc data disable"), lambda: sh("svc data enable"),
          kind="none", goal="mobile", card="mobile_data_off", after=lambda: sh("svc wifi enable"))


def private_dns():
    visit("private DNS", "phone_private_dns_broken",
          lambda: sh("settings put global private_dns_specifier nobody.invalid; settings put global private_dns_mode hostname"),
          lambda: sh("settings put global private_dns_mode opportunistic; settings delete global private_dns_specifier"))


def wrong_clock():
    visit("the clock", "clock_not_synced", lambda: (sh("settings put global auto_time 0"), clock(7200)),
          lambda: (clock(0), sh("settings put global auto_time 1")))


def year_2010():
    """A phone whose battery was empty starts in an old year. Without internet nothing says what time it is, but it can't be
    a day from before the app was made."""
    sh("svc data disable; settings put global auto_time 0")
    try:
        cut()
        clock(1262347200 - int(time.time()))
        found = rules(check(), "critical", "warning")
        say("clock_not_synced" in found, "the year 2010, without internet", found)
    finally:
        clock(0)
        sh("settings put global auto_time 1")
        after_a_cut()


def mobile_data():
    """Not a fault: the app asks what should work, and doesn't frighten."""
    sh("svc wifi disable")
    try:
        network("mobile")
        time.sleep(3)
        report = check(goal="mobile")
        good = rules(report, "critical", "warning") == [] and not verdict(report)
        say(good, "mobile data is no alarm", rules(report, "critical", "warning", "info") if good else describe(report))
        say(report["facts"]["path"]["router"] == "unknown", "and has no router", report["facts"]["path"])
        found = judged("without a goal it asks for one", check(), "choose_goal")
        say((found.get("question") or {}).get("id") == "goal", "with two answers", found.get("question"))
        answer("goal", "mobile", None)
        answer("goal", None, "choose_goal")
        say(True, "takes the answer, and takes it back")
    finally:
        sh("svc wifi enable")
        healthy_again()


# ---- Who is at fault, on a network that is really cut ----
def mend():
    """Takes all our rules out of the emulator's firewall."""
    for tool in ("iptables", "ip6tables"):
        sh(f"for i in 1 2 3; do su 0 {tool} -w -D INPUT -j {CUT}; su 0 {tool} -w -D OUTPUT -j {CUT}; "
           f"su 0 {tool} -w -D OUTPUT ! -o lo -j {CUT}; done 2>/dev/null; "
           f"su 0 {tool} -w -F {CUT} 2>/dev/null; su 0 {tool} -w -X {CUT} 2>/dev/null")
    if CUT in sh("su 0 iptables -w -S; su 0 ip6tables -w -S"):
        raise RuntimeError("the emulator's network couldn't be mended")


def cut(router=False):
    """Nothing comes in any more from outside the home, like a dead line. With `router` nothing at all, like a frozen router.
    Only what comes in is dropped: our own packets leave as always, and Android stays in the Wi-Fi."""
    mend()
    # The app's talk with itself, adb, and the lease of the address go on.
    stay = ["-i lo", "-p tcp --dport 5555"]
    old = [*stay, "-p udp --dport 68", *([] if router else ["-s 10.0.2.0/24"])]
    new = [*stay, "-p icmpv6", "-p udp --dport 546", *([] if router else ["-s fe80::/10", "-s fec0::/10"])]
    for tool, kept in (("iptables", old), ("ip6tables", new)):
        firewall(tool, *(f"-A {CUT} {rule} -j RETURN" for rule in kept), f"-A {CUT} -j DROP", f"-I INPUT -j {CUT}")


def firewall(tool, *rules):
    """Makes our place in the emulator's firewall and puts these rules in."""
    text = sh(" && ".join(f"su 0 {tool} -w {step}" for step in (f"-N {CUT}", *rules)) + " && echo done")
    if "done" not in text.split():
        raise RuntimeError(f"the network can't be cut here ({tool}): {text[-200:]}")


def android_notices():
    """Android's own opinion can be from before the cut. The app asks it to look again. Android 14 took 121 seconds once."""
    page.wait("Android notices", 240, "phone.internet === false")


def after_a_cut():
    try:
        mend()
    finally:
        sh("svc data enable; svc wifi enable")
    healthy_again()


def line_down():
    """The router answers, and nothing behind it does. Only the light on the fibre box tells whose fault that is."""
    sh("svc data disable")
    try:
        cut()
        judged("the line is down: nobody is blamed yet", check(), "ask_light", "disagree")
        android_notices()
        report = check()
        found = judged("the line is down: asks for the light", report, "ask_light")
        say((found.get("question") or {}).get("id") == "light", "with a question", found.get("question"))
        path = report["facts"]["path"]
        say(path["router"] == "good" and path["internet"] == "bad", "the way stops behind the router", path)
        found = judged("a red light: the line", answer("light", "red", "fibre_cut"), "fibre_cut", who=("line", "certain"))
        say("LOS" in ((found.get("message") or {}).get("en") or ""), "with a message for the company", found.get("message"))
        judged("no red light: the company", answer("light", "fine", "company_light"), "company_light", who=("company", "probably"))
        judged("the answer taken back", answer("light", None, "ask_light"), "ask_light")
        mend()
        healthy("the line is back", check())
    finally:
        after_a_cut()


def router_silent():
    """The Wi-Fi is there, but the router says nothing: it's starting, or it's frozen. Android stays content with such a Wi-Fi
    for minutes, and that must not make the phone look guilty. So nothing here waits for Android to notice."""
    sh("svc data disable")
    try:
        cut(router=True)
        report = check()
        judged("a silent router: could be starting", report, "router_starting", who=("router", "unsure"))
        say(report["facts"]["path"]["phone"] == "good", "and the phone is fine", report["facts"]["path"])
        content = page.js("phone.internet")
        report = check(quick=False, seconds=420)
        judged("still silent after a wait: frozen", report, "router_frozen", who=("router", "probably"))
        say(page.js("heard.some((e) => e.stage === 'starting')"), "it said that it waits", f"Android was content before: {content}, after: {page.js('phone.internet')}")

        def starts():
            page.wait("the wait for the router", 60, "heard.some((e) => e.stage === 'starting')")
            time.sleep(8)
            mend()

        healthy("the router comes back during the wait", check(quick=False, during=starts, seconds=420))
    finally:
        after_a_cut()


class Router:
    """pretend_router.py on this computer, which is what the emulator sees at its router's address."""

    def __init__(self, family, away=20):
        self.log = Path(tempfile.mkdtemp()) / "router.txt"
        self.log.touch()
        self.program = subprocess.Popen([sys.executable, str(Path(__file__).with_name("pretend_router.py")), "--port", "80",
                                         "--family", family, "--password", SECRET, "--away", str(away), "--upnp", "--says", "10.0.2.2",
                                         "--log", str(self.log)],
                                        stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, encoding="utf-8")

    def __enter__(self):
        time.sleep(1)
        if self.program.poll() is not None:
            raise RuntimeError(f"no pretend router (android.yml opens port 80 for it): {self.program.stderr.read()[-200:]}")
        until("the pretend router", 10, lambda: self.count("back"))
        return self

    def __exit__(self, *_):
        self.program.terminate()
        self.program.wait(10)

    def count(self, line):
        return self.log.read_text(encoding="utf-8").splitlines().count(line)

    def asked_for(self):
        """The pages that somebody asked for, each once. Never what was sent with it."""
        return ", ".join(dict.fromkeys(line[4:] for line in self.log.read_text(encoding="utf-8").splitlines() if line.startswith("ask ")))[:400]

    def asked(self):
        """How often it got a wrong password, the right one, and a restart."""
        return self.count("login wrong"), self.count("login ok"), self.count("restart")


def answers_here(port):
    """For the log: whether the phone gets through to this computer. An ordinary program asks, not our app."""
    text = sh(f"(printf 'GET / HTTP/1.0\\r\\n\\r\\n'; sleep 2) | nc -w 5 10.0.2.2 {port}")
    print(f"      note: port {port} of this computer, asked from the phone's shell: {(text.splitlines() or ['no answer'])[0][:120]}")


def is_hidden():
    """Whether Android leaves the app out of screenshots and the list of recent apps. None if it can't be told here."""
    windows = [w for w in sh("dumpsys window windows").split("Window #") if f"{APP}/" in w.split("\n")[0]]
    flags = [found[1] for w in windows if (found := re.search(r"\bfl=([A-Z_ ]+)", w))]
    return any("SECURE" in f.split() for f in flags) if flags else None


def cut_off_at_home():
    """The line is dead, and a check says so. Returns the first problem."""
    cut()
    for _ in range(5):
        report = check()
        if verdict(report).get("card") != "disagree":
            break
        time.sleep(40)  # Android still thinks as before the cut, and isn't asked again at once.
    judged("the line is down, and the router answers", report, "ask_light")
    return report["problems"][0]


def press(what, *keys):
    """Taps the first of these buttons that is on the screen. The page takes no second tap for a moment."""
    time.sleep(2)
    chosen = ", ".join(f'[data-k="{key}"]:enabled' for key in keys)
    page.wait(f"a button: {what}", 30, f"""(() => {{ const place = document.querySelector('dialog[open]') || document;
        const b = place.querySelector({json.dumps(chosen)}); b && b.click(); return Boolean(b); }})()""")


def fill(password, remember):
    """Types into the sheet, as far as the page can tell."""
    typed = page.js(f"""(() => {{ const field = document.querySelector('dialog[open] [data-k="router-password"]');
        const keep = document.querySelector('dialog[open] [data-k="router-remember"]');
        field.value = {json.dumps(password)}; field.dispatchEvent(new Event('input', {{ bubbles: true }}));
        if (keep && keep.checked !== {json.dumps(remember)}) {{ keep.click(); }}
        return field.type === 'password' && (!keep || keep.checked === {json.dumps(remember)}); }})()""")
    if not typed:
        raise RuntimeError("the sheet doesn't take the password as it should")


def ask_to_restart(name, password=None, remember=True):
    """Taps the button, fills in the sheet, and says yes. Returns the question."""
    page.js("heard.length = 0")
    # After the verdict it stands behind "Fix it", with the other ways.
    time.sleep(2)
    page.js("""(() => { const all = document.querySelector('[data-k="big-ways"]:enabled');
        if (all && !document.querySelector('[data-k="second-restart"], [data-k="big-main"]')) { all.click(); } })()""")
    press("restart the router", "second-restart", "big-retype", "second-retry", "big-main")
    question = page.wait("the question about the restart", 90, "heard.find((e) => e.type === 'question' && e.kind === 'restart')")
    page.wait("the sheet", 20, "document.querySelector('dialog[open] .its')?.textContent === (question && question.router)")
    asks = page.js("Boolean(document.querySelector('dialog[open] [data-k=\"router-password\"]'))")
    if asks is not bool(password):
        raise RuntimeError(f"the sheet asks for a password: {asks}")
    if password:
        fill(password, remember)
        if is_hidden() is None:
            time.sleep(5)
        else:
            until("no picture of the password's sheet", 15, is_hidden)
            time.sleep(1)
        # Not kept if anything can be seen in it.
        # Some Androids give a black picture, others (14) none at all. That's a no only if it's the same twice while the
        # window is marked as secret. That pictures work otherwise is seen before and after the sheet.
        try:
            shown = colours(*screen())
            say(shown < 3, f"{name}: a picture of the password's sheet shows nothing", f"{shown} colours")
        except NoPicture as first:
            time.sleep(2)
            try:
                shown = f"{colours(*screen())} colours the second time"
            except NoPicture:
                shown = None
            say(first.refused and shown is None and is_hidden() is True,
                f"{name}: Android gives no picture of the password's sheet", shown or str(first))
    else:
        picture(f"{name}, the question")
    press("yes", "big-main")
    page.wait("the sheet closes", 20, "!document.querySelector('dialog[open]')")
    return question


class NoPicture(RuntimeError):
    """`refused`: Android's own command came back without a single byte."""

    def __init__(self, why, refused):
        super().__init__(why)
        self.refused = refused


def screen():
    """What a screenshot shows: width, height, and four bytes for each dot."""
    done = subprocess.run(["adb", "exec-out", "screencap 2>/dev/null"], capture_output=True, timeout=60)
    data = done.stdout
    width, height = struct.unpack_from("<2I", data) if len(data) > 16 else (0, 0)
    if not width or len(data) - width * height * 4 not in (12, 16):
        why = sh("screencap 2>&1 >/dev/null; echo ends with $?").strip()[-200:]
        raise NoPicture(f"no picture of the screen: {len(data)} bytes, {data[:80]!r}; {why}", done.returncode == 0 and not data)
    return width, height, data[-width * height * 4:]


def colours(width, height, dots):
    """How many colours are in the middle of the picture, without the bars that Android draws itself."""
    line = width * 4
    rows = (dots[y * line:(y + 1) * line] for y in range(height // 8, height * 7 // 8, 16))
    return len({row[x:x + 3] for row in rows for x in range(0, line, 16)})


def picture(name):
    """Keeps a picture of the screen, for people to look at. No password is ever on it: the sheet with one can't be taken."""
    width, height, dots = screen()
    line = width * 4
    part = lambda kind, data: struct.pack(">I", len(data)) + kind + data + struct.pack(">I", zlib.crc32(kind + data))
    rows = b"".join(b"\0" + dots[y * line:(y + 1) * line] for y in range(height))
    screens.mkdir(parents=True, exist_ok=True)
    file = screens / f"{len(list(screens.iterdir())) + 1:02} {name.replace(':', ',')}.png"
    file.write_bytes(b"\x89PNG\r\n\x1a\n" + part(b"IHDR", struct.pack(">2I5B", width, height, 8, 6, 0, 0, 0))
                     + part(b"IDAT", zlib.compress(rows, 6)) + part(b"IEND", b""))
    shown = colours(width, height, dots)
    say(shown > 5, f"a picture: {name}", f"{shown} colours")


def restarted(name, router, before, works=True):
    """The router is off after exactly one more restart, and the line comes back meanwhile, or doesn't."""
    until("the router goes off", 150, lambda: router.count("away") > before)
    if works:
        mend()
    say(router.count("away") == before + 1, f"{name}: the router restarts", router.asked())
    page.wait("the time that it takes so far", 60, "Boolean(document.getElementById('since')?.textContent)")
    picture(f"{name}, waiting")


def ends(name, status, words):
    """How it ends, and that the screen says so."""
    event = page.wait("the end of the restart", 420, "heard.find((e) => e.type === 'visited')")
    text = event["text"]["en"]
    say(event["status"] == status and re.search(words, text), f"{name}: {status}", text)
    page.wait("the app is free", 240, FREE)
    page.wait("the end on the screen", 20, f"document.querySelector('main:not([hidden])').textContent.replaceAll('\\u2060', '').includes({json.dumps(text)})")
    time.sleep(1)
    picture(f"{name}, the end")


def open_wifi():
    """The emulator's own Wi-Fi has no password. Anybody near could read what is sent there, so the app asks for no router's
    password, although it knows this router and restarting it would be the thing to do."""
    if android() < 31:
        not_tried("no password over an open Wi-Fi", "before version 12 Android doesn't tell whether a Wi-Fi is open")
        return
    try:
        sh("svc data disable")
        with Router("tenda") as router:
            answers_here(80)
            problem = cut_off_at_home()
            known = page.js("state.router_check")
            say(known.get("supported") is True, "it knows the router", known)
            say(not problem.get("restart") and (problem["button"] or {}).get("kind") != "restart", "an open Wi-Fi: no password is asked for", problem["button"])
            page.send(do="fix", finding_id=problem["finding_id"])
            time.sleep(10)
            say(router.asked() == (0, 0, 0), "and none was sent", router.asked())
    finally:
        after_a_cut()


def open_door():
    """From now on the emulator's Wi-Fi counts as one with a password."""
    sh(f"run-as {APP} touch {DOOR}")
    if DOOR not in sh(f"run-as {APP} ls {DOOR}").split():
        raise RuntimeError("the door for this test can't be opened")


@contextlib.contextmanager
def at_home_with(family):
    """A home with this router and no mobile data. At the end everything is as it was."""
    try:
        sh("svc data disable")
        open_door()
        with Router(family) as router:
            answers_here(80)
            yield router
    finally:
        sh("cmd connectivity airplane-mode disable")
        after_a_cut()


def offers_restart(problem, router):
    """Whether the app offers it. Without that everything after it would only wait for a question that never comes."""
    offered = (problem["button"] or {}).get("kind") == "restart"
    say(offered, "the app offers to restart the router", problem.get("restart"))
    if not offered:
        print(f"      what the app knows: {page.js('JSON.stringify([state.router_check, phone])')[:700]}")
        print(f"      asked of the router: {router.asked_for()}")
    return offered


def which_one(question, router):
    """Whether the router could say over UPnP which one it is. Only then the app keeps its password. That question goes to
    everybody on the network, and an emulator passes such ones on to nobody. So with our door open the app also asks the
    router's address."""
    known, asked = question["can_remember"], router.count("ask UPnP")
    if known or asked:
        say(known, "the router says which one it is, so its password can be kept", f"asked {asked} times")
    else:
        not_tried("the saved password and Android's Keystore", "the question which router it is never came through this emulator")
    return known


def restart_tenda():
    """The app signs in to a router and restarts it: a real login over the emulator's network, a real Keystore, and an
    app that is closed in the middle. The router's own log counts what it was asked."""
    with at_home_with("tenda") as router:
        problem = cut_off_at_home()
        if not offers_restart(problem, router):
            return
        say(is_hidden() is not True, "the app can be seen in the list of recent apps")
        picture("the offer")
        known = which_one(ask_to_restart("a wrong password", "not the password"), router)
        ends("a wrong password", "failed", "didn't accept the password")
        say(is_hidden() is not True, "and again after the password was sent")
        say(router.asked() == (1, 0, 0) and not page.js("state.router_check.saved"), "it was tried once, and isn't kept", router.asked())
        ask_to_restart("with the password", SECRET)
        restarted("with the password", router, 0)
        ends("with the password", "fixed", "internet works again")
        healthy("the internet after the restart", page.js("state.report"))

        problem = cut_off_at_home()
        say(problem["restart"]["saved"] is known, f"the password is kept: {known}", problem["restart"])
        question = ask_to_restart("closed in the middle", None if known else SECRET)
        restarted("closed in the middle", router, 1)
        sh(f"am force-stop {APP}")
        time.sleep(5)
        start()
        say(question["saved"] is known and page.js("Boolean(isBusy() || now) || state.history[0].status === 'fixed'"), "opened again, it goes on")
        page.wait("the end of the restart", 420, f"{FREE} && state.history[0].status !== 'started'")
        say(page.js("state.history[0].status") == "fixed", "closed in the middle: fixed", page.js("state.history[0]"))
        # With a saved password the app has looked inside by itself before it said anything.
        say(router.asked() == (1, 2 + known, 2), "one login for each restart and each look, and never one more", router.asked())
        nowhere()

        problem = cut_off_at_home()
        say(not problem["button"] and problem["restart"]["blocked"]["id"] == "twice", "not a third time today", problem["restart"])
        picture("not a third time today")

        # As new, and then the phone leaves the Wi-Fi in the middle.
        mend()
        as_new()
        problem = cut_off_at_home()
        say(problem["restart"]["saved"] is False, "a new start of everything forgets the password", problem["restart"])
        ask_to_restart("airplane mode in the middle", SECRET, remember=False)
        until("the router goes off", 150, lambda: router.count("away") > 2)
        sh("cmd connectivity airplane-mode enable")
        time.sleep(30)
        mend()
        sh("cmd connectivity airplane-mode disable")
        ends("airplane mode in the middle", "fixed", "internet works again")
        say(router.asked() == (1, 3 + 2 * known, 3), "still one restart for each yes", router.asked())
        say(not page.js("state.router_check.saved"), "and the password isn't kept, as wished")
        nowhere()


def as_new():
    """The app forgets everything, also our door."""
    sh(f"pm clear {APP}")
    start()
    page.send(do="settings", lang="en", welcomed=True)
    page.wait("the setting", 10, "state.settings.welcomed === true && state.settings.lang === 'en'")
    open_door()
    healthy_again()


def restart_tplink():
    """A router that encrypts everything, and a line that stays dead the first time: the app has to say that it didn't help.
    Then the app is closed, and the password comes back out of Android's Keystore."""
    with at_home_with("tplink") as router:
        problem = cut_off_at_home()
        if not offers_restart(problem, router):
            return
        picture("the offer")
        question = ask_to_restart("a wrong password", "not the password")
        say(question["router"] == "TP-Link TL-WR840N", "it says which router it means", question["router"])
        known = which_one(question, router)
        ends("a wrong password", "failed", "didn't accept the password")
        say(router.asked() == (1, 0, 0) and router.count("away") == 0, "one login, and nothing was restarted", router.asked())
        ask_to_restart("no help", SECRET)
        restarted("no help", router, 0, works=False)
        ends("no help", "no-help", "still no internet")
        # It didn't help, so with the password that it now has the app has looked inside for the reason.
        say(router.asked() == (1, 1 + known, 1), "one more login, one restart, and one look", router.asked())
        nowhere()

        sh(f"am force-stop {APP}")
        start()
        problem = cut_off_at_home()
        if not offers_restart(problem, router):
            return
        say(problem["restart"]["saved"] is known, f"the password is kept after the app was closed: {known}", problem["restart"])
        question = ask_to_restart("the saved password" if known else "again", None if known else SECRET)
        say(question["saved"] is known, f"it isn't asked for again: {known}")
        restarted("the second time", router, 1)
        ends("the second time", "fixed", "internet works again")
        healthy("the internet after the restart", page.js("state.report"))
        # With a saved password the app has looked inside by itself before it said anything.
        say(router.asked() == (1, 2 + 2 * known, 2), "one login for each restart and each look, and never one more", router.asked())
        nowhere()


def nowhere():
    """The router's password is in none of the app's files, and Android's log doesn't have it."""
    forms = [SECRET, base64.b64encode(SECRET.encode()).decode(), hashlib.md5(SECRET.encode()).hexdigest()]
    found = sh(f"run-as {APP} grep -rliF " + " ".join(f"-e '{form}'" for form in forms) + " . 2>/dev/null")
    works = sh(f"run-as {APP} grep -rlF -e 'SQLite format 3' . 2>/dev/null")
    say("network_cache.db" in works and not found, "the password is in no file of the app", found or "looked through all")
    text = adb("logcat", "-d", "-b", "all", timeout=120).lower()
    say(not any(form.lower() in text for form in forms), "nor in Android's log")


def shut_out():
    """The phone itself keeps our app offline, and the network is fine. Then neither the router nor the company is blamed."""
    uid = re.search(r"\buid:(\d+)", sh(f"pm list packages -U {APP}"))[1]

    def kept_out(name):
        report = check()
        judged(name, report, "kept_out", who=("phone", "probably"))
        say(report["facts"]["path"]["phone"] == "bad" and report["facts"]["path"]["router"] == "unknown", "and the way stops at the phone", report["facts"]["path"])

    try:
        # Like the firewall that some makers build in: only our app is refused, and Android's own list doesn't have it.
        for tool in ("iptables", "ip6tables"):
            firewall(tool, f"-A {CUT} -m owner --uid-owner {uid} -j DROP", f"-I OUTPUT ! -o lo -j {CUT}")
        kept_out("a firewall for our app only")
        mend()
        healthy("our app is allowed again", check())
        if android() < 34:
            return
        # Android's own switch for one app.
        text = sh(f"cmd connectivity set-chain3-enabled true; cmd connectivity set-package-networking-enabled false {APP}")
        if "false" not in sh(f"cmd connectivity get-package-networking-enabled {APP}"):
            print(f"      note: this Android has no switch for one app ({text[:120]})")
            return
        kept_out("Android's own switch for one app")
        allow()
        healthy_again()
        healthy("our app is allowed again by Android", check())
    finally:
        allow()
        after_a_cut()


def allow():
    """Android's own switch for one app is as it was."""
    if android() >= 34:
        sh(f"cmd connectivity set-package-networking-enabled true {APP}; cmd connectivity set-chain3-enabled false")


def signal(profile, wanted):
    """Sets the signal of the mobile tower, 0 (none) to 4 (great), and waits until Android has noticed. It sometimes begins
    with a weak one by itself."""
    level = lambda: max(map(int, re.findall(r"\blevel=(\d)", sh("dumpsys telephony.registry | grep -m 1 mSignalStrength="))), default=-1)
    adb("emu", "gsm", "signal-profile", str(profile))
    try:
        until("the signal", 30, lambda: level() in wanted, every=2)
    except TimeoutError:
        print(f"      note: the signal should be one of {wanted}, and Android says {level()}")
    time.sleep(3)


def mobile_down():
    """Mobile data is on, and nothing gets through. That can be the signal, the bundle or the company."""
    sh("svc wifi disable")
    try:
        network("mobile")
        signal(4, (2, 3, 4))
        cut()
        judged("mobile data is dead: nobody is blamed for sure", check(goal="mobile"), "mobile_down", who=("mobile", "unsure"))
        signal(0, (0, 1))
        report = check(goal="mobile")
        if verdict(report).get("card") == "mobile_down":
            print("      note: this emulator didn't pass on the weak signal")
        else:
            judged("a weak signal", report, "mobile_no_signal", "mobile_weak", who=("signal", "probably"))
    finally:
        adb("emu", "gsm", "signal-profile", "4")
        after_a_cut()


def wifi_name():
    sh("cmd location set-location-enabled true")
    say(page.js("phone.permissions.wifi_name") == "ask" and page.js("phone.wifi") is None, "no name without permission")
    page.send(do="ask_permission", what="wifi_name")
    until("Android's question", 20, lambda: "permission" in on_top().lower() or "permission" in focus().lower())
    say(True, "Android asks", focus())
    sh(f"pm grant {APP} android.permission.ACCESS_COARSE_LOCATION; pm grant {APP} android.permission.ACCESS_FINE_LOCATION")
    come_back()
    page.connect()
    page.send(do="show")
    page.wait("the permission", 20, "phone.permissions.wifi_name === 'granted'")
    page.wait("the name", 20, "phone.wifi")
    say(page.js("phone.wifi") == "AndroidWifi", "the Wi-Fi's name", page.js("phone.wifi"))
    healthy("a check with the name", check())
    # Android ends the app when a permission is taken away.
    sh(f"pm revoke {APP} android.permission.ACCESS_FINE_LOCATION; pm revoke {APP} android.permission.ACCESS_COARSE_LOCATION")
    start()
    page.wait("the permission is gone", 20, "phone && phone.permissions.wifi_name !== 'granted'")
    say(True, "works on without the permission", page.js("phone.permissions"))


def other_screens():
    for name, command in {"sharing": {"do": "share_report"}, "saving": {"do": "save_report"},
                          "the app's settings": {"do": "open", "what": "app_settings"}}.items():
        page.send(**command)
        top = until(name, 20, lambda: on_top() != APP and on_top())
        say(True, f"{name} opens", top)
        time.sleep(1)
        come_back()
    say(page.js(FREE), "nothing hangs after these")
    for command in ("not json", "[]", "{}", '{"do":"open","what":"router","address":"http://example.com"}', '{"do":"restore","scan_id":1}', "x" * 70000):
        page.js(f"window.ipc.postMessage({json.dumps(command)})")
    time.sleep(2)
    say(on_top() == APP and page.js("1") == 1, "nonsense does no harm")


def page_crash():
    """The part that draws the page dies. The app makes a new one."""
    before = pid()
    try:
        page.socket.settimeout(5)
        page.command("Page.crash")
    except (OSError, ConnectionError):
        pass
    time.sleep(3)
    page.connect()
    say(pid() == before and page.js("Boolean(state.report)"), "a new page after a crash of the old one")


def log(name):
    text = adb("logcat", "-d", "-v", "threadtime")
    crashes = [line for line in text.splitlines() if re.search(r"FATAL EXCEPTION|Fatal signal|ANR in", line)]
    ours = crashes_of_ours()
    say(not ours, f"{name}: no crash", "" if not ours else crashes[:4] + ours[:4])
    spoken = [line for line in text.splitlines() if re.search(r"\bNetworkApp\b", line)]
    telling = [line for line in spoken if re.search(r"\d+\.\d+\.\d+\.\d+|AndroidWifi", line)]
    say(not telling, f"{name}: no names or addresses in the log", telling[:3] or f"{len(spoken)} lines")


def screen_text():
    sh("rm -f /sdcard/screen.xml; uiautomator dump /sdcard/screen.xml", timeout=90)
    try:
        screen = ElementTree.fromstring(sh("cat /sdcard/screen.xml"))
    except ElementTree.ParseError:
        return ""  # Nothing could be read this time.
    return " | ".join(text for part in screen.iter() for text in (part.get("text"), part.get("content-desc")) if text)


def release(apk):
    """What customers get, but for the signature: starts, has no test door, and doesn't look for the pretend server. An app
    that knows its server asks it ten seconds after the start (sync_stories.py)."""
    with sync_stories.Server(sync_stories.newer()) as server:
        install(apk)
        start(connect=False)
        began = time.time()
        text = until("words on the screen", 60, lambda: (t := screen_text()) and re.search("Your network, in light|شبكتك، مرسومة بالضوء|العربية", t) and t, every=2)
        say(True, "the release build shows its page", text[:120])
        time.sleep(max(0.0, 30 * patience - (time.time() - began)))
        say(pid() != "" and server.asked == [], "the release build asks no pretend server", server.asked)
    say("not debuggable" in sh(f"run-as {APP} ls"), "the release build is closed")
    if sh("getprop ro.debuggable") == "1":
        say(True, "its test door can't be judged here", "this is a test build of Android, which opens that door in every app")
    else:
        say(not test_door(), "the release build has no test door")
    log("release build")


def test_door():
    return f"webview_devtools_remote_{pid()}" in sh("cat /proc/net/unix")


def like_in_shops(folder):
    """On an Android that isn't a test build. The debug build comes first, to see that a test door would be noticed."""
    say(sh("getprop ro.debuggable") == "0", "an Android as in shops", sh("getprop ro.build.type"))
    with sync_stories.Server(sync_stories.newer()) as server:
        install(folder / "emulator-debug.apk")
        start(connect=False)
        until("the debug build's test door", 60, test_door)
        say(True, "the debug build has a test door")
        until("the debug build asks the pretend server", 90, lambda: server.asked)
        say(True, "and asks the pretend server", server.asked)
    release(folder / "emulator-release.apk")


def old_webview():
    start(connect=False)
    text = until("the plain screen", 40, lambda: (t := screen_text()) and "too old" in t and t, every=2)
    say(pid() != "" and "قديم" in text, "an old WebView gets a plain screen, in both languages", text[:200])
    log("old WebView")


def our_server():
    """The stories of sync_stories.py need the pretend server on this computer."""
    with sync_stories.Server():
        answers_here(pretend_server.PORT)


def knows_model(file, name):
    """The app starts anew and knows this one model, which the pretend server has."""
    facts = {"id": name, "name": "A model for tests", "file": f"{name}.litertlm", "size": len(file), "sha256": hashlib.sha256(file).hexdigest(),
             "urls": [f"http://10.0.2.2:{pretend_server.PORT}/{name}.litertlm"], "runtime": "0.21.0", "speaks": "letter-1", "ram_mb": 1000,
             "free_ram_mb": 100, "api": 29, "spare_mb": 50, "load_s": 60, "answer_s": 30, "licence": "apache-2.0", "shown": "everybody"}
    with tempfile.NamedTemporaryFile("w", suffix=".json") as list_of_one:
        json.dump({"format": 1, "models": [facts]}, list_of_one)
        list_of_one.flush()
        adb("push", list_of_one.name, "/data/local/tmp/test-models.json", check=True)
    sh(f"am force-stop {APP}; chmod 644 /data/local/tmp/test-models.json; run-as {APP} cp /data/local/tmp/test-models.json no_backup/data/")
    start()
    page.wait("the app knows a model", 30, "state.ai")


def process_of_model():
    return sh(f"pidof {APP}:ai")


def a_model():
    """The real library loads a real file in a process of its own, and its answer picks the steps of an auto fix. The file is
    tiny and always says "B". A file full of nonsense, and the end of that process, do no harm to the app."""
    tiny = (Path(__file__).parents[1] / "ai/tiny.litertlm").read_bytes()
    nonsense = bytes(range(256)) * 4000
    try:
        with sync_stories.Server() as server:
            server.files = {"/nonsense-1.litertlm": nonsense}
            sh(f"pm grant {APP} android.permission.POST_NOTIFICATIONS")  # Otherwise Android's question lies over the app.
            knows_model(nonsense, "nonsense-1")
            before = pid()
            page.send(do="ai", what="get")
            page.wait("a file full of nonsense", 240, "['too_slow', 'broken', 'ready'].includes(state.ai.state)")
            say(page.js("state.ai.state") == "too_slow", "a file full of nonsense isn't used", page.js("state.ai"))
            say(pid() == before != "", "and the app goes on")
            knows_model(tiny, "tiny-1")
            server.files, server.slow = {"/tiny-1.litertlm": tiny}, 15  # Seconds: time enough to leave the app.
            page.send(do="ai", what="get")
            until("the service that goes on loading", 30, lambda: "isForeground=true" in sh(f"dumpsys activity services {APP}/.LoadService"))
            sh("input keyevent KEYCODE_HOME")
            until("it's loaded while the app isn't on the screen", 240, lambda: "tiny-1.litertlm\n" in sh(f"run-as {APP} ls no_backup/data/model") + "\n")
            until("that service ends", 240, lambda: "LoadService" not in sh(f"dumpsys activity services {APP}"))
            say(True, "the loading and the trial go on while the app isn't on the screen")
            come_back()
            page.connect()
            page.send(do="show")
            page.wait("the model passes its trial", 60, "['too_slow', 'broken', 'ready'].includes(state.ai.state)")
            say(page.js("state.ai.state") == "ready", "the library loads a model on this phone and it answers", page.js("state.ai"))
            until("its process ends", 20, lambda: not process_of_model())
            say(pid() != "", "its memory is free again")
        sh("svc data disable")
        cut()
        check()  # Only a check asks Android to look again.
        android_notices()
        report = check()
        problem = report["problems"][0]["finding_id"]
        page.js("heard.length = 0")
        page.send(do="auto", finding_id=problem)
        page.wait("the question", 20, "heard.some((e) => e.type === 'question' && e.text)")
        page.send(do="answer", yes=True)
        picked = "state.run.steps.at(-1).picked"
        page.wait("the first step", 120, f"state.run && state.run.running && {picked}.length > 0")
        run = page.js("state.run")
        say((run["by"], run["steps"][-1]["picked"][0]["id"]) == ("tiny-1", "wait:line"), "the model picks the step, not the rule",
            f"{run['by']}: {[step['id'] for step in run['steps'][-1]['picked']]}")
        # As if it crashed. The app doesn't notice before it asks the next time.
        process = process_of_model()
        if process:
            sh(f"su 0 kill -9 {process}")
        page.send(do="auto_stop")
        page.wait("the auto fix ends", 60, f"{FREE} && state.run && !state.run.running")
        say(pid() != "" and page.js("state.run.end.kind") == "stopped", "the app goes on without that process", page.js("state.run.end"))
    finally:
        sh(f"run-as {APP} rm -f no_backup/data/test-models.json; rm -f /data/local/tmp/test-models.json")
        after_a_cut()


def booted():
    """The emulator says it's ready some time before it is."""
    until("the start of Android", 180, lambda: sh("getprop sys.boot_completed") == "1" and "package:" in sh("pm path android"), every=2)
    try:
        until("the home screen", 90, lambda: re.search("launcher", on_top(), re.I), every=3)
    except TimeoutError:
        print(f"      note: no home screen, in front is {on_top() or focus() or 'nothing'}")


def settled():
    """A new phone is busy with itself for minutes, and joins its Wi-Fi late. Nothing here is a test of our app."""
    began = time.time()
    busy = lambda: number(sh("cat /proc/loadavg"))
    try:
        if android() >= 30:
            until("Android's own Wi-Fi", 180, lambda: re.search('Wifi is connected to|"AndroidWifi"', sh("cmd wifi status")), every=3)
        until("a calm phone", 120, lambda: busy() < 6, every=5)
    except TimeoutError as e:
        print(f"      note: {e}; {wifi_state()}")
    print(f"      note: ready {time.time() - began:.0f} s after its start, load {busy()}, Android is up for {sh('cut -d. -f1 /proc/uptime')} s")
    # Our app isn't even installed yet.
    hung = sh("dumpsys window lastanr | grep -E 'at fault|Reason|mCurrentFocus'")
    print("".join(f"      note: Android itself hung before: {line.strip()[:240]}\n" for line in hung.splitlines()), end="")


def install(apk):
    """Again and again for a while: a phone that was just started has no room for apps yet."""
    adb("uninstall", APP)
    end, text = time.time() + 180, ""
    while "Success" not in text:
        if time.time() > end:
            raise RuntimeError(f"it can't be installed: {re.sub(r'(?m)^\s+at .*\n?', '', text)[:300]}")
        time.sleep(5 if text else 0)
        text = adb("install", "-r", str(apk), timeout=180)
    adb("logcat", "-b", "all", "-c")


def put_back():
    """So that the next test starts from a good place."""
    try:
        mend()
    except RuntimeError as e:
        print(f"      note: {e}")
    allow()
    adb("emu", "gsm", "signal-profile", "4")
    sh("cmd connectivity airplane-mode disable; svc wifi enable; svc data enable")
    sh("settings put global private_dns_mode opportunistic; settings delete global private_dns_specifier; settings put global auto_time 1")
    sh(f"am force-stop {APP}")
    start()


def run(test, again=True):
    """One test. It runs a second time only if Android ended the app because of Google's services, and not after a crash."""
    ends, crashes, notes = ends_from_outside(), len(crashes_of_ours()), notes_of_hangs()
    try:
        test()
    except Exception as e:
        time.sleep(2)  # The log comes a little later.
        outside = ends_from_outside() - ends
        if again and outside and len(crashes_of_ours()) == crashes:
            print(f"      note: Google's services died, and Android ended our app with them. {test.__name__} runs once more")
            print(f"      {min(outside)[:220]}")
            put_back()
            run(test, again=False)
            return
        say(False, test.__name__, f"{type(e).__name__}: {e}")
        why()
        if len(crashes_of_ours()) > crashes:
            hangs(notes)
        put_back()


def quiet_graphics():
    """Android 17 colours the line of its gestures by what lies under it, and this emulator's graphics service dies of that
    (surfaceflinger, RegionSampling), and all of Android with it. android.yml makes a phone with buttons of its own, so that
    there's no such line. If that didn't work, three buttons on the screen are the next best thing."""
    own = sh("getprop qemu.hw.mainkeys")
    print(f"      note: buttons of its own: {own or 'not said'}")
    if own != "1":
        sh("cmd overlay enable-exclusive --category com.android.internal.systemui.navbar.threebutton")
    sh("locksettings set-disabled true")  # The clock on the lock screen may do the same.
    time.sleep(5)


def emulator_version():
    """Google changes the emulator every few weeks, and what it can do. Two files of it tell the version."""
    folder = Path(os.environ.get("ANDROID_HOME", "."), "emulator")
    for name, words in {"source.properties": r"Pkg\.Revision\s*=\s*(\S+)",
                        "package.xml": r"<revision><major>(\d+)</major><minor>(\d+)</minor><micro>(\d+)</micro>"}.items():
        if (folder / name).exists() and (found := re.search(words, (folder / name).read_text(encoding="utf-8", errors="replace"))):
            return ".".join(found.groups())
    return "unknown"


def main():
    global patience, screens
    folder, only = Path(sys.argv[1]), "".join(sys.argv[2:])
    screens = folder / "screens"
    booted()
    if android() >= 37:
        patience = 2
        quiet_graphics()
    found = re.search(r"Current WebView package.*\(([\w.]+), (\d+)\.", sh("dumpsys webviewupdate"))
    version = int(found[2]) if found else 0
    say(android() > 0, "Android", described(version))
    say(version > 0, "WebView", version)
    sh("svc power stayon true; wm dismiss-keyguard; settings put global hide_error_dialogs 1")
    settled()
    if only == "release":
        like_in_shops(folder)
        return
    install(folder / "emulator-debug.apk")
    if version < OLDEST_WEBVIEW:
        old_webview()
        not_tried("the app itself", f"WebView {version} on this image is older than {OLDEST_WEBVIEW}. Only the screen that asks for an update ran")
        return
    first_start()
    routers = {"tenda": restart_tenda, "tplink": restart_tplink}
    tests = [routers[only]] if only else [
        checks, arabic, turned, left, dark, killed, back, closed_door, mobile_data, mobile_data_off, airplane_mode, wifi_off,
        private_dns, wrong_clock, line_down, year_2010, router_silent, open_wifi, shut_out, mobile_down, wifi_name, other_screens, page_crash,
        our_server, *sync_stories.tests(sys.modules[__name__]), a_model, wrong_address]
    for test in tests:
        run(test)
    log("the whole run")
    if not only:
        release(folder / "emulator-release.apk")


def described(version):
    return f"{android()}, {sh('getprop ro.product.model')}, image {sh('getprop ro.build.version.incremental')}, emulator {emulator_version()}, WebView {version}"


def ending():
    """The last line. It never says "all passed" if something couldn't be tried."""
    if failed:
        return f"{len(failed)} failed: {', '.join(failed)}" + (f". NOT TRIED: {', '.join(untried)}" if untried else "")
    return f"what ran here passed. NOT TRIED: {', '.join(untried)}" if untried else "all passed"


if __name__ == "__main__":
    try:
        main()
    except Exception as e:
        say(False, "the run stopped", f"{type(e).__name__}: {e}")
        why()
    print(ending())
    sys.exit(1 if failed else 0)
