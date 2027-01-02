"""The phone in circle.py. `Real` is the app's own engine (rust/tests/phone/bridge.rs, built with the feature `test-server`): this script only
plays Android, the network, the clock and the person. `Pretend` does in Python what the plan says a phone does, for trying the server without it."""

import base64
import json
import os
import queue
import re
import subprocess
import threading
import time
from datetime import timedelta
from pathlib import Path

import httpx
from conftest import A2_RULES, RUST

from app import cards

# Everything here must never arrive at the server.
MARKERS = {"wifi": "MarkerWifi", "bssid": "0a:1b:2c:3d:4e:5f", "neighbour": "MarkerNeighbour", "device": "MARKER-LAPTOP", "gateway": "192.168.77.1",
           "address": "192.168.77.23", "wan": "100.64.99.7", "serial": "MARKERSERIAL42", "firmware": "MARKERFIRMWARE", "password": "MarkerPassword7!", "router_id": "abcdef0123456789"}


def merge(a, b):
    return {k: merge(a[k], b[k]) if k in a and k in b else b.get(k, a.get(k)) for k in {**a, **b}} if isinstance(a, dict) and isinstance(b, dict) else b


# ---- The app's own engine ----

ROUTER = {"brand": "TP-Link", "model": "TL-WR840N", "firmware": MARKERS["firmware"], "family": "tplink_gdpr", "certain": True, "supported": True, "id": MARKERS["router_id"],
          "evidence": [f"UPnP says {MARKERS['serial']}"]}
GOOD = {
    "api": 36, "lang": "en", "airplane": False, "wifi_on": True, "auto_time": True, "checked": "wifi", "default": "wifi", "network": "432902426637", "vpn": False,
    "metered": False, "data_saver": False, "blocked": False, "validated": True, "captive": False, "stage_ms": 1, "location": "granted", "look": "fresh",
    "link": {"interface": "wlan0", "address": MARKERS["address"], "prefix": 24, "gateway": MARKERS["gateway"], "dns": [MARKERS["gateway"]],
             "dhcp_server": MARKERS["gateway"], "fixed_address": False, "mtu": 1500, "private_dns_name": None, "proxy": None},
    "wifi": {"ssid": f"{MARKERS['wifi']} 5G", "rssi": -61, "frequency": 5180, "link_mbps": 390, "rx_mbps": 433, "standard": "802.11ac", "open": False},
    "networks": [{"ssid": s, "bssid": MARKERS["bssid"], "frequency": 2437, "rssi": -60, "capabilities": "[WPA2]"} for s in (MARKERS["wifi"], MARKERS["neighbour"])],
    "found": {
        "gateway_latency": {"target": MARKERS["gateway"], "sent": 10, "received": 10, "loss_percent": 0, "avg_ms": 4, "jitter_ms": 2, "answers_tcp": True},
        "internet": {"reachable": True, "checks": []}, "dns_resolution": {"servers_tested": [{"server": MARKERS["gateway"], "working": True}], "any_working": True, "raw_working": True},
        "captive_portal": {"portal_detected": False, "status_code": 204, "error": None}, "clock_drift": {"synchronized": True, "offset_seconds": 1}, "throughput": {"mbps": 21.5},
        "pool_usage": {"subnet": "192.168.77.0/24", "percent_used": 2.4, "used": 6, "total_usable": 254},
        "devices": [{"ip": f"192.168.77.{n}", "mac": MARKERS["bssid"], "vendor": None, "hostname": MARKERS["device"], "open_ports": []} for n in (1, 23, 40)], "router": ROUTER}}
DOWN = merge(GOOD, {"validated": False, "router_plays": {"password": MARKERS["password"], "states": ["back", "silent", "silent", "back"]}, "found": {
    "internet": {"reachable": False}, "dns_resolution": {"any_working": False, "raw_working": False}, "captive_portal": {"status_code": None, "error": "x"},
    "clock_drift": {"synchronized": None, "offset_seconds": None}, "throughput": {"mbps": None}}})


class Real:
    name = "the app's own engine"
    _program = None

    @classmethod
    def build(cls):
        done = subprocess.run(["cargo", "test", "--locked", "--lib", "--no-default-features", "--features", "test-server", "--no-run", "--message-format=json"],
                              cwd=RUST, stdout=subprocess.PIPE, text=True)
        if done.returncode:
            raise SystemExit("The engine doesn't build.")
        made = [json.loads(line) for line in done.stdout.splitlines() if line.startswith("{")]
        cls._program = [m["executable"] for m in made if m.get("executable") and m["target"]["name"] == "phone"][-1]

    def __init__(self, folder: Path, server: str | None, keys: str, clock):
        if not self._program:
            self.build()
        self._folder, self._server, self._keys, self.clock, self._down = folder, server, keys, clock, False
        folder.mkdir(exist_ok=True)
        self._start()

    def _start(self):
        env = {k: v for k, v in os.environ.items() if not k.startswith("A7_")}
        env |= {"SEAM_FOLDER": str(self._folder), **({"A7_SERVER": self._server, "A7_KEYS": self._keys} if self._server else {})}
        self._engine = subprocess.Popen([self._program, "bridge::bridge", "--ignored", "--exact", "--nocapture"], env=env, stdin=subprocess.PIPE,
                                        stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True)
        self._events, self.state, self.router = queue.Queue(), {}, []
        threading.Thread(target=self._listen, args=(self._engine, self._events), daemon=True).start()
        self._facts()
        self._wait(lambda e: e.get("ready"))
        self._say({"signal": "started"}), self._say({"signal": "resumed"})
        self._do(do="settings", welcomed=True)

    def _listen(self, engine, events):
        for line in engine.stdout:
            if "{" in line:
                said = json.loads(line[line.index("{"):])
                events.put(said.get("event", said))

    def _say(self, line):
        self._engine.stdin.write(json.dumps(line) + "\n")
        self._engine.stdin.flush()

    def _facts(self):
        self._say({"facts": {**(DOWN if self._down else GOOD), "clock": self.clock.isoformat().replace("+00:00", "Z")}})

    def _wait(self, test, seconds=60):
        end = time.monotonic() + seconds
        while time.monotonic() < end:
            try:
                event = self._events.get(timeout=1)
            except queue.Empty:
                continue
            if event.get("type") == "state":
                self.state = event
            if "router" in event and len(event) == 1:
                self.router.append(event["router"])
            if event.get("type") == "error":
                raise AssertionError(f"the app says: {event}")
            if test(event):
                return event
        raise AssertionError(f"the engine didn't go on. The last state: {json.dumps(self.state)[:1500]}")

    def _do(self, **command):
        self._say(command)
        return self._wait(lambda e: e.get("type") == "state" and not e["busy"])

    def close(self):
        self._engine.kill()
        self._engine.wait()

    def later(self, **time_):
        self.clock += timedelta(**time_)
        self._facts()

    def reopen(self):
        self.close()
        self._start()
        self._do(do="show")

    def _verdict(self):
        problems = (self.state.get("report") or {}).get("problems") or [{}]
        return problems[0].get("verdict") or {}

    def check(self, down: bool) -> str | None:
        self._down = down
        self._facts()
        # The open app also draws its page by itself, so only the report of a new check counts.
        scan = lambda state: (state.get("report") or {}).get("scan_id")
        before = scan(self.state)
        self._say({"do": "check"})
        self._wait(lambda e: e.get("type") == "state" and not e["busy"] and scan(e) != before)
        return self._verdict().get("card")

    def answer_light(self, answer: str) -> str | None:
        self._do(do="tell", scan_id=self.state["report"]["scan_id"], question="light", answer=answer)
        return self._verdict().get("card")

    def title(self) -> str:
        return self.state["report"]["problems"][0]["title"]["en"]

    def restart_router(self):
        self._say({"do": "fix", "finding_id": self.state["report"]["problems"][0]["finding_id"]})
        self._wait(lambda e: e.get("type") == "question" and e.get("text"))
        self._say({"do": "answer", "yes": True, "password": MARKERS["password"], "name": "admin", "remember": False})
        self._wait(lambda e: e.get("type") == "state" and not e["busy"], 120)
        assert "restart" in self.router

    def agree(self):
        self._do(do="share", yes=True)
        assert self.state["help"]["share"] is True

    def what_helped(self, word: str) -> str:
        question = self.state["help"]["question"]
        self._do(do="case_answer", case=question["case"], answer=word)
        return question["kind"]

    def cards_version(self) -> int | None:
        self._do(do="show")
        return self.state["help"]["library"]["version"] if self.state.get("help") else None

    def wait_for_cards(self, version: int):
        for _ in range(60):
            if self.cards_version() == version:
                return
            time.sleep(1)
        raise AssertionError(f"the phone still has the cards of version {self.cards_version()}, not {version}")

    def report(self) -> str:
        """The report as the person sees it, without the numbers and times that every check has anew."""
        def clean(x):
            if isinstance(x, dict):
                return {k: clean(v) for k, v in x.items() if k not in ("scan_id", "finding_id", "created_at", "scanned_at", "checked_at", "at", "covers")}
            if isinstance(x, str):  # The message to the company says when it was.
                return re.sub(r"\d\d\d\d-\d\d-\d\d|\d\d:\d\d", "TIME", x)
            return [clean(v) for v in x] if isinstance(x, list) else x
        return json.dumps(clean(self.state["report"]), sort_keys=True)


# ---- The same in Python ----

class Pretend:
    name = "a PRETEND phone in Python, not the app"

    def __init__(self, folder: Path, server: str | None, keys: str, clock):
        self._server, self._keys, self.clock = server, cards.read_keys(keys), clock
        self._rules = cards.Rules(A2_RULES, os.environ.get("A7_SYNC", str(Path(__file__).parent / "stand_in/a7_sync")))
        built_in = json.loads((RUST / "data/cards.json").read_bytes())
        self._library, self._from_spare = cards.write(built_in["cards"], built_in["version"], self._rules.format), False
        self._told, self._case, self._waiting, self._agreed, self._last_try, self._card = [], None, [], False, None, None

    close = reopen = lambda self: None

    def later(self, **time_):
        self.clock += timedelta(**time_)

    def _signs(self):
        return sorted(["internet_down", "on_wifi", "problem:internet_unreachable", "router_answers", "wifi_strong", *self._told])

    def _look(self):
        signs = self._signs()
        self._card, = self._rules.cards_for(self._library, [sorted([*signs, "brand:tp-link", "family:tplink_gdpr"])])
        chosen = next(c for c in json.loads(self._library)["cards"] if c["id"] == self._card)
        self._title = chosen["text"]["title"]["en"]
        self._case = {**(self._case or {"day": self.clock.date().isoformat(), "tried": []}), "signs": signs, "card": self._card, "who": chosen["who"],
                      "sure": chosen["sure"], "library": self.cards_version()}
        return self._card

    def check(self, down):
        self._told = []
        if down:
            return self._look()
        self._sync()
        self._card = None

    def answer_light(self, answer):
        self._told = [{"fine": "told_no_red", "red": "told_red"}[answer]]
        return self._look()

    def title(self):
        return self._title

    def restart_router(self):
        self._told.append("told_restarted")
        self._case["tried"].append({"what": "restart_router", "end": "no-help"})
        self._look()

    def agree(self):
        self._agreed = True

    def what_helped(self, word):
        self._waiting.append({"format": 1, "id": os.urandom(16).hex(), "app": "0.4.0", **self._case, "ai": None, "result": "solved", "solved_by": word,
                              "router": {"brand": "TP-Link", "family": "tplink_gdpr", "model": "TL-WR840N"}})
        self._case = None
        return "is_it_back"

    def _sync(self):
        if not self._server or self._last_try and self.clock - self._last_try < timedelta(hours=1):
            return
        self._last_try = self.clock
        try:
            with httpx.Client(base_url=self._server, headers={"User-Agent": "network-app"}, timeout=20, trust_env=False) as web:
                if self._agreed and self._waiting and web.post("/v1/cases", json=self._waiting[0]).status_code == 202:
                    self._waiting.pop(0)
                answer = web.get("/v1/cards", params={"have": self.cards_version()})
        except httpx.TransportError:
            return
        if answer.status_code == 200:
            library = base64.b64decode(json.loads(answer.content)["library"])
            try:
                cards.check_signed(answer.content, library, self._keys)
            except cards.NotSigned:
                return
            # The spare key wins over the first one, whatever the numbers. Otherwise only up, and at most 1000 at once.
            spare, step = cards.signer(answer.content, library, self._keys) != self._keys[0].public_bytes_raw().hex(), json.loads(library)["version"] - self.cards_version()
            if (spare > self._from_spare or spare == self._from_spare and 0 < step <= 1000) and not self._rules.check(library, []).get("problem"):
                self._library, self._from_spare = library, spare

    def cards_version(self):
        return json.loads(self._library)["version"]

    def wait_for_cards(self, version):
        assert self.cards_version() == version

    def report(self):
        return json.dumps([self._card, self._told, self._title])
