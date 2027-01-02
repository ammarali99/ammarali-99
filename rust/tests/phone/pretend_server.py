#!/usr/bin/env python3
"""Our server as the app sees it, for the app on an emulator. Nothing but Python's standard library.

    python3 pretend_server.py --port 8000 --library cards.json [--wrong-key] [--log server.txt]
    python3 pretend_server.py --public

The first one plays /v1/cards, with a library that it signs, and takes everything at /v1/cases without looking at it.
The second one only prints the public key. An app for these tests is built with it, and with the feature test-server:

    A7_SERVER=http://10.0.2.2:8000  A7_KEYS=$(python3 pretend_server.py --public)

The key is made from a text that anybody can read here. So it protects nothing, and must never be in an app for customers.
sync_stories.py uses the class Server directly. The real server is in server/, and its own tests try the app with it.
"""
import argparse
import base64
import hashlib
import json
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

PORT = 8000
SIGNED_TEXT = b"network-app cards 1\n"
OURS, SOMEBODY_ELSES = b"network-app: a key for tests, worth nothing", b"network-app: another key"
LONGEST = 64 * 1024


# ---- Ed25519 (RFC 8032), because Python itself has none. Slow, and not safe for a key that is worth something. ----
P = 2**255 - 19
ORDER = 2**252 + 27742317777372353535851937790883648493
D = -121665 * pow(121666, -1, P) % P
BASE_Y = 4 * pow(5, -1, P) % P
BASE_X = 15112221349535400772501151409588531511454012693041857206046113283949847762202
BASE = (BASE_X, BASE_Y, 1, BASE_X * BASE_Y % P)


def add(one, other):
    a, b = (one[1] - one[0]) * (other[1] - other[0]) % P, (one[1] + one[0]) * (other[1] + other[0]) % P
    c, d = 2 * one[3] * other[3] * D % P, 2 * one[2] * other[2] % P
    e, f, g, h = b - a, d - c, d + c, b + a
    return e * f % P, g * h % P, f * g % P, e * h % P


def times(count, point=BASE):
    result = (0, 1, 1, 0)
    while count:
        if count & 1:
            result = add(result, point)
        point, count = add(point, point), count >> 1
    return result


def packed(point):
    down = pow(point[2], -1, P)
    x, y = point[0] * down % P, point[1] * down % P
    return (y | (x & 1) << 255).to_bytes(32, "little")


class Key:
    def __init__(self, text=OURS):
        both = hashlib.sha512(hashlib.sha256(text).digest()).digest()
        self.secret = int.from_bytes(both[:32], "little") & (1 << 254) - 8 | 1 << 254
        self.prefix = both[32:]
        self.public = packed(times(self.secret))

    def sign(self, message):
        number = lambda *parts: int.from_bytes(hashlib.sha512(b"".join(parts)).digest(), "little") % ORDER
        r = number(self.prefix, message)
        start = packed(times(r))
        return start + ((r + number(start, self.public, message) * self.secret) % ORDER).to_bytes(32, "little")

    def file(self, library):
        """The signed file, as sign.html makes it."""
        text = lambda data: base64.b64encode(data).decode()
        return json.dumps({"format": 1, "library": text(library), "signature": text(self.sign(SIGNED_TEXT + library))}).encode()


# ---- The server ----
class Server:
    """`with Server(library) as server:` answers until the end of the block. `asked` holds the first line of every request,
    `got` every case. `library` can be changed at any time (None: there's nothing new). `files` are for loading in parts:
    {"/a.bin": bytes}. `pause`: so many seconds pass in the middle of each answer."""

    def __init__(self, library=None, key=None, port=PORT, host="0.0.0.0", files=None, log=None):
        self.library, self.key, self.files, self.log = library, key or Key(), files or {}, log
        self.slow = 0  # So many seconds before a file begins.
        self.asked, self.got, self.pause = [], [], 0
        server = self

        class Asked(Request):
            ours = server

        self.http = ThreadingHTTPServer((host, port), Asked)
        self.http.daemon_threads = True

    def __enter__(self):
        threading.Thread(target=self.http.serve_forever, daemon=True).start()
        return self

    def __exit__(self, *_):
        self.http.shutdown()
        self.http.server_close()

    def note(self, line):
        self.asked.append(line)
        if self.log:
            with open(self.log, "a", encoding="utf-8") as file:
                file.write(line + "\n")

    def newer_than(self, version):
        """The signed library, if the app has an older one."""
        library = self.library
        return self.key.file(library) if library and json.loads(library)["version"] > version else None


class Request(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    timeout = 30
    ours = None

    def log_message(self, *_):
        pass

    def say(self, status, body=b"", **headers):
        self.send_response(status)
        for name, value in {"Content-Length": len(body), "Connection": "close", **headers}.items():
            self.send_header(name.replace("_", "-"), str(value))
        self.end_headers()
        self.close_connection = True
        half = len(body) // 2 if self.ours.pause else 0
        try:
            self.wfile.write(body[:half])
            time.sleep(self.ours.pause)
            self.wfile.write(body[half:])
        except OSError:
            pass  # The app is gone, or its network is.

    def do_GET(self):
        self.ours.note(f"GET {self.path}")
        url = urlsplit(self.path)
        if url.path == "/v1/cards":
            have = parse_qs(url.query).get("have", [""])[0]
            signed = self.ours.newer_than(int(have)) if have.isdigit() else None
            self.say(200, signed) if signed else self.say(204)
        elif url.path in self.ours.files:
            whole = self.ours.files[url.path]
            time.sleep(self.ours.slow)
            start, _, end = self.headers.get("Range", "").removeprefix("bytes=").partition("-")
            if start.isdigit() and int(start) < len(whole):
                part = whole[int(start):int(end) + 1 if end.isdigit() else len(whole)]
                self.say(206, part, Content_Range=f"bytes {start}-{int(start) + len(part) - 1}/{len(whole)}")
            else:
                self.say(200, whole)
        else:
            self.say(404)

    def do_POST(self):
        self.ours.note(f"POST {self.path}")
        length = self.headers.get("Content-Length", "")
        if self.path != "/v1/cases" or not length.isdigit() or int(length) > LONGEST:
            self.say(404)
            return
        self.ours.got.append(self.rfile.read(int(length)).decode("utf-8", "replace"))
        self.say(202)


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--public", action="store_true", help="only print the public key")
    parser.add_argument("--port", type=int, default=PORT)
    parser.add_argument("--library", help="the cards it has. Without it there's nothing new")
    parser.add_argument("--wrong-key", action="store_true", help="sign with a key that the app doesn't know")
    parser.add_argument("--log", help="write down the first line of every request, never what a case says")
    args = parser.parse_args()
    if args.public:
        print(Key().public.hex())
        return
    library = Path(args.library).read_bytes() if args.library else None
    with Server(library, Key(SOMEBODY_ELSES if args.wrong_key else OURS), args.port, log=args.log):
        print(f"answers on port {args.port}", flush=True)
        try:
            threading.Event().wait()
        except KeyboardInterrupt:
            sys.exit(0)


if __name__ == "__main__":
    main()
