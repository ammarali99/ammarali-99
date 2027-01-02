#!/usr/bin/env python3
"""A router to restart, for the app on an emulator. Nothing but Python's standard library.

    python3 pretend_router.py --port 80 --password geheim --away 25 --log router.txt

It plays a Tenda AC: its page, the login with an md5, a harmless question that only
somebody signed in gets an answer to, and the restart. With --family tplink it plays a
TP-Link such as the TL-WR840N instead, where everything is encrypted: with AES, whose key
comes in a sign that is packed with the router's RSA key. After the restart it closes its
port for --away seconds, as a real one does. It counts nothing itself: the log tells what
happened, one line each, and never holds a password or a cookie:

    ask GET /goform/getstok      every request, without what was sent with it
    ask UPnP                     somebody looks for devices, and gets an answer
    login ok / login wrong
    restart                      only after a login
    away / back                  the port closes and opens again

Written from notes about these routers, like the app itself. Other families are played in Rust, in the tests
of router.rs. The app calls a router certain only with a second sign: with UPnP (--upnp) it
also says its maker, its model and which one it is over the network, from the address that
the question came to. An emulator sees this computer at another address: that's for --says.
"""

import argparse
import base64
import hashlib
import re
import secrets
import socket
import struct
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

LONGEST = 64 * 1024
PAGE = "<html><head><title>Tenda | LOGIN</title></head><body><script>$.post('/login/Auth', data)</script></body></html>"


class Router:
    def __init__(self, args):
        self.args = args
        self.cookies = set()
        self.lock = threading.Lock()
        self.restarting = threading.Event()
        # The TP-Link counts what is sent to it, from a number of its own.
        self.seq = 100000000 + secrets.randbelow(900000000)

    def log(self, line):
        with self.lock:
            print(line, flush=True)
            if self.args.log:
                with open(self.args.log, "a", encoding="utf-8") as file:
                    file.write(line + "\n")


class Asked(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    timeout = 10

    def log_message(self, *_):
        pass

    def say(self, status, text="", **headers):
        body = text.encode()
        self.send_response(status)
        for name, value in headers.items():
            self.send_header(name.replace("_", "-"), value)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def is_in(self):
        return any(part.strip() in self.server.router.cookies for part in self.headers.get("Cookie", "").split(";"))

    def do_GET(self):
        router = self.server.router
        router.log(f"ask GET {self.path}")
        if self.path == "/":
            self.say(302, Location="/main.html" if self.is_in() else "/login.html")
        elif self.path in ("/login.html", "/main.html", "/index.html"):
            self.say(200, PAGE, Content_Type="text/html")
        elif self.path == "/goform/GetRouterStatus" and self.is_in():
            self.say(200, '{"wanInfo": [], "curVersion": "V15.03.05.19", "lanMAC": "00:00:00:00:00:01"}')
        elif self.path.startswith("/goform/") and self.path not in ("/goform/getstok", "/goform/stokCfg?rand=0.5"):
            self.say(302, Location="/login.html")
        elif self.path == "/upnp.xml" and router.args.upnp:
            self.say(200, description(router.args), Content_Type="text/xml")
        else:
            self.say(404, "not here")

    def do_POST(self):
        router = self.server.router
        router.log(f"ask POST {self.path}")
        try:
            length = min(int(self.headers.get("Content-Length", 0)), LONGEST)
        except ValueError:
            return self.say(400)
        body = self.rfile.read(length).decode("utf-8", "replace")
        if self.path == "/login/Auth":
            right = hashlib.md5(router.args.password.encode()).hexdigest()
            if body == f"username=admin&password={right}":
                cookie = f"password={secrets.token_hex(8)}"
                router.cookies.add(cookie)
                router.log("login ok")
                return self.say(302, Location="/main.html", Set_Cookie=f"{cookie}; path=/")
            router.log("login wrong")
            return self.say(302, Location="/login.html?1")
        if self.path == "/goform/SysToolReboot" and self.is_in() and body == "action=0":
            router.log("restart")
            self.say(302, Location="/login.html")
            router.cookies.clear()
            self.close_connection = True
            return router.restarting.set()
        return self.say(404, "not here")


# ---- TP-Link ----
# Two made-up primes. A real router of this kind has a key of 512 bits too, which is far too short to be safe.
P = 0xf78c49b2ba2724a5a5cb77dd738894bb3a60724c5963f9a053460d6e379bb0c1
Q = 0xef84a6898fe62881174e7440fff9c01b1845d1851f39f43b999a665930377ef3
E = 65537
D = pow(E, -1, (P - 1) * (Q - 1))
TPLINK_PAGE = '<html><head><title>TP-LINK MODEL</title><script src="/js/oid_str.js"></script></head><body></body></html>'


def times(a, b):
    """Multiplies as AES does."""
    result = 0
    while b:
        result ^= a * (b & 1)
        a = a << 1 ^ (0x11B if a & 0x80 else 0)
        b >>= 1
    return result


def boxes():
    box = [0x63] * 256
    for a in range(1, 256):
        b = next(b for b in range(1, 256) if times(a, b) == 1)
        box[a] = 0x63 ^ b ^ (b << 1 ^ b >> 7) & 255 ^ (b << 2 ^ b >> 6) & 255 ^ (b << 3 ^ b >> 5) & 255 ^ (b << 4 ^ b >> 4) & 255
    return box, [box.index(a) for a in range(256)]


BOX, BACK = boxes()
MIX = {n: [times(a, n) for a in range(256)] for n in (2, 3, 9, 11, 13, 14)}


def round_keys(key):
    words, step = [key[i:i + 4] for i in range(0, 16, 4)], 1
    while len(words) < 44:
        last = words[-1]
        if len(words) % 4 == 0:
            last = bytes(BOX[a] for a in last[1:] + last[:1])
            last, step = bytes([last[0] ^ step]) + last[1:], times(step, 2)
        words.append(xor(words[-4], last))
    return [b"".join(words[i:i + 4]) for i in range(0, 44, 4)]


def xor(a, b):
    return bytes(x ^ y for x, y in zip(a, b))


def close_block(keys, block):
    block = xor(block, keys[0])
    for turn in range(1, 11):
        block = bytes(BOX[block[(i + i % 4 * 4) % 16]] for i in range(16))
        if turn < 10:
            two, three = MIX[2], MIX[3]
            block = bytes(two[block[i]] ^ three[block[i // 4 * 4 + (i + 1) % 4]] ^ block[i // 4 * 4 + (i + 2) % 4]
                          ^ block[i // 4 * 4 + (i + 3) % 4] for i in range(16))
        block = xor(block, keys[turn])
    return block


def open_block(keys, block):
    for turn in range(10, 0, -1):
        block = xor(block, keys[turn])
        if turn < 10:
            block = bytes(MIX[14][block[i]] ^ MIX[11][block[i // 4 * 4 + (i + 1) % 4]] ^ MIX[13][block[i // 4 * 4 + (i + 2) % 4]]
                          ^ MIX[9][block[i // 4 * 4 + (i + 3) % 4]] for i in range(16))
        block = bytes(BACK[block[(i - i % 4 * 4) % 16]] for i in range(16))
    return xor(block, keys[0])


class Lock:
    """AES-128-CBC, as the page of the router does it."""

    def __init__(self, key, iv):
        self.keys, self.iv = round_keys(key), iv

    def close(self, text):
        data, last, out = text.encode(), self.iv, b""
        data += bytes([16 - len(data) % 16]) * (16 - len(data) % 16)
        for i in range(0, len(data), 16):
            last = close_block(self.keys, xor(data[i:i + 16], last))
            out += last
        return base64.b64encode(out).decode()

    def open(self, text):
        data, last, out = base64.b64decode(text, validate=True), self.iv, b""
        for i in range(0, len(data), 16):
            out += xor(open_block(self.keys, data[i:i + 16]), last)
            last = data[i:i + 16]
        if not out or not 1 <= out[-1] <= 16 or out[-out[-1]:] != out[-1:] * out[-1]:
            raise ValueError("not packed as it should be")
        return out[:-out[-1]].decode()


class AskedTpLink(Asked):
    """Everything goes to one address, and what is wanted is in the encrypted text."""

    def do_GET(self):
        self.server.router.log(f"ask GET {self.path}")
        if self.path == "/":
            self.say(200, TPLINK_PAGE.replace("MODEL", self.server.router.args.model), Content_Type="text/html")
        elif self.path == "/js/tpEncrypt.js":
            self.say(200, "function a(n, e) { return pack(n, e, 512, 0); }", Content_Type="text/javascript")
        elif self.path == "/upnp.xml" and self.server.router.args.upnp:
            self.say(200, description(self.server.router.args), Content_Type="text/xml")
        else:
            self.say(404, "not here")

    def do_POST(self):
        router = self.server.router
        router.log(f"ask POST {self.path}")
        try:
            body = self.rfile.read(min(int(self.headers.get("Content-Length", 0)), LONGEST)).decode()
            if self.path == "/cgi/getParm":
                return self.say(200, f'[cgi]0\nvar ee="010001";\nvar nn="{P * Q:0128X}";\nvar seq="{router.seq}";\n$.ret=0;\n[error]0')
            if self.path != "/cgi_gdpr":
                return self.say(404, "not here")
            sign, data = re.fullmatch(r"sign=((?:[0-9a-fA-F]{128})+)\r\ndata=([A-Za-z0-9+/=]+)\r\n", body).groups()
            pieces = [pow(int(sign[i:i + 128], 16), D, P * Q).to_bytes(64, "big") for i in range(0, len(sign), 128)]
            key, iv, seal, seq = re.fullmatch(r"key=(\d{16})&iv=(\d{16})&h=([0-9a-f]{32})&s=(\d+)",
                                              b"".join(pieces).rstrip(b"\0").decode()).groups()
            if int(seq) != router.seq + len(data):
                raise ValueError("another number was next")
            lock = Lock(key.encode(), iv.encode())
            text = lock.open(data)
        except (ValueError, AttributeError) as e:
            router.log(f"not understood: {type(e).__name__}")
            return self.say(500, "")
        none = "#0,0,0,0,0,0#0,0,0,0,0,0]0,"
        right = hashlib.md5(f"admin{router.args.password}".encode()).hexdigest()
        if text.startswith(f"8\r\n[/cgi/login{none}2\r\n"):
            if seal == right and text.endswith(f"2\r\nusername=admin\r\npassword={router.args.password}\r\n"):
                router.cookies = {f"JSESSIONID={secrets.token_hex(8)}"}
                router.log("login ok")
                return self.say(200, lock.close("[cgi]0\n$.ret=0;\n[error]0"), Set_Cookie=f"{min(router.cookies)}; HttpOnly")
            router.log("login wrong")
            return self.say(200, lock.close("[cgi]0\n$.ret=71233;\n[error]0"))
        if self.is_in() and seal == right and text == f"7\r\n[ACT_REBOOT{none}0\r\n":
            router.log("restart")
            self.say(200, lock.close("[error]0"))
            router.cookies.clear()
            return router.restarting.set()
        if self.is_in() and text == f"8\r\n[/cgi/logout{none}0\r\n":
            router.cookies.clear()
            return self.say(200, lock.close("[cgi]0\n$.ret=0;\n[error]0"))
        return self.say(403, "")


class Server(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True

    def handle_error(self, *_):
        pass  # A phone that hangs up isn't news.


def description(args):
    maker = {"tenda": "Tenda", "tplink": "TP-Link"}[args.family]
    service = (
        "<service><serviceType>urn:schemas-upnp-org:service:WANIPConnection:1</serviceType>"
        "<controlURL>/upnp/control</controlURL></service>"
    )
    return (
        '<?xml version="1.0"?><root xmlns="urn:schemas-upnp-org:device-1-0"><device>'
        "<deviceType>urn:schemas-upnp-org:device:InternetGatewayDevice:1</deviceType>"
        f"<friendlyName>Pretend</friendlyName><manufacturer>{maker}</manufacturer><modelName>{args.model}</modelName>"
        f"<UDN>uuid:pretend-{args.family}</UDN><serviceList>{service}</serviceList></device></root>"
    )


def answer_upnp(router):
    """Tells who looks for devices where its description is."""
    server = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    server.bind(("", 1900))
    group = struct.pack("4s4s", socket.inet_aton("239.255.255.250"), socket.inet_aton("0.0.0.0"))
    server.setsockopt(socket.IPPROTO_IP, socket.IP_ADD_MEMBERSHIP, group)
    while True:
        question, sender = server.recvfrom(2000)
        if question.startswith(b"M-SEARCH") and not router.restarting.is_set():
            router.log("ask UPnP")
            own = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            own.connect(sender)
            where = f"http://{router.args.says or own.getsockname()[0]}:{router.args.port}/upnp.xml"
            server.sendto(f"HTTP/1.1 200 OK\r\nST: upnp:rootdevice\r\nLOCATION: {where}\r\n\r\n".encode(), sender)
            own.close()


def main():
    parser = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    parser.add_argument("--port", type=int, default=80)
    parser.add_argument("--address", default="")
    parser.add_argument("--password", required=True)
    parser.add_argument("--away", type=float, default=25, help="seconds without an answer after a restart")
    parser.add_argument("--family", choices=("tenda", "tplink"), default="tenda")
    parser.add_argument("--model", help="AC10 or TL-WR840N if it isn't given")
    parser.add_argument("--upnp", action="store_true")
    parser.add_argument("--says", help="the address that it says it has, over UPnP")
    parser.add_argument("--log")
    args = parser.parse_args()
    args.model = args.model or {"tenda": "AC10", "tplink": "TL-WR840N"}[args.family]
    router = Router(args)
    if router.args.upnp:
        threading.Thread(target=answer_upnp, args=(router,), daemon=True).start()
    while True:
        server = Server((router.args.address, router.args.port), AskedTpLink if router.args.family == "tplink" else Asked)
        server.router = router
        threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.1}, daemon=True).start()
        router.log("back")
        router.restarting.wait()
        time.sleep(0.3)  # The reply still gets out.
        server.shutdown()
        server.server_close()
        router.log("away")
        time.sleep(router.args.away)
        router.restarting.clear()


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        sys.exit(0)
