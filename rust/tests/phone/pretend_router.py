#!/usr/bin/env python3
"""A router to restart, for the app on an emulator. Nothing but Python's standard library.

    python3 pretend_router.py --port 80 --password geheim --away 25 --log router.txt

It plays a Tenda AC: its page, the login with an md5, a harmless question that only
somebody signed in gets an answer to, and the restart. After the restart it closes its port
for --away seconds, as a real one does. It counts nothing itself: the log tells what
happened, one line each, and never holds a password or a cookie:

    ask GET /goform/getstok      every request, without what was sent with it
    login ok / login wrong
    restart                      only after a login
    away / back                  the port closes and opens again

Written from notes about these routers. The other families are played in Rust, in the tests
of router.rs. The app calls a router certain only with a second sign: with UPnP (--upnp) it
also says its maker, its model and which one it is over the network, from the address that
the question came to. An emulator sees this computer at another address: that's for --says.
"""

import argparse
import hashlib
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
            self.say(200, description(router.args.model), Content_Type="text/xml")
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


class Server(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True

    def handle_error(self, *_):
        pass  # A phone that hangs up isn't news.


def description(model):
    service = (
        "<service><serviceType>urn:schemas-upnp-org:service:WANIPConnection:1</serviceType>"
        "<controlURL>/upnp/control</controlURL></service>"
    )
    return (
        '<?xml version="1.0"?><root xmlns="urn:schemas-upnp-org:device-1-0"><device>'
        "<deviceType>urn:schemas-upnp-org:device:InternetGatewayDevice:1</deviceType>"
        f"<friendlyName>Pretend</friendlyName><manufacturer>Tenda</manufacturer><modelName>{model}</modelName>"
        f"<UDN>uuid:pretend-router</UDN><serviceList>{service}</serviceList></device></root>"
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
            own = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            own.connect(sender)
            where = f"http://{router.args.says or own.getsockname()[0]}:{router.args.port}/upnp.xml"
            own.send(f"HTTP/1.1 200 OK\r\nST: upnp:rootdevice\r\nLOCATION: {where}\r\n\r\n".encode())
            own.close()


def main():
    parser = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    parser.add_argument("--port", type=int, default=80)
    parser.add_argument("--address", default="")
    parser.add_argument("--password", required=True)
    parser.add_argument("--away", type=float, default=25, help="seconds without an answer after a restart")
    parser.add_argument("--model", default="AC10")
    parser.add_argument("--upnp", action="store_true")
    parser.add_argument("--says", help="the address that it says it has, over UPnP")
    parser.add_argument("--log")
    router = Router(parser.parse_args())
    if router.args.upnp:
        threading.Thread(target=answer_upnp, args=(router,), daemon=True).start()
    while True:
        server = Server((router.args.address, router.args.port), Asked)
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
