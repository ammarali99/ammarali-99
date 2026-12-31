"""The real server as a program of its own, on this computer only. For test_pages.py and circle.py, and to look at it:

    python tests/running.py        starts it with made-up cases and says where it is. Ctrl+C ends it"""

import contextlib
import os
import random
import socket
import subprocess
import sys
import time
import urllib.request

import postgres
from conftest import A2_RULES, A7_SYNC, HERE, KEY, PASSWORD, SPARE, case

from app import security


@contextlib.contextmanager
def server(database: str, public_keys: str, password: str = PASSWORD, cards_file: str | None = None):
    """Its address, with http, because it's only here."""
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        address = f"127.0.0.1:{s.getsockname()[1]}"
    settings = {"DATABASE_URL": database, "DOMAIN": address, "ADMIN_NAME": "owner", "ADMIN_HASH": security.hash_password(password), "CARDS_KEYS": public_keys,
                "A2_RULES": A2_RULES, "A7_SYNC": A7_SYNC, **({"CARDS_FILE": cards_file} if cards_file else {})}
    program = subprocess.Popen([sys.executable, "-m", "uvicorn", "--factory", "app.main:create", "--no-access-log", "--log-level", "warning",
                                "--host", "127.0.0.1", "--port", address.split(":")[1]], cwd=HERE.parent, env={**os.environ, **settings},
                               stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
    program.said = ""
    try:
        for _ in range(100):
            with contextlib.suppress(OSError):
                if urllib.request.urlopen(f"http://{address}/health", timeout=2).status == 200:
                    break
            if program.poll() is not None:
                break
            time.sleep(0.1)
        else:
            program.kill()
        if program.poll() is not None:
            raise RuntimeError(f"the server didn't start: {program.stdout.read()[-2000:]}")
        yield f"http://{address}", program
    finally:
        program.terminate()
        program.said = program.communicate(timeout=20)[0]


def made_up_cases(db, seed=7):
    """Enough to see something in the lists."""
    from app.phone_api import save
    dice = random.Random(seed)
    line = ["internet_down", "on_wifi", "problem:internet_unreachable", "router_answers"]
    kinds = [([*line, "told_no_red"], "company_light", "company", "probably", ["paid", "paid", "company", "restart", "other"], 31),
             (line, "ask_light", None, "unsure", ["restart", "itself", "power", None], 18),
             ([*line, "told_red"], "fibre_cut", "line", "certain", ["company", "company", "cable"], 9),
             (["internet_down", "on_wifi", "problem:gateway_unreachable", "router_silent", "waited", "wifi_strong"], "router_frozen", "router", "probably", ["restart", "power"], 6),
             (["goal_mobile", "internet_down", "off_wifi", "portal"], "bundle_used_up", "bundle", "probably", ["paid"], 2),
             ([*line, "told_no_light", "wan_down"], "line_or_company", None, "unsure", [None, "other"], 1)]
    routers = [{"brand": "TP-Link", "family": "tplink_gdpr", "model": "TL-WR840N"}, {"brand": "Tenda", "family": "tenda_ac", "model": "AC10"},
               {"brand": "Huawei", "family": None, "model": "HG8245H"}, {"brand": None, "family": None, "model": None}]
    with db.open() as c:
        for signs, card, who, sure, helped, n in kinds:
            for _ in range(n):
                by = dice.choice(helped)
                save(c, case(signs=sorted(signs), card=card, who=who, sure=sure, router=dice.choice(routers), solved_by=by, ai=None,
                             result="solved" if by else dice.choice(["unsolved", "unknown"]), day=f"2026-{dice.choice([11, 12])}-{dice.randint(1, 28)}",
                             tried=[{"what": "restart_router", "end": dice.choice(["no-help", "fixed"])}] if dice.random() < .4 else []))


if __name__ == "__main__":
    from app.db import Database
    with postgres.server() as pg:
        database = postgres.new_database(pg, "demo")
        with server(database, f"{KEY.public},{SPARE.public}") as (address, program):
            made_up_cases(Database(database))
            print(f"{address}   name: owner   password: {PASSWORD}   (cases are made up)")
            with contextlib.suppress(KeyboardInterrupt):
                program.wait()
