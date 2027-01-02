"""The owner's pages in a real browser, on a phone and on a computer (pages.mjs). PICTURES=folder keeps what they look like."""

import json
import os
import re
import subprocess

import postgres
from conftest import HERE, KEY, PASSWORD, Browser, SPARE
from running import made_up_cases, server

import httpx
from app.db import Database


def test_pages_on_a_phone_and_on_a_computer(pg):
    database = postgres.new_database(pg, "pages_test")
    with server(database, f"{KEY.public},{SPARE.public}") as (address, program):
        db = Database(database)
        made_up_cases(db)
        # Something to see on every page: a changed card, a failing test and a version that waits.
        owner = Browser(client=httpx.Client(base_url=address), address=address)
        # httpx doesn't send a "Secure" cookie over http; browsers do for this computer.
        signed_in = owner.client.post("/sign-in", data={"name": "owner", "password": PASSWORD}, headers={"Origin": address})
        owner.client.headers["Cookie"] = signed_in.headers["set-cookie"].split(";")[0]
        owner.open("/")
        path = re.search(r"/situations/\w+", owner.answer.text)[0]
        owner.open(path)
        owner.send(path, "right")
        owner.open("/cards/vpn")
        owner.send("/cards/vpn", "save", **{"who": "phone", "place": "5"})
        owner.open("/version")
        owner.send("/version", why="The VPN question comes a little later")
        owner.open("/cards/ask_light")
        owner.send("/cards/ask_light", "save", place="34")
        assert "fail" in owner.text
        done = subprocess.run(["node", HERE / "pages.mjs", address, PASSWORD, *filter(None, [os.environ.get("PICTURES")])],
                              capture_output=True, text=True, timeout=600)
        assert done.returncode == 0, done.stderr[-3000:]
        found = json.loads(done.stdout)
        assert found["wrong"] == [] and found["seen"] == 7 * 14
    assert program.said == ""  # Not a word in the log.
