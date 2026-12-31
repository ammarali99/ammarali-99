"""The whole circle, once round: a fault on a phone, the case on the server, a new card on the owner's page, signed in the browser, back on the phone.
Everything is real and on this computer only: PostgreSQL, the server, sign.html in Chromium, and the app's engine.

    python tests/circle.py --phone real      the app's own engine. What GitHub runs
    python tests/circle.py --phone pretend   a phone in Python, while the engine can't do it yet. Tests only the server's half

A2_RULES and A7_SYNC say where the programs are, as in the tests."""

import argparse
import json
import tempfile
import time
from datetime import UTC, datetime
from pathlib import Path

import httpx
import phones
import postgres
from browser import sign_page
from conftest import A2_RULES, PASSWORD, RUST, Browser, case, keys
from phones import MARKERS
from running import server

START = datetime(2027, 1, 10, 10, 0, tzinfo=UTC)
KEY_PASSWORD = "a password for the key"
NEW_TITLE = "Is the subscription paid?"


def step(number, what):
    print(f"{number}. {what}", flush=True)


class Owner(Browser):
    """Signed in at the real server. httpx keeps a "Secure" cookie to itself without https, so it's carried by hand."""

    def __init__(self, address):
        super().__init__(client=httpx.Client(base_url=address, trust_env=False, timeout=60), address=address)
        answer = self.client.post("/sign-in", data={"name": "owner", "password": PASSWORD}, headers={"Origin": address})
        assert answer.status_code == 303, answer.text
        self.client.headers["Cookie"] = answer.headers["set-cookie"].split(";")[0]
        self.signed_last = RUST / "data/cards.json"

    def publish(self, folder: Path, why: str) -> int:
        """From the clean check to the published version, with sign.html in between. Returns the number."""
        self.open("/version")
        assert "Clean: all" in self.text, self.text[:1500]
        self.send("/version", why=why)
        page = str(self.answer.url.path)
        version = int(page.rsplit("/", 1)[1])
        unsigned, signed = folder / f"cards-{version}.json", folder / f"cards-{version}.signed.json"
        unsigned.write_bytes(self.client.get(f"{page}/cards.json").content)
        done = sign_page("sign", KEY_PASSWORD, folder / "cards-key.json", unsigned, signed, self.signed_last)
        assert done["name"] == signed.name and not done["bad"] and not done["loud"] and any("(subscription)" in c for c in done["changes"]), done
        self.signed_last = signed
        self.send(f"{page}/signed", file=(signed.name, signed.read_bytes()))
        self.send(f"{page}/publish")
        assert "Published." in self.text
        return version


def main():
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--phone", choices=["real", "pretend"], default="real")
    Phone = {"real": phones.Real, "pretend": phones.Pretend}[parser.parse_args().phone]
    print(f"The phone is {Phone.name}. The cards are checked by {'STAND-INS' if 'stand_in' in A2_RULES else A2_RULES}.")

    with tempfile.TemporaryDirectory() as folder, postgres.server() as pg:
        folder = Path(folder)
        public = sign_page("make", KEY_PASSWORD, folder / "cards-key.json")["public"]
        spare = keys.Key().public
        database = postgres.new_database(pg, "circle")
        with server(database, f"{public},{spare}") as (address, program):
            circle(Phone, folder, address, database, f"{public},{spare}")
        assert program.said == "", program.said
        step(8, "the server's log is empty")
    print(f"All went round, with {Phone.name}.")


def circle(Phone, folder, address, database, public_keys):
    phone = Phone(folder / "phone", address, public_keys, START)
    step(1, "a phone with a dead line")
    assert phone.check(down=True) == "ask_light"
    assert phone.answer_light("fine") == "company_light"
    old_title = phone.title()
    phone.restart_router()

    step(2, "it may share, and the day after the person says: I paid")
    phone.agree()
    phone.later(hours=21)
    phone.reopen()
    assert phone.what_helped("paid") == "is_it_back"
    phone.later(hours=2)
    phone.check(down=False)

    step(3, "the case is on the server, and nothing private with it")
    for _ in range(60):
        everything = postgres.everything_in(database)
        if "cases: (" in everything:
            break
        time.sleep(1)
    arrived = [line for line in everything.splitlines() if line.startswith("cases: (")]
    assert len(arrived) == 1 and all(w in arrived[0] for w in ("TL-WR840N", "tplink_gdpr", "company_light", "restart_router", "no-help", "solved", "paid", "2027-01-10")), arrived
    for what, marker in MARKERS.items():
        assert marker.lower() not in everything.lower(), f"{what} is in the database"

    step(4, "the owner makes a new card from it, and the check is what finds the mistake")
    owner = Owner(address)
    # An older judgement: with the wire out, "loose" is right. It has to stay right.
    loose = sorted(["internet_down", "link_down", "on_wifi", "problem:internet_unreachable", "router_answers", "told_no_red"])
    assert httpx.post(f"{address}/v1/cases", json=case(signs=loose, card="wire_loose", who="line"), trust_env=False).status_code == 202
    owner.open("/")
    links = [line.split('href="')[1].split('"')[0] for line in owner.answer.text.splitlines() if 'class="box group"' in line]
    assert len(links) == 2
    owner.open(links[0])
    wire, paid = links if "my internet side isn't plugged in" in owner.text else reversed(links)
    owner.open(wire)
    owner.send(wire, "right")
    owner.open(paid)
    owner.send(paid, "new")
    form = owner.form("/cards/new")
    signs = [name for name in form["names"] if name.startswith("sign ")]
    keep = {"sign internet_down", "sign router_answers", "sign told_no_red"}
    owner.send("/cards/new", "save", id="subscription", place="1", **{"title en": NEW_TITLE, "title ar": "هل الاشتراك مدفوع؟"},
               **{name: "all" if name in keep else "" for name in signs})
    owner.open("/version")
    assert "wire_loose Gets now:" in owner.text and "Check and make version" not in owner.text, owner.text[:1500]
    # Right before the card that it takes over from.
    owner.open("/cards")
    place = next(line for line in owner.text.split(" ↑ ↓ ") if " company_light " in line).split()[0]
    owner.open("/cards/subscription")
    owner.send("/cards/subscription", "save", place=str(int(place) - 1))
    owner.open("/version")
    assert "wire_loose Gets now:" not in owner.text, owner.text[:1500]
    while [f for f in owner.forms if f["action"] == "/version/tests"]:  # Those of the repository with exactly this situation.
        assert owner.form("/version/tests")["fields"]["got"] == ["subscription"]
        owner.send("/version/tests", "one", why="Most had simply not paid")
    first = owner.publish(folder, "Many hadn't paid")

    step(5, f"the phone fetches version {first}, and the same fault shows the new card")
    phone.later(hours=2)
    phone.check(down=False)
    phone.wait_for_cards(first)
    assert phone.check(down=True) == "ask_light"
    assert phone.answer_light("fine") == "subscription" and phone.title() == NEW_TITLE

    step(6, "back to the cards of before, with a new number")
    owner.open("/versions")
    owner.send(f"/versions/{first - 1}/back", sure="yes")
    several = [f for f in owner.forms if f["action"] == "/version/tests" and "all" in f["buttons"]]
    owner.send("/version/tests", "all" if several else "one", why="Back to before")
    second = owner.publish(folder, "Back")
    assert second == first + 1
    phone.later(hours=2)
    phone.check(down=False)
    phone.wait_for_cards(second)
    assert phone.check(down=True) == "ask_light"
    assert phone.answer_light("fine") == "company_light" and phone.title() == old_title
    phone.close()

    step(7, "a server with a wrong key, a dead server, and none at all: the same report")
    reports = {}
    for name, where, its_keys in (("wrong key", address, f"{keys.Key().public},{keys.Key().public}"), ("dead", "http://127.0.0.1:9", public_keys), ("none", None, public_keys)):
        other = Phone(folder / name, where, its_keys, START)
        other.check(down=False)
        time.sleep(3)  # Time for a round with the server.
        assert other.cards_version() in (None, first - 1), name
        other.check(down=True)
        other.answer_light("fine")
        reports[name] = other.report()
        other.close()
    assert len(set(reports.values())) == 1, json.dumps(reports)[:3000]


if __name__ == "__main__":
    main()
