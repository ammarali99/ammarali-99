"""What all tests share: a real PostgreSQL, the server, somebody who is signed in, and a page read like a browser does.

A2_RULES and A7_SYNC say where the real programs are. Without them the stand-ins are used, and the last line says so."""

import copy
import html
import os
import re
import sys
from html.parser import HTMLParser
from pathlib import Path

import pytest
from starlette.testclient import TestClient

HERE = Path(__file__).parent
sys.path[:0] = [str(HERE), str(HERE.parent)]

import keys  # noqa: E402
import postgres  # noqa: E402
from app import main, security  # noqa: E402

RUST = HERE.parent.parent / "rust"
A2_RULES = os.environ.get("A2_RULES", str(HERE / "stand_in/a2_rules"))
A7_SYNC = os.environ.get("A7_SYNC", str(HERE / "stand_in/a7_sync"))
AI1_ADVISOR = os.environ.get("AI1_ADVISOR", str(HERE / "stand_in/ai1_advisor"))
PASSWORD, ADDRESS = "correct horse battery", "https://cards.example.org"
KEY, SPARE = keys.Key(), keys.Key()

GOOD_CASE = {
    "format": 1, "id": "5f0c6a1e9b7d4c02a3e8f1d6b94c7720", "app": "0.4.0", "day": "2027-01-10", "library": 4,
    "router": {"brand": "TP-Link", "family": "tplink_gdpr", "model": "TL-WR840N"},
    "signs": ["internet_down", "on_wifi", "problem:internet_unreachable", "router_answers", "told_no_red"],
    "card": "company_light", "who": "company", "sure": "probably", "tried": [{"what": "restart_router", "end": "no-help"}],
    "ai": {"model": "gemma-4-e2b-1", "pick": "card:company_up", "sure": "medium"}, "result": "solved", "solved_by": "paid"}


def pytest_terminal_summary(terminalreporter):
    real = "A2_RULES" in os.environ and "A7_SYNC" in os.environ
    terminalreporter.write_line(f"Checked with {'the real a2_rules and a7_sync' if real else 'STAND-INS for a2_rules and a7_sync, not the real ones'}")
    if "AI1_ADVISOR" not in os.environ:
        terminalreporter.write_line("The nightly sorting was tried with a STAND-IN for ai1_advisor")


@pytest.fixture(scope="session")
def pg():
    with postgres.server() as url:
        yield url


@pytest.fixture(scope="session")
def admin_hash():
    return security.hash_password(PASSWORD)


@pytest.fixture
def settings(pg, admin_hash):
    return main.Settings(postgres.new_database(pg, "server_test"), "cards.example.org", "owner", admin_hash,
                         f"{KEY.public},{SPARE.public}", A2_RULES, A7_SYNC, str(RUST / "data/cards.json"),
                         str(RUST / "tests/phone/cases_signs.json"))


@pytest.fixture
def app(settings):
    with TestClient(main.create(settings)) as client:  # Runs its start and its end.
        yield client.app


@pytest.fixture
def db(app):
    return app.state.db


@pytest.fixture
def phone(app):
    return TestClient(app, base_url=ADDRESS, client=("203.0.113.7", 5000))


@pytest.fixture
def owner(app):
    """The owner's browser, signed in."""
    browser = Browser(app)
    browser.sign_in()
    return browser


def case(**changes) -> dict:
    """The good case with another number. `router__model="x"` changes a field inside another one."""
    made = copy.deepcopy(GOOD_CASE)
    made["id"] = os.urandom(16).hex()
    for name, value in changes.items():
        outer, _, inner = name.partition("__")
        if inner:
            made[outer][inner] = value
        else:
            made[outer] = value
    return made


class Browser:
    """Opens pages, finds the forms in them, fills them in and sends them, with Origin, as a browser does."""

    def __init__(self, app=None, client=None, address=ADDRESS):
        self.address = address
        self.client = client or TestClient(app, base_url=address, follow_redirects=False)
        self.answer = None

    def sign_in(self, name="owner", password=PASSWORD):
        self.open("/sign-in")
        return self.send("/sign-in", name=name, password=password)

    def open(self, path):
        return self._arrive(self.client.get(path))

    def _arrive(self, answer):
        for _ in range(3):
            if answer.status_code != 303:
                break
            answer = self.client.get(answer.headers["location"])
        self.answer = answer
        self.forms = _Forms.of(answer.text)
        return answer

    @property
    def text(self):
        """What a person can read, without the top."""
        return " ".join(html.unescape(re.sub(r"<[^>]+>", " ", self.answer.text.split("<main>")[-1])).split())

    def form(self, action, has=None):
        """The fields of the form that goes to `action`, as they are when the page opens."""
        fitting = [f for f in self.forms if f["action"] == action and (has is None or has in f["buttons"])]
        assert fitting, f"no form to {action} with {has}: {[(f['action'], f['buttons']) for f in self.forms]}"
        return fitting[0]

    def send(self, action, button=None, file=None, **changes):
        """`button`: the value of the pressed one. The names of `changes` can have _ for a space at their end."""
        form = self.form(action, button)
        fields = {k: list(v) for k, v in form["fields"].items()}
        for name, value in changes.items():
            assert name in form["names"], f"{name} isn't a field of this form: {sorted(form['names'])[:40]}"
            fields[name] = value if isinstance(value, list) else [value]
        if button:
            fields["what"] = [button]
        extra = {"files": {"file": file}} if file else {}
        return self._arrive(self.client.post(action, data=fields, headers={"Origin": self.address}, **extra))


class _Forms(HTMLParser):
    @classmethod
    def of(cls, page):
        reader = cls()
        reader.forms, reader.form, reader.textarea, reader.select = [], None, None, None
        reader.feed(page)
        return reader.forms

    def handle_starttag(self, tag, attrs):
        a = dict(attrs)
        if tag == "form":
            self.form = {"action": a["action"], "fields": {}, "buttons": [], "names": set()}
            self.forms.append(self.form)
        if self.form is None:
            return
        name = a.get("name")
        add = lambda value: self.form["fields"].setdefault(name, []).append(value)
        if name:
            self.form["names"].add(name)
        if tag == "button" and name == "what":
            self.form["buttons"].append(a["value"])
        elif tag == "input" and name and a.get("type") != "file":
            if a.get("type") not in ("radio", "checkbox") or "checked" in a:
                add(a.get("value", "on"))
        elif tag == "textarea":
            self.textarea = [name, ""]
        elif tag == "select":
            self.select = [name, None]
        elif tag == "option" and (self.select[1] is None or "selected" in a):
            self.select[1] = a["value"]

    def handle_data(self, data):
        if self.textarea:
            self.textarea[1] += data

    def handle_endtag(self, tag):
        if tag == "textarea":
            self.form["fields"][self.textarea[0]] = [self.textarea[1]]
            self.textarea = None
        elif tag == "select":
            self.form["fields"][self.select[0]] = [self.select[1]]
            self.select = None
        elif tag == "form":
            self.form = None
