"""The owner's page: who gets in, and the way from a case to a published version."""

import hashlib
import json
import re

import pytest
from conftest import KEY, PASSWORD, SPARE, Browser, case, keys
from starlette.testclient import TestClient

from app import admin, cards, main, security

PAGES = ["/", "/cards", "/cards/new", "/cards/ask_light", "/version", "/versions", "/tests", "/tests.json"]
POSTS = ["/situations/x", "/cards/new", "/cards/ask_light", "/version", "/version/tests", "/tests", "/versions/4/signed", "/versions/4/publish",
         "/versions/4/stop", "/versions/2/back", "/sign-out"]


def report(app, n=1, **changes):
    """As if phones had sent it."""
    from app.phone_api import save
    with app.state.db.open() as c:
        for _ in range(n):
            save(c, case(**changes))


def one(db, sql, *values):
    with db.open() as c:
        return next(iter(c.execute(sql, values).fetchone().values()))


# ---- Who gets in ----

def test_nobody_gets_in_without_signing_in(app):
    stranger = TestClient(app, base_url="https://cards.example.org", follow_redirects=False)
    for path in PAGES:
        answer = stranger.get(path)
        assert (answer.status_code, answer.headers["location"], answer.text) == (303, "/sign-in", ""), path
    for path in POSTS:
        assert stranger.post(path, headers={"Origin": "https://cards.example.org"}).status_code == 303, path
        assert stranger.post(path).status_code == 403, path


def test_signing_in(app, db):
    browser = Browser(app)
    assert browser.sign_in(password="wrong").status_code == 401 and browser.sign_in(name="someone").status_code == 401
    browser.open("/sign-in")
    answer = browser.client.post("/sign-in", data={"name": "owner", "password": PASSWORD}, headers={"Origin": browser.address})
    cookie = answer.headers["set-cookie"]
    for word in ("__Host-session=", "HttpOnly", "Secure", "SameSite=strict", "Path=/", "Max-Age=43200"):
        assert word in cookie
    token = browser.client.cookies[security.COOKIE]
    assert one(db, "SELECT token_hash FROM sessions") == hashlib.sha256(f"{token} {app.state.settings.admin_hash}".encode()).hexdigest()
    page = browser.open("/")
    assert page.status_code == 200 and page.headers["cache-control"] == "no-store"
    policy = page.headers["content-security-policy"]
    assert "default-src 'none'" in policy and "script" not in policy and "unsafe" not in policy
    for path in PAGES[:-1]:
        html = browser.open(path).text
        assert not re.search(r"<script| style=| on\w+=|javascript:", html), path


def test_five_wrong_passwords_then_a_wait(app, monkeypatch):
    now = [1000.0]
    app.state.tries = security.Tries(clock=lambda: now[0])
    checks = []
    real = security.verify_password
    monkeypatch.setattr(security, "verify_password", lambda *a: checks.append(1) or real(*a))
    browser = Browser(app)
    assert [browser.sign_in(password="x").status_code for _ in range(5)] == [401] * 5
    # Now the right one doesn't help either, and nothing is checked any more.
    assert browser.sign_in().status_code == 429 and len(checks) == 5
    now[0] += 15 * 60 - 1
    assert browser.sign_in().status_code == 429
    now[0] += 2
    assert browser.sign_in().status_code == 200 and "What phones reported" in browser.text


def test_a_stranger_cant_lock_the_owner_out(app):
    now = [1000.0]
    app.state.tries = security.Tries(clock=lambda: now[0])
    at = lambda address: Browser(client=TestClient(app, base_url="https://cards.example.org", client=(address, 1), follow_redirects=False))
    home, stranger = at("203.0.113.7"), at("198.51.100.9")
    assert [stranger.sign_in(password="x").status_code for _ in range(7)] == [401] * 5 + [429] * 2
    assert home.sign_in().status_code == 200, "another address, and never here before"
    # With IPv6 a whole house is one address. Somebody with a hundred houses reaches the limit for all.
    houses = [app.state.tries.check(f"2001:db8:0:{i // 4:x}::{i:x}", lambda: False) for i in range(200)]
    assert houses.count(False) == security.Tries.IN_ALL - 5 and houses[-1] is None
    assert at("192.0.2.1").sign_in().status_code == 429
    assert home.sign_in().status_code == 200, "the owner has signed in from here"
    assert [home.sign_in(password="x").status_code for _ in range(6)] == [401] * 5 + [429], "but guessing is limited here too"
    assert "203.0.113" not in repr(vars(app.state.tries)) and "198.51" not in repr(vars(app.state.tries))
    now[0] += 15 * 60 + 1
    assert at("192.0.2.1").sign_in().status_code == 200


TYPED = {"title en": "Pay “now” <b>", "title ar": "ادفع & جدد", "meaning en": "Two  words", "meaning ar": "كلمتان"}


def test_a_session_that_ends_while_typing(app, db, owner):
    """Twelve hours are over in the middle of a card."""
    owner.open("/cards/company_light")
    form = owner.form("/cards/company_light", "save")["fields"]
    before = one(db, "SELECT body::text FROM draft")
    with db.open() as c:
        c.execute("UPDATE sessions SET until = now() - interval '1 second'")
    owner.send("/cards/company_light", "save", **TYPED)
    assert owner.answer.status_code == 401 and "what you typed isn't lost" in owner.text and one(db, "SELECT body::text FROM draft") == before
    owner.send("/sign-in", name="owner", password="mistyped")
    assert owner.answer.status_code == 401 and "what you typed isn't lost" in owner.text
    owner.send("/sign-in", name="owner", password=PASSWORD)
    assert "You're signed in again" in owner.text and "it isn't saved" in owner.text and one(db, "SELECT body::text FROM draft") == before
    owner.send("/cards/company_light")
    assert "Saved" in owner.text
    card = admin.by_id(json.loads(one(db, "SELECT body::text FROM draft"))["cards"])["company_light"]
    assert card["text"]["title"] == {"en": "Pay “now” <b>", "ar": "ادفع & جدد"} and card["text"]["meaning"]["en"] == "Two words"
    assert card["sure"] == form["sure"][0] and card["all"], "and all that wasn't touched"

    # In the other window somebody has signed in anew: the old page's hidden word is out of date.
    owner.open("/cards/company_light")
    old = owner.form("/cards/company_light", "save")["fields"]
    owner.sign_in()
    owner._arrive(owner.client.post("/cards/company_light", data={**old, "title en": "Again", "what": "save"}, headers={"Origin": owner.address}))
    assert owner.answer.status_code == 403 and "it isn't saved" in owner.text and "Again" not in one(db, "SELECT body::text FROM draft")
    owner.send("/cards/company_light")
    assert "Again" in one(db, "SELECT body::text FROM draft")

    # Only our own pages get such a form.
    for where in ("https://evil.example/", "//evil.example", "/sign-out", "/cards/../sign-out", "javascript:x", "/cards\n"):
        owner.open("/sign-in")
        answer = owner.client.post("/sign-in", data={"name": "owner", "password": PASSWORD, "where": where, "kept what": "x"}, headers={"Origin": owner.address})
        assert answer.status_code == 303 and answer.headers["location"] == "/", where


def test_a_session_ends(app, db, owner):
    assert owner.open("/cards").status_code == 200 and "The cards" in owner.text
    with db.open() as c:
        c.execute("UPDATE sessions SET until = now() - interval '1 second'")
    owner.open("/cards")
    assert "Sign in" in owner.text and "The cards" not in owner.text
    owner.sign_in()
    token = owner.client.cookies[security.COOKIE]
    owner.send("/sign-out")
    owner.client.cookies.set(security.COOKIE, token)  # Even if somebody has kept it.
    assert owner.client.get("/cards").status_code == 303


def test_a_new_password_ends_all_sessions(settings, owner):
    """setup.py --password, then a start of the server with the new line in .env and the same database."""
    before, token = settings.admin_hash, owner.client.cookies[security.COOKIE]
    for admin_hash, status in ((before, 200), (security.hash_password("another long password"), 303), (before, 200)):
        settings.admin_hash = admin_hash
        with TestClient(main.create(settings)) as client:
            again = Browser(client.app)
            again.client.cookies.set(security.COOKIE, token)
            assert again.client.get("/cards").status_code == status


def test_a_strangers_cookie_doesnt_reach_the_database(app, monkeypatch):
    stranger, asked = TestClient(app, base_url="https://cards.example.org", follow_redirects=False), []
    real = app.state.db.open
    monkeypatch.setattr(app.state.db, "open", lambda: asked.append(1) or real())
    for cookie in (None, "", "x", "a" * 42, "a" * 44, "a" * 42 + "!", "a" * 5000):
        if cookie is not None:
            stranger.cookies.set(security.COOKIE, cookie)
        assert stranger.get("/cards").headers["location"] == "/sign-in" and asked == []
        assert stranger.post("/cards/vpn", data={"what": "up"}, headers={"Origin": "https://cards.example.org"}).status_code in (303, 401) and asked == []
    stranger.cookies.set(security.COOKIE, security.new_token())
    assert stranger.get("/cards").status_code == 303 and asked == [1]


def test_forms_from_elsewhere_are_refused(app, db, owner):
    owner.open("/cards")
    good = owner.form("/cards/ask_light")["fields"]
    before = one(db, "SELECT body::text FROM draft")
    for headers in ({}, {"Origin": "https://evil.example"}, {"Origin": "null"}, {"Origin": "http://cards.example.org"},
                    {"Origin": "https://cards.example.org.evil.example"}):
        assert owner.client.post("/cards/ask_light", data={**good, "what": "up"}, headers=headers).status_code == 403
        assert owner.client.post("/sign-in", data={"name": "owner", "password": PASSWORD}, headers=headers).status_code == 403
    for word in ("", "x", security.hidden_word("another token")):
        assert owner.client.post("/cards/ask_light", data={"word": word, "what": "up"}, headers={"Origin": owner.address}).status_code == 403
    assert one(db, "SELECT body::text FROM draft") == before


def test_errors_are_a_page_and_say_no_more_than_the_kind(app, owner, monkeypatch, capfd):
    assert owner.open("/situations/nothing").status_code == 404 and "Nothing was changed" in owner.text
    for key in ("%00", "x" * 64, "A" * 64, "a" * 63, "a" * 65, "a" * 64, "a" * 63 + "%0A", "٠" * 64):
        assert owner.open(f"/situations/{key}").status_code == 404, key
        assert owner.client.get(f"/cards/new?situation={key}").status_code == 404, key
        assert post(owner.open("/") and owner, f"/situations/{key}", what="later").status_code == 404, key
    assert owner.open("/versions/9999999999999").status_code == 404
    assert owner.open("/versions/abc").status_code == 400
    monkeypatch.setattr(admin, "draft", lambda c: (_ for _ in ()).throw(RuntimeError("a secret")))
    strict = TestClient(app, base_url=owner.address, raise_server_exceptions=False, cookies=owner.client.cookies)
    answer = strict.get("/cards")
    assert answer.status_code == 500 and "secret" not in answer.text and "secret" not in "".join(capfd.readouterr())


def test_what_goes_wrong_is_never_an_empty_page(app, owner, monkeypatch):
    path = "/versions/4/signed"
    answer = owner.client.post(path, files={"file": ("photo.jpg", b"x" * 2_000_000)}, headers={"Origin": owner.address})
    assert answer.status_code == 413 and "too large" in answer.text and "That didn't work" in answer.text
    monkeypatch.setattr(app.state.db, "_url", "postgresql://nobody@/nothing?host=/nowhere")
    strict = TestClient(app, base_url=owner.address, raise_server_exceptions=False, cookies=owner.client.cookies)
    answer = strict.get("/cards")
    assert answer.status_code == 500 and "The server itself has a problem" in answer.text and answer.headers["cache-control"] == "no-store"
    assert strict.get("/health").content == strict.get("/v1/cards?have=3").content == b"{}"


def test_nothing_starts_without_password_and_keys(settings, monkeypatch):
    for name in ("DATABASE_URL", "DOMAIN", "ADMIN_NAME", "ADMIN_HASH", "CARDS_KEYS"):
        monkeypatch.setenv(name, "x")
    monkeypatch.delenv("ADMIN_HASH")
    with pytest.raises(SystemExit, match="ADMIN_HASH"):
        main.create()
    monkeypatch.setenv("ADMIN_HASH", "")
    monkeypatch.delenv("CARDS_KEYS")
    with pytest.raises(SystemExit, match="ADMIN_HASH, CARDS_KEYS"):
        main.create()
    for wrong in ("", ",", "ab", "zz" * 32):
        settings.cards_keys = wrong
        with pytest.raises(ValueError):
            main.create(settings)
    settings.cards_keys, settings.admin_hash = KEY.public, "plain password"
    with pytest.raises(SystemExit):
        main.create(settings)


# ---- Situations ----

def test_the_list_of_situations(app, owner):
    report(app, 4), report(app, 1, result="unsolved", solved_by=None)
    report(app, 2, signs=["internet_down", "on_wifi", "problem:internet_unreachable", "router_answers"], card="ask_light", sure="unsure", result="unknown", solved_by=None)
    owner.open("/")
    assert "7 cases" in owner.text and "2 situations" in owner.text and "80% solved" in owner.text
    assert "80% solved: Paid or renewed (4)" in owner.text and "Nobody said how it ended" in owner.text and "tplink_gdpr 5" in owner.text
    assert owner.text.count("few") == 1 and owner.text.index("80%") < owner.text.index("few")
    assert owner.answer.text.count('class="box group"') == 2
    count = lambda only: owner.open(f"/?only={only}").text.count('class="box group"')
    assert [count(x) for x in ("new", "unsolved", "unsure", "later", "all", "nonsense")] == [2, 1, 1, 0, 2, 2]
    assert "suggested" not in owner.text.lower() and "app's rules" not in owner.text.lower() and "helper" not in owner.text.lower()  # Only where it has run.


def test_a_single_case_is_never_shown(app, owner):
    report(app, 2)
    owner.open("/")
    owner.open(re.search(r"/situations/\w+", owner.answer.text)[0])
    assert "TL-WR840N" not in owner.answer.text and "2027-01-10" not in owner.answer.text and "2027-01" in owner.text
    report(app, 1)
    owner.open("/")
    owner.open(re.search(r"/situations/\w+", owner.answer.text)[0])
    assert "Model TP-Link TL-WR840N 3" in owner.text and "Restarted the router with the app: didn't help" in owner.text


def situation(app, owner, **changes):
    report(app, 3, **changes)
    owner.open("/")
    path = re.search(r"/situations/\w+", owner.answer.text)[0]
    owner.open(path)
    return path


def test_the_card_is_right(app, db, owner):
    path = situation(app, owner)
    owner.send(path, "right")
    assert "Saved as a test" in owner.text
    with db.open() as c:
        test = c.execute("SELECT * FROM tests WHERE source = 'owner'").fetchone()
    assert (test["card"], test["signs"]) == ("company_light", case()["signs"])
    assert "Nothing here" in owner.open("/").text and one(db, "SELECT state FROM situations") == "done"


def test_only_for_this_router(app, db, owner):
    path = situation(app, owner)
    owner.send(path, "right", router="TP-Link|tplink_gdpr")
    assert one(db, "SELECT signs FROM tests WHERE source = 'owner'") == sorted([*case()["signs"], "brand:tp-link", "family:tplink_gdpr"])
    assert owner.client.post(path, data={**owner.form(path, "right")["fields"], "what": "right", "router": "Tenda|"},
                             headers={"Origin": owner.address}).status_code == 400


def test_another_card_and_the_other_buttons(app, db, owner):
    path = situation(app, owner)
    owner.send(path, "other")
    assert owner.answer.status_code == 400 and one(db, "SELECT count(*) FROM tests WHERE source = 'owner'") == 0
    owner.open(path)
    owner.send(path, "other", card="fibre_cut")
    owner.open("/version")
    assert "1 of" in owner.text and "The fibre line has no signal fibre_cut Gets now:" in owner.text and "Check and make version" not in owner.text
    for button, state in (("later", "later"), ("ignore", "ignored")):
        owner.open(path)
        owner.send(path, button)
        assert one(db, "SELECT state FROM situations") == state
    owner.open(path)
    owner.send(path, "note", note="  a <b>note</b>  ")
    assert one(db, "SELECT note FROM situations") == "a <b>note</b>" and "&lt;b&gt;note" in owner.answer.text


# ---- Cards ----

def test_saving_a_card_untouched_changes_nothing(app, db, owner):
    """For every card, so no field gets lost on the way through the form."""
    cards = app.state.repo_library["cards"]
    before = one(db, "SELECT body FROM draft")
    assert before["cards"] == cards
    for card in cards:
        owner.open(f"/cards/{card['id']}")
        assert owner.send(f"/cards/{card['id']}", "save").status_code == 200
    assert one(db, "SELECT body FROM draft") == before


def test_changing_a_card(app, db, owner):
    owner.open("/cards/ask_light")
    owner.send("/cards/ask_light", "save", **{
        "title en": "  A new\r\n title ", "step 3 en": "Third", "step 3 ar": "ثالث", "step 3 picture": "lights", "step 2 picture": "", "sign wan_up": "none", "sign internet_down": "any", "who": "line",
        "sure": "probably", "tell": "", "restart": [], "place": "1", "finding": ["dns_not_resolving", "internet_unreachable"]})
    assert "Saved." in owner.text
    cards = one(db, "SELECT body FROM draft")["cards"]
    card = cards[0]
    assert (card["id"], card["text"]["title"]["en"], len(card["text"]["steps"])) == ("ask_light", "A new title", 4)
    assert card["text"]["steps"][2] == {"en": "Third", "ar": "ثالث", "picture": "lights"} and "picture" not in card["text"]["steps"][1]
    assert (card["all"], card["any"], card["none"]) == (["router_answers"], ["internet_down"], ["sim_router", "wan_up"])
    assert (card["who"], card["sure"], card["tell"], "restart" in card) == ("line", "probably", None, False)
    assert card["finding"] == ["internet_unreachable", "dns_not_resolving"]  # The first one counts, so it stays first.
    # The rest of the page says what the check thinks of it.
    assert "tests fail" in owner.text and "moved" in owner.text


def test_only_what_the_page_offers_is_taken(owner):
    owner.open("/cards/ask_light")
    good = owner.form("/cards/ask_light", "save")["fields"]
    for name, value in [("who", "me"), ("sure", ""), ("severity", "huge"), ("question", "password"), ("place", ""), ("place", "x"), ("title en", "a\0b"), ("step 1 picture", "dragon")]:
        assert owner.client.post("/cards/ask_light", data={**good, "what": "save", name: value}, headers={"Origin": owner.address}).status_code == 400, name


def test_moving_and_removing(app, db, owner):
    order = lambda: [c["id"] for c in one(db, "SELECT body FROM draft")["cards"]]
    start = order()
    owner.open("/cards")
    owner.send(f"/cards/{start[3]}", "up")
    assert order()[2:4] == [start[3], start[2]]
    owner.send(f"/cards/{start[3]}", "down")
    assert order() == start
    owner.client.post(f"/cards/{start[0]}", data={**owner.form(f"/cards/{start[0]}")["fields"], "what": "up"}, headers={"Origin": owner.address})
    assert order() == start
    owner.open("/cards/ask_light")
    owner.send("/cards/ask_light", "remove")
    assert order() == [i for i in start if i != "ask_light"]
    assert "can't be used yet" in owner.text and "Not in the draft any more: ask_light" in owner.text


def test_a_new_card(app, db, owner):
    owner.open("/cards/new")
    for name in ("", "Two Words", "ask_light", "new", "a1"):
        owner.send("/cards/new", "save", id=name)
        assert owner.answer.status_code == 400 and "New card" in owner.text
    owner.send("/cards/new", "save", id="my_card", **{"title en": "T", "title ar": "ت", "meaning en": "M", "meaning ar": "م", "sign hotspot": "all"})
    card = one(db, "SELECT body FROM draft")["cards"][-1]
    assert (card["id"], card["all"], card["text"]["title"]) == ("my_card", ["hotspot"], {"en": "T", "ar": "ت"})


def test_two_windows(app, db, owner):
    """The computer and the phone, or two tabs. Nobody's work goes away without a word."""
    now = lambda: json.loads(one(db, "SELECT body::text FROM draft"))["cards"]
    ids = lambda: [c["id"] for c in now()]
    other = Browser(app)
    other.sign_in()
    owner.open("/cards/company_light"), other.open("/cards/company_light")
    other.send("/cards/company_light", "save", **{"title en": "From the phone"})
    owner.send("/cards/company_light", "save", **{"title en": "From the computer", "title ar": "من الكمبيوتر"})
    assert owner.answer.status_code == 409 and "changed in another window" in owner.text and "من الكمبيوتر" in owner.answer.text
    assert admin.by_id(now())["company_light"]["text"]["title"]["en"] == "From the phone"
    owner.send("/cards/company_light", "save")
    title = admin.by_id(now())["company_light"]["text"]["title"]
    assert title == {"en": "From the computer", "ar": "من الكمبيوتر"}, "on purpose now"

    # The number of the place stands for a neighbour, not for a number, unless somebody changes it.
    place = ids().index("company_light")
    owner.open("/cards/company_light")
    other.open("/cards"), other.send(f"/cards/{ids()[0]}", "down"), other.open(f"/cards/{ids()[-1]}")
    other.send(f"/cards/{ids()[-1]}", "save", place="1")
    after = ids()
    owner.send("/cards/company_light", "save", **{"title en": "Later"})
    assert ids() == after and ids().index("company_light") == place + 1
    owner.open("/cards/company_light")
    owner.send("/cards/company_light", "save", place="2")
    assert ids().index("company_light") == 1

    # Removed over there, and still open here.
    owner.open("/cards/company_light"), other.open("/cards/company_light")
    other.send("/cards/company_light", "remove")
    owner.send("/cards/company_light", "save", **{"title en": "Still needed"})
    assert owner.answer.status_code == 409 and "removed in another window" in owner.text
    owner.send("/cards/new", "save")
    assert admin.by_id(now())["company_light"]["text"]["title"]["en"] == "Still needed" and ids().index("company_light") == 1


def test_a_new_card_keeps_its_neighbour(app, db, owner):
    """It was going to stand right before the card that these signs get now, whatever has moved since."""
    ids = lambda: [c["id"] for c in json.loads(one(db, "SELECT body::text FROM draft"))["cards"]]
    path = situation(app, owner)
    owner.send(path, "new")
    other = Browser(app)
    other.sign_in(), other.open(f"/cards/{ids()[-1]}")
    other.send(f"/cards/{ids()[-1]}", "save", place="1")
    owner.send("/cards/new", "save", id="special")
    assert ids().index("special") == ids().index("company_light") - 1


def test_a_version_holds_only_what_was_seen(app, db, owner):
    owner.open("/cards/company_light")
    owner.send("/cards/company_light", "save", **{"title en": "One"})
    owner.open("/version")
    other = Browser(app)
    other.sign_in(), other.open("/cards/company_light")
    other.send("/cards/company_light", "save", **{"title en": "Two"})
    owner.send("/version", why="Better words")
    assert owner.answer.status_code == 409 and "No version was made" in owner.text and "Better words" in owner.answer.text
    assert one(db, "SELECT count(*) FROM releases") == 0
    owner.send("/version")
    assert "The check is clean" in owner.text


def test_a_button_pressed_twice(app, db, owner):
    """A double click sends a form twice, and the browser shows the second answer."""
    twice = lambda path, fields: [owner.client.post(path, data=fields, headers={"Origin": owner.address}) for _ in range(2)]
    owner.open("/cards/new")
    fields = {k: v for k, v in owner.form("/cards/new", "save")["fields"].items()}
    new = {**fields, "id": "twice", "sign on_wifi": "all", "place": "40", "what": "save", **TYPED}
    assert [a.headers.get("location") for a in twice("/cards/new", new)] == ["/cards?said=saved#twice"] * 2
    owner.open("/cards/twice")
    gone = {**owner.form("/cards/twice", "remove")["fields"], "what": "remove"}
    assert [a.headers.get("location") for a in twice("/cards/twice", gone)] == ["/cards?said=removed"] * 2
    owner.open("/cards")
    owner.send("/cards/vpn", "up"), owner.send("/cards/vpn", "up"), owner.send("/cards/vpn", "down"), owner.open("/version")
    while [f for f in owner.forms if f["action"] == "/version/tests"]:
        owner.send("/version/tests", "one", why="moved")
    number = app.state.repo_library["version"] + 1
    fields = {**owner.form("/version")["fields"], "why": "Moved"}
    assert [a.headers.get("location") for a in twice("/version", fields)] == [f"/versions/{number}?said=ready"] * 2
    assert one(db, "SELECT count(*) FROM releases") == 1
    with db.open() as c:
        c.execute("DELETE FROM releases")
    ready(app, owner)
    path = f"/versions/{app.state.repo_library['version'] + 1}"
    owner.send(f"{path}/signed", file=("x.json", KEY.sign(owner.client.get(f"{path}/cards.json").content)))
    assert [a.headers.get("location") for a in twice(f"{path}/publish", owner.form(f"{path}/publish")["fields"])] == [f"{path}?said=published"] * 2


@pytest.mark.parametrize("changes, says", [
    ({"finding": [], "title en": "", "title ar": "", "meaning en": "", "meaning ar": "", "restart": []}, "has no words yet. Write a title"),
    ({"title ar": ""}, "only one language"),
    ({"who": ""}, "If nobody is to blame"),
    ({"finding": [], "restart": "yes"}, "A router restart needs"),
    ("no signs", "Choose at least one".lower())])
def test_a_card_that_cant_be_used_says_what_to_do(app, owner, changes, says):
    """In words for somebody who has never seen the file, with the way to the card."""
    owner.open("/cards/company_light")
    if changes == "no signs":
        changes = {name: "" for name in owner.form("/cards/company_light", "save")["names"] if name.startswith("sign ")}
    if "title ar" in changes and "title en" in changes:
        changes = {**changes, **{f"step {i} {lang}": "" for i in range(1, 7) for lang in ("en", "ar")}}
    owner.send("/cards/company_light", "save", **changes)
    for page in ("/cards", "/version"):
        owner.open(page)
        assert says in owner.text and '<a href="/cards/company_light" class="id">' in owner.answer.text, owner.text[:600]


def test_links_in_a_card_are_noticed(owner):
    owner.open("/cards/ask_light")
    owner.send("/cards/ask_light", "save", **{"meaning en": "Look at http://evil.example"})
    assert "can't be used yet" in owner.text
    owner.open("/version")
    assert "can't be used" in owner.text and not [f for f in owner.forms if f["action"] == "/version"]


# ---- From a case to a version ----

def post(owner, path, **data):
    """Without a button on the page: somebody makes the request by hand."""
    word = owner.form("/sign-out")["fields"]["word"][0]
    return owner.client.post(path, data={"word": word, **data}, headers={"Origin": owner.address})


def subscription(app, owner, place=None):
    path = situation(app, owner)
    owner.send(path, "new")
    assert "New card" in owner.text
    changes = {"title en": "Is the subscription paid?", "title ar": "هل الاشتراك مدفوع؟", **({"place": place} if place else {})}
    owner.send("/cards/new", "save", id="subscription", **changes)


def ready(app, owner, why="Many hadn't paid"):
    subscription(app, owner)
    owner.open("/version")
    wrong = [f for f in owner.forms if f["action"] == "/version/tests"]
    while wrong:  # Old tests with exactly these signs.
        owner.send("/version/tests", "one", why="It's more often the subscription")
        wrong = [f for f in owner.forms if f["action"] == "/version/tests"]
    owner.send("/version", why=why)
    assert "The check is clean" in owner.text, owner.text[:500]


def test_the_whole_way(app, db, owner, phone):
    built_in = app.state.repo_library["version"]
    ready(app, owner)
    version = built_in + 1
    path = f"/versions/{version}"
    library = owner.client.get(f"{path}/cards.json")
    assert library.headers["content-disposition"] == f'attachment; filename="cards-{version}.json"'
    made = json.loads(library.content)
    assert made["version"] == version and "subscription" in [c["id"] for c in made["cards"]]
    asks = lambda have=built_in: phone.get(f"/v1/cards?have={have}")
    assert asks().status_code == 204

    # Not without a signature, not with a wrong one, not with other bytes.
    assert post(owner, f"{path}/publish").status_code == 400
    stranger, other = keys.Key(), library.content.replace(b"subscription", b"subscriptiom")
    for upload in (b"", b"junk", b"[]", b"{}", library.content, stranger.sign(library.content), KEY.sign(other), KEY.sign(library.content + b" "),
                   KEY.sign(library.content).replace(b'"format": 1', b'"format": 2'), b"[" * 5000, b"x" * 500_000):
        owner.open(path)
        assert owner.send(f"{path}/signed", file=("x.json", upload)).status_code == 400
        assert one(db, "SELECT signed FROM releases") is None
    signed = KEY.sign(library.content)
    broken = json.loads(signed)
    broken["signature"] = ("A" if broken["signature"][0] != "A" else "B") + broken["signature"][1:]
    owner.open(path)
    assert owner.send(f"{path}/signed", file=("x.json", json.dumps(broken).encode())).status_code == 400

    owner.open(path)
    owner.send(f"{path}/signed", file=("x.json", signed))
    assert "The signature is right" in owner.text and asks().status_code == 204
    owner.send(f"{path}/publish")
    assert "Published" in owner.text
    assert json.loads(asks().content) == json.loads(signed)
    assert asks(version).status_code == 204

    owner.send(f"{path}/stop")
    assert "stopped" in owner.text and asks().status_code == 204
    assert post(owner, f"{path}/publish").status_code == 400 and post(owner, f"{path}/stop").status_code == 400
    owner.open("/versions")
    for line in ("Signed in", f"Checked version {version}: Many hadn't paid", f"Published version {version}", f"Stopped handing out version {version}"):
        assert line in owner.text


def test_the_spare_key_works_too(app, db, owner):
    ready(app, owner)
    path = f"/versions/{app.state.repo_library['version'] + 1}"
    owner.send(f"{path}/signed", file=("x.json", SPARE.sign(owner.client.get(f"{path}/cards.json").content)))
    assert "The signature is right" in owner.text


def change_words(owner, title):
    """A small change, and a version from it."""
    owner.open("/cards/company_light")
    owner.send("/cards/company_light", "save", **{"title en": title})
    owner.open("/version")
    owner.send("/version", why=title)


def test_after_the_spare_key_only_the_spare_key(app, db, owner, phone):
    """Phones that have its cards take nothing any more that is signed with the first one. So the server doesn't either."""
    ready(app, owner)
    first = app.state.repo_library["version"] + 1
    give = lambda version, key: owner.open(f"/versions/{version}") and owner.send(
        f"/versions/{version}/signed", file=("x.json", key.sign(owner.client.get(f"/versions/{version}/cards.json").content)))
    give(first, KEY)
    assert one(db, "SELECT signed_by FROM releases") == KEY.public
    give(first, SPARE)  # Changed his mind before publishing: that's still possible, both ways.
    assert one(db, "SELECT signed_by FROM releases") == SPARE.public
    give(first, KEY), give(first, SPARE), owner.send(f"/versions/{first}/publish")
    change_words(owner, "Once more")
    assert give(first + 1, KEY).status_code == 400 and "sign with the spare key" in owner.text
    assert one(db, "SELECT signed FROM releases ORDER BY version DESC LIMIT 1") is None
    assert "The signature is right" in give(first + 1, SPARE).text
    owner.send(f"/versions/{first + 1}/publish")
    assert "Published" in owner.text and phone.get(f"/v1/cards?have={first}").status_code == 200
    # The next pair: the spare key is the first one now, and there's another spare one.
    app.state.keys = cards.read_keys(f"{SPARE.public},{keys.Key().public}")
    change_words(owner, "With the next pair")
    assert "The signature is right" in give(first + 2, SPARE).text


def test_no_version_without_a_clean_check_a_reason_and_a_change(app, db, owner):
    owner.open("/version")
    assert "Nothing. Change a card first" in owner.text
    assert post(owner, "/version", why="x").status_code == 400
    path = situation(app, owner)
    owner.send(path, "other", card="fibre_cut")
    owner.open("/cards")
    owner.send("/cards/vpn", "up")
    assert post(owner, "/version", why="x").status_code == 400
    assert one(db, "SELECT count(*) FROM releases") == 0
    owner.open("/version")
    owner.send("/version/tests", "one", why="   ")
    assert owner.answer.status_code == 400
    owner.open("/version")
    owner.send("/version/tests", "one", why="it was right before")
    assert one(db, "SELECT why FROM tests WHERE source = 'owner'") == "it was right before"
    assert post(owner, "/version", why="  ").status_code == 400
    owner.open("/version")
    owner.send("/version", why="moved")
    assert one(db, "SELECT count(*) FROM releases") == 1


def test_a_test_that_was_added_later_counts(app, db, owner):
    ready(app, owner)
    path = f"/versions/{app.state.repo_library['version'] + 1}"
    owner.send(f"{path}/signed", file=("x.json", KEY.sign(owner.client.get(f"{path}/cards.json").content)))
    with db.open() as c:
        c.execute("INSERT INTO tests (name, signs, card, source, changed) VALUES ('later', '{hotspot,internet_down}', 'fibre_cut', 'owner', now())")
    owner.send(f"{path}/publish")
    assert owner.answer.status_code == 400 and one(db, "SELECT state FROM releases") == "ready"


def publish_draft(app, db, owner, why):
    owner.open("/version")
    owner.send("/version", why=why)
    assert owner.answer.status_code == 200, owner.text[:400]
    version = one(db, "SELECT max(version) FROM releases")
    path = f"/versions/{version}"
    owner.send(f"{path}/signed", file=("x.json", KEY.sign(owner.client.get(f"{path}/cards.json").content)))
    owner.send(f"{path}/publish")
    assert "Published" in owner.text
    return version


def test_going_back(app, db, owner, phone):
    start = app.state.repo_library
    subscription(app, owner)
    owner.open("/version")
    while [f for f in owner.forms if f["action"] == "/version/tests"]:
        owner.send("/version/tests", "one", why="better")
    first = publish_draft(app, db, owner, "new card")
    assert first == start["version"] + 1

    # Somebody is in the middle of something else.
    owner.open("/cards")
    owner.send("/cards/vpn", "up")
    assert post(owner, f"/versions/{start['version']}/back").status_code == 400
    owner.open("/versions")
    owner.send(f"/versions/{start['version']}/back", sure="yes")
    assert "The old cards are in the draft now" in owner.text
    wrong = one(db, "SELECT count(*) FROM tests WHERE card = 'subscription'")
    assert wrong >= 1
    # Several at once only on the way back.
    if wrong > 1:
        owner.send("/version/tests", "all", why="back")
    else:
        owner.send("/version/tests", "one", why="back")
    second = publish_draft(app, db, owner, "back")
    assert second == first + 1
    given = json.loads(phone.get(f"/v1/cards?have={first}").content)
    import base64
    library = json.loads(base64.b64decode(given["library"]))
    assert (library["version"], library["cards"]) == (second, start["cards"])


def test_after_a_stop_the_old_cards_can_go_out_again(app, db, owner):
    """The draft is then the same as what phones can get, but not as what some have."""
    ready(app, owner)
    first = one(db, "SELECT max(version) FROM releases")
    owner.send(f"/versions/{first}/signed", file=("x", KEY.sign(owner.client.get(f"/versions/{first}/cards.json").content)))
    owner.send(f"/versions/{first}/publish")
    owner.send(f"/versions/{first}/stop")
    owner.open("/versions")
    owner.send(f"/versions/{app.state.repo_library['version']}/back", sure="yes")
    while [f for f in owner.forms if f["action"] == "/version/tests"]:
        owner.send("/version/tests", "all" if owner.form("/version/tests")["buttons"] == ["all"] else "one", why="back")
    assert publish_draft(app, db, owner, "back") == first + 1


def test_all_tests_at_once_only_on_the_way_back(app, db, owner):
    owner.open("/cards")
    owner.send("/cards/ask_light", "up")
    owner.open("/cards/ask_light")
    owner.send("/cards/ask_light", "save", place="1")
    owner.open("/version")
    assert "tests fail" in owner.text and "going back" not in owner.text
    before = one(db, "SELECT md5(string_agg(coalesce(card, '-'), ',' ORDER BY id)) FROM tests")
    assert post(owner, "/version/tests", what="all", why="lazy").status_code == 400
    assert one(db, "SELECT md5(string_agg(coalesce(card, '-'), ',' ORDER BY id)) FROM tests") == before


def test_an_older_version_cant_follow_a_newer_one(app, db, owner):
    ready(app, owner)
    first = one(db, "SELECT max(version) FROM releases")
    owner.send(f"/versions/{first}/signed", file=("x", KEY.sign(owner.client.get(f"/versions/{first}/cards.json").content)))
    second = publish_draft(app, db, owner, "again")
    assert second == first + 1
    owner.open(f"/versions/{first}")
    assert "can't be published any more" in owner.text
    assert post(owner, f"/versions/{first}/publish").status_code == 400


def test_after_a_backup_was_brought_back(app, db, owner):
    """The phones have a version that this server has forgotten. As the guide says it: make the next one again until its number is higher."""
    ready(app, owner)
    published = app.state.repo_library["version"] + 1  # That's the number on the phones. Now it's as before.
    with db.open() as c:
        c.execute("DELETE FROM releases")
    for number in (published, published + 1):
        owner.open("/version")
        owner.send("/version", why="After the backup")
        assert f"Version {number}" in owner.text and "The check is clean" in owner.text


def test_a_number_above_those_that_phones_have(app, db, owner):
    """The short way after an old backup: the owner has the newest signed file and types one more than its number."""
    subscription(app, owner)
    built_in = app.state.repo_library["version"]
    owner.open("/version")
    while [f for f in owner.forms if f["action"] == "/version/tests"]:
        owner.send("/version/tests", "one", why="better")
    assert f'max="{built_in + 1000}"' in owner.answer.text and owner.form("/version")["fields"]["number"] == [str(built_in + 1)]
    for number, status in ((built_in + 1001, 400), (99_999, 400), (built_in, 409), (0, 409)):
        owner.open("/version")
        assert owner.send("/version", why="x", number=str(number)).status_code == status, number
        assert one(db, "SELECT count(*) FROM releases") == 0
    owner.open("/version")
    owner.send("/version", why="After the backup", number="58")
    assert "Version 58" in owner.text and "The check is clean" in owner.text
    owner.open("/version")
    assert owner.form("/version")["fields"]["number"] == ["59"]
    # Somebody chose the highest one: it goes on by one, and the page says who can't follow.
    owner.send("/version", why="Too far", number=str(built_in + 1000))
    owner.open("/version")
    assert "Phones refuse a step of more than 1000" in owner.text and owner.form("/version")["fields"]["number"] == [str(built_in + 1001)]
    owner.send("/version", why="One more")
    assert one(db, "SELECT max(version) FROM releases") == built_in + 1001


# ---- After an update of the server ----

def test_a_start_with_the_database_of_before(app, db, tmp_path, monkeypatch):
    """Everything stays, and a later change of the tables comes once."""
    from app import db as database
    report(app, 2)
    for file in database.HERE.glob("schema*.sql"):
        (tmp_path / file.name).write_bytes(file.read_bytes())
    (tmp_path / "schema_900.sql").write_text("ALTER TABLE cases ADD COLUMN IF NOT EXISTS later int DEFAULT 1; UPDATE cases SET later = later + 1;")
    monkeypatch.setattr(database, "HERE", tmp_path)
    db.prepare(), db.prepare()
    assert one(db, "SELECT count(*) FROM cases") == 2 and one(db, "SELECT max(later) FROM cases") == 2
    assert one(db, "SELECT max(number) FROM schema_changes") == 900


def test_the_repositorys_tests(settings, tmp_path, app, db):
    def start(situations):
        settings.tests_file = str(tmp_path / "tests.json")
        (tmp_path / "tests.json").write_text(json.dumps({"situations": situations}))
        with TestClient(main.create(settings)):
            with db.open() as c:
                return {t["name"]: (t["card"], t["source"]) for t in c.execute("SELECT * FROM tests")}

    test = lambda name, card: {"name": name, "signs": ["on_wifi", "internet_down"], "card": card}
    assert start([test("a", "x"), test("b", None)]) == {"a": ("x", "repo"), "b": (None, "repo")}
    with db.open() as c:
        c.execute("UPDATE tests SET card = 'mine', source = 'owner', why = 'w' WHERE name = 'a'")
    assert start([test("a", "x"), test("c", "z")]) == {"a": ("mine", "owner"), "c": ("z", "repo")}
    assert start([test("a", "mine")]) == {"a": ("mine", "repo")}  # The repository says the same now.
    with pytest.raises(ValueError, match="same name"):
        start([test("a", "x"), test("a", "y")])


def test_newer_cards_come_with_an_update(settings, app, db, owner, tmp_path):
    def update():
        library = json.loads(json.dumps(app.state.repo_library))
        library["version"] += 1
        library["cards"][0]["severity"] = "warning"
        settings.cards_file = str(tmp_path / "cards.json")
        (tmp_path / "cards.json").write_text(json.dumps(library))
        with TestClient(main.create(settings)) as client:
            browser = Browser(client.app)
            browser.sign_in()
            browser.open("/cards")
            return one(db, "SELECT body FROM draft")["cards"][0]["severity"], browser
    owner.open("/cards")
    owner.send("/cards/vpn", "up")
    severity, browser = update()
    assert severity == "critical" and "newer cards meanwhile" in browser.text  # Nothing that somebody is working on is overwritten.
    owner.open("/cards")
    owner.send("/cards/vpn", "down")
    severity, browser = update()
    assert severity == "warning" and "The same cards as in version" in browser.text and "newer cards meanwhile" not in browser.text


def test_own_tests_can_be_taken_out(app, owner):
    owner.send(situation(app, owner), "right")
    taken = json.loads(owner.client.get("/tests.json").content)
    assert [t["card"] for t in taken["situations"]] == ["company_light"]


def test_a_test_made_by_mistake_can_be_taken_back(app, db, owner):
    path = situation(app, owner)
    owner.send(path, "other", card="fibre_cut")
    owner.open(path)
    owner.send(path, "other", card="fibre_cut", router="TP-Link|tplink_gdpr")
    owner.open("/version")
    assert "This test is from you" in owner.text and "2 of" in owner.text
    owner.open("/tests")
    assert owner.text.count("Take it back") == 2 and "The fibre line has no signal fibre_cut" in owner.text
    fields = owner.form("/tests")["fields"]
    owner.send("/tests")
    assert "Taken back" in owner.text and owner.text.count("Take it back") == 1
    assert one(db, "SELECT state FROM situations") == "done", "the other test still speaks for it"
    assert owner.client.post("/tests", data=fields, headers={"Origin": owner.address}).headers["location"] == "/tests?said=test_gone"  # Pressed twice.
    assert one(db, "SELECT count(*) FROM tests WHERE source = 'owner'") == 1
    owner.send("/tests")
    assert "None yet" in owner.text and one(db, "SELECT state FROM situations") == "new"
    owner.open("/version")
    assert "Clean: all" in owner.text
    owner.open("/versions")
    assert "Took back the test" in owner.text

    # One of the repository's that the owner has changed becomes what it was. Those that he hasn't touched can't be taken back.
    ours = app.state.repo_tests[0]
    number = one(db, "SELECT id FROM tests WHERE name = %s", ours["name"])
    assert post(owner, "/tests", test=number).status_code == 303 and one(db, "SELECT count(*) FROM tests WHERE name = %s", ours["name"]) == 1
    with db.open() as c:
        c.execute("UPDATE tests SET card = 'vpn', source = 'owner', why = 'w' WHERE id = %s", [number])
    owner.open("/tests")
    assert "This test came with the app" in owner.text
    owner.send("/tests")
    with db.open() as c:
        back = c.execute("SELECT * FROM tests WHERE id = %s", [number]).fetchone()
    assert (back["card"], back["signs"], back["source"], back["why"]) == (ours["card"], sorted(ours["signs"]), "repo", "")
