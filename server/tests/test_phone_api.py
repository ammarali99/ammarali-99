"""What phones may ask: every field of a case, sizes, limits, and that nothing about people stays."""

import json
import re
import time

import postgres
import pytest
from conftest import GOOD_CASE, KEY, SPARE, case, keys
from starlette.testclient import TestClient

from app import cards, phone_api, security


def send(phone, what):
    body = what if isinstance(what, bytes) else json.dumps(what).encode()
    return phone.post("/v1/cases", content=body, headers={"Content-Type": "application/json"})


def test_a_case_arrives_as_it_is(phone, db):
    answer = send(phone, GOOD_CASE)
    assert (answer.status_code, answer.json()) == (202, {})
    with db.open() as c:
        saved = c.execute("SELECT * FROM cases").fetchone()
        assert c.execute("SELECT state, signs FROM situations").fetchall() == [{"state": "new", "signs": GOOD_CASE["signs"]}]
    assert (saved.pop("brand"), saved.pop("family"), saved.pop("model")) == ("TP-Link", "tplink_gdpr", "TL-WR840N")
    assert saved.pop("received") and saved.pop("situation") == phone_api.situation(GOOD_CASE["signs"])
    expected = {k: v for k, v in GOOD_CASE.items() if k not in ("format", "router")}
    assert {**saved, "day": str(saved["day"])} == expected


def test_twice_counts_once(phone, db):
    assert [send(phone, GOOD_CASE).status_code for _ in range(3)] == [202] * 3
    with db.open() as c:
        assert c.execute("SELECT count(*) AS n FROM cases").fetchone()["n"] == 1


def test_a_restart_makes_no_other_situation(phone, db):
    send(phone, case())
    send(phone, case(signs=sorted([*GOOD_CASE["signs"], "told_restarted"])))
    with db.open() as c:
        assert [r["signs"] for r in c.execute("SELECT signs FROM situations")] == [GOOD_CASE["signs"]]


GOOD = {
    "id": ["0" * 32], "app": ["0.4.0", "10.20.30"], "day": ["1970-01-01", "2028-02-29"], "library": [1, 99999],
    "signs": [[], ["note:wps_enabled", "on_wifi"]], "card": ["a", "z" * 40, "ask_light"],
    "who": [None, "phone", "router", "line", "company", "signal", "bundle", "mobile"], "sure": ["certain", "probably", "unsure"],
    "tried": [[], [{"what": "visit_wifi", "end": "not-yet"}] * 10], "ai": [None], "result": ["solved", "unsolved", "unknown"],
    "solved_by": [None, "app", "restart", "phone_restart", "cable", "power", "company", "paid", "settings", "router_changed", "itself", "other"],
    "router__family": [None, "tenda_ac", "tplink_deco"], "router__model": [None, "Archer C6 v3.2", "TL-WR840N"],
    "ai__pick": ["none", "ask:light", "do:restart_router", "card:anything_new", "check:full"], "ai__sure": ["high", "medium"],
}
WRONG_TYPE = [None, True, 1, 1.0, "x", "", [], {}, [1], {"x": 1}]
BAD = {
    "format": [2, 0, "1", 1.0, True, None], "id": [None, "5F" * 16, "a" * 31, "a" * 33, "g" * 32, "a" * 32 + "\n", 5],
    "app": [None, "0.4", "0.4.0-beta", "v0.4.0", "0.4.0 ", "٠.٤.٠", 4], "day": [None, "2027-1-1", "2027-02-29", "2027-01-10T10:00", "20270110", "0000-01-01", 1],
    "library": [0, 100000, -1, "4", 4.0, True, None],
    "signs": [["told_no_red", "on_wifi"], ["on_wifi", "on_wifi"], ["MyHome"], ["problem:"], ["problem:192.168.1.1"], ["brand:tenda"], ["family:tenda_ac"],
              [None], [["on_wifi"]], "on_wifi", None, {"on_wifi": 1}, ["x"] * 41],
    "card": [None, "", "Ask", "ask light", "a" * 41, "ask1", 3], "who": ["me", "", 1, ["phone"]], "sure": [None, "very", 1],
    "tried": [None, {}, [{"what": "retest", "end": "fixed"}] * 11, [[]], ["retest"]], "ai": ["none", [], {}, 1], "result": [None, "yes", 1],
    "solved_by": ["", "my cousin", 1], "router": [None, [], "Tenda"], "router__brand": ["TENDA", "MyHome", "", 1],
    "router__family": ["tplink", "", 1], "router__model": ["WR840N", "TL-WR840N of Ali", "TL-WR840N\n", "TL-WR٨٤٠N", "SN123456789", "", 5, "TL-WR840N v1.1" + "1" * 20],
    "ai__model": [None, "gpt", 1], "ai__pick": [None, "card:", "card:A", "card:" + "a" * 41, "do:format_phone", "ask:password", 1], "ai__sure": ["low", None, 1],
}


@pytest.mark.parametrize("field,value", [(f, v) for f, values in GOOD.items() for v in values])
def test_allowed(phone, field, value):
    phone.app.state.limits.__init__()
    assert send(phone, case(**{field: value})).status_code == 202


@pytest.mark.parametrize("field,value", [(f, v) for f, values in BAD.items() for v in values])
def test_not_allowed(phone, db, field, value):
    answer = send(phone, case(**{field: value}))
    assert answer.status_code == 422
    # Names the field, never the value.
    named = answer.json()
    assert named.keys() == {"field"} and named["field"].split(".")[0] == field.split("__")[0]
    with db.open() as c:
        assert c.execute("SELECT count(*) AS n FROM cases").fetchone()["n"] == 0


def test_every_model_of_a_brand_needs_that_brands_pattern(phone):
    for brand, model, fine in [("Tenda", "AC10", 202), ("Tenda", "TL-WR840N", 422), ("Huawei", "HG8245H", 202), ("ZTE", "ZXHN F660", 202),
                               ("Mercusys", "MW325R", 202), ("Nokia", "G-240W", 422), ("other", "X", 422), (None, "AC10", 422), ("Nokia", None, 202)]:
        got = send(phone, case(router={"brand": brand, "family": None, "model": model})).status_code
        assert got == fine, (brand, model)


def test_a_field_too_many_or_too_few(phone):
    for field in GOOD_CASE:
        made = case()
        del made[field]
        answer = send(phone, made)
        assert (answer.status_code, answer.json()) == (422, {"field": field})
    for made, named in [(case(ssid="MyHome"), "case"), (case(router__serial="123"), "router"), (case(ai__text="hello"), "ai"),
                        (case(tried=[{"what": "retest", "end": "fixed", "at": "10:00"}]), "tried")]:
        answer = send(phone, made)
        assert (answer.status_code, answer.json()) == (422, {"field": named})
        assert not re.search("MyHome|serial|hello|10:00", answer.text)


@pytest.mark.parametrize("junk", [b"", b"x", b"[" * 8000, b'{"a":' * 1300, b"\xff\xfe", b"NaN", b'{"id":1,"id":2}', b"9" * 8000, b"\x00"])
def test_junk(phone, junk):
    assert send(phone, junk).status_code == 400


@pytest.mark.parametrize("junk", [b"[]", b"null", b'"x"', b"1", b"{}"])
def test_json_that_is_no_case(phone, junk):
    assert send(phone, junk).status_code == 422


def test_size(phone, app):
    fits = json.dumps(GOOD_CASE).encode()
    assert send(phone, fits + b" " * (8192 - len(fits))).status_code == 202
    assert send(phone, fits + b" " * (8193 - len(fits))).status_code == 413
    # Without saying before how much will come.
    assert phone.post("/v1/cases", content=(b" " * 1000 for _ in range(100)), headers={"Content-Type": "application/json"}).status_code == 413


def test_only_json(phone, db):
    """The other types are those that any web page can send from its visitors' browsers."""
    body = json.dumps(GOOD_CASE).encode()
    for kind in (None, "", "text/plain", "application/x-www-form-urlencoded", "multipart/form-data; boundary=x", "text/plain; application/json", "application/jsonx", "application/json, text/plain"):
        assert phone.post("/v1/cases", content=body, headers={"Content-Type": kind} if kind is not None else {}).status_code == 415, kind
    with db.open() as c:
        assert c.execute("SELECT count(*) AS n FROM cases").fetchone()["n"] == 0
    assert phone.post("/v1/cases", content=body, headers={"Content-Type": "Application/JSON; charset=utf-8"}).status_code == 202


def test_health_asks_the_database_only_now_and_then(app, phone, monkeypatch):
    now, asked, real = [1000.0], [], app.state.db.open
    app.state.health = phone_api.Health(app.state.db, clock=lambda: now[0])
    monkeypatch.setattr(app.state.db, "open", lambda: asked.append(1) or real())
    assert {phone.get("/health").status_code for _ in range(50)} == {200} and len(asked) == 1
    monkeypatch.setattr(app.state.db, "_url", "postgresql://nobody@/nothing?host=/nowhere")
    now[0] += 6
    assert {phone.get("/health").status_code for _ in range(50)} == {500} and len(asked) == 2
    monkeypatch.undo()
    now[0] += 6
    assert phone.get("/health").json() == {"ok": True}


def test_other_addresses_and_methods_say_nothing(phone):
    for method, path in [("GET", "/v1/cases"), ("POST", "/v1/cards"), ("GET", "/docs"), ("GET", "/openapi.json"), ("GET", "/redoc"),
                         ("GET", "/v1/nothing"), ("PUT", "/v1/cases"), ("GET", "/.env"), ("GET", "/static/../main.py"), ("GET", "/static/%2e%2e/main.py")]:
        assert phone.request(method, path).status_code in (404, 405), path
    answer = phone.options("/v1/cases", headers={"Origin": "https://evil.example", "Access-Control-Request-Method": "POST"})
    assert not [h for h in answer.headers if h.startswith("access-control")]
    assert phone.get("/health").json() == {"ok": True}


# ---- Limits ----

def test_a_mobile_company_behind_one_address(app):
    """After a big fault everybody's phone reports within the hour, and a company can have one address for them all."""
    phone = TestClient(app, base_url="https://cards.example.org", client=("203.0.113.7", 1))
    assert {send(phone, case()).status_code for _ in range(300)} == {202}
    limits = security.Limits()
    assert all(limits.allow("cards", "203.0.113.7", phone_api.QUESTIONS_AN_HOUR) for _ in range(2000))
    # But one address can't use up the day of all the others.
    assert 24 * phone_api.CASES_AN_HOUR < phone_api.CASES_A_DAY


def test_limits_for_each_address(app, monkeypatch):
    monkeypatch.setattr(phone_api, "CASES_AN_HOUR", 30)
    monkeypatch.setattr(phone_api, "QUESTIONS_AN_HOUR", 60)
    phone = lambda address: TestClient(app, base_url="https://cards.example.org", client=(address, 1))
    one = phone("203.0.113.7")
    assert [send(one, case()).status_code for _ in range(31)] == [202] * 30 + [429]
    assert send(one, b"junk").status_code == 429
    assert [one.get("/v1/cards?have=3").status_code for _ in range(61)] == [204] * 60 + [429]
    assert send(phone("203.0.113.8"), case()).status_code == 202
    # With IPv6 a home has a whole block of addresses.
    assert [send(phone(f"2001:db8::{i:x}"), case()).status_code for i in range(31)][-1] == 429
    assert send(phone("2001:db8:0:1::1"), case()).status_code == 202


def test_limits_end_with_the_hour_and_hold_no_address():
    now = [1_800_000_000.0]
    limits = security.Limits(clock=lambda: now[0])
    assert [limits.allow("case", "203.0.113.7", 2) for _ in range(3)] == [True, True, False]
    assert "203.0.113" not in repr(vars(limits)) and all(len(k) == 16 for k in limits._counts)
    now[0] += 3600
    key = limits._key
    assert limits.allow("case", "203.0.113.7", 2) and limits._key == key
    now[0] += 86400
    assert limits.allow("case", "203.0.113.7", 2) and limits._key != key
    assert limits.allow("case", "not an address", 2)


def test_limits_dont_fill_the_memory(monkeypatch):
    monkeypatch.setattr(security.Limits, "ADDRESSES", 100)
    limits = security.Limits()
    for i in range(1000):
        limits.allow("case", f"10.0.{i // 256}.{i % 256}", 1)
    assert len(limits._counts) <= 100


def test_when_the_table_is_full_nobody_starts_over(monkeypatch):
    """Otherwise somebody with many addresses gets a fresh start whenever he likes."""
    monkeypatch.setattr(security.Limits, "ADDRESSES", 10)
    now = [1_800_000_000.0]
    limits = security.Limits(clock=lambda: now[0])
    assert [limits.allow("case", "203.0.113.7", 2) for _ in range(3)] == [True, True, False]
    assert [limits.allow("case", f"10.0.0.{i}", 2) for i in range(12)] == [True] * 9 + [False] * 3
    assert not limits.allow("case", "203.0.113.7", 2) and limits.allow("case", "10.0.0.1", 2), "those that are known go on as before"
    now[0] += 3600
    assert limits.allow("case", "203.0.113.7", 2)


def test_a_block_of_ipv6(monkeypatch):
    limits = security.Limits()
    one_home = [limits.allow("case", f"2001:db8:0:1::{i:x}", 10) for i in range(20)]
    assert one_home.count(True) == 10
    others = [limits.allow("case", f"2001:db8:0:{i:x}::1", 10) for i in range(2, 40)]
    assert others == [True] * 5 + [False] * 33, "what a home was refused doesn't count against its neighbours"
    assert len(limits._counts) == 7, "and the refused ones take no memory"
    assert limits.allow("case", "2001:db8:1::1", 10) and limits.allow("cards", "2001:db8:0:9::1", 10)
    # Not even a whole block can use up the day of all the others.
    assert 24 * phone_api.CASES_AN_HOUR * 3 // 2 < phone_api.CASES_A_DAY


def test_a_day_is_full(phone, app, db, monkeypatch):
    monkeypatch.setattr(phone_api, "CASES_A_DAY", 3)
    assert [send(phone, case()).status_code for _ in range(4)] == [202, 202, 202, 429]
    app.state.day = phone_api.Day(db)  # As after a restart: it counts what is there.
    assert send(phone, case()).status_code == 429


# ---- Cards for phones ----

def publish(db, version, state="published", signed=b"signed", key=None):
    with db.open() as c:
        c.execute("INSERT INTO releases (version, library, signed, state, why, made_at, signed_by) VALUES (%s, 'x', %s, %s, '', now(), %s)",
                  [version, signed, state, key and key.public])


def test_only_newer_published_cards_are_given(phone, db):
    ask = lambda have: phone.get(f"/v1/cards?have={have}")
    assert ask(3).status_code == 204 and ask(3).content == b""
    publish(db, 7, "ready"), publish(db, 6, "stopped"), publish(db, 5, signed=b"five"), publish(db, 4, signed=b"four")
    assert (ask(3).status_code, ask(3).content, ask(3).headers["content-type"]) == (200, b"five", "application/json")
    assert [ask(n).status_code for n in (4, 5, 6, 99999)] == [200, 204, 204, 204]


def test_cards_signed_with_the_spare_key_go_to_phones_with_foreign_ones(phone, app, db):
    """Somebody has stolen the first key and gave phones a library with a high number. The spare key wins there, so these phones must get it."""
    ask = lambda have: phone.get(f"/v1/cards?have={have}").status_code
    publish(db, 4, key=KEY), publish(db, 5, key=KEY)
    assert [ask(n) for n in (3, 4, 5, 6, 900, 99999)] == [200, 200, 204, 204, 204, 204], "with the first key a higher number stays higher"
    publish(db, 6, key=SPARE), publish(db, 7, "stopped", key=SPARE), publish(db, 8, "stopped", key=KEY)
    assert [ask(n) for n in (3, 5, 6)] == [200, 200, 204]
    assert [ask(n) for n in (7, 8, 9, 900, 99999)] == [204, 200, 200, 200, 200], "7 is ours and signed with the spare key too: a phone keeps it"
    # After the next pair of keys old phones still need it.
    app.state.keys = cards.read_keys(f"{SPARE.public},{keys.Key().public}")
    assert [ask(n) for n in (5, 6, 900)] == [200, 204, 200]
    app.state.repo_library = {**app.state.repo_library, "version": 12}
    assert [ask(n) for n in (10, 12, 13)] == [204, 204, 200], "a newer app has newer cards of ours built in"


@pytest.mark.parametrize("have", ["", "x", "-1", "1.0", "100000", "٣", "3;drop table cases"])
def test_a_wrong_number(phone, have):
    assert phone.get("/v1/cards", params={"have": have}).status_code == 422


# ---- No traces of people ----

def test_no_address_anywhere(app, settings, capfd, caplog, monkeypatch):
    marker = "198.51.100.77"
    phone = TestClient(app, base_url="https://cards.example.org", client=(marker, 1), headers={"User-Agent": "marker-agent", "X-Forwarded-For": marker},
                       raise_server_exceptions=False)
    send(phone, case()), send(phone, case(who="marker-word")), send(phone, b"marker-junk"), send(phone, b" " * 9000), phone.get("/v1/cards?have=1")

    def broken(*_):
        raise RuntimeError(f"marker-error {marker}")
    monkeypatch.setattr(phone_api, "save", broken)
    answer = send(phone, case())
    assert (answer.status_code, answer.content) == (500, b"{}")
    said = "".join(capfd.readouterr()) + caplog.text
    assert "RuntimeError in test_phone_api.py" in said  # The kind, and where.
    for text in (said, postgres.everything_in(settings.database_url)):
        assert marker not in text and "marker" not in text


def test_old_cases_go(phone, db):
    send(phone, case()), send(phone, case(signs=["on_wifi"])), send(phone, case(signs=["off_wifi"])), send(phone, case(signs=["off_wifi"]))
    with db.open() as c:
        c.execute("UPDATE cases SET received = received - 370 WHERE signs <> '{off_wifi}' OR id = (SELECT min(id) FROM cases WHERE signs = '{off_wifi}')")
        c.execute("UPDATE situations SET state = 'done' WHERE signs = '{on_wifi}'")
    db.tidy()
    with db.open() as c:
        assert c.execute("SELECT count(*) AS n FROM cases").fetchone()["n"] == 1
        assert sorted(r["signs"][0] for r in c.execute("SELECT signs FROM situations")) == ["off_wifi", "on_wifi"]  # What was judged stays.


def test_many_at_once(app, db):
    from concurrent.futures import ThreadPoolExecutor
    phones = [TestClient(app, base_url="https://cards.example.org", client=(f"10.0.0.{i}", 1)) for i in range(20)]
    began = time.monotonic()
    with ThreadPoolExecutor(20) as pool:
        got = list(pool.map(lambda i: send(phones[i % 20], case()).status_code, range(200)))
    assert got == [202] * 200 and time.monotonic() - began < 30
    with db.open() as c:
        assert c.execute("SELECT count(*) AS n FROM cases").fetchone()["n"] == 200
    assert KEY.public  # Nothing of it depends on a signature.
