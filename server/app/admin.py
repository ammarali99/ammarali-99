"""The owner's web page: look at what phones reported, improve the cards, check them, publish a signed version.

Nothing here can reach a phone without a signature that is made on the owner's own computer (sign.html)."""

import hashlib
import json
import re
import secrets
from contextlib import contextmanager
from datetime import UTC, datetime, timedelta
from pathlib import Path
from urllib.parse import quote

import jinja2
from fastapi import APIRouter, Depends, Request
from fastapi.exceptions import RequestValidationError
from markupsafe import Markup
from psycopg.types.json import Jsonb
from starlette.concurrency import run_in_threadpool
from starlette.datastructures import UploadFile
from starlette.exceptions import HTTPException
from starlette.responses import HTMLResponse, JSONResponse, RedirectResponse, Response

from . import phone_api, plain, security
from .cards import Broken, NotSigned, check_signed, differences, signer, write
from .db import note, today

ROLES = ("all", "any", "none")
STEPS_MOST = 6
ON_A_PAGE = 50
FEW = 3  # Below this number of cases a router's model isn't shown: too few homes could have it.

templates = jinja2.Environment(loader=jinja2.FileSystemLoader(Path(__file__).parent / "templates"), autoescape=True,
                               undefined=jinja2.StrictUndefined, trim_blocks=True, lstrip_blocks=True)
templates.globals["plain"] = plain
templates.filters["sign_words"] = plain.sign

SAID = {"saved": "Saved.", "moved": "Moved.", "removed": "Removed from the draft.", "back": "The old cards are in the draft now.",
        "signed": "The signature is right.", "published": "Published. Phones get it within an hour of use.",
        "stopped": "Stopped. Phones that haven't fetched it won't get it any more.", "test": "Saved as a test.",
        "ready": "The check is clean. Now sign it.", "test_gone": "Taken back. The next check goes without it."}


# ---- Who may come in ----

class SignIn(Exception):
    """Nobody is signed in, or not any more."""


class Unsaved(Exception):
    """A form came from somebody who isn't signed in any more, or is signed in anew. What was typed must not be lost."""

    def __init__(self, fields: dict):
        self.fields = fields


KEPT = "kept "  # Before the names of the fields that wait on the page for signing in.
KEPT_MOST = 128 * 1024


def owner(request: Request) -> None:
    token, app = request.cookies.get(security.COOKIE, ""), request.app.state
    if not security.is_token(token):
        raise SignIn  # Without asking the database, so that strangers can't keep it busy.
    with app.db.open() as c:
        found = c.execute("SELECT 1 FROM sessions WHERE token_hash = %s AND until > now()",
                          [security.token_hash(token, app.settings.admin_hash)]).fetchone()
    if not found:
        raise SignIn
    request.state.token = token


def same_page(request: Request) -> None:
    """A form that was sent from somewhere else is refused."""
    if request.headers.get("origin") != request.app.state.settings.origin:
        raise HTTPException(403, "This form didn't come from this page.")


async def owners_form(request: Request) -> None:
    same_page(request)
    signed_out = False
    try:
        await run_in_threadpool(owner, request)
    except SignIn:
        signed_out = True
    form = await request.form(max_files=1, max_fields=2000)
    if signed_out or not secrets.compare_digest(str(form.get("word", "")).encode(), security.hidden_word(request.state.token).encode()):
        typed: dict = {}
        for key, value in form.multi_items():
            if key != "word" and isinstance(value, str) and value.strip():
                typed.setdefault(key, []).append(value)
        # In a form each letter can become six, and this goes back and forth once.
        if typed and len(json.dumps(typed)) < KEPT_MOST / 4:
            raise Unsaved(typed)
        if signed_out:
            raise SignIn
        raise HTTPException(403, "This form is out of date. Load the page again, and try once more.")
    fields: dict = {}
    for key, value in form.multi_items():
        value = await value.read() if isinstance(value, UploadFile) else value
        if isinstance(value, str) and "\0" in value:
            raise HTTPException(400, "There's a letter in this form that can't be saved.")
        fields.setdefault(key, []).append(value)
    request.state.form = Form(fields)


class Form:
    def __init__(self, fields):
        self._fields = fields

    def text(self, key: str) -> str:
        """On one line: line breaks and double spaces come from pasting."""
        value = self._fields.get(key, [""])[0]
        return " ".join(value.split()) if isinstance(value, str) else ""

    def file(self, key: str) -> bytes:
        value = self._fields.get(key, [b""])[0]
        return value if isinstance(value, bytes) else b""

    def ticked(self, key: str) -> set[str]:
        return {v for v in self._fields.get(key, []) if isinstance(v, str)}

    def whole(self, key: str) -> int:
        if not re.fullmatch(r"\d{1,6}", self.text(key), re.ASCII):
            raise HTTPException(400, "A number is missing.")
        return int(self.text(key))


router = APIRouter()
view = APIRouter(dependencies=[Depends(owner)])
change = APIRouter(dependencies=[Depends(owners_form)])


def show(request: Request, template: str, status: int = 200, **values) -> Response:
    token = getattr(request.state, "token", None)
    hidden = Markup('<input type="hidden" name="word" value="{}">').format(security.hidden_word(token) if token else "")
    page = templates.get_template(template).render(
        hidden=lambda: hidden, signed_in=bool(token), path=request.url.path,
        said=SAID.get(request.query_params.get("said", "")), **values)
    return HTMLResponse(page, status, security.HEADERS)


def go(where: str) -> Response:
    return RedirectResponse(where, 303, security.HEADERS)


def errors(app):
    """What a person sees instead of a page, and what a phone gets."""
    def for_whom(request: Request, status: int, words: str) -> Response:
        if request.url.path.startswith("/v1/"):
            return JSONResponse({}, status)
        return show(request, "message.html", status, words=words)

    def unsaved(request: Request, e: Unsaved) -> Response:
        if getattr(request.state, "token", None):
            return show(request, "again.html", 403, where=request.url.path, fields=e.fields, came_back=False)
        return show(request, "sign_in.html", 401, wrong=None, where=request.url.path, fields=e.fields)

    app.add_exception_handler(SignIn, lambda request, e: go("/sign-in"))
    app.add_exception_handler(Unsaved, unsaved)
    app.add_exception_handler(HTTPException, lambda request, e: for_whom(request, e.status_code, e.detail))
    app.add_exception_handler(RequestValidationError, lambda request, e: for_whom(request, 400, "This address isn't right."))
    app.add_exception_handler(NotSigned, lambda request, e: for_whom(request, 400, str(e)))
    app.add_exception_handler(Broken, lambda request, e: for_whom(request, 500, f"The program that checks cards doesn't work ({e})."))


def sorry(status: int, words: str, headers=None) -> Response:
    """For what goes wrong so early or so badly that nobody knows who asked."""
    page = templates.get_template("message.html").render(signed_in=False, said=None, path="", words=words)
    return HTMLResponse(page, status, {**security.HEADERS, **(headers or {})})


def download(content: bytes, name: str) -> Response:
    return Response(content, media_type="application/json",
                    headers={**security.HEADERS, "Content-Disposition": f'attachment; filename="{name}"'})


@router.get("/sign-in")
def sign_in_page(request: Request):
    return show(request, "sign_in.html", wrong=None, where=None, fields={})


@router.post("/sign-in")
async def sign_in(request: Request):
    same_page(request)
    form = await request.form(max_files=0, max_fields=2000)
    kept: dict = {}
    for key, value in form.multi_items():
        if key.startswith(KEPT):
            kept.setdefault(key.removeprefix(KEPT), []).append(str(value))
    where = str(form.get("where", ""))
    if not re.fullmatch(r"/(situations|cards|versions?)(/\w+){0,2}", where, re.ASCII):
        where, kept = None, {}
    return await run_in_threadpool(_sign_in, request, str(form.get("name", "")), str(form.get("password", "")), where, kept)


def _sign_in(request: Request, name: str, password: str, where: str | None, kept: dict) -> Response:
    app = request.app.state

    def right() -> bool:
        # Both are always looked at, so that the time it takes doesn't tell which one was wrong.
        fits = security.verify_password(password, app.settings.admin_hash)
        return secrets.compare_digest(name.encode(errors="replace"), app.settings.admin_name.encode()) and fits

    match app.tries.check(phone_api.address(request), right):
        case None:
            return show(request, "sign_in.html", 429, wrong="Too many wrong tries. Wait 15 minutes.", where=where, fields=kept)
        case False:
            return show(request, "sign_in.html", 401, wrong="The name or the password is wrong.", where=where, fields=kept)
    token = security.new_token()
    until = datetime.now(UTC) + timedelta(hours=security.HOURS_SIGNED_IN)
    with app.db.open() as c:
        c.execute("INSERT INTO sessions VALUES (%s, %s)", [security.token_hash(token, app.settings.admin_hash), until])
        note(c, "Signed in")
    request.state.token = token
    answer = show(request, "again.html", where=where, fields=kept, came_back=True) if kept else go("/")
    answer.set_cookie(security.COOKIE, token, max_age=security.HOURS_SIGNED_IN * 3600, path="/", secure=True,
                      httponly=True, samesite="strict")
    return answer


@change.post("/sign-out")
def sign_out(request: Request):
    app = request.app.state
    with app.db.open() as c:
        c.execute("DELETE FROM sessions WHERE token_hash = %s", [security.token_hash(request.state.token, app.settings.admin_hash)])
    answer = go("/sign-in")
    answer.delete_cookie(security.COOKIE, path="/", secure=True, httponly=True, samesite="strict")
    return answer


# ---- The cards that phones have now, and the draft ----

@contextmanager
def changing(app):
    """For everything that changes something: one after the other, so that two open windows can't mix."""
    with app.db.open() as c:
        c.execute("SELECT pg_advisory_xact_lock(2)")
        yield c


def take_over_from_repo(app):
    """At every start: the tests of the repository, and the first draft."""
    tests = app.repo_tests = json.loads(Path(app.settings.tests_file).read_bytes())["situations"]
    if len({test["name"] for test in tests}) != len(tests):
        raise ValueError(f"{app.settings.tests_file} has two tests with the same name")
    with changing(app) as c:
        for test in tests:
            # A test that the owner has changed stays changed, until the repository says the same.
            c.execute("""INSERT INTO tests (name, signs, card, source, changed) VALUES (%s, %s, %s, 'repo', %s)
                         ON CONFLICT (name) DO UPDATE SET signs = EXCLUDED.signs, card = EXCLUDED.card, source = 'repo', why = ''
                         WHERE tests.source = 'repo' OR (tests.signs, tests.card) IS NOT DISTINCT FROM (EXCLUDED.signs, EXCLUDED.card)""",
                      [test["name"], sorted(test["signs"]), test["card"], today()])
        c.execute("DELETE FROM tests WHERE source = 'repo' AND name <> ALL(%s)", [[t["name"] for t in tests]])
        used, built_in = in_use(app, c)["cards"], app.repo_library["version"]
        now = c.execute("SELECT body FROM draft").fetchone()
        fresh = Jsonb({"cards": used, "start": used, "built_in": built_in})
        if now is None:
            c.execute("INSERT INTO draft (body, changed_at) VALUES (%s, now())", [fresh])
        elif now["body"]["built_in"] < built_in and (now["body"]["cards"] == now["body"]["start"] or _was_checked_before(app, c, draft(c))):
            # Newer cards came with this update, and nothing in the draft is unfinished. Otherwise cards.html warns.
            c.execute("UPDATE draft SET body = %s, changed_at = now()", [fresh])


def in_use(app, c, stopped: bool = False) -> dict:
    """{"version", "cards"}: the newest published ones, or those that are built into the app. With `stopped` also a version
    that isn't handed out any more: some phones have it."""
    newest = c.execute("SELECT version, library FROM releases WHERE state = 'published' OR state = 'stopped' AND %s "
                       "ORDER BY version DESC LIMIT 1", [stopped]).fetchone()
    if newest is None or newest["version"] < app.repo_library["version"]:
        return {"version": app.repo_library["version"], "cards": app.repo_library["cards"]}
    return {"version": newest["version"], "cards": json.loads(newest["library"])["cards"]}


def draft(c) -> list[dict]:
    return c.execute("SELECT body FROM draft").fetchone()["body"]["cards"]


def save_draft(c, cards: list[dict], built_in: int | None = None):
    """`built_in`: these cards don't come from the draft, so what it once started from doesn't matter any more."""
    changes = {"cards": cards} if built_in is None else {"cards": cards, "start": cards, "built_in": built_in}
    c.execute("UPDATE draft SET body = body || %s, changed_at = now()", [Jsonb(changes)])


JUMP = 1000  # A phone refuses cards with a number that is more than this above its own.


def next_version(app, c) -> int:
    """Never one that was used before, not even for a version that nobody published."""
    highest = c.execute("SELECT max(version) AS v FROM releases").fetchone()["v"] or 0
    return max(highest, app.repo_library["version"]) + 1


def highest_version(app, c) -> int:
    """Up to here the owner may choose a number. An app that was just installed starts from the cards built into it."""
    return min(max(next_version(app, c), app.repo_library["version"] + JUMP), 99_999)


def in_bytes(app, cards: list[dict], version: int) -> bytes:
    return write(cards, version, app.rules.format)


def check(app, c, library: bytes) -> dict:
    """What `a2_rules` says, with the failing tests from the database: {"ok", "problem", "situations", "wrong"}."""
    tests = c.execute("SELECT * FROM tests ORDER BY id").fetchall()
    answer = app.rules.check(library, [{"name": t["name"], "signs": t["signs"], "card": t["card"]} for t in tests])
    by_name = {t["name"]: t for t in tests}
    wrong = [{**by_name[w["name"]], "got": w["got"]} for w in answer["wrong"]]
    return {"ok": answer["ok"], "problem": answer.get("problem"), "situations": len(tests), "wrong": wrong}


def fingerprint(what) -> str:
    """Stands in a form, to notice that something was changed in another window meanwhile."""
    return hashlib.sha256(json.dumps(what, sort_keys=True).encode()).hexdigest()[:16]


def by_id(cards: list[dict]) -> dict[str, dict]:
    return {card["id"]: card for card in cards}


# ---- Situations ----

SHOWN = {
    "new": ("New", "s.state = 'new'"),
    "unsolved": ("Not solved", "s.state <> 'ignored' AND count(*) FILTER (WHERE c.result = 'unsolved') > 0"),
    "unsure": ("Rules unsure", "s.state <> 'ignored' AND 2 * count(*) FILTER (WHERE c.sure = 'unsure') > count(*)"),
    "later": ("Later", "s.state = 'later'"),
    "all": ("All", "true"),
}
SORTED = {
    "many": ("Most cases", "n DESC"),
    "last": ("Latest", "last DESC"),
    "fits": ("App's rules: a card fits", "coalesce(s.presort->>'pick' LIKE 'card:%%', false) DESC, n DESC"),
    "misfit": ("App's rules: none fits", "(s.presort IS NOT NULL AND s.presort->>'pick' IS NULL) DESC, n DESC"),
}


@view.get("/")
def situations(request: Request, only: str = "new", sort: str = "many", page: int = 1):
    app = request.app.state
    only, sort, page = only if only in SHOWN else "new", sort if sort in SORTED else "many", min(max(page, 1), 10_000)
    with app.db.open() as c:
        groups = c.execute(f"""
            SELECT s.*, count(*) AS n, max(c.received) AS last, count(*) FILTER (WHERE c.result = 'solved') AS solved,
                   count(*) FILTER (WHERE c.result <> 'unknown') AS known
            FROM situations s JOIN cases c ON c.situation = s.key GROUP BY s.key HAVING {SHOWN[only][1]}
            ORDER BY {SORTED[sort][1]}, s.key LIMIT {ON_A_PAGE + 1} OFFSET %s""", [(page - 1) * ON_A_PAGE]).fetchall()
        more, groups = len(groups) > ON_A_PAGE, groups[:ON_A_PAGE]
        keys = [g["key"] for g in groups]
        helped = c.execute("SELECT situation, solved_by AS what, count(*) AS n FROM cases WHERE situation = ANY(%s) AND solved_by "
                           "IS NOT NULL GROUP BY 1, 2 ORDER BY n DESC, 2", [keys]).fetchall()
        routers = c.execute("SELECT situation, coalesce(family, brand, 'unknown') AS what, count(*) AS n FROM cases "
                            "WHERE situation = ANY(%s) GROUP BY 1, 2 ORDER BY n DESC, 2", [keys]).fetchall()
        in_all = c.execute("SELECT count(*) AS cases, count(*) FILTER (WHERE result = 'solved') AS solved, "
                           "count(*) FILTER (WHERE result <> 'unknown') AS known, count(DISTINCT situation) AS situations FROM cases").fetchone()
        used = in_use(app, c)
        presorted = c.execute("SELECT 1 FROM situations WHERE presort IS NOT NULL LIMIT 1").fetchone()
    now = app.rules.cards_for(in_bytes(app, **used), [g["signs"] for g in groups])
    cards = by_id(used["cards"])
    for group, card in zip(groups, now, strict=True):
        group["card"], group["title"] = card, plain.title(cards.get(card), card)
        group["who"] = cards[card]["who"] if card else None
        group["helped"] = [h for h in helped if h["situation"] == group["key"]]
        group["routers"] = [r for r in routers if r["situation"] == group["key"]]
    return show(request, "situations.html", groups=groups, only=only, sort=sort, page=page, more=more, in_all=in_all,
                shown=SHOWN, sorts=SORTED if presorted else {k: SORTED[k] for k in ("many", "last")}, few=FEW, version=used["version"])


def router_signs(app, brand: str | None, family: str | None) -> list[str]:
    """The signs that make a card or a test count for this router only."""
    signs = []
    if brand and brand.lower() in app.rules.words["brands"]:
        signs.append(f"brand:{brand.lower()}")
    if family and family in app.rules.words["families"]:
        signs.append(f"family:{family}")
    return signs


def _situation(c, key: str) -> dict:
    # Anything else can't be one, and might even be something that the database doesn't take.
    found = c.execute("SELECT * FROM situations WHERE key = %s", [key]).fetchone() if re.fullmatch("[0-9a-f]{64}", key) else None
    if found is None:
        raise HTTPException(404, "This situation isn't there any more.")
    return found


def _routers(app, c, key: str) -> list[dict]:
    routers = c.execute("SELECT brand, family, count(*) AS n, count(*) FILTER (WHERE result = 'solved') AS solved FROM cases "
                        "WHERE situation = %s GROUP BY 1, 2 ORDER BY n DESC, 1, 2", [key]).fetchall()
    for r in routers:
        r["key"] = f"{r['brand'] or ''}|{r['family'] or ''}"
        r["signs"] = router_signs(app, r["brand"], r["family"])
        r["name"] = " ".join(x for x in (r["brand"], f"({r['family']})" if r["family"] else None) if x) or "Unknown router"
    return routers


@view.get("/situations/{key}")
def situation(request: Request, key: str):
    app = request.app.state
    with app.db.open() as c:
        found = _situation(c, key)
        routers = _routers(app, c, key)
        count = lambda what: c.execute(f"SELECT {what} AS what, count(*) AS n FROM cases WHERE situation = %s GROUP BY 1 "
                                       "ORDER BY n DESC, 1", [key]).fetchall()
        counts = {"results": count("result"), "helped": count("solved_by"), "picks": count("ai->>'pick'"),
                  "months": count("to_char(day, 'YYYY-MM')")}
        models = c.execute("SELECT coalesce(brand, '') || ' ' || model AS what, count(*) AS n FROM cases WHERE situation = %s "
                           "AND model IS NOT NULL GROUP BY 1 HAVING count(*) >= %s ORDER BY n DESC, 1", [key, FEW]).fetchall()
        tried = c.execute("SELECT t->>'what' AS what, t->>'end' AS \"end\", count(*) AS n FROM cases, jsonb_array_elements(tried) t "
                          "WHERE situation = %s GROUP BY 1, 2 ORDER BY n DESC, 1, 2", [key]).fetchall()
        used, cards = in_use(app, c), draft(c)
    now = app.rules.cards_for(in_bytes(app, **used), [found["signs"], *(found["signs"] + r["signs"] for r in routers)])
    known = by_id(used["cards"])
    named = lambda card: {"id": card, "title": plain.title(known.get(card), card)}
    for r, card in zip(routers, now[1:], strict=True):
        r["card"] = named(card)
    return show(request, "situation.html", s=found, card=named(now[0]), used=known.get(now[0]), routers=routers, models=models,
                tried=tried, cards=cards, few=FEW, n=sum(r["n"] for r in routers), version=used["version"], **counts)


@change.post("/situations/{key}")
def judge_situation(request: Request, key: str):
    app, form = request.app.state, request.state.form
    what = form.text("what")
    with changing(app) as c:
        found = _situation(c, key)
        chosen = _chosen_router(app, c, key, form.text("router"))
        if what == "note":
            c.execute("UPDATE situations SET note = %s WHERE key = %s", [form.text("note")[:500], key])
            return go(f"/situations/{key}?said=saved")
        if what in ("later", "ignore"):
            c.execute("UPDATE situations SET state = %s WHERE key = %s", ["later" if what == "later" else "ignored", key])
            return go("/?said=saved")
        if what in ("right", "other"):
            card = form.text("card")
            if what == "right":
                used = in_use(app, c)
                card = app.rules.cards_for(in_bytes(app, **used), [found["signs"] + (chosen["signs"] if chosen else [])])[0]
            elif card not in by_id(draft(c)):
                raise HTTPException(400, "Choose the card that fits.")
            _test_from(c, found, chosen, card)
            return go(f"/situations/{key}?said=test")
    if what == "new":
        return go(f"/cards/new?situation={key}&router={quote(form.text('router'), safe='')}")
    raise HTTPException(400, "Nothing was chosen.")


def _chosen_router(app, c, key: str, router_key: str) -> dict | None:
    """One of the page's list, or "" for all routers."""
    if router_key == "":
        return None
    for r in _routers(app, c, key):
        if router_key == r["key"] and r["signs"]:
            return r
    raise HTTPException(400, "This router isn't in the list any more. Go back and load the page again.")


def _own_name(key: str) -> str:
    return f"cases {key[:8]}"


def _test_from(c, found: dict, chosen: dict | None, card: str | None):
    name = _own_name(found["key"]) + (f", {chosen['name']}" if chosen else "")
    signs = sorted(found["signs"] + (chosen["signs"] if chosen else []))
    c.execute("INSERT INTO tests (name, signs, card, source, changed) VALUES (%s, %s, %s, 'owner', %s) "
              "ON CONFLICT (name) DO UPDATE SET signs = EXCLUDED.signs, card = EXCLUDED.card, changed = EXCLUDED.changed",
              [name, signs, card, today()])
    c.execute("UPDATE situations SET state = 'done' WHERE key = %s", [found["key"]])


# ---- Cards ----

@view.get("/cards")
def cards_page(request: Request):
    app = request.app.state
    with app.db.open() as c:
        cards, used, version = draft(c), in_use(app, c), next_version(app, c)
        checked = check(app, c, in_bytes(app, cards, version))
        behind = c.execute("SELECT (body->>'built_in')::int AS v FROM draft").fetchone()["v"] < app.repo_library["version"]
    changes: dict = {}
    for d in differences(used["cards"], cards):
        changes.setdefault(d["id"], []).append(d["kind"])
    return show(request, "cards.html", cards=cards, checked=checked, changes=changes, version=used["version"], behind=behind,
                gone=[i for i, kinds in changes.items() if "gone" in kinds])


NEW = {"id": "", "all": [], "any": [], "none": [], "finding": [], "who": None, "sure": "unsure", "place": None,
       "severity": "critical", "show": [], "button": False, "question": None, "tell": None,
       "text": {"title": {"en": "", "ar": ""}, "meaning": {"en": "", "ar": ""}, "steps": []}}


@view.get("/cards/new")
def new_card(request: Request, situation: str = "", router: str = ""):
    app = request.app.state
    with app.db.open() as c:
        cards = draft(c)
        card, place = {**NEW}, len(cards) + 1
        if situation:
            found = _situation(c, situation)
            chosen = _chosen_router(app, c, situation, router)
            signs = sorted(found["signs"] + (chosen["signs"] if chosen else []))
            its = app.rules.cards_for(in_bytes(app, cards, next_version(app, c)), [signs])[0]
            if its:
                # A copy of the card that these signs get now, right before it: the first one that fits wins.
                place = [k["id"] for k in cards].index(its) + 1
                card = {**cards[place - 1], "id": ""}
            card = {**card, "all": signs, "any": [], "none": []}
    return _card_page(request, card, cards, place, new=True, situation=situation, router=router)


@view.get("/cards/{card_id}")
def card_page(request: Request, card_id: str):
    with request.app.state.db.open() as c:
        cards = draft(c)
    place = _place(cards, card_id)
    return _card_page(request, cards[place - 1], cards, place, new=False)


def _place(cards: list[dict], card_id: str) -> int:
    ids = [card["id"] for card in cards]
    if card_id not in ids:
        raise HTTPException(404, "This card isn't in the draft.")
    return ids.index(card_id) + 1


def sign_groups(words: dict) -> list[tuple[str, list[str]]]:
    """All signs that a card can ask for, in the order of the form."""
    told = [s for s in words["signs"] if s.startswith("told_")]
    return [("What the app saw", [s for s in words["signs"] if s not in told]),
            ("What the person did or said", told),
            ("Problems that were found", [f"problem:{p}" for p in words["problems"]]),
            ("Problems that are only a note", [f"note:{p}" for p in words["problems"]]),
            ("The router", [f"brand:{b}" for b in words["brands"]] + [f"family:{f}" for f in words["families"]])]


def _card_page(request, card, cards, place, new, problem=None, status=200, situation="", router="", other=False,
               seen_place=None, before=None) -> Response:
    words = request.app.state.rules.words
    role = {sign: r for r in ROLES for sign in card[r]}
    if before is None:
        before = cards[place - 1]["id"] if place <= len(cards) else ""
    groups = [(name, [s for s in signs if s not in role]) for name, signs in sign_groups(words)]
    return show(request, "card.html", status, card=card, place=place, of=len(cards) + new, new=new, problem=problem, role=role,
                groups=groups, words=words, steps_most=STEPS_MOST, situation=situation, router=router, title=plain.title(card, card["id"] or "new"),
                other=other, seen="" if new else fingerprint(by_id(cards)[card["id"]]), before=before,
                seen_place=seen_place or place)


@change.post("/cards/new")
def save_new_card(request: Request):
    app, form = request.app.state, request.state.form
    key, router_key = form.text("situation"), form.text("router")
    with changing(app) as c:
        cards = draft(c)
        card, card["id"] = read_card(form, app.rules.words, NEW), form.text("id")
        problem = None
        if not re.fullmatch("[a-z_]{1,40}", card["id"]) or card["id"] == "new":
            problem = "The short name needs small letters a to z and _ only, at most 40."
        elif by_id(cards).get(card["id"]) == card:
            return go(f"/cards?said=saved#{card['id']}")  # The button was pressed twice.
        elif card["id"] in by_id(cards):
            problem = "There's a card with this short name already."
        if problem:
            return _card_page(request, card, cards, form.whole("place"), True, problem, 400, key, router_key,
                              seen_place=form.text("seen_place"), before=form.text("before"))
        cards.insert(_chosen_place(form, cards) - 1, card)
        save_draft(c, cards)
        if key:
            _test_from(c, _situation(c, key), _chosen_router(app, c, key, router_key), card["id"])
    return go(f"/cards?said=saved#{card['id']}")


def _chosen_place(form: Form, cards: list[dict], now: int | None = None) -> int:
    """Nobody who left the number alone means a number: in another window cards may have come or gone since. `now`:
    where the card itself is. A new one goes before the card that it was going to stand before."""
    if form.text("place") == form.text("seen_place"):
        ids = [card["id"] for card in cards]
        if now:
            return now
        if form.text("before") in ids:
            return ids.index(form.text("before")) + 1
    return min(max(form.whole("place"), 1), len(cards) + 1)


@change.post("/cards/{card_id}")
def save_card(request: Request, card_id: str):
    app, form = request.app.state, request.state.form
    with changing(app) as c:
        cards = draft(c)
        what = form.text("what")
        if card_id not in by_id(cards) and what == "remove":
            return go("/cards?said=removed")  # The button was pressed twice.
        if card_id not in by_id(cards) and what == "save":
            typed = {**read_card(form, app.rules.words, NEW), "id": card_id}
            return _card_page(request, typed, cards, min(max(form.whole("place"), 1), len(cards) + 1), True,
                              "This card was removed in another window after you opened it. Add it again, or cancel.", 409)
        place = _place(cards, card_id)
        old = cards.pop(place - 1)
        if what == "remove":
            save_draft(c, cards)
            return go("/cards?said=removed")
        if form.text("what") in ("up", "down"):
            to = place + (1 if form.text("what") == "down" else -1)
            cards.insert(min(max(to, 1), len(cards) + 1) - 1, old)
            save_draft(c, cards)
            return go(f"/cards?said=moved#{card_id}")
        card = {**read_card(form, app.rules.words, old), "id": card_id}
        if form.text("seen") not in ("", fingerprint(old)) and card != old:
            return _card_page(request, card, draft(c), _chosen_place(form, cards, place), False, "This card was changed in another window after you opened it. "
                              "Below is what you typed. Save it to replace the other change, or cancel to keep that one.", 409, other=True, seen_place=place)
        cards.insert(_chosen_place(form, cards, place) - 1, card)
        save_draft(c, cards)
    return go(f"/cards?said=saved#{card_id}")


def read_card(form: Form, words: dict, old: dict) -> dict:
    """The form as a card. Only choices that the page offered. Whether they make sense is for `a2_rules` to say."""
    def one_of(key, allowed, empty=True):
        value = form.text(key)
        if value == "" and empty:
            return None
        if value not in allowed:
            raise HTTPException(400, f"Something is missing or wrong at “{key}”.")
        return value

    def in_order(chosen: set[str], before: list[str], allowed: list[str]) -> list[str]:
        """What was there keeps its place: for some lists the first one counts."""
        return [s for s in before if s in chosen] + [s for s in allowed if s in chosen and s not in before]

    signs = [s for _, group in sign_groups(words) for s in group]
    # A sign that this server doesn't know (any more) can't be ticked, so it goes.
    roles = {r: in_order({s for s in signs if form.text(f"sign {s}") == r}, old[r], signs) for r in ROLES}
    both = lambda key: {"en": form.text(f"{key} en"), "ar": form.text(f"{key} ar")}
    drawings = [one_of(f"step {i} picture", words["pictures"]) for i in range(1, STEPS_MOST + 1)]
    steps = [{**both(f"step {i}"), **({"picture": name} if name else {})} for i, name in enumerate(drawings, 1)]
    text = {"title": both("title"), "meaning": both("meaning"), "steps": [s for s in steps if s["en"] or s["ar"]]}
    empty = not any([*text["title"].values(), *text["meaning"].values(), *text["steps"]])
    card = {
        "id": old["id"], **roles,
        "finding": in_order(form.ticked("finding"), old["finding"], words["problems"]),
        "who": one_of("who", words["who"]), "sure": one_of("sure", words["sure"], empty=False),
        "place": one_of("place_", words["places"]), "severity": one_of("severity", plain.SEVERITY, empty=False),
        "show": in_order(form.ticked("show"), old["show"], words["signs"]), "button": form.text("button") == "yes",
        "question": one_of("question", words["questions"]), "tell": one_of("tell", words["tell"]),
        "text": None if empty else text}
    if form.text("restart") == "yes":
        card["restart"] = True
    return card


# ---- A new version ----

@view.get("/version")
def version_page(request: Request, why: str = ""):
    app = request.app.state
    with app.db.open() as c:
        return _version_page(request, c, why[:500])


def _version_page(request: Request, c, why: str, status: int = 200, problem: str | None = None) -> Response:
    app = request.app.state
    cards, used, version = draft(c), in_use(app, c, stopped=True), next_version(app, c)
    checked = check(app, c, in_bytes(app, cards, version))
    changes = differences(used["cards"], cards)
    before, after = by_id(used["cards"]), by_id(cards)
    for d in changes:
        d["title"] = plain.title(after.get(d["id"]) or before.get(d["id"]))
    for test in checked["wrong"]:
        test["expected_title"], test["got_title"] = (plain.title(after.get(i) or before.get(i), i) for i in (test["card"], test["got"]))
    return show(request, "version.html", status, problem=problem, changes=changes, checked=checked, version=version, used=used["version"], why=why,
                highest=highest_version(app, c), built_in=app.repo_library["version"], seen=fingerprint(cards), titles={i: plain.title(card, i) for i, card in {**before, **after}.items()}, moved=_cases_that_change(app, c, used, cards, version), went_back=_was_checked_before(app, c, cards))


def _cases_that_change(app, c, used: dict, cards: list[dict], version: int) -> list[dict]:
    """What the new cards would have said in the most frequent real situations."""
    found = c.execute("SELECT s.key, s.signs, count(*) AS n FROM situations s JOIN cases c ON c.situation = s.key "
                      "WHERE s.state <> 'ignored' GROUP BY s.key ORDER BY n DESC, s.key LIMIT 500").fetchall()
    signs = [f["signs"] for f in found]
    old, new = app.rules.cards_for(in_bytes(app, **used), signs), app.rules.cards_for(in_bytes(app, cards, version), signs)
    return [{**f, "old": a, "new": b} for f, a, b in zip(found, old, new, strict=True) if a != b]


def _was_checked_before(app, c, cards: list[dict]) -> bool:
    """Whether these are the cards of an earlier version, unchanged."""
    earlier = c.execute("SELECT library FROM releases WHERE state <> 'ready'").fetchall()
    return cards == app.repo_library["cards"] or any(json.loads(r["library"])["cards"] == cards for r in earlier)


@change.post("/version")
def make_version(request: Request):
    app, form = request.app.state, request.state.form
    why = form.text("why")[:500]
    with changing(app) as c:
        cards, lowest = draft(c), next_version(app, c)
        version = form.whole("number") if form.text("number") else lowest
        library = in_bytes(app, cards, version)
        there = c.execute("SELECT library FROM releases WHERE version = %s AND state = 'ready'", [version]).fetchone()
        if there and there["library"] == library:
            return go(f"/versions/{version}?said=ready")  # The button was pressed twice.
        if version < lowest:
            return _version_page(request, c, why, 409, problem=f"Version {version} was made in the meantime, so the next number is {lowest}. Look at the changes again.")
        if version > highest_version(app, c):
            raise HTTPException(400, f"The number can be {highest_version(app, c)} at most. Phones refuse a step of more than {JUMP}.")
        checked = check(app, c, library)
        if form.text("seen") not in ("", fingerprint(cards)):
            return _version_page(request, c, why, 409, problem="The draft was changed in another window after you opened this page. Look at the changes again.")
        if not why or not checked["ok"] or not differences(in_use(app, c, stopped=True)["cards"], cards):
            return _version_page(request, c, why, 400)
        c.execute("INSERT INTO releases (version, library, checked, state, why, made_at) VALUES (%s, %s, %s, 'ready', %s, now())",
                  [version, library, Jsonb({"tests": checked["situations"], "cards": len(cards)}), why])
        note(c, f"Checked version {version}: {why}")
    return go(f"/versions/{version}?said=ready")


@change.post("/version/tests")
def change_tests(request: Request):
    """The owner says that a test expects the wrong card. Never without a reason."""
    app, form = request.app.state, request.state.form
    why = form.text("why")[:500]
    if not why:
        raise HTTPException(400, "Write down why this test should expect something else.")
    with changing(app) as c:
        cards = draft(c)
        wrong = check(app, c, in_bytes(app, cards, next_version(app, c)))["wrong"]
        if form.text("what") == "all":
            # Only on the way back to cards that were checked and published once.
            chosen = wrong if _was_checked_before(app, c, cards) else []
        else:
            chosen = [t for t in wrong if t["id"] == form.whole("test") and (t["got"] or "") == form.text("got")]
        if not chosen:
            raise HTTPException(400, "The cards have changed meanwhile. Load the page again.")
        for test in chosen:
            c.execute("UPDATE tests SET card = %s, source = 'owner', changed = %s, why = %s WHERE id = %s",
                      [test["got"], today(), why, test["id"]])
            note(c, f"Test “{test['name']}” expects {test['got'] or 'no card'} now, not {test['card'] or 'no card'}: {why}")
    return go("/version?said=saved")


@view.get("/tests")
def own_tests(request: Request):
    """Everything that the owner has judged, to look it through and to take it back."""
    app = request.app.state
    with app.db.open() as c:
        tests = c.execute("SELECT * FROM tests WHERE source = 'owner' ORDER BY id DESC").fetchall()
        cards = by_id([*in_use(app, c)["cards"], *draft(c)])
    before = {t["name"]: t["card"] for t in app.repo_tests}
    for test in tests:
        test["title"] = plain.title(cards.get(test["card"]), test["card"])
        test["before"] = before.get(test["name"], "")  # None means: no card.
    return show(request, "tests.html", tests=tests)


@change.post("/tests")
def take_back_test(request: Request):
    app = request.app.state
    with changing(app) as c:
        test = c.execute("SELECT * FROM tests WHERE id = %s AND source = 'owner'", [request.state.form.whole("test")]).fetchone()
        if test is None:
            return go("/tests?said=test_gone")  # The button was pressed twice.
        ours = next((t for t in app.repo_tests if t["name"] == test["name"]), None)
        if ours:
            c.execute("UPDATE tests SET signs = %s, card = %s, source = 'repo', changed = %s, why = '' WHERE id = %s",
                      [sorted(ours["signs"]), ours["card"], today(), test["id"]])
        else:
            c.execute("DELETE FROM tests WHERE id = %s", [test["id"]])
        # The situation that it came from waits for another judgement, unless another test speaks for it.
        c.execute("UPDATE situations SET state = 'new' WHERE state = 'done' AND split_part(%s, ',', 1) = 'cases ' || left(key, 8) "
                  "AND NOT EXISTS (SELECT 1 FROM tests WHERE split_part(name, ',', 1) = 'cases ' || left(key, 8))", [test["name"]])
        note(c, f"Took back the test “{test['name']}”, which expected {test['card'] or 'no card'}")
    return go("/tests?said=test_gone")


# ---- Versions ----

@view.get("/versions")
def versions(request: Request):
    app = request.app.state
    with app.db.open() as c:
        releases = c.execute("SELECT version, state, why, made_at, published_at, signed IS NOT NULL AS is_signed, checked "
                             "FROM releases ORDER BY version DESC").fetchall()
        diary = c.execute("SELECT at, what FROM log ORDER BY id DESC LIMIT 30").fetchall()
        used = in_use(app, c)
        owns = c.execute("SELECT count(*) AS n FROM tests WHERE source = 'owner'").fetchone()["n"]
    return show(request, "versions.html", releases=releases, diary=diary, used=used["version"], owns=owns,
                built_in={"version": app.repo_library["version"], "cards": len(app.repo_library["cards"])})


def _release(c, version: int) -> dict:
    found = c.execute("SELECT * FROM releases WHERE version = %s", [version]).fetchone() if version < 100_000 else None
    if found is None:
        raise HTTPException(404, "There's no such version.")
    return found


def _changed_cards(app, c) -> int:
    """How many cards of the draft nobody has made a version of. They'd be lost by going back."""
    cards = draft(c)
    return 0 if _was_checked_before(app, c, cards) else len({d["id"] for d in differences(in_use(app, c)["cards"], cards)})


@view.get("/versions/{version}")
def release_page(request: Request, version: int):
    app = request.app.state
    with app.db.open() as c:
        release = _release(c, version)
        used = in_use(app, c)["version"]
        newer = c.execute("SELECT max(version) AS v FROM releases WHERE state <> 'ready'").fetchone()["v"] or 0
        lost = _changed_cards(app, c)
    return show(request, "release.html", r=release, used=used, late=release["state"] == "ready" and newer > version, lost=lost,
                titles=[plain.title(card) for card in json.loads(release["library"])["cards"]])


@view.get("/versions/{version}/cards.json")
def release_file(request: Request, version: int):
    """Both to sign it, and to put it into the repository."""
    with request.app.state.db.open() as c:
        return download(_release(c, version)["library"], f"cards-{version}.json")


@view.get("/tests.json")
def tests_file(request: Request):
    """The owner's own tests, in the form of the repository's cases_signs.json."""
    with request.app.state.db.open() as c:
        tests = c.execute("SELECT name, signs, card FROM tests WHERE source = 'owner' ORDER BY id").fetchall()
    lines = ",\n".join("  " + json.dumps(t, ensure_ascii=False) for t in tests)
    return download(f'{{"situations": [\n{lines}\n]}}\n'.encode(), "own-tests.json")


def _only_the_spare_key_now(app, c, key: str):
    """Phones that have cards signed with the spare key take none any more that are signed with the first one."""
    others = [k.public_bytes_raw().hex() for k in app.keys[1:]]
    if key not in others:
        since = c.execute("SELECT min(version) AS v FROM releases WHERE state <> 'ready' AND signed_by = ANY(%s)", [others]).fetchone()["v"]
        if since:
            raise HTTPException(400, f"Since version {since} you sign with the spare key. Phones that have it take nothing any more that is "
                                "signed with the first key. Sign these cards with the spare one too.")


@change.post("/versions/{version}/signed")
def take_signed(request: Request, version: int):
    app = request.app.state
    with changing(app) as c:
        release = _release(c, version)
        if release["state"] != "ready":
            raise HTTPException(400, "This version isn't waiting for a signature.")
        signed = check_signed(request.state.form.file("file"), release["library"], app.keys)
        key = signer(signed, release["library"], app.keys)
        _only_the_spare_key_now(app, c, key)
        c.execute("UPDATE releases SET signed = %s, signed_by = %s WHERE version = %s", [signed, key, version])
        note(c, f"Version {version} was signed" + (" with the spare key" if key != app.keys[0].public_bytes_raw().hex() else ""))
    return go(f"/versions/{version}?said=signed")


@change.post("/versions/{version}/publish")
def publish(request: Request, version: int):
    app = request.app.state
    with changing(app) as c:
        release = _release(c, version)
        newest = c.execute("SELECT max(version) AS v FROM releases WHERE state <> 'ready'").fetchone()["v"] or 0
        if release["state"] == "published":
            return go(f"/versions/{version}?said=published")  # The button was pressed twice.
        if release["state"] != "ready" or not release["signed"]:
            raise HTTPException(400, "This version isn't checked and signed.")
        _only_the_spare_key_now(app, c, release["signed_by"])
        if version <= newest:
            raise HTTPException(400, f"Version {newest} was already published. Phones only go up, so make a new version.")
        if not check(app, c, release["library"])["ok"]:  # Tests can have been added since it was made.
            raise HTTPException(400, "A test that was added or changed since then fails now. Make a new version.")
        c.execute("UPDATE releases SET state = 'published', published_at = now() WHERE version = %s", [version])
        note(c, f"Published version {version}")
    return go(f"/versions/{version}?said=published")


@change.post("/versions/{version}/stop")
def stop(request: Request, version: int):
    with changing(request.app.state) as c:
        if c.execute("UPDATE releases SET state = 'stopped' WHERE version = %s AND state = 'published'", [version]).rowcount == 0:
            raise HTTPException(400, "This version isn't being handed out (any more).")
        note(c, f"Stopped handing out version {version}")
    return go(f"/versions/{version}?said=stopped")


@change.post("/versions/{version}/back")
def go_back(request: Request, version: int):
    """The old cards become the draft. They get a new number, because phones only go up."""
    app = request.app.state
    with changing(app) as c:
        if version == app.repo_library["version"]:
            cards = app.repo_library["cards"]
        else:
            release = _release(c, version)
            if release["state"] == "ready":
                raise HTTPException(400, "Nobody has these cards yet, so there's nothing to go back to.")
            cards = json.loads(release["library"])["cards"]
        if _changed_cards(app, c) and request.state.form.text("sure") != "yes":
            raise HTTPException(400, "The draft has changes that nobody has published. Tick the box to give them up.")
        save_draft(c, cards, app.repo_library["version"])
        note(c, f"Went back to the cards of version {version}")
    return go(f"/version?said=back&why={quote(f'Back to the cards of version {version}')}")


for part in (view, change):
    router.include_router(part)
