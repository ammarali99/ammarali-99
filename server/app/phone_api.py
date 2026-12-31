"""What phones may ask. Three requests, and nothing else on this server is open to everybody.

A case can hold only the words that our own programs know (see `Rules`), so nothing private fits into it. The
sender's address is used for the limits, in memory only, and goes nowhere else."""

import hashlib
import json
import logging
import re
import threading
import time
from datetime import date

import psycopg
from fastapi import APIRouter, Request
from psycopg.types.json import Jsonb
from starlette.concurrency import run_in_threadpool
from starlette.responses import JSONResponse, Response

from .db import today

CASE_MOST = 8 * 1024
# For one address. A phone sends at most one case and one question an hour, but a mobile company, and often an internet
# company too, puts hundreds or thousands of customers behind one address, and after a big fault they all come at once.
# So these are numbers of phones. A question costs next to nothing. And 24 * 500 cases are still not a whole day's,
# so one address alone can never shut out all others. Nor can a /48 of IPv6, which gets half as much again (see Limits).
CASES_AN_HOUR, QUESTIONS_AN_HOUR, CASES_A_DAY = 500, 3000, 20_000

router = APIRouter()
log = logging.getLogger("server")


# ---- What a case may hold: the table in 4.2 of the plan ----

class Refused(Exception):
    """Names the field, never what was in it."""


class CaseCheck:
    def __init__(self, rules):
        words, case = rules.words, rules.case_words
        self._signs = set(words["signs"]) | {f"{kind}:{p}" for kind in ("problem", "note") for p in words["problems"]}
        self._words = {"who": words["who"], "sure": words["sure"], "tried.what": case["tried"], "tried.end": case["ends"],
                       "ai.model": case["ai_models"], "ai.sure": case["helper_sure"], "result": case["results"],
                       "solved_by": case["solved_by"], "router.brand": case["brands"], "router.family": words["families"]}
        self._models = {brand: re.compile(pattern, re.ASCII) for brand, pattern in case["models"].items()}
        self._picks = set(case["picks"]) | {f"do:{what}" for what in case["tried"]}

    def read(self, body: bytes) -> dict:
        """The case, if every field and word is allowed. ValueError: not even JSON."""
        try:
            case = json.loads(body, object_pairs_hook=_no_twins, parse_constant=_no_constant)
        except RecursionError:
            raise ValueError from None
        c = _object(case, "case", {"format", "id", "app", "day", "library", "router", "signs", "card", "who", "sure",
                                   "tried", "ai", "result", "solved_by"})
        _is(_whole(c["format"], 1, 1), "format")
        _is(_text(c["id"], "[0-9a-f]{32}"), "id")
        _is(_text(c["app"], r"\d{1,4}\.\d{1,4}\.\d{1,4}"), "app")
        _is(_text(c["day"], r"\d{4}-\d{2}-\d{2}") and _is_day(c["day"]), "day")
        _is(_whole(c["library"], 1, 99999), "library")
        self._router(_object(c["router"], "router", {"brand", "family", "model"}))
        signs = c["signs"]
        _is(type(signs) is list and len(signs) <= 40 and all(type(s) is str and s in self._signs for s in signs)
            and signs == sorted(set(signs)), "signs")
        _is(_text(c["card"], "[a-z_]{1,40}"), "card")
        self._word(c["who"], "who", empty=True)
        self._word(c["sure"], "sure")
        _is(type(c["tried"]) is list and len(c["tried"]) <= 10, "tried")
        for step in c["tried"]:
            _object(step, "tried", {"what", "end"})
            self._word(step["what"], "tried.what")
            self._word(step["end"], "tried.end")
        if c["ai"] is not None:
            ai = _object(c["ai"], "ai", {"model", "pick", "sure"})
            self._word(ai["model"], "ai.model")
            _is(type(ai["pick"]) is str and (ai["pick"] in self._picks or _text(ai["pick"], "card:[a-z_]{1,40}")), "ai.pick")
            self._word(ai["sure"], "ai.sure")
        self._word(c["result"], "result")
        self._word(c["solved_by"], "solved_by", empty=True)
        return c

    def _word(self, value, field, empty=False):
        _is(value is None and empty or type(value) is str and value in self._words[field], field)

    def _router(self, router_):
        self._word(router_["brand"], "router.brand", empty=True)
        self._word(router_["family"], "router.family", empty=True)
        model, pattern = router_["model"], self._models.get(router_["brand"])
        fits = type(model) is str and len(model) <= 24 and pattern is not None and pattern.fullmatch(model)
        _is(model is None or fits, "router.model")


def _is(fine, field):
    if not fine:
        raise Refused(field)


def _object(value, name, fields) -> dict:
    _is(type(value) is dict, name)
    for missing in sorted(fields - value.keys()):
        raise Refused(missing if name == "case" else f"{name}.{missing}")
    _is(value.keys() == fields, name)  # One too many. Its name comes from the sender, so it isn't repeated.
    return value


def _whole(value, least, most) -> bool:
    return type(value) is int and least <= value <= most  # `type`, because True counts as 1 otherwise.


def _text(value, pattern) -> bool:
    return type(value) is str and re.fullmatch(pattern, value, re.ASCII) is not None


def _is_day(value) -> bool:
    try:
        return date.fromisoformat(value) is not None
    except ValueError:
        return False


def _no_twins(pairs):
    if len({k for k, _ in pairs}) != len(pairs):
        raise ValueError
    return dict(pairs)


def _no_constant(_):
    raise ValueError  # NaN and Infinity aren't JSON.


# ---- Saving it ----

def situation(signs: list[str]) -> str:
    """The same for all cases with the same signs. That the router was restarted doesn't make it another situation."""
    return hashlib.sha256("\n".join(sorted(set(signs) - {"told_restarted"})).encode()).hexdigest()


def save(c, case: dict) -> bool:
    """False if it's there already."""
    key = situation(case["signs"])
    signs = [s for s in case["signs"] if s != "told_restarted"]
    c.execute("INSERT INTO situations (key, signs, first_seen) VALUES (%s, %s, %s) "
              "ON CONFLICT (key) DO UPDATE SET signs = EXCLUDED.signs", [key, signs, today()])
    router_ = case["router"]
    return c.execute(
        "INSERT INTO cases (id, received, day, app, library, brand, family, model, signs, card, who, sure, tried, ai, "
        "result, solved_by, situation) VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s) "
        "ON CONFLICT (id) DO NOTHING",
        [case["id"], today(), case["day"], case["app"], case["library"], router_["brand"], router_["family"],
         router_["model"], case["signs"], case["card"], case["who"], case["sure"], Jsonb(case["tried"]),
         case["ai"] and Jsonb(case["ai"]), case["result"], case["solved_by"], key]).rowcount == 1


class Day:
    """How many cases came today, from everybody together."""

    def __init__(self, db):
        self._db, self._lock, self._day, self._count = db, threading.Lock(), None, 0

    def is_full(self) -> bool:
        with self._lock:
            if self._day != today():
                with self._db.open() as c:
                    self._count = c.execute("SELECT count(*) AS n FROM cases WHERE received = %s", [today()]).fetchone()["n"]
                self._day = today()
            return self._count >= CASES_A_DAY

    def one_more(self):
        with self._lock:
            self._count += 1


# ---- The requests ----

def address(request: Request) -> str:
    return request.client.host if request.client else ""


@router.post("/v1/cases")
async def take_case(request: Request):
    app = request.app.state
    if not app.limits.allow("case", address(request), CASES_AN_HOUR):
        return JSONResponse({}, 429)
    # A web page elsewhere can send other types from its visitors' browsers without asking. This one it can't.
    if request.headers.get("content-type", "").split(";")[0].strip().lower() != "application/json":
        return JSONResponse({}, 415)
    try:
        case = app.case_check.read(await request.body())  # main.py stops a body over the limit.
    except Refused as e:
        return JSONResponse({"field": str(e)}, 422)
    except ValueError:
        return JSONResponse({}, 400)

    def keep() -> bool:
        if app.day.is_full():
            return False
        with app.db.open() as c:
            new = save(c, case)
        if new:
            app.day.one_more()
        return True

    return JSONResponse({}, 202 if await run_in_threadpool(keep) else 429)


@router.get("/v1/cards")
def give_cards(request: Request, have: str = ""):
    app = request.app.state
    if not app.limits.allow("cards", address(request), QUESTIONS_AN_HOUR):
        return JSONResponse({}, 429)
    if not re.fullmatch(r"\d{1,5}", have, re.ASCII):
        return JSONResponse({"field": "have"}, 422)
    with app.db.open() as c:
        newest = c.execute("SELECT version, signed, signed_by FROM releases WHERE state = 'published' "
                           "ORDER BY version DESC LIMIT 1").fetchone()
        fits = newest and (newest["version"] > int(have) or replaces_foreign(app, c, newest, int(have)))
    if not fits:
        return Response(status_code=204)
    return Response(newest["signed"], media_type="application/json")


def replaces_foreign(app, c, newest: dict, have: int) -> bool:
    """Whether the phone may have cards that somebody else made with a stolen key, under a number above all of ours. To a phone,
    cards signed with the spare key are better than any signed with the first one, whatever their number. So it gets ours."""
    if not newest["signed_by"] or have <= max(newest["version"], app.repo_library["version"]):
        return False
    changed = newest["signed_by"] != app.keys[0].public_bytes_raw().hex() or c.execute(
        "SELECT 1 FROM releases WHERE signed_by <> %s AND version < %s LIMIT 1", [newest["signed_by"], newest["version"]]).fetchone()
    # One of ours that isn't handed out any more, but signed with the same key: the phone would keep that.
    ours = c.execute("SELECT 1 FROM releases WHERE version = %s AND signed_by = %s", [have, newest["signed_by"]]).fetchone()
    return bool(changed) and not ours


class Health:
    """Asks the database only every few seconds, however many ask here."""

    SECONDS = 5

    def __init__(self, db, clock=time.monotonic):
        self._db, self._clock, self._lock, self._until, self._fine = db, clock, threading.Lock(), None, False

    def fine(self) -> bool:
        with self._lock:
            if self._until is None or self._clock() >= self._until:
                try:
                    with self._db.open() as c:
                        c.execute("SELECT 1")
                    self._fine = True
                except psycopg.Error as e:
                    self._fine = False
                    log.error("the database: %s", type(e).__name__)
                self._until = self._clock() + self.SECONDS
            return self._fine


@router.get("/health")
def health(request: Request):
    return {"ok": True} if request.app.state.health.fine() else JSONResponse({}, 500)
