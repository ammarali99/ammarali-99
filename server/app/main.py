"""The server: starts everything and puts the two parts together, phone_api.py and admin.py.

    uvicorn --factory app.main:create --no-access-log        (compose.yaml does it)"""

import asyncio
import contextlib
import json
import logging
import os
import re
import traceback
from dataclasses import dataclass
from pathlib import Path

from fastapi import FastAPI
from starlette.concurrency import run_in_threadpool
from starlette.responses import JSONResponse
from starlette.staticfiles import StaticFiles

from . import admin, phone_api
from .cards import Rules, read_keys
from .db import Database
from .security import HEADERS, Limits, Tries

log = logging.getLogger("server")
HERE = Path(__file__).parent
REPO = HERE.parent.parent / "rust"


@dataclass
class Settings:
    database_url: str
    domain: str
    admin_name: str
    admin_hash: str
    cards_keys: str
    a2_rules: str
    a7_sync: str
    cards_file: str  # The cards and tests of the repository, built into this server.
    tests_file: str

    @classmethod
    def from_environment(cls) -> "Settings":
        missing = [n for n in ("DATABASE_URL", "DOMAIN", "ADMIN_NAME", "ADMIN_HASH", "CARDS_KEYS") if not os.environ.get(n)]
        if missing:
            raise SystemExit(f"These settings are missing in .env: {', '.join(missing)}. See README.md.")
        a2_rules = os.environ.get("A2_RULES", "a2_rules")
        return cls(
            os.environ["DATABASE_URL"], os.environ["DOMAIN"], os.environ["ADMIN_NAME"], os.environ["ADMIN_HASH"],
            os.environ["CARDS_KEYS"], a2_rules,
            os.environ.get("A7_SYNC", str(Path(a2_rules).with_name("a7_sync"))),
            os.environ.get("CARDS_FILE", str(REPO / "data/cards.json")),
            os.environ.get("TESTS_FILE", str(REPO / "tests/phone/cases_signs.json")))

    @property
    def origin(self) -> str:
        """Where the web page is. Without https only on this very machine, for the tests."""
        at_home = re.fullmatch(r"(localhost|127\.0\.0\.1)(:\d+)?", self.domain)
        return f"{'http' if at_home else 'https'}://{self.domain}"


class Guard:
    """Around everything: stops messages that are too long, and says nothing about an error but its kind. The usual
    long report could hold what a phone or the owner sent."""

    ADMIN_MOST = 1024 * 1024

    def __init__(self, app):
        self._app = app

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http":
            return await self._app(scope, receive, send)
        most = {"/v1/cases": phone_api.CASE_MOST, "/sign-in": admin.KEPT_MOST}.get(scope["path"], self.ADMIN_MOST)
        got, began = 0, False

        class TooLong(Exception):
            pass

        async def counted():
            nonlocal got
            message = await receive()
            got += len(message.get("body", b""))
            if got > most:
                raise TooLong
            return message

        async def noted(message):
            nonlocal began
            began = True
            await send(message)

        try:
            await self._app(scope, counted, noted)
        except TooLong:
            if not began:
                # The rest isn't read any more, so this connection is of no use afterwards.
                await self._sorry(scope, 413, "That was too large. A signed file ends in .signed.json and has less than half a megabyte.",
                                  {"Connection": "close"})(scope, receive, send)
        except Exception as e:
            last = traceback.extract_tb(e.__traceback__)[-1]
            log.error("%s in %s, line %s", type(e).__name__, Path(last.filename).name, last.lineno)
            if not began:
                await self._sorry(scope, 500, "The server itself has a problem. Try again in a minute. If it stays like this, "
                                  "look at “When something is wrong” in the guide.")(scope, receive, send)

    @staticmethod
    def _sorry(scope, status: int, words: str, headers=None):
        """A phone gets nothing to read, and the owner a page and not an empty window."""
        if scope["path"].startswith("/v1/") or scope["path"] == "/health":
            return JSONResponse({}, status, {**HEADERS, **(headers or {})})
        return admin.sorry(status, words, headers)


def create(settings: Settings | None = None) -> FastAPI:
    logging.basicConfig(level=logging.WARNING, format="%(levelname)s %(message)s")
    settings = settings or Settings.from_environment()
    keys = read_keys(settings.cards_keys)
    if not settings.admin_hash.startswith("scrypt:"):
        raise SystemExit("ADMIN_HASH isn't one that `python3 -m app.setup` made.")

    @contextlib.asynccontextmanager
    async def life(app: FastAPI):
        def start():
            db.prepare()
            db.tidy()
            admin.take_over_from_repo(app.state)
        await run_in_threadpool(start)

        async def every_hour():
            while True:
                await asyncio.sleep(3600)
                try:
                    await run_in_threadpool(db.tidy)
                except Exception as e:
                    log.error("tidying up: %s", type(e).__name__)
        tidying = asyncio.create_task(every_hour())
        yield
        tidying.cancel()

    app = FastAPI(lifespan=life, docs_url=None, redoc_url=None, openapi_url=None)
    db = Database(settings.database_url)
    state = app.state
    state.settings, state.db, state.keys = settings, db, keys
    state.rules = Rules(settings.a2_rules, settings.a7_sync)
    state.repo_library = json.loads(Path(settings.cards_file).read_bytes())
    state.case_check, state.day, state.health = phone_api.CaseCheck(state.rules), phone_api.Day(db), phone_api.Health(db)
    state.limits, state.tries = Limits(), Tries()
    app.include_router(phone_api.router)
    app.include_router(admin.router)
    admin.errors(app)
    app.mount("/static", StaticFiles(directory=HERE / "static"))
    app.add_middleware(Guard)
    return app
