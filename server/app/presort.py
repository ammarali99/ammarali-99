"""Once a night the app's own rule for the next step (`ai1_advisor`, the same one as on phones) looks at new situations and says which of our
cards could fit, so that the list can be sorted by it. It needs no AI model and next to no time. It never changes a card or what the
owner has decided, and if it doesn't work, only the sorting is missing.

    python -m app.presort            now, once
    python -m app.presort --nightly  every night at 1:00 UTC, for ever"""

import json
import logging
import os
import re
import subprocess
import sys
import tempfile
import time
from datetime import UTC, datetime, timedelta
from pathlib import Path

from psycopg.types.json import Jsonb

from .admin import in_bytes, in_use
from .cards import Rules
from .db import Database
from .main import Settings

log = logging.getLogger("presort")
A_NIGHT = 5000  # Situations, the most frequent first.
SECONDS = 10    # For one of them. It takes far less than one.


def ask(command: list[str], signs: list[str], cards_file: str) -> dict | None:
    """{"pick", "sure"}, or None if no useful answer came."""
    try:
        done = subprocess.run(command, input=json.dumps({"signs": signs, "cards": cards_file}).encode(), capture_output=True,
                              timeout=SECONDS, env={"PATH": os.environ.get("PATH", "")})
        answer = json.loads(done.stdout) if done.returncode == 0 else None
        pick, sure = answer["pick"], answer["sure"]
    except (OSError, subprocess.TimeoutExpired, ValueError, KeyError, TypeError):
        return None
    if pick is None:
        return {"pick": None, "sure": None}
    if not isinstance(pick, str) or not re.fullmatch("[a-z]+:[a-z_]{1,40}", pick) or sure not in ("high", "medium"):
        return None
    return {"pick": pick, "sure": sure}


def sort_once(db: Database, state, command: list[str]) -> int:
    """How many situations it looked at. `state` has what `in_use` and `in_bytes` need: repo_library and rules."""
    with db.open() as c:
        used = in_use(state, c)
        # Again when there are other cards.
        waiting = c.execute("SELECT s.key, s.signs FROM situations s JOIN cases c ON c.situation = s.key WHERE s.state = 'new' AND "
                            "(s.presort IS NULL OR (s.presort->>'version')::int IS DISTINCT FROM %s) GROUP BY s.key "
                            "ORDER BY count(*) DESC, s.key LIMIT %s", [used["version"], A_NIGHT]).fetchall()
    known, answers, failed = {card["id"] for card in used["cards"]}, [], 0
    with tempfile.TemporaryDirectory() as folder:
        cards_file = Path(folder, "cards.json")
        cards_file.write_bytes(in_bytes(state, **used))
        for situation in waiting:
            answer = ask(command, situation["signs"], str(cards_file))
            if answer is None or answer["pick"] and answer["pick"].startswith("card:") and answer["pick"][5:] not in known:
                failed += 1
                if failed >= 3 and not answers:
                    raise RuntimeError("ai1_advisor doesn't answer")
                continue
            answers.append([Jsonb({**answer, "version": used["version"]}), situation["key"]])
    # All at the end, so that no phone has to wait for a row meanwhile.
    with db.open() as c, c.cursor() as cursor:
        cursor.executemany("UPDATE situations SET presort = %s WHERE key = %s AND state = 'new'", answers)
    return len(answers)


class State:
    def __init__(self, settings: Settings):
        self.rules = Rules(settings.a2_rules, settings.a7_sync)
        self.repo_library = json.loads(Path(settings.cards_file).read_bytes())


def main():
    logging.basicConfig(level=logging.INFO, format="%(levelname)s %(message)s")
    settings = Settings.from_environment()
    command = [os.environ.get("AI1_ADVISOR", "ai1_advisor"), "--ask", "-"]
    while True:
        if "--nightly" in sys.argv:
            now = datetime.now(UTC)
            time.sleep((now.replace(hour=1, minute=0, second=0, microsecond=0) + timedelta(days=now.hour >= 1) - now).total_seconds())
        try:
            log.info("looked at %s situations", sort_once(Database(settings.database_url), State(settings), command))
        except Exception as e:
            log.error("this time it didn't work: %s", type(e).__name__)
        if "--nightly" not in sys.argv:
            return


if __name__ == "__main__":
    main()
