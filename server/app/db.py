"""The database. A connection for each request, closed at its end: saved if all went well, else undone."""

from contextlib import contextmanager
from datetime import UTC, date, datetime
from pathlib import Path

import psycopg
from psycopg.rows import dict_row

HERE = Path(__file__).parent


class Database:
    def __init__(self, url: str):
        self._url = url

    @contextmanager
    def open(self):
        # This server's days are UTC days, whatever the machine is set to.
        with psycopg.connect(self._url, row_factory=dict_row, connect_timeout=5, options="-c timezone=UTC") as c:
            yield c

    def prepare(self):
        with self.open() as c:
            c.execute("SELECT pg_advisory_xact_lock(1)")  # Two starts at once: one after the other.
            c.execute((HERE / "schema.sql").read_bytes())
            done = {row["number"] for row in c.execute("SELECT number FROM schema_changes")}
            for file in sorted(HERE.glob("schema_*.sql")):
                number = int(file.stem.removeprefix("schema_"))
                if number not in done:
                    c.execute(file.read_bytes())
                    c.execute("INSERT INTO schema_changes VALUES (%s)", [number])

    def tidy(self):
        """Cases go after 12 months, and with them situations that nobody has judged."""
        with self.open() as c:
            c.execute("DELETE FROM cases WHERE received < CURRENT_DATE - interval '12 months'")
            c.execute("DELETE FROM situations s WHERE state IN ('new', 'later') "
                      "AND NOT EXISTS (SELECT 1 FROM cases WHERE situation = s.key)")
            c.execute("DELETE FROM sessions WHERE until < now()")
            c.execute("DELETE FROM log WHERE at < now() - interval '12 months'")


def today() -> date:
    return datetime.now(UTC).date()


def note(c, what: str):
    """One line in the owner's own diary. Never anything about a phone."""
    c.execute("INSERT INTO log (what) VALUES (%s)", [what])
