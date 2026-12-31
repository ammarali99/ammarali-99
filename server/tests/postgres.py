"""A real PostgreSQL for the tests: the one of TEST_DATABASE_URL, or one of its own that is gone afterwards."""

import contextlib
import os
import shutil
import subprocess
import tempfile
from pathlib import Path

import psycopg


def _programs() -> Path:
    found = sorted(Path("/usr/lib/postgresql").glob("*/bin/initdb"), key=lambda p: int(p.parts[-3]))
    here = shutil.which("initdb")
    if not found and not here:
        raise SystemExit("These tests need PostgreSQL: apt-get install postgresql, or set TEST_DATABASE_URL")
    return found[-1].parent if found else Path(here).parent


@contextlib.contextmanager
def server():
    """The address of a server where databases can be made."""
    if url := os.environ.get("TEST_DATABASE_URL"):
        yield url
        return
    programs = _programs()
    # PostgreSQL refuses to run as root.
    as_user = ["runuser", "-u", "postgres", "--"] if os.geteuid() == 0 else []
    folder = Path(tempfile.mkdtemp(prefix="pg-", dir="/tmp"))
    if as_user:
        shutil.chown(folder, "postgres")
    run = lambda *command: subprocess.run([*as_user, *map(str, command)], check=True, stdout=subprocess.DEVNULL, cwd="/tmp")
    try:
        run(programs / "initdb", "-D", folder / "data", "-U", "tester", "--auth=trust", "--encoding=UTF8", "--locale=C.UTF-8")
        # Only over a file in this folder: no port that anybody could reach.
        run(programs / "pg_ctl", "-D", folder / "data", "-l", folder / "log", "-w", "-o", f"-k {folder} -c listen_addresses='' -F", "start")
        try:
            yield f"postgresql://tester@/postgres?host={folder}"
        finally:
            run(programs / "pg_ctl", "-D", folder / "data", "-m", "immediate", "stop")
    finally:
        shutil.rmtree(folder, ignore_errors=True)


def new_database(url: str, name: str) -> str:
    with psycopg.connect(url, autocommit=True) as c:
        c.execute(f'DROP DATABASE IF EXISTS "{name}" WITH (FORCE)')
        c.execute(f'CREATE DATABASE "{name}"')
    parts = psycopg.conninfo.conninfo_to_dict(url)
    return psycopg.conninfo.make_conninfo(**{**parts, "dbname": name})


def everything_in(url: str) -> str:
    """All rows of all tables as text, to search for what mustn't be there."""
    with psycopg.connect(url) as c:
        tables = [t for (t,) in c.execute("SELECT tablename FROM pg_tables WHERE schemaname = 'public'")]
        rows = [f"{table}: {row}" for table in tables for (row,) in c.execute(f'SELECT t::text FROM "{table}" t')]
        rows += [bytes(b).decode() for column in ("library", "signed") for (b,) in
                 c.execute(f"SELECT {column} FROM releases WHERE {column} IS NOT NULL")]
    return "\n".join(rows)
