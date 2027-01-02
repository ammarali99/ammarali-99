"""Runs sign.mjs: sign.html in a real browser."""

import json
import os
import shutil
import subprocess
from pathlib import Path

HERE = Path(__file__).parent


def sign_page(*arguments, **environment) -> dict:
    """{"says", "bad", "name", ...}. Fails if the page reported a fault or asked for anything on a network."""
    if not shutil.which("node"):
        raise RuntimeError("sign.html is tested with node and Playwright, see .github/workflows/server.yml")
    done = subprocess.run(["node", HERE / "sign.mjs", *map(str, arguments)], capture_output=True, text=True, timeout=180,
                          env={**os.environ, **environment})
    if done.returncode:
        raise RuntimeError(done.stderr[-2000:])
    answer = json.loads(done.stdout)
    assert answer.pop("wrong") == []
    return answer
