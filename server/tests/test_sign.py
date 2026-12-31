"""sign.html in a real browser, against the server's own check (cards.py)."""

import base64
import hashlib
import json
import re

import pytest
from browser import HERE, sign_page
from conftest import KEY

from app import cards

LIBRARY = cards.write([{"id": "one", "all": ["on_wifi"], "any": [], "none": [], "finding": [], "who": None, "sure": "unsure", "place": None,
                        "severity": "warning", "show": [], "button": False, "question": None, "tell": None,
                        "text": {"title": {"en": "<img src=x onerror=alert(1)>", "ar": "عنوان"}, "meaning": {"en": "m", "ar": "م"}, "steps": []}}], 5, 3)


def test_only_the_one_script_may_run():
    html = (HERE.parent / "sign.html").read_text()
    script, = re.findall(r"<script>(.*?)</script>", html, re.S)
    right = base64.b64encode(hashlib.sha256(script.encode()).digest()).decode()
    assert f"script-src 'sha256-{right}'" in html, "write this fingerprint into sign.html"
    assert "default-src 'none'" in html and "connect-src" not in html and "http:" not in html and "https:" not in html


def test_make_a_key_and_sign(tmp_path):
    key, cards_file, signed = tmp_path / "cards-key.json", tmp_path / "cards-5.json", tmp_path / "out.json"
    cards_file.write_bytes(LIBRARY)
    made = sign_page("make", "long enough password", key)
    assert made["name"] == "cards-key.json" and re.fullmatch("[0-9a-f]{64}", made["public"])
    locked = json.loads(key.read_text())
    assert locked.keys() == {"format", "public", "salt", "iv", "rounds", "locked"} and locked["public"] == made["public"] and locked["rounds"] == 600_000
    done = sign_page("sign", "long enough password", key, cards_file, signed)
    assert (done["name"], done["what"], done["titles"]) == ("cards-5.signed.json", "Version 5, 1 cards", ["<img src=x onerror=alert(1)>"])
    given = cards.check_signed(signed.read_bytes(), LIBRARY, cards.read_keys(made["public"]))
    assert json.loads(given) == json.loads(signed.read_text())
    with pytest.raises(cards.NotSigned, match="one of your keys"):
        cards.check_signed(signed.read_bytes(), LIBRARY, cards.read_keys(KEY.public))


def test_two_keys_are_never_the_same(tmp_path):
    assert len({sign_page("make", "long enough password", tmp_path / f"{i}.json")["public"] for i in range(2)}) == 2


def test_what_goes_wrong_is_said(tmp_path):
    key, cards_file, out = tmp_path / "key.json", tmp_path / "cards.json", tmp_path / "out.json"
    key.write_text(json.dumps(KEY.file("the right password")))
    cards_file.write_bytes(LIBRARY)
    assert not sign_page("sign", "the right password", key, cards_file, out)["bad"]
    out.unlink()
    assert "password is wrong" in sign_page("sign", "another password", key, cards_file, out)["says"]
    assert "isn't a key" in sign_page("sign", "the right password", cards_file, cards_file, out)["says"]
    assert "isn't a file with cards" in sign_page("sign", "the right password", key, key, out)["says"]
    # Somebody has changed the public half.
    key.write_text(json.dumps({**KEY.file("the right password"), "public": "ab" * 32}))
    assert sign_page("sign", "the right password", key, cards_file, out)["bad"]
    assert sign_page("make", "too short", tmp_path / "no.json")["says"] == "The password needs 12 letters or more."
    assert not out.exists() and not (tmp_path / "no.json").exists()
