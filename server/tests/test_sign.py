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


def card(name, **changes):
    text = {"title": {"en": f"Title {name}", "ar": f"عنوان {name}"}, "meaning": {"en": "m", "ar": "م"}, "steps": [{"en": "Do this", "ar": "افعل هذا", "picture": "wait"}]}
    return {"id": name, "all": ["on_wifi"], "any": ["link_up"], "none": ["portal"], "finding": ["internet_unreachable"], "who": "company", "sure": "probably", "place": "internet",
            "severity": "critical", "show": ["internet_down"], "button": True, "restart": True, "question": "light", "tell": "company", "text": text, **changes}


@pytest.fixture
def signing(tmp_path):
    """Signs `new` after `last`, and gives back what the page said about it."""
    (tmp_path / "key").write_text(json.dumps(KEY.file("the right password")))

    def sign(new, version=5, last=None, last_version=4, signed=True):
        (tmp_path / "new").write_bytes(cards.write(new, version, 3))
        files = [tmp_path / "key", tmp_path / "new", tmp_path / "out"]
        if last:
            library = cards.write(last, last_version, 3)
            (tmp_path / "last").write_bytes(KEY.sign(library) if signed else library)
            files.append(tmp_path / "last")
        return sign_page("sign", "the right password", *files)
    return sign


def test_everything_on_a_card_is_shown(signing):
    """Whoever holds the server could change more than the words."""
    shown, = signing([card("one", colour="blue")])["cards"]
    for line in ("Title one", "عنوان one", "1. Do this", "1. افعل هذا", "Drawing of step 1: wait", "Short name: one", "Must be there: on_wifi", "One of these: link_up", "Must not be there: portal", "Problem: internet_unreachable",
                 "Who is to blame: company", "How sure: probably", "Where the wire is cut: internet", "How serious: critical", "Signs that the person sees: internet_down",
                 "Question: light", "Ready message for: company", "May restart the router: yes", "Button to the settings: yes", "colour: blue"):
        assert line in shown.splitlines(), line
    bare, = signing([card("two", text=None, button=False, restart=False, question=None)])["cards"]
    for line in ("two: the app's own words", "Question: none", "May restart the router: no", "Button to the settings: no"):
        assert line in bare.splitlines(), line
    assert "ALSO IN THE WORDS" not in shown
    odd = card("four")
    odd["text"]["steps"][0]["sound"], odd["text"]["title"]["picture"] = "x", "wait"
    assert "ALSO IN THE WORDS: picture, sound" in signing([odd])["cards"][0]
    # Letters that nobody sees.
    hidden = card("three")
    hidden["text"]["title"]["en"] = "Pay \u202eeno rehto\u200b"
    assert "Pay [U+202E]eno rehto[U+200B]" in signing([hidden])["cards"][0]


def test_what_is_different_from_the_last_time(signing):
    old = [card(i) for i in "abcde"]
    other = card("b", who="router", restart=False, question=None, all=["on_wifi", "wan_down"])
    other["text"]["steps"] = [{"en": "Do that", "ar": "افعل هذا"}, {"en": "More", "ar": "المزيد", "picture": "call"}]
    done = signing([old[4], old[0], other, card("new"), old[3]], last=old)
    assert done["compared"] == "What is different from version 4" and not done["loud"] and done["step"] == "The number is right: 5 comes after 4."
    new, gone, changed, moved = done["changes"]
    assert new.startswith("NEW: \nTitle new (new)\nAt place 4") and "Who is to blame: company" in new and "Question: light" in new
    assert gone == "GONE: \nTitle c (c)"
    assert changed.splitlines() == ["CHANGED: ", "Title b (b)", "Must be there: on_wifi → on_wifi, wan_down", "Who is to blame: company → router", "Question: light → none",
                                    "May restart the router: yes → no", "Step 1, en: Do this → Do that", "Step 1, drawing: wait → nothing", "Step 2, en: nothing → More", "Step 2, ar: nothing → المزيد", "Step 2, drawing: nothing → call"]
    assert moved.startswith("MOVED: \nTitle e (e)\nFrom place 5 to 1, right above a.")
    # The same as the server's own page finds.
    assert [(d["kind"], d["id"]) for d in cards.differences(old, [old[4], old[0], other, card("new"), old[3]])] == [("new", "new"), ("gone", "c"), ("changed", "b"), ("moved", "e")]
    same = signing(old, last=old, signed=False)  # The first time it's the repository's file, which isn't signed.
    assert (same["compared"], same["changes"]) == ("The same cards as in version 4", [])


@pytest.mark.parametrize("last, version, says", [(None, 5, "nothing to compare with"), (4, 6, "after 4 comes 5, but this is version 6"), (4, 4, "isn't higher than 4"), (4, 3, "isn't higher than 4"),
                                                 (4, 1004, "after 4 comes 5"), (4, 1005, "Phones refuse a step of more than 1000"), (4, 99999, "Phones refuse a step of more than 1000")])
def test_another_number_than_the_next_one_is_a_loud_warning(signing, last, version, says):
    done = signing([card("a")], version, last=last and [card("a")], last_version=last)
    assert done["loud"] and "CAREFUL" in done["step"] and says in done["step"] and ("refuse" in done["step"]) == (version > 1004)


def test_files_that_cant_be_read_in_full_arent_signed(tmp_path):
    key, new, out = tmp_path / "key", tmp_path / "new", tmp_path / "out"
    key.write_text(json.dumps(KEY.file("the right password")))
    half = card("a")
    del half["text"]["meaning"]
    for library in ({"cards": [card("a"), card("a")]}, {"cards": [half]}, {"cards": [card("a")], "more": 1}, {"cards": [1]}, {"cards": [card("a")], "version": 0}):
        new.write_text(json.dumps({"format": 3, "version": 5, **library}))
        assert "isn't a file with cards" in sign_page("sign", "the right password", key, new, out)["says"], library
    new.write_bytes(LIBRARY)
    assert "The file under 4" in sign_page("sign", "the right password", key, new, out, key)["says"]
    assert not out.exists()
