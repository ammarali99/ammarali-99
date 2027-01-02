"""Writing the file, comparing, and the programs behind it. Also setup.py and the nightly sorting."""

import json
import os
import re
import subprocess
import sys

import pytest
from conftest import A2_RULES, A7_SYNC, HERE, PASSWORD, RUST

from app import cards, plain, security

REPO = (RUST / "data/cards.json").read_bytes()


@pytest.fixture(scope="module")
def rules():
    return cards.Rules(A2_RULES, A7_SYNC)


def test_the_file_is_written_as_the_repository_has_it():
    library = json.loads(REPO)
    written = cards.write(library["cards"], library["version"], library["format"])
    assert json.loads(written) == library
    space = lambda raw: re.sub(rb"\s+", b"", raw)
    assert space(written) == space(REPO)  # Also the order of the fields.
    changed = len(set(written.splitlines()) ^ set(REPO.splitlines()))
    assert changed <= 6, "an export would change lines that nobody has touched"


def test_a_field_of_a_later_format_isnt_lost():
    card = {**json.loads(REPO)["cards"][0], "colour": "blue"}
    assert json.loads(cards.write([card], 1, 9))["cards"] == [card]


def test_differences():
    a, b, c, d = ({"id": i, "who": None} for i in "abcd")
    find = lambda old, new: [(x["id"], x["kind"], x["fields"]) for x in cards.differences(old, new)]
    assert find([a, b, c], [a, b, c]) == []
    assert find([a, b, c], [c, a, b]) == [("c", "moved", [])]
    assert find([a, b], [d, b, {**a, "who": "phone"}]) == [("d", "new", []), ("a", "changed", ["who"]), ("a", "moved", [])]
    assert find([a, b], [b]) == [("a", "gone", [])]


def test_which_card(rules):
    library = json.loads(REPO)
    raw = cards.write(library["cards"], library["version"], rules.format)
    signs = [["on_wifi"], ["internet_down", "on_wifi", "problem:internet_unreachable", "router_answers", "told_red"], []]
    assert rules.cards_for(raw, signs) == [None, "fibre_cut", None]
    assert rules.cards_for(raw, []) == []
    answer = rules.check(raw, [{"name": "x", "signs": signs[1], "card": "ask_light"}])
    assert not answer["ok"] and [(w["name"], w["expected"], w["got"]) for w in answer["wrong"]] == [("x", "ask_light", "fibre_cut")]
    for bad in (b"junk", b"{}", raw.replace(b'"fibre_cut"', b'"ask_light"'), raw.replace(b"router_answers", b"router_sings")):
        answer = rules.check(bad, [])
        assert not answer["ok"] and answer["problem"]


def test_a_program_that_doesnt_work_is_noticed(tmp_path):
    for script in ("exit 1", "echo junk", "echo '[]'", "echo '{}'", "echo '{\"format\": 3}'"):
        program = tmp_path / "a2_rules"
        program.write_text(f"#!/bin/sh\n{script}\n")
        program.chmod(0o755)
        with pytest.raises(cards.Broken):
            cards.Rules(str(program), str(program))
    with pytest.raises(cards.Broken):
        cards.Rules(str(tmp_path / "missing"), A7_SYNC)


def test_the_programs_dont_get_our_passwords(tmp_path, monkeypatch):
    monkeypatch.setenv("DATABASE_URL", "secret")
    program = tmp_path / "p"
    program.write_text('#!/bin/sh\necho "{\\"got\\": \\"$DATABASE_URL\\"}"\n')
    program.chmod(0o755)
    assert cards._run(str(program), "--words") == {"got": ""}


def test_every_word_has_plain_english(rules):
    """If this fails after a new word in a2_rules.rs: add a line to app/plain.py."""
    w = rules.words
    for words, names in [(w["signs"], plain.SIGNS), (w["problems"], plain.PROBLEMS), (w["who"], plain.WHO), (w["sure"], plain.SURE), (w["places"], plain.PLACES),
                         (w["questions"], plain.QUESTIONS), (w["tell"], plain.TELL), (rules.case_words["tried"], plain.TRIED),
                         (rules.case_words["ends"], plain.ENDS), (rules.case_words["results"], plain.RESULTS), (rules.case_words["solved_by"], plain.HELPED)]:
        assert set(words) <= names.keys()
    assert set(w["pictures"]) <= plain.PICTURES.keys()


def test_the_stand_ins_know_the_real_words(rules):
    """If this fails after a new word: save what `a2_rules --words` and `a7_sync --words` print in stand_in/words.json."""
    saved = json.loads((HERE / "stand_in/words.json").read_text(encoding="utf-8"))
    assert (saved["a2_rules"], saved["a7_sync"]) == (rules.words, rules.case_words)


# ---- setup.py ----

def setup(folder, answers, *options):
    """In a terminal of its own, because passwords are asked for there."""
    import pty
    pid, terminal = pty.fork()
    if pid == 0:
        os.chdir(folder)
        os.execv(sys.executable, [sys.executable, "-m", "app.setup", *options])
    said = b""
    for question, answer in answers:
        while question not in said:
            said += os.read(terminal, 1000)
        said = said.split(question, 1)[1]
        os.write(terminal, answer.encode() + b"\n")
    try:
        while more := os.read(terminal, 1000):
            said += more
    except OSError:
        pass
    return os.waitstatus_to_exitcode(os.waitpid(pid, 0)[1]), said.decode()


def test_setup(tmp_path):
    import shutil
    shutil.copytree(HERE.parent / "app", tmp_path / "app")
    answers = [(b"name on the internet", "https://Cards"), (b"name on the internet", "cards.example.org"), (b"first key", "xyz"), (b"first key", "ab" * 32),
               (b"spare key", "cd" * 32), (b"signing in", "ali"), (b"12 letters", "short"), (b"12 letters", PASSWORD), (b"same again", "different one"),
               (b"12 letters", PASSWORD), (b"same again", PASSWORD)]
    code, said = setup(tmp_path, answers, "--save")
    env = tmp_path / ".env"
    assert code == 0 and "Saved in" in said and PASSWORD not in said
    assert env.stat().st_mode & 0o777 == 0o600
    values = dict(line.split("=", 1) for line in env.read_text().splitlines() if not line.startswith("#"))
    assert values.keys() == {"DOMAIN", "ADMIN_NAME", "ADMIN_HASH", "CARDS_KEYS", "DB_PASSWORD"} and "$" not in env.read_text()
    assert (values["DOMAIN"], values["CARDS_KEYS"]) == ("cards.example.org", f"{'ab' * 32},{'cd' * 32}") and len(values["DB_PASSWORD"]) == 48
    assert security.verify_password(PASSWORD, values["ADMIN_HASH"]) and not security.verify_password("x", values["ADMIN_HASH"])
    # Never over one that is there: the database has its password.
    before = env.read_text()
    code, said = setup(tmp_path, [], "--save")
    assert code == 1 and "there already" in said and env.read_text() == before
    code, said = setup(tmp_path, [(b"12 letters", PASSWORD), (b"same again", PASSWORD)], "--password")
    assert code == 0 and security.verify_password(PASSWORD, re.search("ADMIN_HASH=(\\S+)", said)[1])


def test_setup_needs_only_python(tmp_path):
    """It runs on the bare server, before anything is installed."""
    done = subprocess.run([sys.executable, "-I", "-S", "-c", f"import sys; sys.path.insert(0, {str(HERE.parent)!r}); import app.setup"], capture_output=True, text=True)
    assert done.returncode == 0, done.stderr


def test_the_example_has_all_settings_and_no_secret():
    example = (HERE.parent / ".env.example").read_text()
    names = re.findall(r"^(\w+)=(.*)$", example, re.M)
    assert [n for n, _ in names] == ["DOMAIN", "ADMIN_NAME", "ADMIN_HASH", "CARDS_KEYS", "DB_PASSWORD"]
    assert dict(names)["ADMIN_HASH"] == dict(names)["CARDS_KEYS"] == dict(names)["DB_PASSWORD"] == ""
