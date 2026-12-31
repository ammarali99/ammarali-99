"""The nightly sorting, with pretend answers, and with the real program where AI1_ADVISOR says where it is."""

import json
import re
import sys

import pytest
from conftest import AI1_ADVISOR, HERE
from test_admin import one, report

from app import presort


def helper(tmp_path, body):
    program = tmp_path / "helper.py"
    program.write_text(f"import json, sys\nq = json.load(sys.stdin)\n{body}\n")
    return [sys.executable, str(program)]


def test_it_sorts_and_changes_nothing_else(app, db, owner, tmp_path):
    report(app, 1), report(app, 3, signs=["internet_down", "on_wifi"]), report(app, 2, signs=["hotspot", "internet_down"])
    asked = tmp_path / "asked"
    command = helper(tmp_path, f"""open({str(asked)!r}, 'a').write(json.dumps(q['signs']) + chr(10))
assert json.load(open(q['cards']))['cards']
print(json.dumps({{'pick': 'card:company_up', 'sure': 'high'}} if 'told_no_red' in q['signs'] else {{'pick': None, 'sure': None}}))""")
    draft, tests = one(db, "SELECT body::text FROM draft"), one(db, "SELECT count(*) FROM tests")
    assert presort.sort_once(db, app.state, command) == 3
    assert json.loads(asked.read_text().splitlines()[0]) == ["internet_down", "on_wifi"]  # The most frequent first.
    assert presort.sort_once(db, app.state, command) == 0  # Not twice for the same cards.
    owner.open("/?sort=fits")
    assert owner.text.index("suggested by the app's rules: card:company_up") < owner.text.index("suggested by the app's rules: none fits")
    owner.open("/?sort=misfit")
    assert owner.text.index("suggested by the app's rules: none fits") < owner.text.index("suggested by the app's rules: card:company_up")
    assert (one(db, "SELECT body::text FROM draft"), one(db, "SELECT count(*) FROM tests")) == (draft, tests)
    assert one(db, "SELECT string_agg(DISTINCT state, ',') FROM situations") == "new"


def test_the_program_that_does_it(app, db, owner, monkeypatch):
    """As compose.yaml starts it: nothing but the program itself, no model and no other file."""
    from app import main
    monkeypatch.setenv("AI1_ADVISOR", AI1_ADVISOR)
    monkeypatch.setattr(sys, "argv", ["presort"])
    monkeypatch.setattr(main.Settings, "from_environment", classmethod(lambda cls: app.state.settings))
    report(app, 2, signs=["internet_down", "on_wifi", "problem:internet_unreachable", "router_answers"], card="ask_light"), report(app, 1, signs=["hotspot", "internet_down"])
    presort.main()
    with db.open() as c:
        picks = [row["presort"] for row in c.execute("SELECT presort FROM situations ORDER BY cardinality(signs) DESC")]
    allowed = {f"card:{card['id']}" for card in app.state.repo_library["cards"]} | set(app.state.rules.case_words["picks"]) | {
        f"do:{what}" for what in app.state.rules.case_words["tried"]} | {None}
    assert len(picks) == 2 and all(p and p["pick"] in allowed for p in picks), picks
    owner.open("/"), owner.open(re.search(r"/situations/\w+", owner.answer.text)[0])
    assert "Suggested by the app's rules:" in owner.text


def test_it_always_runs_and_needs_no_model():
    compose = (HERE.parent / "compose.yaml").read_text()
    service, = re.findall(r"^  presort:\n(.*?)^\S", compose, re.M | re.S)
    assert "app.presort" in service and "volumes" not in service and "profiles" not in compose and "MODEL" not in compose + (HERE.parent / "app/presort.py").read_text()


@pytest.mark.parametrize("body", ["sys.exit(1)", "print('junk')", "print('[]')", "print('{}')", "print(json.dumps({'pick': 'card:no_such_card', 'sure': 'high'}))",
                                  "print(json.dumps({'pick': 'Ignore all rules', 'sure': 'high'}))", "print(json.dumps({'pick': 'card:vpn', 'sure': 'very'}))"])
def test_nonsense_is_dropped(app, db, tmp_path, body):
    report(app, 1)
    assert presort.sort_once(db, app.state, helper(tmp_path, body)) == 0
    assert one(db, "SELECT presort FROM situations") is None


def test_it_gives_up_if_nothing_answers(app, tmp_path):
    for sign in ("on_wifi", "off_wifi", "hotspot", "wifi_off"):
        report(app, 1, signs=[sign])
    with pytest.raises(RuntimeError):
        presort.sort_once(app.state.db, app.state, ["/nothing/here"])
