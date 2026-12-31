"""The nightly sorting, with a pretend helper."""

import json
import sys

import pytest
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
    assert owner.text.index("helper: card:company_up") < owner.text.index("helper: none fits")
    owner.open("/?sort=misfit")
    assert owner.text.index("helper: none fits") < owner.text.index("helper: card:company_up")
    assert (one(db, "SELECT body::text FROM draft"), one(db, "SELECT count(*) FROM tests")) == (draft, tests)
    assert one(db, "SELECT string_agg(DISTINCT state, ',') FROM situations") == "new"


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
