"""The app and our server, on an emulator: tests for emulator.py, with pretend_server.py on this computer.

    import sync_stories
    for test in sync_stories.tests(sys.modules[__name__]): run(test)

The debug app has to be built with the feature test-server and with the address and the key that pretend_server.py names.
Each test begins with a new app: a round with the server comes ten seconds after its first start, then at most once an
hour. Nothing here touches a server outside this computer. The last test leaves an app as after first_start().
"""
import json
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))
from pretend_server import SOMEBODY_ELSES, Key, Server

CARDS = Path(__file__).parents[2] / "data" / "cards.json"
BUILT_IN = json.loads(CARDS.read_text(encoding="utf-8"))["version"]
# On the page of airplane mode, once the new cards are in use.
TITLE = {"en": "New words about airplane mode", "ar": "كلمات جديدة عن وضع الطيران"}


def newer(steps=1):
    """The app's own cards with a higher number, and one of them with words of its own."""
    library = json.loads(CARDS.read_text(encoding="utf-8"))
    library["version"] += steps
    card = next(card for card in library["cards"] if card["id"] == "airplane")
    card["text"] = {"title": TITLE, "meaning": {"en": "The phone is offline.", "ar": "الهاتف غير متصل."}, "steps": []}
    return json.dumps(library, ensure_ascii=False).encode()


def tests(app):
    """`app` is emulator.py itself, with its page and what a person does."""
    page, say = app.page, app.say

    def fresh():
        """The app as if it had just been installed. The first round is still to come then."""
        app.sh(f"pm clear {app.APP}")
        app.start()
        page.send(do="settings", lang="en", welcomed=True)
        page.wait("the setting", 60, "state.settings.welcomed === true && state.settings.lang === 'en'")
        app.healthy_again()

    def asked(server, times=1, seconds=60):
        app.until("the app asks for new cards", seconds, lambda: len(server.asked) >= times)
        say(server.asked == [f"GET /v1/cards?have={BUILT_IN}"] * times, "it says only which cards it has", server.asked)

    def in_use():
        """The number of the cards in use, and whether they came from the server."""
        page.js("heard.length = 0")
        page.send(do="show")
        page.wait("the state", 20, "heard.some((e) => e.type === 'state')")
        library = page.js("state.help && state.help.library")
        if not library:
            raise RuntimeError("this app was built without our server's address and key")
        return library["version"], library["new"]

    def airplane(on):
        app.sh(f"cmd connectivity airplane-mode {'enable' if on else 'disable'}")

    def what_it_says(name, version, title=None):
        """What the app says about airplane mode, and by which cards."""
        airplane(True)
        try:
            app.network("none")
            time.sleep(3)
            report = app.check()
        finally:
            airplane(False)
        app.judged(name, report, "airplane", who=("phone", "certain"))
        problem = report["problems"][0]
        good = f"library {version}:" in problem["technical"] and (problem["title"]["en"] == TITLE["en"]) == (title is not None)
        say(good, f"{name}: by cards {version}", f"{problem['title']['en']} ({problem['technical']})")
        app.healthy_again()

    def new_cards():
        """New cards arrive by themselves and are used. They're still there when the app starts again."""
        with Server(newer()) as server:
            fresh()
            asked(server)
            app.until("the new cards", 20, lambda: in_use() == (BUILT_IN + 1, True))
            say(True, "new cards arrived", in_use())
            what_it_says("airplane mode with the new cards", BUILT_IN + 1, TITLE)
            say(server.got == [] and len(server.asked) == 1, "nothing was sent, and nothing asked twice", server.asked)
        app.sh(f"am force-stop {app.APP}")
        app.start()
        say(in_use() == (BUILT_IN + 1, True), "the new cards survive the end of the app, without the server", in_use())

    def wrong_signature():
        """Somebody else signed these cards, so they're worth nothing."""
        with Server(newer(5), Key(SOMEBODY_ELSES)) as server:
            fresh()
            asked(server)
            time.sleep(5)
            say(in_use() == (BUILT_IN, False), "cards with a wrong signature aren't used", in_use())
            what_it_says("airplane mode with the old cards", BUILT_IN)
        app.sh(f"am force-stop {app.APP}")
        app.start()
        say(in_use() == (BUILT_IN, False), "nor after the next start", in_use())

    def airplane_in_the_middle():
        """The network goes away while the new cards arrive. Nothing breaks, and a later round brings them."""
        with Server(newer(2)) as server:
            server.pause = 30  # Longer than the app waits, so that it never gets the second half.
            fresh()
            asked(server)
            began = time.time()
            what_it_says("airplane mode while the cards arrive", BUILT_IN)
            server.pause = 0
            time.sleep(max(0.0, 25 - (time.time() - began)))
            say(in_use() == (BUILT_IN, False), "half of the new cards aren't used", in_use())
            # An hour has to pass, and then a check that finds the internet.
            app.sh("settings put global auto_time 0")
            try:
                app.clock(2 * 3600)
                app.check()
                asked(server, times=2)
                app.until("the new cards", 20, lambda: in_use() == (BUILT_IN + 2, True))
                say(True, "the next round brings them", in_use())
            finally:
                app.clock(0)
                app.sh("settings put global auto_time 1")
            say(server.got == [], "nothing was sent")

    def back_to_normal():
        """For the tests after these: an app with its own cards, and no server any more."""
        fresh()
        app.healthy("the app without our server", app.check())
        say(in_use() == (BUILT_IN, False), "with its own cards", in_use())

    return [new_cards, wrong_signature, airplane_in_the_middle, back_to_normal]
