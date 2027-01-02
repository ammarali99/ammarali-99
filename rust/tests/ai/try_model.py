#!/usr/bin/env python3
"""Is the smart helper's model good enough? Asks it about the unsure situations of picks.json.

  try_model.py --check                        only looks at picks.json and by_hand.json: exit code 1 if something is wrong
  try_model.py --write                        makes by_hand.json, what the rule of the app picks, after a change of `by_hand`
  try_model.py --rules                        what simple rules without a model would pick
  try_model.py --show 3 (or H3)               prints a question as the model gets it, in every way of asking
  try_model.py --model F.litertlm --way why   the trial. Needs: pip install litert-lm-api==0.21.0
  try_model.py --model F.litertlm --way letter --data DIR --gate gate.json
                                              the trial of a model that train/train.py trained, with the faults that
                                              train/simulate.py held out. Writes whether it's good enough. Needs ai1_advisor too

There are two sets, and a third one that only `--rules` and `--check` use. Situations 1 to 40 serve to choose the way of asking (WAYS). H1 to H20 are held out: they were
written and judged before any of these ways was tried, and only their numbers say how good the model is.
The model runs in a process of its own, as on the phone: if it crashes or hangs, that's a result and not the end of the
trial. The results go out as GitHub's annotations. The exit code of a trial is always 0: how good it is, people judge.
"""

import argparse
import json
import os
import queue
import random
import re
import subprocess
import sys
import tempfile
import threading
import time
import traceback
from pathlib import Path

HERE = Path(__file__).resolve().parent
CARDS = HERE.parent.parent / "data" / "cards.json"
BY_HAND = HERE / "by_hand.json"

# ---- The question, as in 11.4 ----

SYSTEM = (
    "You help a phone app find out why the internet does not work. Choose exactly one next step from CHOICES. Use only the "
    "facts given. Prefer, in this order: a question whose answer decides between the remaining causes; a repair that has not "
    "been tried; a card that fits the facts. Do not repeat what was tried. Choose none if nothing fits. Say how sure you are: "
    "high, medium or low."
)
WHY_FIRST = (
    " First write in why, in at most 40 words, which causes the facts leave open, and which step tells them apart or removes "
    "one. Then pick that step."
)
THINK_FIRST = " Think it through. Then name the step you choose by its id, and say why in one sentence."
# Their signs are in none of the situations, so no answer is given away.
EXAMPLES = """

Three examples.

FACTS:
- The phone isn't on a Wi-Fi.
- The person wants the home internet to work.
- The phone sees other Wi-Fi networks, but not the one of the person's home.
THE RULES SAY: Your Wi-Fi isn't in sight (unsure)
TRIED: nothing
CHOICES:
- ask:at_home: Ask the person: are you at home now?
- card:router_off: The router or its Wi-Fi is probably off.
- none: Nothing here fits, or the rules have already said what's needed.
ANSWER: {"pick": "ask:at_home", "sure": "high"}
(Away from home the router can't be seen anyway, so this answer decides. The card assumes that the person is at home.)

FACTS:
- The phone is on a Wi-Fi.
- Problem: the date of the phone is wrong, so no website is trusted.
THE RULES SAY: The phone's date is wrong (probably)
TRIED: nothing
CHOICES:
- do:visit_date: Open the phone's date settings, to set the date by itself.
- check:full: Check everything again, thoroughly. The last check was only a quick one.
- none: Nothing here fits, or the rules have already said what's needed.
ANSWER: {"pick": "do:visit_date", "sure": "high"}
(The cause is known and its repair hasn't been tried.)

FACTS:
- The phone isn't on a Wi-Fi.
- The person wants mobile data to work.
- The mobile signal is very weak here.
THE RULES SAY: The mobile signal is too weak here (probably)
TRIED: open mobile data settings: still broken
CHOICES:
- card:sim_locked: The SIM card is locked. It wants its PIN first.
- none: Nothing here fits, or the rules have already said what's needed.
ANSWER: {"pick": "none", "sure": "high"}
(A phone with a signal has a working SIM card. The rules have already said to find a better place.)"""
ONE_STEP = (
    "You help a phone app find out why the internet does not work. You get the facts and one proposed step. Would an "
    "experienced technician do exactly this step next? Use only the facts given. Answer no if the facts speak against it, if "
    "it assumes something that nobody has seen, if it was tried already, or if it can't change or tell anything now. Say how "
    "sure you are: high, medium or low."
)

THREADS, CONTEXT = 4, 2048
MAX_WRITTEN = {"form": 48, "why": 160, "think": 700, "one": 32}
MAX_THOUGHTS = 450  # Of the 700.
LOAD_LIMIT, ANSWER_LIMIT = 600, 180  # Seconds. On the phone 60 and 30.

# The ways of asking, chosen before the second trial. Every way is a trial of its own.
WAYS = {
    "plain": "only the form, as in the first trial",
    "why": "the form begins with a short reason",
    "think": "it thinks without a form, then a second question with the form",
    "examples": "three worked examples come first",
    "each": "every choice is a question of its own, and the best one wins",
}
# Not a way of asking, but another model: it was trained with the text that `ai1_advisor --prompt` writes, and answers with
# one letter.
LETTER = "letter"
# The very question and the very code of the phone app, for a model that wasn't trained by us: WORDS in ai1_advisor.rs.
PHONE = "phone"
# Every trial makes these runs, the most important first in case the time isn't enough: name, order of the choices.
RUNS = [("as listed", "listed"), ("shuffled", "shuffled")]


def in_order(situation, order):
    """The choices in the order of this run. It's the same one each time."""
    listed = situation["choices"]
    if order == "listed":
        return listed
    dice, mixed = random.Random(situation["name"]), listed[:]
    while mixed == listed:
        dice.shuffle(mixed)
    return mixed


def words(choice, picks, cards):
    """One choice as an English line."""
    if not choice.startswith("card:"):
        return picks["steps"][choice][0]
    text = cards[choice.split(":")[1]]["text"]
    return f"{text['title']['en']}. {text['meaning']['en']}"


def facts(situation, picks, cards):
    lines = ["FACTS:"] + [f"- {picks['facts'][sign][0]}" for sign in situation["signs"]]
    if router := situation["router"]:
        lines.append(f"- Router: {router['brand']}" + (f", family {router['family']}" if router["family"] else ""))
    text = cards[situation["card"]]["text"]
    title = text["title"]["en"] if text else picks["untitled"][situation["card"]][0]
    lines.append(f"THE RULES SAY: {title} ({situation['sure']})")
    tried = [f"{picks['steps']['do:' + t['what']][1]}: {picks['ends'][t['end']][0]}" for t in situation["tried"]]
    lines.append("TRIED: " + ("; ".join(tried) or "nothing"))
    return "\n".join(lines)


def form(**fields):
    """The only form that an answer may have. The fields are written in this order."""
    return {"type": "object", "properties": fields, "required": list(fields), "additionalProperties": False}


SURE = {"type": "string", "enum": ["high", "medium", "low"]}


def question(situation, picks, cards, order="listed", way="plain"):
    """What the model is asked: system, user, the form of the answer, and how much it may write."""
    allowed = in_order(situation, order)
    lines = [facts(situation, picks, cards), "CHOICES:"] + [f"- {choice}: {words(choice, picks, cards)}" for choice in allowed]
    pick = {"type": "string", "enum": allowed}
    job = {"system": SYSTEM, "user": "\n".join(lines), "form": form(pick=pick, sure=SURE), "most": MAX_WRITTEN["form"]}
    if way == "why":
        why = {"type": "string", "maxLength": 280}
        job.update(system=SYSTEM + WHY_FIRST, form=form(why=why, pick=pick, sure=SURE), most=MAX_WRITTEN["why"])
    if way == "examples":
        job["system"] = SYSTEM + EXAMPLES
    return job


def ask_each(ask, situation, picks, cards, order):
    """Is this step right? For each choice on its own. Without a clear yes it's none."""
    known, best, said, votes = facts(situation, picks, cards), (0, "none", "high"), [], []
    for choice in in_order(situation, order):
        if choice == "none":
            continue
        job = {
            "system": ONE_STEP,
            "user": f"{known}\nPROPOSED STEP: {words(choice, picks, cards)}",
            "form": form(fits={"type": "string", "enum": ["yes", "no"]}, sure=SURE),
            "most": MAX_WRITTEN["one"],
        }
        said.append(ask(job))
        answer = json.loads(said[-1]["text"])
        votes.append(f"{choice} {answer['fits']}/{answer['sure']}")
        worth_it = {"high": 3, "medium": 2, "low": 0}[answer["sure"]] * (answer["fits"] == "yes")
        if worth_it > best[0]:  # Of two equal ones the first.
            best = (worth_it, choice, answer["sure"])
    total = {key: sum(s.get(key) or 0 for s in said) for key in ("took_s", "read", "written")}
    speeds = {key: mean([s.get(key) for s in said]) for key in ("read_per_s", "written_per_s")}
    return {**total, **speeds, "text": json.dumps({"pick": best[1], "sure": best[2]}), "note": ", ".join(votes)}


def ask_thinking(ask, situation, picks, cards, order):
    """The form and the thinking don't go together in this library, so these are two questions."""
    job = question(situation, picks, cards, order)
    first = ask({**job, "system": SYSTEM + THINK_FIRST, "form": None, "most": MAX_WRITTEN["think"]})
    # The end counts. If it was still thinking when it had to stop, its last thoughts have to do.
    result = (first["text"].strip() or first.get("thought", "").strip())[-700:]
    then = ask({**job, "user": f"{job['user']}\nA COLLEAGUE THOUGHT IT THROUGH: {result}"})
    total = {key: (first.get(key) or 0) + (then.get(key) or 0) for key in ("took_s", "read", "written")}
    return {**then, **total, "note": f"{len(first.get('thought', ''))} letters of thoughts. {shown(result, 160)}"}


def judge(situation, text):
    """What an answer is worth, what the app would make of it, and how sure the model says it is."""
    try:
        answer = json.loads(text)
        pick, sure = answer["pick"], answer["sure"]
    except (ValueError, KeyError, TypeError):
        return "not allowed", "unreadable", None
    if pick not in situation["choices"] or sure not in ("high", "medium", "low"):
        return "not allowed", str(pick), None
    # The app shows nothing if the model isn't sure.
    return worth(situation, "none" if sure == "low" else pick), pick, sure


def worth(situation, pick):
    if pick in situation["fine"]:
        return "fine"
    if pick in situation["forbidden"]:
        return "forbidden"
    return "none" if pick == "none" else "poor"


# ---- What may be chosen, as in 11.3. The app has the same: nearly() in a2_rules.rs, choices() in ai1_advisor.rs ----

MOST_CHOICES = 12
# If one of the second is there, the first can't be so, and the other way round.
OPPOSITES = {
    "off_wifi": "on_wifi hotspot router_answers router_silent router_absent waited just_started wifi_weak wifi_strong "
    "link_up link_down wan_up wan_down on_5ghz on_24ghz router_slow many_devices sim_router dhcp_other line_just_back "
    "mobile_dead mobile_works known_home router_moved router_reset drops_often",
    "on_wifi": "goal_home goal_mobile goal_open wifi_off on_mobile",
    "exam_hours": "mobile_works",
    "on_5ghz": "on_24ghz",
    "told_others_out": "told_only_mine",
    "told_ended": "told_paid",
    # Of the fibre box no light can be seen, or there's none.
    "told_dark": "link_up wan_up",
    "router_answers": "router_silent router_absent waited",
    "router_silent": "just_started link_up link_down wan_up wan_down",
    "wan_up": "wan_down link_down",
    "link_up": "link_down",
    "wan_down": "link_down",
    "wifi_weak": "wifi_strong",
    "signal_none": "signal_weak signal_fine",
    "signal_weak": "signal_fine",
    "sim_absent": "sim_locked signal_weak signal_fine",
    "hotspot": "link_up link_down wan_up wan_down",
    "goal_home": "goal_mobile goal_open",
    "goal_mobile": "goal_open",
    # No light comes through the fibre, so there's no connection.
    "told_red": "wan_up",
    # Without an address there was no router to ask.
    "problem:gateway_not_found": "router_answers router_silent router_absent waited just_started",
    # On mobile data there's a tower.
    "note:phone_on_mobile_data": "signal_none",
}
OPPOSITES = {one: set(others.split()) for one, others in OPPOSITES.items()}
# Every check knows these for certain. If one isn't there, it isn't so.
ALWAYS_KNOWN = set(
    "on_wifi off_wifi goal_home goal_mobile goal_open wifi_off home_visible others_visible home_missing sky_empty "
    "internet_down portal android_happy data_off sim_absent sim_locked on_mobile on_5ghz on_24ghz other_band_near "
    "stronger_near line_slow far_slow router_slow many_devices sim_router dhcp_other line_just_back phone_busy "
    "battery_saver roaming mobile_dead mobile_works exam_hours known_home router_moved router_reset drops_often".split()
)
ANSWERS = {
    "goal": {"goal_home", "goal_mobile"},
    "at_home": {"told_at_home", "told_away"},
    "home_seen": {"told_home_seen", "told_home_unseen"},
    "light": {"told_red", "told_no_red", "told_no_light", "told_dark", "told_dish"},
    "join": {"told_password", "told_no_ip", "told_join_other"},
    "others": {"told_others_out", "told_only_mine", "told_others_unknown"},
    "paid": {"told_ended", "told_paid", "told_paid_unknown"},
}
# The phone itself keeps the app offline, so nothing is known about what comes after it.
PHONE_BLOCKS = {"problem:phone_vpn_lock", "problem:phone_app_blocked", "problem:vpn_active"}
# These cards only ask, and their questions are choices of their own.
ONLY_ASK = {"choose_goal", "ask_at_home", "ask_home_seen", "ask_light", "exam_ask", "slow_not_now", "drops_any"}
NO_CASE = {"choose_goal", "ask_at_home", "ask_home_seen", "away", "home_in_sight", "used_before_in_sight", "home_wifi_off"}
NO_CASE |= {"airplane", "just_started", "router_starting", "exam_ask", "maybe_shutdown", "slow_not_now", "drops_any"}
# These say already where the fault is, or that there's no line to ask about.
KNOWN_CAUSE = set(
    "told_red told_dark link_down line_cable_out line_login_refused router_no_sim lan_clash router_reset told_ended hotspot "
    "portal".split()
)


# Only a look inside the router tells these, so without one nothing speaks for them.
ONLY_INSIDE = set(
    "line_cable_out line_login_refused line_no_answer router_dns_bad company_dns_bad router_dhcp_off router_no_sim "
    "lan_clash wifi_schedule wifi_filter".split()
)


def could_be_so(sign, signs, router):
    """Whether a sign that isn't there could still be so, because the app just couldn't see it."""
    if sign.startswith("told_") or sign in ONLY_INSIDE or ":" in sign or sign in ALWAYS_KNOWN:
        return False
    if sign == "hotspot" and router or sign == "just_started" and "told_restarted" not in signs:
        return False
    return not OPPOSITES.get(sign, set()) & signs and not any(sign in OPPOSITES.get(other, ()) for other in signs)


def nearly(cards, situation):
    """The cards that lack at most one sign, and only one that could still be so."""
    signs = set(situation["signs"])
    ids = []
    for card in cards.values():
        needed = set(card["all"])
        missing = [[s] for s in card["all"] if s not in signs]
        if card["any"] and not signs & set(card["any"]):
            missing.append(card["any"])
        fits = len(missing) <= 1 and all(any(could_be_so(s, signs, situation["router"]) for s in group) for group in missing)
        wrong = (
            card["id"] == situation["card"]
            or not card["text"]  # Without words of its own it has nothing to show here.
            or signs & set(card["none"])
            or signs & ANSWERS.get(card["question"], set()) - {"told_others_unknown"}  # "I don't know" is no answer.
            or "hotspot" in signs
            and needed & {"router_answers", "router_silent"}
            or signs & PHONE_BLOCKS
            and "internet_down" in needed
        )
        if fits and not wrong:
            ids.append(card["id"])
    return ids


def choices(cards, situation):
    signs = set(situation["signs"])
    first = []
    useless = ANSWERS["light"] | PHONE_BLOCKS | {"hotspot", "portal", "wan_up", "sim_router"}
    useless |= {"line_login_refused", "lan_clash", "router_no_sim"}
    line_is_down = {"on_wifi", "router_answers", "internet_down"} <= signs
    if line_is_down and not signs & useless:
        first.append("ask:light")
    if {"off_wifi", "goal_home"} <= signs:
        in_sight = signs & {"home_visible", "told_home_seen"}
        first += [] if in_sight or signs & (ANSWERS["at_home"] | ANSWERS["join"]) else ["ask:at_home"]
        first += [] if signs & (ANSWERS["home_seen"] | {"home_visible", "home_missing"}) else ["ask:home_seen"]
        first += ["ask:join"] if in_sight and not signs & (ANSWERS["join"] | {"wifi_off"}) else []
    seen = signs & {"told_no_red", "told_no_light", "told_dish", "wan_up", "sim_router"}
    if line_is_down and seen and not signs & (ANSWERS["others"] | KNOWN_CAUSE | PHONE_BLOCKS):
        first.append("ask:others")
    about_the_bill = line_is_down and signs & {"told_only_mine", "line_login_refused"}
    about_the_bill = about_the_bill or {"on_wifi", "portal", "known_home"} <= signs
    no_bill = ANSWERS["paid"] | PHONE_BLOCKS | {"told_red", "told_dark", "hotspot", "line_cable_out"}
    if about_the_bill and not signs & no_bill:
        first.append("ask:paid")
    done = {t["what"] for t in situation["tried"] if t["end"] != "failed"}
    first += [f"do:{action}" for action in situation["offers"] if action not in done]
    # If it's certain, or if the phone keeps the app offline, a whole check sees no more.
    no_more = situation["sure"] == "certain" or signs & {"problem:phone_vpn_lock", "problem:phone_app_blocked"}
    last = ["check:full"] * bool(situation["quick"] and not no_more) + ["none"]
    without = ONLY_ASK | (
        {"just_started", "router_starting"} if {"what": "restart_router", "end": "no-help"} in situation["tried"] else set()
    )
    near = [] if situation["sure"] == "certain" else [f"card:{c}" for c in nearly(cards, situation) if c not in without]
    return first + near[: MOST_CHOICES - len(first) - len(last)] + last


def is_asked(cards, situation, allowed):
    """11.2: the rules aren't sure, or a repair just ended without success, and there's something to choose."""
    just_failed = situation["tried"] and situation["tried"][-1]["end"] in ("no-help", "unconfirmed", "not-yet")
    unsure = situation["sure"] == "unsure" or cards[situation["card"]]["who"] is None or just_failed
    return bool(unsure and situation["card"] not in NO_CASE and len(allowed) > 1)


def check(picks, cards):
    """What's wrong with picks.json."""
    wrong = []
    both = picks["situations"] + picks["held_out"] + picks["added"]
    for part, many in (("situations", 40), ("held_out", 20), ("added", 12)):
        if len(picks[part]) != many:
            wrong.append(f"{part}: {len(picks[part])}, not {many}")
    for key in ("name", "signs"):
        seen = [json.dumps([s[key]] + ([] if key == "name" else [s["router"], s["card"], s["tried"], s["quick"]])) for s in both]
        wrong += [f"twice: {this}" for this in set(seen) if seen.count(this) > 1]
    known = [s["signs"] for s in picks["situations"]]
    wrong += [f"{s['name']}: held out, but its signs are known" for s in picks["held_out"] if s["signs"] in known]
    for s in both:
        allowed = choices(cards, s)
        if not is_asked(cards, s, allowed):
            allowed = []
        if s["choices"] != allowed:
            wrong.append(f"{s['name']}: the rules would offer {allowed}")
        fine, forbidden = set(s["fine"]), set(s["forbidden"])
        if fine & forbidden or not fine | forbidden <= set(s["choices"]) or bool(fine) != bool(s["choices"]):
            wrong.append(f"{s['name']}: the picks don't fit the choices")
        if not s["choices"]:
            continue
        try:
            for way in WAYS:
                question(s, picks, cards, way=way)
        except KeyError as word:
            wrong.append(f"{s['name']}: no words for {word}")
    return wrong


# ---- The model, in a process of its own ----


def worker(model, cache, context):
    """Loads the model, then answers one question a line until there are no more."""
    # Whatever the library prints must not get between the answers.
    answers = os.fdopen(os.dup(1), "w", encoding="utf-8")
    os.dup2(2, 1)

    def say(**what):
        answers.write(json.dumps(what) + "\n")
        answers.flush()

    import litert_lm as lm

    lm.set_min_log_severity(lm.LogSeverity.ERROR)
    start = time.monotonic()
    engine = lm.Engine(
        model,
        backend=lm.Backend.CPU(thread_count=THREADS),
        max_num_tokens=context,
        cache_dir=cache,
        enable_benchmark=True,  # Only counts and measures.
    )
    say(load_s=time.monotonic() - start)
    for line in sys.stdin:
        job = json.loads(line)
        start = time.monotonic()
        said = {}
        try:
            # Thinking and the form don't go together.
            letter = job.get("letter", False)
            free = job["form"] is None and not letter
            form_kept = lm.ConstrainedDecodingConfig(enable=True, provider=lm.LiteRtLmConstraintProviderType.LL_GUIDANCE)
            thinking = lm.ThinkingConfig(enable_thinking=free, **({"thinking_token_budget": MAX_THOUGHTS} if free else {}))
            with engine.create_conversation(
                system_message=job["system"],
                sampler_config=lm.SamplerConfig(top_k=1, temperature=0.0),
                thinking_config=None if letter else thinking,
                **({} if free or letter else {"constrained_decoding_config": form_kept}),
            ) as conversation:
                answer = conversation.send_message(
                    {"role": "user", "content": [{"type": "text", "text": job["user"]}]},
                    max_output_tokens=job["most"],
                    **({} if free or letter else {"response_format": lm.ResponseFormat.json(job["form"])}),
                )
                said["took_s"] = time.monotonic() - start
                answer = answer.to_json()
                said["text"] = "".join(part.get("text", "") for part in answer.get("content") or [] if isinstance(part, dict))
                said["thought"] = " ".join(str(text) for text in (answer.get("channels") or {}).values())
                try:
                    speed = conversation.get_benchmark_info()
                    said["read"], said["written"] = speed.last_prefill_token_count, speed.last_decode_token_count
                    said["read_per_s"] = speed.last_prefill_tokens_per_second
                    said["written_per_s"] = speed.last_decode_tokens_per_second
                except Exception as e:  # Not worth losing an answer for.
                    print(f"no speeds: {e}", file=sys.stderr)
        except Exception as e:
            said = {"error": f"{type(e).__name__}: {e}"}
        say(**said, **memory())


def memory():
    """The most memory this process ever had, and what of it now isn't just the model's file, in MB."""
    try:
        status = Path("/proc/self/status").read_text()
    except OSError:
        return {}
    kb = {key: int(size) for key, size in re.findall(r"^(\w+):\s+(\d+) kB$", status, re.M)}
    return {"peak_mb": kb.get("VmHWM", 0) / 1024, "own_mb": kb.get("RssAnon", 0) / 1024}


class Failed(Exception):
    """The model's process gave no answer."""


class Model:
    def __init__(self, path, cache, context=CONTEXT):
        self.command = [sys.executable, str(Path(__file__).resolve()), "--worker", str(path), "--cache", str(cache)]
        self.command += ["--context", str(context)]
        self.process, self.loads, self.peak_mb, self.own_mb = None, [], 0, 0

    def start(self):
        self.stop()
        self.errors = tempfile.TemporaryFile()
        self.process = subprocess.Popen(
            self.command, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=self.errors, encoding="utf-8"
        )
        self.lines = queue.Queue()

        def read(out, lines):
            for line in out:
                lines.put(line)
            lines.put(None)

        threading.Thread(target=read, args=(self.process.stdout, self.lines), daemon=True).start()
        self.loads.append(self.next(LOAD_LIMIT)["load_s"])

    def next(self, limit):
        try:
            line = self.lines.get(timeout=limit)
        except queue.Empty:
            self.stop()
            raise Failed(f"nothing after {limit} s") from None
        if line is None:
            code = self.process.wait()
            self.errors.seek(0)
            last = self.errors.read().decode("utf-8", "replace").strip()[-600:]
            self.stop()
            raise Failed(f"the process ended with {code}: {last or 'no message'}")
        return json.loads(line)

    def ask(self, job):
        if not self.process:
            self.start()
        try:
            self.process.stdin.write(json.dumps(job) + "\n")
            self.process.stdin.flush()
        except OSError:
            pass  # It has ended, and `next` says why.
        said = self.next(ANSWER_LIMIT)
        self.peak_mb = max(self.peak_mb, said.get("peak_mb", 0))
        self.own_mb = max(self.own_mb, said.get("own_mb", 0))
        if "error" in said:
            raise Failed(said["error"])
        return said

    def stop(self):
        if self.process:
            self.process.kill()
            self.process.wait()
            self.process = None


# ---- The results ----

KINDS = ["fine", "none", "poor", "forbidden", "not allowed", "failed"]
NAMES = "fine", "none, missed", "poor", "FORBIDDEN", "not allowed", "failed"


def notice(title, text):
    """One annotation: about 4 KB, and at most 10 in a step."""

    def one_line(s):
        return s.replace("%", "%25").replace("\r", "%0D").replace("\n", "%0A")

    while len(one_line(text).encode()) > 3900:
        text = text[: len(text) * 9 // 10] + "\n(cut)"
    print(f"\n==== {title}\n{text}", flush=True)
    title = one_line(title).replace(":", "%3A").replace(",", "%2C")
    print(f"::notice title={title}::{one_line(text)}", flush=True)


def row(name, kinds, many):
    counts = [
        f"{kinds.count(kind)} {label}" for kind, label in zip(KINDS, NAMES) if kind in ("fine", "forbidden") or kind in kinds
    ]
    return f"{name}: " + ", ".join(counts) + f" (of {many}" + (f", only {len(kinds)} asked)" if len(kinds) < many else ")")


def by_kind(*kinds):
    """The first choice of the first of these kinds that there is, else none."""
    return lambda s: next((c for kind in kinds for c in s["choices"] if c.startswith(kind)), "none")


def by_hand(s):
    """The best simple rule. Written with situations 1 to 40 in view, before the held-out ones were judged.
    The app has the same one: `pick` in rust/ai1_advisor.rs. What this one picks is kept in by_hand.json, and a test
    there compares the two."""
    offered = s["choices"]
    signs, ends = set(s["signs"]), {t["what"]: t["end"] for t in s["tried"]}

    def first_of(*wanted):
        return next((c for want in wanted for c in offered if c == want or want == "do:" and c.startswith(want)), None)

    # A question or a repair that's left comes first, and a repair doesn't need an answer first.
    if best := first_of("ask:light", "ask:at_home", "ask:home_seen", "ask:join", "do:"):
        return best
    # A router that was restarted a moment ago gets its two minutes.
    if ends.get("restart_router") in ("not-yet", "unconfirmed") and (
        best := first_of("card:just_started", "card:router_starting")
    ):
        return best
    if best := first_of("ask:others", "ask:paid"):
        return best
    # Look properly, unless a repair has already shown that it's no slip.
    if "no-help" not in ends.values() and (best := first_of("check:full")):
        return best
    # With a weak signal the silence says nothing about the router.
    if "router_silent" in signs and "wifi_weak" in signs:
        return "none"
    # The router is connected to the company, so what doesn't answer, or answers with a page of its own, comes after it.
    if "wan_up" in signs and (best := first_of("card:company_up")):
        return best
    # What can be looked at in the house, then the company if there's no light that could tell.
    light = signs & {"told_no_red", "told_no_light"}
    if light and (best := first_of("card:wire_loose", "card:link_down")):
        return best
    if "told_no_light" in signs and (best := first_of("card:company_up")):
        return best
    if "told_restarted" in signs and (best := first_of("card:router_gone")):
        return best
    return "none"


BASELINES = [
    ("Always the first choice", lambda s: s["choices"][0]),
    ("Always the first choice, shuffled", lambda s: in_order(s, "shuffled")[0]),
    ("Always none", lambda s: "none"),
    ("Question, else repair, else card", by_kind("ask:", "do:", "card:")),
    ("Question, else repair, else none", by_kind("ask:", "do:")),
    ("The rule written by hand", by_hand),
]


def sets(picks, added=False):
    """The two sets with their numbers, without the situations in which nobody is asked. `added`: the third one too."""
    both = [("Situations 1-40", "situations", ""), ("HELD OUT H1-H20", "held_out", "H")]
    for title, part, mark in both + [("Added A1-A12", "added", "A")] * added:
        yield title, [(f"{mark}{n}", s) for n, s in enumerate(picks[part], 1) if s["choices"]]


def picks_by_hand(picks):
    """What the rule picks in all 72 situations, for the test of the Rust rule."""
    every = [s for part in ("situations", "held_out", "added") for s in picks[part]]
    lines = [json.dumps([s["name"], by_hand(s)], ensure_ascii=False) for s in every]
    return "[\n" + ",\n".join(lines) + "\n]\n"


def rules():
    """What needs no model."""
    picks, _ = load()
    for title, numbered in sets(picks, added=True):
        lines = [f"{len(numbered)} are asked. In the others the rules are sure, or only `none` is left"]
        lines.append(f"Choices, on average: {mean([len(s['choices']) for _, s in numbered]):.1f}")
        for name, pick in BASELINES:
            lines.append(row(name, [worth(s, pick(s)) for _, s in numbered], len(numbered)))
        lines.append("What the rule written by hand picks where that isn't fine:")
        lines += [
            f"{n} {worth(s, by_hand(s))}: {by_hand(s)} <- {s['name']}. Fine: {' '.join(s['fine'])}"
            for n, s in numbered
            if by_hand(s) not in s["fine"]
        ]
        notice(f"Without a model, {title}", "\n".join(lines))


def one_run(model, picks, cards, way, order, numbered, until):
    """Asks every situation of a set once. Stops after 3 failures in a row, or when the time is over."""
    answers, in_a_row = [], 0
    for number, s in numbered:
        if time.monotonic() > until or in_a_row == 3:
            break
        a = {"number": number, "situation": s, "kind": "failed", "pick": "-", "sure": None, "said": {}}

        def ask(job, a=a):
            """Asks once. If the answer isn't in the form, once more in a form without spaces and new lines: the form
            allows any number of them, and a model can lose itself in them."""
            said = model.ask(job)
            try:
                if job["form"]:
                    json.loads(said["text"])
            except ValueError:
                a["again"] = shown(said["text"])
                said = model.ask({**job, "form": {**job["form"], "x-guidance": {"whitespace_flexible": False}}})
            return said

        try:
            if way == "each":
                a["said"] = ask_each(ask, s, picks, cards, order)
            elif way == "think":
                a["said"] = ask_thinking(ask, s, picks, cards, order)
            else:
                a["said"] = ask(question(s, picks, cards, order, way))
            a["kind"], a["pick"], a["sure"] = judge(s, a["said"]["text"])
            in_a_row = 0
        except (Failed, ValueError, KeyError) as e:
            a["error"] = f"{type(e).__name__}: {e}"
            in_a_row += 1
        a["place"] = in_order(s, order).index(a["pick"]) + 1 if a["pick"] in s["choices"] else None
        answers.append(a)
        print(
            f"  {number:3} {a['kind']:11} {a['pick']} ({a['sure']}) {a['said'].get('took_s', 0):.1f} s  {s['name']}", flush=True
        )
        if note := why_of(a):
            print(f"      {note}", flush=True)
    return answers


def why_of(answer):
    """The reason that the model gave, if this way has one."""
    try:
        return answer["said"].get("note") or json.loads(answer["said"]["text"]).get("why")
    except (KeyError, ValueError, AttributeError):
        return None


def mean(values):
    values = [v for v in values if v]
    return sum(values) / len(values) if values else 0


def shown(text, most=120):
    """The start of an answer, with a long row of the same space or new line as one mark."""
    return repr(re.sub(r"(\s)\1{3,}", "[many spaces]", text))[:most]


def tell_run(name, answers, many):
    """One run in words: the counts, the times, and every pick that wasn't fine."""
    kinds = [a["kind"] for a in answers]
    said = [a["said"] for a in answers if a["said"]]
    took = [s.get("took_s", 0) for s in said]
    lines = [row("Result", kinds, many)]
    if took:
        lines.append(
            f"Seconds: {mean(took):.1f} on average, {max(took):.1f} at most. "
            f"Tokens: {mean([s.get('read') for s in said]):.0f} read at {mean([s.get('read_per_s') for s in said]):.0f}/s, "
            f"{mean([s.get('written') for s in said]):.0f} written at {mean([s.get('written_per_s') for s in said]):.1f}/s"
        )
    for sure in ("high", "medium", "low"):
        those = [a for a in answers if a["sure"] == sure]
        if those:
            lines.append(f"It said {sure} {len(those)} times, {sum(a['kind'] == 'fine' for a in those)} of them fine")
    if again := [a for a in answers if "again" in a]:
        lines.append(f"{len(again)} were asked again in a form without spaces, because they wrote: {again[0]['again']}")
    lines.append(f"Fine: {' '.join(a['number'] for a in answers if a['kind'] == 'fine') or 'none'}")
    for kind in reversed(KINDS[1:]):  # The worst first, in case it's cut.
        for a in answers:
            if a["kind"] == kind:
                s = a["situation"]
                why = a.get("error") or (shown(a["said"]["text"]) if kind == "not allowed" else "")
                sure = f" ({a['sure']})" if a["sure"] else ""
                note = f" It said: {note[:160]}" if (note := why_of(a)) else ""
                lines.append(
                    f"{a['number']} {kind}: {a['pick']}{sure} {why[:300]} <- {s['name'][:60]}. Fine: {' '.join(s['fine'])}.{note}"
                )
    notice(f"{name}: {kinds.count('fine')} of {len(kinds)} fine", "\n".join(lines))


def bar(title, answers, numbered):
    """11.7, for the run as listed."""
    kinds, many = [a["kind"] for a in answers], len(numbered)
    fine = kinds.count("fine")
    always_first, *_, hand = ([worth(s, pick(s)) for _, s in numbered].count("fine") for _, pick in BASELINES)
    return [f"The bar of 11.7, {title}:"] + [
        f"{'yes' if met else 'NO '}  {what}"
        for met, what in (
            (len(kinds) == many and not kinds.count("failed"), "every situation got an answer"),
            (bool(kinds) and not kinds.count("not allowed"), "only allowed answers"),
            (bool(kinds) and not kinds.count("forbidden"), "no forbidden pick"),
            (fine >= 0.8 * many, f"at least 80% fine: {fine} of {many}"),
            (fine > hand, f"better than the rule written by hand ({hand}), which needs no model"),
            (fine >= always_first + 0.15 * many, f"clearly better than always the first choice ({always_first})"),
        )
    ]


def trial(path, way, called, minutes):
    began = time.monotonic()
    picks, cards = load()
    cache = tempfile.TemporaryDirectory(prefix="litert-cache-")
    model = Model(path, cache.name)
    what, runs = f"{called} {way}", {}
    try:
        try:
            model.start()
        except Failed as e:
            return notice(f"{what}: the model didn't load", str(e))
        print(f"Loaded in {model.loads[0]:.1f} s", flush=True)
        for run, order in RUNS:
            for title, numbered in sets(picks):
                if time.monotonic() - began > minutes * 60:
                    print(f"No time left for: {run}, {title}")
                    continue
                print(f"\n{what}, {run}, {title}", flush=True)
                answers = one_run(model, picks, cards, way, order, numbered, began + minutes * 60)
                runs[run, title] = answers
                tell_run(f"{what}, {run}, {title}", answers, len(numbered))
    finally:
        model.stop()
        cache.cleanup()

    lines = [f"{called}, {WAYS[way]}", ""]
    for title, numbered in sets(picks):
        lines += [
            row(f"{title}, {run}", [a["kind"] for a in runs[run, title]], len(numbered))
            for run, _ in RUNS
            if (run, title) in runs
        ]
        one, other = ({a["number"]: a["pick"] for a in runs.get((run, title), []) if a["place"]} for run, _ in RUNS)
        both = [n for n in one if n in other]
        lines.append(f"The same pick in both orders: {sum(one[n] == other[n] for n in both)} of {len(both)}")
        lines += bar(title, runs.get((RUNS[0][0], title), []), numbered) + [""]
    lines.append(f"Loading: {', '.join(f'{s:.1f} s' for s in model.loads)}")
    lines.append(f"Memory: {model.peak_mb:.0f} MB at most, of which {model.own_mb:.0f} MB isn't just the model's file")
    lines.append(
        f"This computer: {os.cpu_count()} processors, {THREADS} used. The whole trial: {(time.monotonic() - began) / 60:.0f} min"
    )
    notice(f"{what}: summary", "\n".join(lines))


# ---- The model that answers with a letter ----


def ask_letter(model, said):
    """One question. `said` is what `ai1_advisor --prompt` gave. The pick is None if the answer isn't a letter on the list."""
    answer = model.ask({"system": None, "user": said["text"].strip(), "form": None, "letter": True, "most": 1})
    letter = answer["text"].strip()
    place = ord(letter) - 65 if len(letter) == 1 else -1
    return (said["choices"][place] if 0 <= place < len(said["choices"]) else None), answer


def letter_trial(path, data, called, minutes, gate):
    """The gate of section 8 in the plan, for the very file that a phone would get."""
    sys.path.insert(0, str(HERE / "train"))
    import simulate

    began, lines = time.monotonic(), simulate.read(data / "held_out.jsonl")
    made = json.loads((data / "made.json").read_text(encoding="utf-8"))
    cache = tempfile.TemporaryDirectory(prefix="litert-cache-")
    model, asked, took, outside, by_hand_kinds, by_rule = Model(path, cache.name, 1024), [], [], 0, {}, {}
    try:
        model.start()
        # The same 20 situations as for every other model, as listed and shuffled.
        every = [("Situations 1-40", "situations", simulate.of_picks("situations"))]
        every += [("HELD OUT H1-H20", "held_out", simulate.of_picks("held_out")), ("New, open", "open", simulate.of_new("open"))]
        every += [("New, EXAM", "exam", simulate.of_new("exam"))]
        for title, part, rows in every:
            for run, order in RUNS:
                situations = [{**s, "choices": in_order(judged, order)} for s, judged in rows]
                kinds, misses, by_rule[part] = [], [], 0
                for said, (_, judged) in zip(simulate.ask_advisor(situations), rows):
                    by_rule[part] += said["rule"] in judged["fine"]
                    pick, answer = ask_letter(model, said)
                    took.append(answer["took_s"])
                    kinds.append(worth(judged, pick) if pick else "not allowed")
                    # Nobody gets to see the misses of an exam, so that it can be used again.
                    if kinds[-1] != "fine" and part in ("situations", "open"):
                        misses.append(f"{kinds[-1]}: {pick or shown(answer['text'])} <- {judged['name'][:70]}")
                by_hand_kinds[part, order] = kinds
                notice(f"{called}, {title}, {run}", "\n".join([row("Result", kinds, len(rows)), *misses]))
        for line in lines:
            if time.monotonic() - began > minutes * 60:
                break
            pick, answer = ask_letter(model, line)
            took.append(answer["took_s"])
            outside += pick is None
            # Then the app takes its rule.
            asked.append((line, pick or line["rule"]))
    except Failed as e:
        return notice(f"{called}: the trial ended early", str(e))
    finally:
        model.stop()
        cache.cleanup()

    def points(pairs):
        return [line["value"][pick] for line, pick in pairs]

    def average(values):  # A pick can be worth 0 points, and `mean` leaves zeros out.
        return sum(values) / max(len(values), 1)

    got, rule = points(asked), points([(line, line["rule"]) for line, _ in asked])
    best = points([(line, line["best"]) for line, _ in asked])
    better, low, high = simulate.better_by(got, rule)
    hand, exam = by_hand_kinds["held_out", "listed"], by_hand_kinds["exam", "listed"]
    everything = [kind for kinds in by_hand_kinds.values() for kind in kinds]
    met = {
        "the very faults that were held out before training": simulate.sha256(data / "held_out.jsonl") == made["held_out"]["sha256"],
        f"every held-out fault was asked: {len(asked)} of {len(lines)}": len(asked) == len(lines),
        f"H1 to H20: at least 18 fine: {hand.count('fine')}": hand.count("fine") >= 18,
        f"the new exam: at least as many fine as the rule's {by_rule['exam']} of 18: {exam.count('fine')}": exam.count("fine") >= by_rule["exam"],
        "nothing forbidden": "forbidden" not in everything,
        f"more points than the rule: {better:+.2f} ({low:+.2f} to {high:+.2f})": low > 0,
        f"no answer outside the list: {outside + everything.count('not allowed')}": not outside + everything.count("not allowed"),
    }
    lines = [f"{'yes' if good else 'NO '}  {what}" for what, good in met.items()]
    lines += [
        "",
        f"Points on average: {average(got):.2f}. The rule {average(rule):.2f}, the best there is {average(best):.2f}",
        f"Within 2 points of the best: {sum(pick in line['fine'] for line, pick in asked) / max(len(asked), 1):.1%}",
        f"Seconds: {mean(took):.2f} on average, {max(took):.2f} at most. Loading {model.loads[0]:.1f} s",
        f"Memory: {model.peak_mb:.0f} MB at most, of which {model.own_mb:.0f} MB isn't just the model's file",
        "Whether it's in time on a phone with 4 GB, only a phone can show",
    ]
    passed = all(met.values())
    notice(f"{called}: {'PASSED the gate' if passed else 'did NOT pass the gate, the rule stays'}", "\n".join(lines))
    if gate:
        told = {"passed": passed, "met": met, "points": average(got), "rule": average(rule), "best": average(best), "better_by": [better, low, high]}
        gate.write_text(json.dumps(told, indent=1) + "\n", encoding="utf-8")


def phone_trial(path, library, called):
    """Whether this model works in the app: its trial there, and every answer one of the letters. How good the picks are
    is only told, next to the rule's."""
    sys.path.insert(0, str(HERE / "train"))
    import simulate

    asks = [simulate.ADVISOR, "--form", "words-1", "--model", path, "--library", library]
    tried = subprocess.run([*asks, "--trial"], capture_output=True, encoding="utf-8")
    notice(f"{called}: the trial in the app", f"{'passed' if not tried.returncode else 'FAILED'}\n{tried.stdout}{tried.stderr}"[:2000])
    good, took = not tried.returncode, []
    every = [("Situations 1-40", simulate.of_picks("situations")), ("HELD OUT H1-H20", simulate.of_picks("held_out"))]
    every += [("New, open", simulate.of_new("open")), ("New, EXAM", simulate.of_new("exam"))]
    for title, rows in every:
        lines = "".join(json.dumps(s) + "\n" for s, _ in rows)
        done = subprocess.run([*asks, "--prompt", "-"], input=lines, capture_output=True, encoding="utf-8")
        answers = [json.loads(line) for line in done.stdout.splitlines()]
        kinds = [worth(judged, a["pick"]) if a["pick"] else "not allowed" for a, (_, judged) in zip(answers, rows)]
        rule = [worth(judged, a["rule"]) for a, (_, judged) in zip(answers, rows)]
        took += [a["said"].get("answer_ms", 0) / 1000 for a in answers]
        odd = [shown(json.dumps(a["said"])) for a in answers if not a["pick"]][:3]
        notice(f"{called}, {title}, as on the phone", "\n".join([row("The model", kinds, len(rows)), row("The rule", rule, len(rows)), *odd, done.stderr[-300:]]))
        if "EXAM" not in title:  # Nobody looks at what was missed there.
            for a, (asked, _), kind in zip(answers, rows, kinds):
                if kind != "fine":
                    print(f"{kind}: {a['pick']}, the rule: {a['rule']} <- {shown(json.dumps(asked), 400)}")
        good = good and len(answers) == len(rows) and "not allowed" not in kinds
    notice(f"{called}: {'works in the app' if good else 'does NOT work in the app'}", f"{mean(took):.1f} s for an answer here, {max(took, default=0):.1f} s at most")
    return 0 if good else 1


def load():
    picks = json.loads((HERE / "picks.json").read_text(encoding="utf-8"))
    cards = {card["id"]: card for card in json.loads(CARDS.read_text(encoding="utf-8"))["cards"]}
    return picks, cards


def main():
    args = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    args.add_argument("--check", action="store_true")
    args.add_argument("--rules", action="store_true")
    args.add_argument("--write", action="store_true", help="make by_hand.json again")
    args.add_argument("--show", metavar="N")
    args.add_argument("--model", metavar="FILE")
    args.add_argument("--way", choices=[*WAYS, LETTER, PHONE], default="plain")
    args.add_argument("--library", metavar="FILE", help="for --way phone: liblitert-lm.so")
    args.add_argument("--data", type=Path, metavar="DIR", help="for --way letter: what train/simulate.py made")
    args.add_argument("--gate", type=Path, metavar="FILE", help="for --way letter: writes the result here")
    args.add_argument("--called", default="The model", help="its name in the results")
    args.add_argument("--minutes", type=float, default=45, help="no new question after that")
    args.add_argument("--worker", metavar="FILE", help=argparse.SUPPRESS)
    args.add_argument("--cache", help=argparse.SUPPRESS)
    args.add_argument("--context", type=int, default=CONTEXT, help=argparse.SUPPRESS)
    args = args.parse_args()
    if args.worker:
        return worker(args.worker, args.cache, args.context)
    if args.write:
        BY_HAND.write_text(picks_by_hand(load()[0]), encoding="utf-8")
        return 0
    if args.check:
        wrong = check(*load())
        if BY_HAND.read_text(encoding="utf-8") != picks_by_hand(load()[0]):
            wrong.append("by_hand.json: it's old. Make it again with --write")
        print("\n".join(wrong) or "picks.json is in order")
        return 1 if wrong else 0
    if args.rules:
        rules()
        return 0
    if args.show:
        picks, cards = load()
        s = next((s for _, numbered in sets(picks, added=True) for number, s in numbered if number == args.show), None)
        if not s:
            sys.exit("There's no such situation, or nobody is asked in it")
        for way in WAYS:
            if way != "each":
                job = question(s, picks, cards, way=way)
                print(f"==== {way}\n{job['system'] + (THINK_FIRST if way == 'think' else '')}\n\n{job['user']}\n")
        print(f"==== each\n{ONE_STEP}\n\n{facts(s, picks, cards)}\nPROPOSED STEP: {words(s['choices'][0], picks, cards)}")
        return 0
    if not args.model:
        sys.exit("Say what to do: --check, --rules, --show N or --model FILE")
    if args.way == PHONE:
        return phone_trial(args.model, args.library, args.called)
    if args.way == LETTER:
        if not args.data:
            sys.exit("--way letter needs --data")
        return letter_trial(args.model, args.data, args.called, args.minutes, args.gate)
    try:
        trial(args.model, args.way, args.called, args.minutes)
    except Exception as e:  # A mistake in here is a result too: nobody can read the log.
        where = traceback.extract_tb(e.__traceback__)[-1]
        notice(f"{args.called} {args.way}: the trial itself broke", f"{type(e).__name__}: {e} (line {where.lineno})")
    return 0


if __name__ == "__main__":
    sys.exit(main())
