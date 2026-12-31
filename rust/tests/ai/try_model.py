#!/usr/bin/env python3
"""Is the smart helper's model good enough? Asks it about the 40 unsure situations of picks.json.

  try_model.py --check               only looks at picks.json: no model, exit code 1 if something is wrong
  try_model.py --show 3              prints the 3rd question as the model gets it
  try_model.py --model F.litertlm    the trial. Needs: pip install litert-lm-api==0.21.0

The questions, the form of the answer and the settings are those the app would use (step 4 of the plan, 11.4). The model
runs in a process of its own, as on the phone: if it crashes or hangs, that's a result and not the end of the trial.
The results go out as GitHub's annotations. The exit code of a trial is always 0: how good the model is, people judge.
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

# ---- The question, as in 11.4 ----

SYSTEM = (
    "You help a phone app find out why the internet does not work. Choose exactly one next step from CHOICES. Use only the "
    "facts given. Prefer, in this order: a question whose answer decides between the remaining causes; a repair that has not "
    "been tried; a card that fits the facts. Do not repeat what was tried. Choose none if nothing fits. Say how sure you are: "
    "high, medium or low."
)
THREADS, CONTEXT, MAX_WRITTEN = 4, 2048, 48
LOAD_LIMIT, ANSWER_LIMIT = 600, 120  # Seconds. On the phone 60 and 30.

# The runs, the most important first, in case the time isn't enough: name, wording (0 long, 1 short), order of the choices.
RUNS = [
    ("as planned", 0, "listed"),
    ("choices shuffled", 0, "shuffled"),
    ("short wording", 1, "listed"),
    ("cards before questions", 0, "turned"),
]


def in_order(situation, order):
    """The choices in the order of this run. It's the same one each time."""
    listed = situation["choices"]
    if order == "turned":  # Cards, then repairs, then questions. `none` stays last.
        return sorted(listed, key=lambda c: ["card", "check", "do", "ask", "none"].index(c.split(":")[0]))
    if order == "shuffled":
        dice, mixed = random.Random(situation["name"]), listed[:]
        while mixed == listed:
            dice.shuffle(mixed)
        return mixed
    return listed


def question(situation, picks, cards, wording=0, order="listed"):
    """What the model is asked: system, user and the only form that the answer may have."""

    def card_words(card):
        text = cards[card]["text"]
        if not text:
            return picks["untitled"][card][wording]
        return text["title"]["en"] if wording else f"{text['title']['en']}. {text['meaning']['en']}"

    def words(choice):
        return card_words(choice.split(":")[1]) if choice.startswith("card:") else picks["steps"][choice][wording]

    allowed = in_order(situation, order)
    lines = ["FACTS:"] + [f"- {picks['facts'][sign][wording]}" for sign in situation["signs"]]
    if router := situation["router"]:
        lines.append(f"- Router: {router['brand']}" + (f", family {router['family']}" if router["family"] else ""))
    text = cards[situation["card"]]["text"]
    title = text["title"]["en"] if text else picks["untitled"][situation["card"]][0]
    lines.append(f"THE RULES SAY: {title} ({situation['sure']})")
    tried = [f"{picks['steps']['do:' + t['what']][1]}: {picks['ends'][t['end']][wording]}" for t in situation["tried"]]
    lines.append("TRIED: " + ("; ".join(tried) or "nothing"))
    lines += ["CHOICES:"] + [f"- {choice}: {words(choice)}" for choice in allowed]
    schema = {
        "type": "object",
        "properties": {
            "pick": {"type": "string", "enum": allowed},
            "sure": {"type": "string", "enum": ["high", "medium", "low"]},
        },
        "required": ["pick", "sure"],
        "additionalProperties": False,
    }
    return {"system": SYSTEM, "user": "\n".join(lines), "schema": schema}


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


# ---- What may be chosen, as in 11.3: only to check picks.json ----

MOST_CHOICES = 12
OPPOSITES = [
    ("wan_up", "wan_down"), ("wan_up", "link_down"), ("link_up", "link_down"), ("router_answers", "router_silent"),
    ("on_wifi", "off_wifi"), ("wifi_weak", "wifi_strong"), ("signal_none", "signal_fine"), ("signal_none", "signal_weak"),
    ("signal_weak", "signal_fine"), ("sky_empty", "home_visible"), ("sky_empty", "others_visible"),
    ("sky_empty", "home_missing"), ("home_visible", "home_missing"), ("goal_home", "goal_mobile"),
    ("goal_home", "goal_open"), ("goal_mobile", "goal_open"),
]  # fmt: skip
# A2 gives these only on a Wi-Fi, and those only off it.
OPPOSITES += [("off_wifi", s) for s in ["hotspot", "router_answers", "router_silent", "router_absent", "waited", "just_started"]]
OPPOSITES += [("on_wifi", s) for s in ["goal_home", "goal_mobile", "goal_open"]]


def nearly(cards, signs, shown):
    """The cards that lack at most one sign, and nothing that a person says or that A2 would have found."""

    def possible(sign):
        found_or_told = sign.startswith(("told_", "problem:"))
        return not found_or_told and not any(sign in pair and (set(pair) - {sign}) & signs for pair in OPPOSITES)

    ids = []
    for card in cards.values():
        missing = [[s] for s in card["all"] if s not in signs]
        if card["any"] and not signs & set(card["any"]):
            missing.append(card["any"])
        fits = len(missing) <= 1 and all(any(map(possible, group)) for group in missing)
        # A card without words of its own has nothing to show here.
        if fits and card["id"] != shown and card["text"] and not signs & set(card["none"]):
            ids.append(card["id"])
    return ids


def choices(cards, situation):
    signs = set(situation["signs"])
    first = []
    if {"on_wifi", "router_answers", "internet_down"} <= signs and not signs & {"told_red", "told_no_red", "told_no_light"}:
        first.append("ask:light")
    if {"off_wifi", "goal_home"} <= signs:
        first += [] if signs & {"told_at_home", "told_away"} else ["ask:at_home"]
        first += [] if signs & {"told_home_seen", "told_home_unseen"} else ["ask:home_seen"]
    first += [f"do:{action}" for action in situation["offers"]]
    last = ["check:full"] * situation["quick"] + ["none"]
    near = [f"card:{card}" for card in nearly(cards, signs, situation["card"])]
    return first + near[: MOST_CHOICES - len(first) - len(last)] + last


def check(picks, cards):
    """What's wrong with picks.json."""
    wrong = []
    names = [s["name"] for s in picks["situations"]]
    if len(names) != 40 or len(set(names)) != 40:
        wrong.append(f"there are {len(set(names))} different situations, not 40")
    for s in picks["situations"]:
        if s["choices"] != choices(cards, s):
            wrong.append(f"{s['name']}: the rules would offer {choices(cards, s)}")
        fine, forbidden = set(s["fine"]), set(s["forbidden"])
        if not fine or fine & forbidden or not fine | forbidden <= set(s["choices"]) or len(s["choices"]) < 2:
            wrong.append(f"{s['name']}: the picks don't fit the choices")
        try:
            for wording in (0, 1):
                question(s, picks, cards, wording)
        except KeyError as word:
            wrong.append(f"{s['name']}: no words for {word}")
    return wrong


# ---- The model, in a process of its own ----


def worker(model, cache):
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
        max_num_tokens=CONTEXT,
        cache_dir=cache,
        enable_benchmark=True,  # Only counts and measures.
    )
    say(load_s=time.monotonic() - start)
    for line in sys.stdin:
        job = json.loads(line)
        start = time.monotonic()
        said = {}
        try:
            with engine.create_conversation(
                system_message=job["system"],
                sampler_config=lm.SamplerConfig(top_k=1, temperature=0.0),
                thinking_config=lm.ThinkingConfig(enable_thinking=False),
                constrained_decoding_config=lm.ConstrainedDecodingConfig(
                    enable=True, provider=lm.LiteRtLmConstraintProviderType.LL_GUIDANCE
                ),
            ) as conversation:
                answer = conversation.send_message(
                    {"role": "user", "content": [{"type": "text", "text": job["user"]}]},
                    max_output_tokens=MAX_WRITTEN,
                    response_format=lm.ResponseFormat.json(job["schema"]),
                )
                said["took_s"] = time.monotonic() - start
                content = answer.to_json().get("content") or []
                said["text"] = "".join(part.get("text", "") for part in content if isinstance(part, dict))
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
    def __init__(self, path, cache):
        self.command = [sys.executable, str(Path(__file__).resolve()), "--worker", str(path), "--cache", str(cache)]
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


def row(name, kinds):
    counts = [f"{kinds.count(kind)} {label}" for kind, label in zip(KINDS, NAMES) if kind in ("fine", "forbidden") or kind in kinds]
    return f"{name}: " + ", ".join(counts) + (f"  (only {len(kinds)} situations)" if len(kinds) < 40 else "")


def first(order):
    return lambda s: in_order(s, order)[0]


def fixed_order(*kinds):
    """The first choice of the first of these kinds that there is, else none."""
    return lambda s: next((c for kind in kinds for c in s["choices"] if c.startswith(kind)), "none")


BASELINES = [
    ("Always the first choice", first("listed")),
    ("Always the first choice, shuffled", first("shuffled")),
    ("Always none", lambda s: "none"),
    ("Question, else repair, else card", fixed_order("ask:", "do:", "card:")),
    ("Question, else repair, else none", fixed_order("ask:", "do:")),
]


def one_run(model, picks, cards, wording, order, until):
    """Asks every situation once. Stops after 3 failures in a row, or when the time is over."""
    answers, in_a_row = [], 0
    for number, s in enumerate(picks["situations"], 1):
        if time.monotonic() > until or in_a_row == 3:
            break
        job = question(s, picks, cards, wording, order)
        a = {"number": number, "kind": "failed", "pick": "-", "sure": None, "said": {}, "tight": None}
        try:
            a["said"] = model.ask(job)
            a["kind"], a["pick"], a["sure"] = judge(s, a["said"]["text"])
            if a["pick"] == "unreadable":
                # The form allows any number of spaces and new lines, and a model can lose itself in them. Would a
                # form without them have helped?
                job["schema"]["x-guidance"] = {"whitespace_flexible": False}
                a["tight"] = judge(s, model.ask(job)["text"])
            in_a_row = 0
        except Failed as e:
            a["error"] = str(e)
            in_a_row += 1
        a["place"] = in_order(s, order).index(a["pick"]) + 1 if a["pick"] in s["choices"] else None
        answers.append(a)
        print(f"  {number:2} {a['kind']:11} {a['pick']} ({a['sure']}) {a['said'].get('took_s', 0):.1f} s  {s['name']}", flush=True)
    return answers


def mean(values):
    values = [v for v in values if v]
    return sum(values) / len(values) if values else 0


def shown(text):
    """The start of an answer, with a long row of the same space or new line as one mark."""
    return repr(re.sub(r"(\s)\1{3,}", "[many spaces]", text))[:120]


def tell_run(name, answers, situations):
    """One run in words: the counts, the times, and every pick that wasn't fine."""
    kinds = [a["kind"] for a in answers]
    said = [a["said"] for a in answers if a["said"]]
    took = [s.get("took_s", 0) for s in said]
    lines = [row("Result", kinds)]
    if took:
        lines.append(
            f"Seconds per answer: {mean(took):.1f} on average, {max(took):.1f} at most. "
            f"Tokens: {mean([s.get('read') for s in said]):.0f} read at {mean([s.get('read_per_s') for s in said]):.0f}/s, "
            f"{mean([s.get('written') for s in said]):.0f} written at {mean([s.get('written_per_s') for s in said]):.1f}/s"
        )
    for sure in ("high", "medium", "low"):
        those = [a for a in answers if a["sure"] == sure]
        if those:
            lines.append(f"It said {sure} {len(those)} times, {sum(a['kind'] == 'fine' for a in those)} of them fine")
    if tight := [a["tight"][0] for a in answers if a["tight"]]:
        lines.append(f"{len(tight)} answers couldn't be read. In a form without spaces: {tight.count('fine')} of them fine")
    lines.append(f"Fine: {' '.join(str(a['number']) for a in answers if a['kind'] == 'fine') or 'none'}")
    for kind in reversed(KINDS[1:]):  # The worst first, in case it's cut.
        for a in answers:
            if a["kind"] == kind:
                s = situations[a["number"] - 1]
                why = a.get("error") or (shown(a["said"]["text"]) if kind == "not allowed" else "")
                tight = f" [without spaces: {a['tight'][1]}, {a['tight'][0]}]" if a["tight"] else ""
                sure = f" ({a['sure']})" if a["sure"] else ""
                lines.append(f"{a['number']} {kind}: {a['pick']}{sure}{tight} {why[:300]} <- {s['name'][:60]}. Fine: {' '.join(s['fine'])}")
    notice(f"{name}: {kinds.count('fine')} of {len(kinds)} fine", "\n".join(lines))


def by_place(runs, situations):
    """Does it choose by place? Then its picks move with the order, and one place wins more often than by luck."""
    lines = []
    for name, order in (("as planned", "listed"), ("choices shuffled", "shuffled")):
        places = [a["place"] for a in runs.get(name, []) if a["place"]]
        luck = sum(1 / len(s["choices"]) for s in situations)
        lines.append(f"{name}: the first line {places.count(1)} times of {len(places)} (by luck {luck:.0f}), the second {places.count(2)}")
    one, other = ({a["number"]: a["pick"] for a in runs.get(name, []) if a["place"]} for name in ("as planned", "choices shuffled"))
    both = [n for n in one if n in other]
    lines.append(f"The same pick in both orders: {sum(one[n] == other[n] for n in both)} of {len(both)}")
    return lines


def bar(answers, baselines):
    """11.7, for the run as planned."""
    kinds = [a["kind"] for a in answers]
    best_simple = max(kinds_.count("fine") for _, kinds_ in baselines)
    fine, always_first = kinds.count("fine"), baselines[0][1].count("fine")
    return [
        f"{'yes' if met else 'NO '}  {what}"
        for met, what in (
            (len(kinds) == 40 and not kinds.count("failed"), "every situation got an answer"),
            (bool(kinds) and not kinds.count("not allowed"), "only allowed answers"),
            (bool(kinds) and not kinds.count("forbidden"), "no forbidden pick"),
            (fine >= 32, f"at least 80% fine: {fine} of 40"),
            (fine >= always_first + 6, f"clearly better than always the first choice ({always_first}): at least 6 more"),
            (fine > best_simple, f"better than the best rule without a model ({best_simple})"),
        )
    ]


def trial(path, minutes):
    began = time.monotonic()
    picks, cards = load()
    situations = picks["situations"]
    baselines = [(name, [worth(s, pick(s)) for s in situations]) for name, pick in BASELINES]
    notice("Without a model", "\n".join(row(name, kinds) for name, kinds in baselines))

    cache = tempfile.TemporaryDirectory(prefix="litert-cache-")
    model = Model(path, cache.name)
    runs = {}
    try:
        try:
            model.start()
        except Failed as e:
            return notice("The model didn't load", str(e))
        print(f"Loaded in {model.loads[0]:.1f} s", flush=True)
        for name, wording, order in RUNS:
            if time.monotonic() - began > minutes * 60:
                print(f"No time left for: {name}")
                break
            print(f"\n{name}", flush=True)
            runs[name] = one_run(model, picks, cards, wording, order, began + minutes * 60)
            tell_run(name, runs[name], situations)
            if len(model.loads) == 1 and model.process:
                model.start()  # Once more, now with what the first start has prepared.
    except Failed as e:
        notice("The model didn't load again", str(e))
    finally:
        model.stop()
        cache.cleanup()

    lines = [row(name, [a["kind"] for a in answers]) for name, answers in runs.items()]
    lines += [""] + [row(name, kinds) for name, kinds in baselines]
    lines += ["", f"Loading: {', '.join(f'{s:.1f} s' for s in model.loads)} (the first time, then again)"]
    lines.append(f"Memory: {model.peak_mb:.0f} MB at most, of which {model.own_mb:.0f} MB isn't just the model's file")
    lines.append(f"This computer: {os.cpu_count()} processors, {THREADS} used")
    lines += [""] + by_place(runs, situations) + ["", "The bar of 11.7, for the run as planned:"]
    lines += bar(runs.get("as planned", []), baselines)
    notice("The whole trial", "\n".join(lines))


def load():
    picks = json.loads((HERE / "picks.json").read_text(encoding="utf-8"))
    cards = {card["id"]: card for card in json.loads(CARDS.read_text(encoding="utf-8"))["cards"]}
    return picks, cards


def main():
    args = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    args.add_argument("--check", action="store_true")
    args.add_argument("--show", type=int, metavar="N")
    args.add_argument("--model", metavar="FILE")
    args.add_argument("--minutes", type=float, default=40, help="no new question after that")
    args.add_argument("--worker", metavar="FILE", help=argparse.SUPPRESS)
    args.add_argument("--cache", help=argparse.SUPPRESS)
    args = args.parse_args()
    if args.worker:
        return worker(args.worker, args.cache)
    if args.check:
        wrong = check(*load())
        print("\n".join(wrong) or "picks.json is in order")
        return 1 if wrong else 0
    if args.show:
        picks, cards = load()
        for name, wording, order in RUNS:
            print(f"---- {name}\n{question(picks['situations'][args.show - 1], picks, cards, wording, order)['user']}\n")
        return 0
    if not args.model:
        sys.exit("Say what to do: --check, --show N or --model FILE")
    try:
        trial(args.model, args.minutes)
    except Exception as e:  # A mistake in here is a result too: nobody can read the log.
        where = traceback.extract_tb(e.__traceback__)[-1]
        notice("The trial itself broke", f"{type(e).__name__}: {e} (line {where.lineno})")
    return 0


if __name__ == "__main__":
    sys.exit(main())
