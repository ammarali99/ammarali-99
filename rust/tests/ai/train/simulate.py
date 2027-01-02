#!/usr/bin/env python3
"""Invents faults in homes, and says which next step has the best prospects. Needs only Python and `ai1_advisor`.

  simulate.py --out DIR               makes held_out.jsonl, train.jsonl and made.json (what was made, with SHA-256)
  simulate.py --judge DIR             what the best possible pick, the app's rule and a small decision tree are worth
  simulate.py --check DIR             looks for leaks between training, the held-out set and the situations of the trial

Every number in the tables below is OUR GUESS of how often something happens, and not measured anywhere. So they are
varied: each of 50 "worlds" has its own, and the held-out faults come from 10 other worlds. What a model learns from this
can't be better than these guesses. Only real, finished cases could correct them.

How a line is made:
 1. A world, a cause, a router and what was tried already are drawn. What was tried didn't help, or the fault would be over.
 2. The cause decides which signs the app sees. People answer one question in ten wrongly, and UPnP is off, or wrong.
 3. `ai1_advisor --prompt -` says what may be chosen and writes the text. This file never does that by itself.
 4. The causes are weighed by the signs (Bayes), and each choice gets its expected value, two steps ahead.
The label comes from the signs alone, never from the cause that was drawn. In the training set it's the app's own rule, unless
another step is better in the mean of all worlds, and by more than twice what the worlds differ among themselves.
"""

import argparse
import hashlib
import json
import math
import os
import random
import re
import subprocess
import sys
from collections import Counter
from concurrent.futures import ProcessPoolExecutor
from functools import lru_cache
from pathlib import Path

HERE = Path(__file__).resolve().parent
RUST = HERE.parent.parent.parent
sys.path.insert(0, str(HERE.parent))
import try_model  # noqa: E402

CARDS = {card["id"]: card for card in json.loads((RUST / "data" / "cards.json").read_text(encoding="utf-8"))["cards"]}
ADVISOR = os.environ.get("AI1_ADVISOR") or str(RUST / "target" / "debug" / "ai1_advisor")
WORLDS, OTHER_WORLDS = 50, 10
TRAIN, HELD_OUT = 18000, 2000
FINE = 2.0  # Points below the best value that are still fine.
MEANS = 25  # So many worlds weigh each line of the training.
TWIN = 3  # So often may the same situation be in the training set, from different worlds.

# ---- Our guesses ----

# How often each cause is the one, where somebody asks for help. In three groups: the phone is on the home's Wi-Fi, it's on
# no Wi-Fi, or the person wants mobile data.
ON_WIFI = {
    "router_frozen": 14,  # The router hangs: silent, or it answers and passes nothing on.
    "session_hung": 12,  # Its connection to the company hangs, and the router doesn't notice.
    "router_starting": 5,
    "router_broken": 3,
    "wire_loose": 8,
    "box_no_power": 2.5,  # The fibre box, if it isn't the router itself: its plug is loose.
    "box_adapter": 2.5,  # Or its power adapter is broken.
    "adapter_bad": 3,  # The router's own adapter is too weak, so it starts again and again.
    "fibre_cut": 7,
    "outage_short": 9,  # Over within the hour.
    "outage_long": 5,
    "agent_down": 6,  # The tower or the box of the agent in the quarter.
    "exam_shutdown": 3,  # The whole country, on exam mornings.
    "dish_down": 4,  # A dish on the roof in place of a fibre.
    "router_reset": 2,  # Somebody pressed Reset, and it forgot the line's name and password.
    "second_dhcp": 1.5,  # A second router or extender gives out wrong addresses.
    "lan_clash": 0.5,  # The router and the box use the same addresses.
    "sim_router_bundle": 3,  # The router's SIM card has no data left.
    "sim_router_weak": 1,
    "sim_router_empty": 0.5,  # It sees no SIM card.
    "subscription_over": 9,
    "company_dns": 4,
    "router_dns": 2,  # The router names a server that is dead.
    "names_hung": 4,  # The part of the router that finds names hangs.
    "dns_unset": 1,
    "weak_wifi": 5,
    "second_router": 2,  # The phone is on a second router that has no way out.
    "false_alarm": 3,  # The internet works. Something in between blocks the app's tests.
    "sign_in": 2,
    "hotspot": 2,
    "no_address": 2,
    "fixed_address": 1,
    "android_unsure": 1,
    "private_dns": 1.5,
    "vpn": 2,
    "vpn_lock": 0.5,
    "app_blocked": 0.7,
}
# The internet works, and the person says that it's slow or cuts out.
SLOW = {
    "slow_company": 5, "crowded": 4, "far_5ghz": 4, "far": 3, "router_tired": 3, "many_loads": 3, "phone_loads": 2,
}  # fmt: skip
OFF_WIFI = {"router_off": 3, "not_joined": 3, "wrong_password": 3, "no_ip": 2, "wifi_stuck": 1.5, "away": 1}
MOBILE = {"data_off": 1, "sim_missing": 0.3, "mobile_weak": 1, "mobile_outage": 1, "bundle_over": 1.5, "roaming": 0.3}
CAUSES = {**ON_WIFI, **SLOW, **OFF_WIFI, **MOBILE}
NAMES_ONLY = {"company_dns", "router_dns", "names_hung", "dns_unset", "private_dns"}  # The internet works, but no names are found.
PHONE_ONLY = {"fixed_address", "android_unsure", "vpn", "vpn_lock", "app_blocked", "private_dns", "hotspot"}
# Without the right wire or box these can't be.
ONLY_SIM = {"sim_router_bundle", "sim_router_weak", "sim_router_empty"}
NOT_WITH = {
    "router": ONLY_SIM,
    "sim_router": {"wire_loose", "box_no_power", "box_adapter", "fibre_cut", "dish_down", "lan_clash", "agent_down"},
    "fibre_box": {"box_no_power", "box_adapter", "dish_down", *ONLY_SIM},  # Without power the phone wouldn't be on its Wi-Fi.
}

# What each thing solves, and how likely. What isn't here is solved by nothing.
SOLVES = {
    # By the person, as the steps of a card say it.
    "power": {
        "router_frozen": 0.9, "session_hung": 0.85, "router_starting": 0.8, "no_address": 0.7, "outage_short": 0.3,
        "false_alarm": 0.4, "box_no_power": 0.1, "wire_loose": 0.05, "router_broken": 0.05, "second_router": 0.1,
        "company_dns": 0.05, "router_dns": 0.03, "names_hung": 0.9, "adapter_bad": 0.1, "router_tired": 0.8, "no_ip": 0.6,
        "crowded": 0.3, "slow_company": 0.05, "sim_router_weak": 0.3, "second_dhcp": 0.2, "dish_down": 0.1,
    },
    "cables": {"wire_loose": 0.85, "box_no_power": 0.8, "box_adapter": 0.05, "second_router": 0.3},
    "wait": {"router_starting": 0.85, "outage_short": 0.25, "false_alarm": 0.4, "session_hung": 0.05},
    "look_on": {"router_off": 0.85, "box_no_power": 0.2},
    "adapter": {"adapter_bad": 0.7, "box_adapter": 0.7, "box_no_power": 0.2},
    "closer": {"weak_wifi": 0.85, "mobile_weak": 0.5, "far": 0.8, "far_5ghz": 0.7},
    "forget": {"wrong_password": 0.8, "no_ip": 0.3, "wifi_stuck": 0.5, "not_joined": 0.5},
    "other_name": {"far_5ghz": 0.8, "crowded": 0.5},
    "stop_loads": {"phone_loads": 0.8, "many_loads": 0.6},
    "pay": {"subscription_over": 0.8, "sim_router_bundle": 0.8},
    "unplug_second": {"second_dhcp": 0.8, "second_router": 0.5},
    "window": {"sim_router_weak": 0.5},
    "sim_again": {"sim_router_empty": 0.6},
    "dish_plugs": {"dish_down": 0.35},
    "half_hour": {"outage_short": 0.5, "agent_down": 0.25, "exam_shutdown": 0.15, "mobile_outage": 0.3},
    "roam_on": {"roaming": 0.7},
    "wifi_list": {
        "fixed_address": 0.75, "sign_in": 0.7, "not_joined": 0.85, "wifi_stuck": 0.6, "dns_unset": 0.8, "no_address": 0.25,
        "second_router": 0.3, "hotspot": 0.3, "wrong_password": 0.7, "no_ip": 0.3,
    },
    "vpn": {"vpn": 0.85, "vpn_lock": 0.8},
    "private_dns": {"private_dns": 0.9},
    "app": {"app_blocked": 0.8},
    "mobile_data": {"data_off": 0.9},
    "sim": {"sim_missing": 0.5},
    "airplane": {"mobile_outage": 0.1, "mobile_weak": 0.1},
    "other_phone": {"hotspot": 0.6},  # Look at the phone whose hotspot this is.
    "call": {},  # Solves nothing today. What it's worth stands in WORTH.
    # By the app alone.
    "do:restart_router": {
        "router_frozen": 0.9, "session_hung": 0.85, "no_address": 0.6, "outage_short": 0.3, "false_alarm": 0.4,
        "router_starting": 0.5, "box_no_power": 0.05, "router_broken": 0.05, "company_dns": 0.05, "router_dns": 0.03, "names_hung": 0.9, "adapter_bad": 0.05, "router_tired": 0.8, "crowded": 0.3,
        "slow_company": 0.05, "sim_router_weak": 0.3, "second_dhcp": 0.15, "dish_down": 0.05,
    },
    "do:wifi_channel": {"crowded": 0.7},
    "do:reconnect_line": {"names_hung": 0.3, "session_hung": 0.8, "router_frozen": 0.1, "outage_short": 0.1, "company_dns": 0.1,
        "false_alarm": 0.1,
    },
    "do:router_dns": {"names_hung": 0.5, "router_dns": 0.9, "company_dns": 0.85},
    "do:retest": {"android_unsure": 0.7, "false_alarm": 0.1},
    "wait:router": {"router_starting": 0.93, "router_frozen": 0.04, "outage_short": 0.2, "weak_wifi": 0.1},
    "wait:line": {
        "outage_short": 0.25, "router_starting": 0.5, "false_alarm": 0.3, "session_hung": 0.06, "agent_down": 0.06, "sim_router_weak": 0.1,
    },
    "look:router": {},  # It only reads what the router knows. What that is worth, `values` finds out.
    "check:full": {"router_starting": 0.45, "false_alarm": 0.45, "outage_short": 0.12, "weak_wifi": 0.15, "router_frozen": 0.02,
        "phone_loads": 0.25, "many_loads": 0.15, "slow_company": 0.1, "crowded": 0.1, "agent_down": 0.03, "sim_router_weak": 0.1,
    },
}  # fmt: skip
SOLVES["do:visit_wifi"] = SOLVES["wifi_list"]
SOLVES["do:visit_vpn"] = SOLVES["vpn"]
SOLVES["do:visit_network"] = SOLVES["private_dns"]
SOLVES["do:visit_app"] = SOLVES["app"]
SOLVES["do:visit_mobile"] = SOLVES["mobile_data"]

# In points, where a solved fault is worth 100: time, trouble, and going without internet.
COST = {
    "power": 5, "cables": 4, "wait": 3, "look_on": 2, "closer": 2, "wifi_list": 2.5, "vpn": 2.5, "private_dns": 2.5, "app": 2.5,
    "mobile_data": 2, "sim": 3, "airplane": 1.5, "other_phone": 2, "call": 4, "card": 2,
    "adapter": 6, "forget": 3, "other_name": 2, "stop_loads": 2, "pay": 4, "unplug_second": 3, "window": 2, "sim_again": 4,
    "dish_plugs": 4, "half_hour": 2, "roam_on": 5, "do:wifi_channel": 4, "do:router_dhcp": 4,
    "do:restart_router": 7, "do:reconnect_line": 3, "do:router_dns": 4, "do:retest": 1, "wait:router": 4, "wait:line": 3,
    "check:full": 2.5, "look:router": 1.5, "do:visit_wifi": 3, "do:visit_vpn": 3, "do:visit_network": 3, "do:visit_app": 3, "do:visit_mobile": 2.5,
    "ask:light": 2.5, "ask:at_home": 1, "ask:home_seen": 1.5, "ask:others": 2, "ask:paid": 1,
    "ask:join": 1,
}  # fmt: skip
# To hear that nothing more is done. In a run the person asked the app to repair it, and gets the work back.
GIVES_UP = {"person": 0, "alone": 6}
WRONG_BLAME = 8  # A card that names the wrong one costs trust, the more the surer it sounds.
NO_ANSWER = 3  # So does one at the end that can't say whose fault it is.
# So many do what a card says. The less sure it sounds, the fewer. A card that was only suggested is a guess.
DOES_IT = {"certain": 0.9, "probably": 0.75, "unsure": 0.5}
DOES_A_GUESS = 0.6
COMES_BACK = 45  # It's only starting: an open fault that ends by itself.

# What an open fault is worth at the end: (if somebody was told to call the company, if nobody was).
NEEDS_HELP = {
    "fibre_cut": (55, 20), "outage_long": (55, 20), "subscription_over": (55, 20), "company_dns": (50, 20),
    "mobile_outage": (50, 20), "bundle_over": (55, 20), "router_broken": (35, 15), "sim_missing": (30, 15),
    "outage_short": (50, 45), "away": (60, 60), "sign_in": (15, 15), "hotspot": (15, 15),
    "agent_down": (55, 30), "exam_shutdown": (55, 60), "dish_down": (55, 20), "router_reset": (55, 15), "lan_clash": (50, 15),
    "second_dhcp": (30, 15), "sim_router_bundle": (55, 20), "sim_router_weak": (40, 20), "sim_router_empty": (35, 15),
    "box_adapter": (45, 15), "slow_company": (60, 45),
}  # fmt: skip
# Slow internet is still internet.
WORTH = {cause: NEEDS_HELP.get(cause, (40, 45) if cause in SLOW else (5, 12)) for cause in CAUSES}
WHO = {  # Whose fault it is, as the cards say it.
    "fibre_cut": {"line", "company"}, "wire_loose": {"line"}, "box_no_power": {"line"}, "outage_short": {"company"},
    "outage_long": {"company"}, "subscription_over": {"company", "subscription"}, "company_dns": {"company"}, "mobile_outage": {"mobile"},
    "bundle_over": {"bundle"}, "mobile_weak": {"signal"}, "session_hung": {"router"}, "second_router": {"router", "line"},
    "router_dns": {"router"}, "names_hung": {"router"}, "no_address": {"router"}, "data_off": {"phone"}, "sim_missing": {"phone"},
    "not_joined": {"phone"}, "wifi_stuck": {"phone"}, "box_adapter": {"line"}, "adapter_bad": {"router"}, "agent_down": {"company"},
    "exam_shutdown": {"mobile"}, "dish_down": {"line"}, "router_reset": {"router"}, "second_dhcp": {"router"}, "lan_clash": {"router"},
    "sim_router_bundle": {"bundle", "subscription"}, "sim_router_weak": {"signal"}, "sim_router_empty": {"router"},
    "slow_company": {"company"}, "crowded": {"router"}, "far_5ghz": {"phone"}, "far": {"signal"}, "router_tired": {"router"},
    "phone_loads": {"phone"}, "wrong_password": {"phone"}, "no_ip": {"router"}, "roaming": {"phone"},
    "weak_wifi": {"signal"}, "dns_unset": {"phone"}, "many_loads": {"phone"}, "away": {"phone"},
}  # fmt: skip
WHO |= {c: {"router"} for c in CAUSES if c.startswith("router")} | {c: {"phone"} for c in PHONE_ONLY - {"hotspot"}}

# What the person does for each card: the table in section 5 of the plan.
DOES = {
    "choose_goal": [], "ask_at_home": [], "ask_home_seen": [], "ask_light": ["power", "call"], "airplane": ["airplane"],
    "kept_out": ["vpn", "app"], "vpn": ["vpn"], "private_dns": ["private_dns"], "mobile_data_off": ["mobile_data"],
    "fixed_address": ["wifi_list"], "home_wifi_off": ["wifi_list"], "home_in_sight": ["wifi_list"],
    "used_before_in_sight": ["wifi_list"], "away": [], "too_far": ["closer"], "no_networks": ["wifi_list", "look_on"],
    "router_off": ["look_on", "power"], "router_off_maybe": ["look_on", "power"], "no_sim": ["sim"], "sim_locked": ["sim"],
    "mobile_no_signal": ["closer", "airplane"], "mobile_weak": ["closer", "airplane"], "bundle_used_up": ["call"],
    "mobile_down": ["airplane", "call"], "sign_in": ["wifi_list"], "hotspot": ["other_phone", "wifi_list"],
    "no_address": ["wifi_list", "power"], "router_gone": ["look_on", "power"], "router_frozen": ["power"],
    "router_starting": ["wait", "power"], "just_started": ["wait"], "disagree": ["wait"], "fibre_cut": ["call"],
    "wire_loose": ["cables", "power", "call"], "link_down": ["cables", "power", "call"], "company_up": ["power", "call"],
    "company_light": ["power", "call"], "line_or_company": ["power", "call"], "names": ["power", "call"],
    "line_cable_out": ["cables", "call"], "line_refused": ["call"], "line_no_answer": ["power", "call"], "router_names": ["power"],
    "company_names": ["power", "call"],
    "join_password": ["forget"], "join_address": ["power", "forget"], "join_other": ["forget", "power"], "roaming_off": ["roam_on"],
    "maybe_shutdown": ["half_hour"], "mobile_out": ["half_hour", "call"], "home_page": ["pay"], "two_routers": ["unplug_second"],
    "sub_ended": ["pay", "power"], "exam_ask": [], "area_out": ["call", "half_hour"], "box_dark": ["cables", "adapter", "call"],
    "lan_clash": ["power", "call"], "router_reset": ["call"], "sim_router_empty": ["sim_again"],
    "sim_router_down": ["window", "power", "call"], "only_mine": ["pay", "power", "call"], "dish_down": ["dish_plugs", "power", "call"],
    "kept_out_inside": [], "dhcp_off": ["power"], "wifi_sleeps": [], "device_cant_join": ["forget", "power"], "saver_on": [],
    "vpn_slow": ["vpn"], "sticks_far": ["wifi_list"], "far_fast_wifi": ["other_name", "closer"], "far": ["closer"],
    "crowded": ["other_name", "power"], "phone_loads": ["stop_loads"], "router_tired": ["power"], "take_fast_wifi": ["other_name"],
    "busy_home": ["stop_loads"], "line_slow": ["stop_loads", "power", "call"], "line_drops": ["cables", "adapter", "call"],
    "some_apps": [], "one_place": ["closer"], "this_phone": ["forget"], "mobile_slow": ["closer", "airplane"],
    "slow_not_now": ["stop_loads"], "drops_any": ["adapter", "power"],
}  # fmt: skip

# The makers and how common we think they are. Only for a maker whose routers the app can restart there are families.
# data/routers.json adds the makers and the start-up times that somebody looked up.
TENDA = ["tenda_ac", "tenda_n", "tenda_n_old", "tenda_stok"]
TPLINK = ["tplink_rpm", "tplink_cgi", "tplink_gdpr", "tplink_luci", "tplink_c80", "tplink_deco"]
MAKERS = {
    "router": {
        "tenda": (24, TENDA), "tp-link": (28, TPLINK), "mercusys": (6, ["tplink_gdpr", "tplink_luci", "tplink_c80"]),
        "d-link": (7, []), "netis": (5, []), "xiaomi": (5, []), "totolink": (5, []), "asus": (2, []), "mikrotik": (4, []),
        "huawei": (4, []), "zte": (3, []), "other": (3, []),
    },
    "fibre_box": {
        "huawei": (30, []), "zte": (22, []), "fiberhome": (12, []), "nokia": (9, []), "vsol": (8, []), "tp-link": (4, []),
        "tenda": (3, []), "c-data": (2, []), "other": (2, []),
    },
    "sim_router": {"zte": (8, []), "huawei": (9, []), "tp-link": (6, ["tplink_mr"]), "tenda": (2, []), "other": (1, [])},
}  # fmt: skip
KINDS = {"router": 52, "fibre_box": 26, "sim_router": 6, "unknown": 16}  # unknown: the app can't say what it is.
STARTS_S = {"router": 60, "fibre_box": 120, "sim_router": 80, "unknown": 90}


def known_routers():
    """What is in data/routers.json, if it's there: (maker, kind) and the start-up time in seconds, or None."""
    try:
        listed = json.loads((RUST / "data" / "routers.json").read_text(encoding="utf-8"))["routers"]
    except FileNotFoundError:
        return {}
    times = {}
    for router in listed:
        if router["kind"] in MAKERS:
            times.setdefault((router["maker"].lower(), router["kind"]), []).append(router["starts_s"])
    return {pair: next(iter(sorted(s for s in all_s if s)), None) for pair, all_s in times.items()}


def makers():
    """MAKERS, with those of data/routers.json that we hadn't thought of, and the start-up time of each."""
    known = known_routers()
    all_makers = {kind: dict(of_kind) for kind, of_kind in MAKERS.items()}
    for maker, kind in known:
        all_makers[kind].setdefault(maker, (1, []))
    starts = {(m, k): known.get((m, k)) or STARTS_S[k] for k, of_kind in all_makers.items() for m in of_kind}
    return all_makers, starts


ALL_MAKERS, STARTS = makers()


class World:
    """One set of guesses. Each chance, cost and share is moved a little, always by the same amount. World 0 is the
    tables as they stand."""

    def __init__(self, number, spread=0.5):
        self.number, self.spread, self.known = number, spread if number else 0, {}

    def moved(self, name):
        return random.Random(f"{self.number} {name}").gauss(0, self.spread)

    def p(self, name, base):
        """A chance, between 0 and 1."""
        key = name, base
        if key not in self.known:
            self.known[key] = base if base in (0, 1) else 1 / (1 + math.exp(-math.log(base / (1 - base)) - self.moved(name)))
        return self.known[key]

    def cost(self, name):
        if "cost " + name not in self.known:
            self.known["cost " + name] = COST[name] * math.exp(self.moved("cost " + name) * 0.4)
        return self.known["cost " + name]

    def solves(self, step, cause):
        return self.p(f"{step} solves {cause}", SOLVES[step].get(cause, 0))

    def causes(self, kind, group):
        """{cause: chance} for a router of this kind, as `invent` draws them."""
        here = self.prior(kind, group)
        if kind != "unknown":
            return {cause: chance * (1 - self.hidden(cause)) for cause, chance in here.items()}
        total = Counter()
        for other, share in KINDS.items():
            for cause, chance in self.prior(other, group).items():
                total[cause] += share / KINDS["unknown"] * chance * (1 if other == "unknown" else self.hidden(cause))
        return dict(total)

    def hidden(self, cause):
        """How likely the app can't see a router of this home: on somebody else's network, or on none."""
        if cause in OFF_WIFI or cause in MOBILE or cause in ("hotspot", "vpn"):
            return 1
        return self.p("foreign page", 0.8) if cause == "sign_in" else 0

    def prior(self, kind, group):
        if (kind, tuple(group)) in self.known:
            return self.known[kind, tuple(group)]
        weights = {
            cause: share * math.exp(self.moved("share " + cause))
            for cause, share in group.items()
            if cause not in NOT_WITH.get(kind, ())
        }
        total = sum(weights.values())
        self.known[kind, tuple(group)] = {cause: weight / total for cause, weight in weights.items()}
        return self.known[kind, tuple(group)]


# ---- What the app sees ----

# A hidden state is (cause, pending). Pending: the restart has worked, and the router just isn't back yet.
WIRES = {"link_up", "link_down", "wan_up", "wan_down"}
INSIDE = {"line_cable_out", "line_login_refused", "line_no_answer", "router_dns_bad", "company_dns_bad", "lan_clash", "router_no_sim"}
LIGHT = {"told_red", "told_no_red", "told_no_light", "told_dark", "told_dish"}
OTHERS = {"told_others_out", "told_only_mine", "told_others_unknown"}
PAID = {"told_ended", "told_paid", "told_paid_unknown"}
JOIN = {"told_password", "told_no_ip", "told_join_other"}
TROUBLE = {"told_slow", "told_drops", "told_one_place"}
ROUTER = {
    "on_wifi", "hotspot", "internet_down", "portal", "router_answers", "router_silent", "router_absent", "waited", "just_started",
    "problem:internet_unreachable", "problem:gateway_unreachable", "problem:gateway_not_found", "problem:captive_portal",
    "problem:dns_not_resolving", "problem:dns_not_configured", "problem:phone_private_dns_broken", "problem:vpn_active",
    "problem:phone_vpn_lock", "problem:phone_app_blocked", "problem:phone_fixed_address", "note:phone_android_unsure",
}  # fmt: skip
SKY = {"home_visible", "others_visible", "home_missing", "sky_empty"}
SEEN = {"told_home_seen", "told_home_unseen"}
WHERE = {"told_at_home", "told_away"}
MOBILE_SIGNS = {"data_off", "sim_absent", "sim_locked", "signal_none", "signal_weak", "signal_fine"}

# How likely the router is silent, if it's the cause or not, and how likely nothing at all is at its address then.
SILENT = {"router_frozen": 0.5, "router_starting": 0.75, "router_broken": 0.8, "weak_wifi": 0.6, "fixed_address": 0.8}
# After the app's own restart the phone is back on the Wi-Fi, so the router mostly answers already, and only its line isn't up yet.
SILENT_AFTER = 0.35
SILENT |= {"adapter_bad": 0.9, "second_dhcp": 0.1, "second_router": 0.05, "hotspot": 0.3, "vpn_lock": 0.97, "app_blocked": 0.97, "false_alarm": 0.05}
ABSENT = {"router_broken": 0.6, "router_starting": 0.25, "fixed_address": 0.3, "router_frozen": 0.1, "adapter_bad": 0.5}
# How likely the router says that it's connected to the company.
CONNECTED = {
    "router_frozen": 0.5, "session_hung": 0.35, "router_starting": 0.1, "router_broken": 0.2, "wire_loose": 0.02, "fibre_cut": 0.04,
    "box_no_power": 0.02, "outage_short": 0.4, "outage_long": 0.35, "subscription_over": 0.3, "second_router": 0.1,
    "box_adapter": 0.02, "adapter_bad": 0.2, "agent_down": 0.4, "exam_shutdown": 0.6, "dish_down": 0.1, "router_reset": 0.05,
    "lan_clash": 0.3, "sim_router_bundle": 0.7, "sim_router_weak": 0.2, "sim_router_empty": 0.02,
}  # fmt: skip
NO_LINK = {"wire_loose": 0.92, "box_no_power": 0.92, "box_adapter": 0.92, "dish_down": 0.3, "second_router": 0.35, "router_frozen": 0.04, "router_broken": 0.2}
RED = {"fibre_cut": 0.97, "outage_long": 0.25, "outage_short": 0.08, "box_no_power": 0.01, "box_adapter": 0.01}
DARK = {"box_no_power": 0.95, "box_adapter": 0.95}  # No light at all on the box.
HAPPY = {"false_alarm": 0.9, "vpn": 0.6, "vpn_lock": 0.7, "app_blocked": 0.7, "android_unsure": 0}
# Where the internet tests fail and a page of somebody else answers.
PAGE = {"sign_in": 0.97, "subscription_over": 0.3, "hotspot": 0.03, "sim_router_bundle": 0.4, "router_reset": 0.1}
# Whether others near have no internet either, and whether the subscription has ended.
ALSO_OUT = {
    "outage_short": 0.85, "outage_long": 0.9, "agent_down": 0.95, "exam_shutdown": 0.97, "company_dns": 0.8, "fibre_cut": 0.3,
    "sim_router_weak": 0.3,
}  # fmt: skip
ENDED = {"subscription_over": 0.9, "sim_router_bundle": 0.8}
# What happens when they join the Wi-Fi: (it says that the password is wrong, it gets no address).
JOINS = {"wrong_password": (0.85, 0.05), "no_ip": (0.1, 0.65), "not_joined": (0.3, 0.1)}
# What else the app notices by itself: (when it can, how likely for any cause, {cause: how likely}).
NOTICES = {
    "exam_hours": ((), 0.04, {"exam_shutdown": 0.97}),
    "router_reset": (("on_wifi", "router_answers"), 0.005, {"router_reset": 0.6}),
    "router_moved": (("on_wifi", "router_answers"), 0.02, {"second_dhcp": 0.3, "second_router": 0.25, "router_reset": 0.2}),
    "dhcp_other": (("on_wifi", "router_answers"), 0.01, {"second_dhcp": 0.8, "second_router": 0.05}),
    "known_home": (("on_wifi",), 0.75, {"sign_in": 0.08, "hotspot": 0.1, "router_reset": 0.3, "second_router": 0.5}),
    "drops_often": (("on_wifi", "internet_down"), 0.06, {
        "wire_loose": 0.35, "session_hung": 0.3, "adapter_bad": 0.5, "agent_down": 0.25, "outage_short": 0.25, "sim_router_weak": 0.5,
        "dish_down": 0.3, "weak_wifi": 0.2}),
    "roaming": (("goal_mobile",), 0.01, {"roaming": 1.0}),
}  # fmt: skip
# The same where the internet works but is slow.
NOTICES_SLOW = {
    "line_slow": (("told_slow",), 0.2, {"slow_company": 0.85, "phone_loads": 0.5, "many_loads": 0.5, "router_tired": 0.4, "crowded": 0.35, "far": 0.4, "far_5ghz": 0.3}),
    "router_slow": (("wifi_strong",), 0.05, {"router_tired": 0.8, "crowded": 0.5, "many_loads": 0.2}),
    "problem:wifi_crowded": (("on_24ghz",), 0.05, {"crowded": 0.9}),
    "phone_busy": ((), 0.03, {"phone_loads": 0.85}),
    "many_devices": ((), 0.1, {"many_loads": 0.5}),
    "far_slow": ((), 0.03, {"slow_company": 0.3}),
}  # fmt: skip


def mix(*parts):
    """Adds up [(chance, {outcome: chance})]."""
    total = Counter()
    for weight, outcomes in parts:
        for outcome, chance in outcomes.items():
            total[outcome] += weight * chance
    return dict(total)


def one(*signs):
    return {frozenset(signs): 1.0}


def sees_router(w, state, quick):
    """What the phone finds on the way to the websites."""
    cause, pending = state
    silent, not_found = "problem:gateway_unreachable", "problem:internet_unreachable"
    if cause == "vpn":
        return one("internet_down", "problem:vpn_active")
    if cause in ("vpn_lock", "app_blocked"):
        return one("on_wifi", "internet_down", "router_silent", f"problem:phone_{cause}")
    if cause == "no_address":
        return one("on_wifi", "internet_down", "problem:gateway_not_found")
    if cause == "android_unsure":
        return one("on_wifi", "router_answers", "note:phone_android_unsure")
    if cause == "private_dns":
        return one("on_wifi", "router_answers", "problem:phone_private_dns_broken")
    if cause == "dns_unset":
        return one("on_wifi", "router_answers", "problem:dns_not_configured")
    if cause in NAMES_ONLY:
        return one("on_wifi", "router_answers", "problem:dns_not_resolving")
    if cause in SLOW:
        drops = w.p(f"drops {cause}", 0.3 if cause in ("far", "crowded") else 0.1)
        place = w.p(f"one place {cause}", 0.35 if cause in ("far", "far_5ghz") else 0.05) * (1 - drops)
        said = {"told_drops": drops, "told_one_place": place, "told_slow": 1 - drops - place}
        return {frozenset(["on_wifi", "router_answers", told]): chance for told, chance in said.items()}
    seen = "router_starting" if pending else cause
    base = {"on_wifi", "internet_down"} | ({"hotspot"} if cause == "hotspot" else set())
    fixed = {"problem:phone_fixed_address"} if cause == "fixed_address" else set()
    is_silent = w.p("silent after", SILENT_AFTER) if pending else w.p(f"silent {seen}", SILENT.get(seen, 0.02))
    is_absent = w.p(f"absent {seen}", ABSENT.get(seen, 0.03))
    back = w.p(f"back {seen}", {"router_starting": 0.6, "router_frozen": 0.03, "weak_wifi": 0.1}.get(seen, 0.02))
    page = w.p(f"page {cause}", PAGE.get(cause, 0.01))
    answers = base | {"router_answers"}
    with_page = frozenset(answers | {"portal", "problem:captive_portal"})
    without = frozenset(answers | (fixed or {not_found}))
    shut = base | {"router_silent"} | (fixed or {silent})
    if quick:
        quiet = {frozenset(shut): 1 - is_absent, frozenset(shut | {"router_absent"}): is_absent}
    else:
        shut |= {"waited"}
        came = frozenset(answers | {"just_started"} | (fixed or {not_found}))
        quiet = {came: back, frozenset(shut): (1 - back) * (1 - is_absent)}
        quiet[frozenset(shut | {"router_absent"})] = (1 - back) * is_absent
    return mix((1 - is_silent, {with_page: page, without: 1 - page}), (is_silent, quiet))


def sees_wires(w, state, router, kind):
    """What the router says about its line over UPnP: only if it answers, if UPnP is on, and sometimes nonsense."""
    cause, pending = state
    if "router_answers" not in router or "hotspot" in router:
        return one()
    is_on = w.p(f"upnp {kind}", {"router": 0.55, "fibre_box": 0.25, "sim_router": 0.35, "unknown": 0.1}[kind])
    wrong = w.p("upnp wrong", 0.06)
    tells_link, tells_way = w.p("tells link", 0.6), w.p("tells way", 0.85)
    no_link = NO_LINK.get(cause, 0.02)
    if cause == "fibre_cut" and kind == "fibre_box":
        no_link = 0.5
    no_link = w.p(f"no link {cause} {kind == 'fibre_box'}", no_link)
    connected = w.p(f"connected {cause}", 0.1 if pending else CONNECTED.get(cause, 0.95))
    # Behind a fibre box that is a router too, "connected" only means the wire to that box, and A2 makes nothing of it.
    hidden = w.p(f"behind {kind}", {"router": 0.35, "fibre_box": 0.03, "sim_router": 0.3, "unknown": 0.3}[kind])
    way = {frozenset(): 1 - tells_way + tells_way * connected * hidden}
    way[frozenset(["wan_up"])] = tells_way * connected * (1 - hidden)
    way[frozenset(["wan_down"])] = tells_way * (1 - connected)
    with_link = {signs | {"link_up"}: chance for signs, chance in way.items()}
    says = mix((tells_link * no_link, one("link_down")), (tells_link * (1 - no_link), with_link), (1 - tells_link, way))
    nonsense = [[], ["link_up"], ["link_down"], ["wan_up"], ["wan_down"], ["link_up", "wan_down"], ["link_up", "wan_up"]]
    nonsense = {frozenset(signs): 1 / len(nonsense) for signs in nonsense}
    return mix((1 - is_on, one()), (is_on * (1 - wrong), says), (is_on * wrong, nonsense))


# What the router's own pages say about the line, once the app has signed in. They know more than UPnP: why it's down. What is
# missing to 1 says nothing: a router whose pages the app can't read, or a line that is set up in another way.
LINE = {
    "up": {"wan_up", "link_up"}, "up_private": {"link_up"}, "down": {"wan_down"}, "cable_out": {"line_cable_out", "link_down"},
    "refused": {"line_login_refused", "link_up", "wan_down"}, "no_answer": {"line_no_answer", "wan_down"},
    "clash": {"lan_clash", "wan_down"}, "no_sim": {"router_no_sim", "wan_down"},
}  # fmt: skip
SAYS_INSIDE = {
    "router_frozen": {"up": 0.3, "up_private": 0.1, "down": 0.2},
    "session_hung": {"up": 0.35, "up_private": 0.1, "down": 0.15, "no_answer": 0.3, "refused": 0.03},
    "router_starting": {"down": 0.6, "no_answer": 0.2},
    "router_broken": {"down": 0.4, "cable_out": 0.2},
    "wire_loose": {"cable_out": 0.85, "no_answer": 0.1},
    "box_no_power": {"cable_out": 0.85, "no_answer": 0.1},
    "fibre_cut": {"no_answer": 0.75, "down": 0.15, "cable_out": 0.04},
    "outage_short": {"no_answer": 0.5, "up": 0.2, "up_private": 0.1, "down": 0.1, "refused": 0.02},
    "outage_long": {"no_answer": 0.6, "up": 0.15, "up_private": 0.05, "down": 0.1, "refused": 0.03},
    "subscription_over": {"refused": 0.6, "no_answer": 0.15, "up": 0.1, "up_private": 0.05, "down": 0.03},
    "second_router": {"cable_out": 0.35, "no_answer": 0.3, "up_private": 0.2},
    "box_adapter": {"cable_out": 0.85, "no_answer": 0.1},
    "adapter_bad": {"down": 0.4, "no_answer": 0.1, "up": 0.1},
    "agent_down": {"no_answer": 0.55, "up": 0.15, "up_private": 0.15, "down": 0.1},
    "exam_shutdown": {"up": 0.5, "up_private": 0.25, "no_answer": 0.15},
    "dish_down": {"no_answer": 0.5, "cable_out": 0.3, "down": 0.1},
    "router_reset": {"down": 0.45, "no_answer": 0.15, "refused": 0.25},
    "lan_clash": {"clash": 0.85, "up_private": 0.05},
    "sim_router_bundle": {"up": 0.55, "up_private": 0.25, "no_answer": 0.05},
    "sim_router_weak": {"down": 0.6, "no_answer": 0.15, "up": 0.1},
    "sim_router_empty": {"no_sim": 0.85, "down": 0.1},
}
NAMES_INSIDE = {"company_dns": ("company_dns_bad", 0.85), "router_dns": ("router_dns_bad", 0.85), "names_hung": ("router_dns_bad", 0.9)}


def sees_inside(w, state, router):
    """What a look inside the router gives, in place of `sees_wires`."""
    cause, pending = state
    if "router_answers" not in router or "hotspot" in router:
        return one()
    says = SAYS_INSIDE["router_starting" if pending else cause] if pending or cause in SAYS_INSIDE else {"up": 0.6, "up_private": 0.3}
    chances = {line: w.p(f"inside {cause} {pending} {line}", chance) for line, chance in says.items()}
    total = max(sum(chances.values()), 0.98)
    lines = {frozenset(LINE[line]): 0.98 * chance / total for line, chance in chances.items()}
    lines[frozenset()] = 1 - sum(lines.values())
    if cause not in NAMES_INSIDE or pending:
        return lines
    bad, chance = NAMES_INSIDE[cause]
    chance = w.p(f"inside names {cause}", chance)
    wrong = (INSIDE & {"router_dns_bad", "company_dns_bad"} - {bad}).pop()
    names = {frozenset([bad]): chance, frozenset([wrong]): 0.04, frozenset(): max(0.96 - chance, 0)}
    both = Counter()
    for line, many in lines.items():
        for name, share in names.items():
            # Without a line that is up nobody asks about names.
            both[line | (name if "link_up" in line else frozenset())] += many * share
    return dict(both)


def has_looked(s):
    """Whether what the router said inside still counts: not after a job in it and a new check."""
    sent = {"do:restart_router", "do:reconnect_line", "do:router_dns"} & set(s["picked"])
    return "look:router" in s["picked"] and not (sent and "check:full" in s["picked"])


def told(w, truth):
    """What people say, if this is so. One answer in ten is wrong."""
    wrong = w.p("wrong answer", 0.1)
    return {answer: (1 - wrong) * chance + wrong / (len(truth) - 1) * (1 - chance) for answer, chance in truth.items()}


def light(w, cause, kind):
    """What a person answers about the LOS light."""
    dish = 1 if cause == "dish_down" else w.p(f"dish {kind}", {"router": 0.1, "unknown": 0.08}.get(kind, 0.01))
    if cause in ("wire_loose", "fibre_cut", *DARK):
        dish = 0
    has = w.p(f"has light {kind}", {"router": 0.8, "fibre_box": 0.9, "sim_router": 0.03, "unknown": 0.7}[kind])
    dark, red = w.p(f"dark {cause}", DARK.get(cause, 0.01)), w.p(f"red {cause}", RED.get(cause, 0.01))
    seen = {"told_red": has * red * (1 - dark), "told_no_red": has * (1 - red) * (1 - dark), "told_no_light": 1 - has, "told_dark": has * dark}
    return told(w, {answer: (1 - dish) * chance for answer, chance in seen.items()} | {"told_dish": dish})


def others(w, cause):
    """Whether others near have internet."""
    unknown, out = w.p("others unknown", 0.3), w.p(f"also out {cause}", ALSO_OUT.get(cause, 0.03))
    return told(w, {"told_others_out": (1 - unknown) * out, "told_only_mine": (1 - unknown) * (1 - out), "told_others_unknown": unknown})


def paid(w, cause):
    """Whether the subscription still runs."""
    unknown, ended = w.p("paid unknown", 0.2), w.p(f"ended {cause}", ENDED.get(cause, 0.04))
    return told(w, {"told_ended": (1 - unknown) * ended, "told_paid": (1 - unknown) * (1 - ended), "told_paid_unknown": unknown})


def joins(w, cause):
    """What happens when they join the Wi-Fi."""
    password, no_address = JOINS.get(cause, (0.2, 0.1))
    password = w.p(f"says password {cause}", password)
    no_address = (1 - password) * w.p(f"says address {cause}", no_address / (1 - password) if password < 0.95 else 0.5)
    return told(w, {"told_password": password, "told_no_ip": no_address, "told_join_other": 1 - password - no_address})


def sees_sky(w, state):
    cause, _ = state
    if cause not in OFF_WIFI:
        return one()
    look = w.p("may look", 0.6)
    empty = w.p(f"empty {cause}", {"router_off": 0.15, "wifi_stuck": 0.9, "away": 0.1}.get(cause, 0.01))
    home = {"wrong_password": 0.9, "no_ip": 0.9, "not_joined": 0.85, "away": 0.01, "router_off": 0.02}.get(cause, 0.05)
    home, usual = w.p(f"home {cause}", home), w.p("usual known", 0.75)
    sky = {
        frozenset(["sky_empty"]): empty,
        frozenset(["others_visible", "home_visible"]): (1 - empty) * home * usual,
        frozenset(["others_visible", "home_missing"]): (1 - empty) * (1 - home) * usual,
        frozenset(["others_visible"]): (1 - empty) * (1 - usual),
    }
    return mix((1 - look, one()), (look, sky))


def told_home_seen(w, cause):
    right = {"wrong_password": 0.93, "no_ip": 0.93, "not_joined": 0.9, "wifi_stuck": 0.1, "away": 0.05, "router_off": 0.1}.get(cause, 0.5)
    yes = w.p(f"sees home {cause}", right)
    return {"told_home_seen": yes, "told_home_unseen": 1 - yes}


def told_at_home(w, cause):
    home = w.p(f"at home {cause}", 0.05 if cause == "away" else 0.93)
    return {"told_at_home": home, "told_away": 1 - home}


def sees_mobile(w, state):
    cause, _ = state
    fine = w.p("signal known", 0.85)
    if cause not in MOBILE:
        return {frozenset(["signal_fine"]): fine, frozenset(): 1 - fine} if cause in OFF_WIFI else one()
    if cause == "data_off":
        return one("data_off", "signal_fine")
    if cause == "roaming":
        return one("signal_fine")
    if cause == "sim_missing":
        return {frozenset(["sim_absent"]): 0.6, frozenset(["sim_locked"]): 0.4}
    if cause == "mobile_weak":
        return {frozenset(["signal_weak"]): 0.6 * fine, frozenset(["signal_none"]): 0.4 * fine, frozenset(): 1 - fine}
    return {frozenset(["signal_fine"]): fine, frozenset(["signal_weak"]): 0.1 * (1 - fine), frozenset(): 0.9 * (1 - fine)}


def on_mobile_sees(state):
    """The signs of somebody who wants mobile data."""
    cause, _ = state
    if cause in ("data_off", "sim_missing"):
        return one("off_wifi", "goal_mobile", "internet_down")
    page = {"bundle_over": 0.7}.get(cause, 0.02)
    down = ["off_wifi", "goal_mobile", "internet_down"]
    return {frozenset(down + ["portal", "problem:captive_portal"]): page, frozenset(down): 1 - page}


PLACES = {"off_wifi", "goal_mobile", "goal_home"} | TROUBLE


def channels(w, state, seen, quick, kind, looked=False):
    """What can be seen one after the other: (the signs that it's about, {signs: chance}). Each may depend on what was
    seen before, which is `seen`. The same is used to draw signs and to weigh causes by them."""
    cause, _ = state
    if cause in MOBILE:
        yield PLACES | ROUTER, on_mobile_sees(state)
    elif cause in OFF_WIFI:
        yield PLACES | ROUTER - {"internet_down"}, one("off_wifi", "goal_home")
    else:
        yield PLACES | ROUTER, sees_router(w, state, quick)
    if looked:
        yield WIRES | INSIDE, sees_inside(w, state, seen)
    else:
        yield WIRES, sees_wires(w, state, seen, kind)
    yield SKY, sees_sky(w, state)
    yield MOBILE_SIGNS, sees_mobile(w, state)
    weak = w.p(f"weak {cause}", {"weak_wifi": 0.95, "far": 0.85, "far_5ghz": 0.8}.get(cause, 0.07))
    if "off_wifi" in seen:
        yield {"wifi_weak", "wifi_strong"}, one()
    else:
        yield {"wifi_weak", "wifi_strong"}, {frozenset(["wifi_weak"]): weak, frozenset(["wifi_strong"]): 1 - weak}
    happy = w.p(f"happy {cause}", HAPPY.get(cause, 0.95 if cause == "bundle_over" else 0.04))
    if "internet_down" in seen:
        yield {"android_happy"}, {frozenset(["android_happy"]): happy, frozenset(): 1 - happy}
    if "on_wifi" in seen:
        fast = w.p(f"5 GHz {cause}", {"far_5ghz": 0.99, "crowded": 0.01}.get(cause, 0.4))
        told_band = 0.9  # Where Android says it.
        bands = {frozenset(["on_5ghz"]): fast * told_band, frozenset(["on_24ghz"]): (1 - fast) * told_band, frozenset(): 1 - told_band}
        yield {"on_5ghz", "on_24ghz"}, bands
    if {"on_wifi", "internet_down"} <= seen:
        # The phone's own mobile network, if mobile data is on.
        on, dead = w.p("mobile beside", 0.4), w.p(f"mobile dead {cause}", 0.9 if cause == "exam_shutdown" else 0.06)
        beside = {frozenset(["mobile_dead"]): on * dead, frozenset(["mobile_works"]): on * (1 - dead), frozenset(): 1 - on}
        yield {"mobile_dead", "mobile_works"}, beside
    for sign, (when, usually, for_cause) in (NOTICES_SLOW if seen & TROUBLE else NOTICES).items():
        if seen.issuperset(when):
            is_so = w.p(f"{sign} {cause}", for_cause.get(cause, usually))
            yield {sign}, {frozenset([sign]): is_so, frozenset(): 1 - is_so}
    # An answer counts only if somebody was asked, and that doesn't depend on the cause.
    asked = (
        (LIGHT, lambda: light(w, cause, kind)), (SEEN, lambda: told_home_seen(w, cause)), (WHERE, lambda: told_at_home(w, cause)),
        (OTHERS, lambda: others(w, cause)), (PAID, lambda: paid(w, cause)), (JOIN, lambda: joins(w, cause)),
    )  # fmt: skip
    for group, answers in asked:
        if seen & group:
            yield group, {frozenset([answer]): chance for answer, chance in answers().items()}


# ---- Weighing the causes ----

HELPS_LATER = {"not-yet": 0.5, "unconfirmed": 0.7}  # If it worked, so often it isn't seen yet.
RESTARTS = {"do:restart_router", "do:reconnect_line"}
WAITS = {"wait", "wait:router", "wait:line", "check:full"}


def waits_out(w, step, router):
    """How likely a router that is starting is back after this step."""
    minutes = {"wait:router": 4, "wait:line": 2, "check:full": 1, "wait": 2, "power": 5}.get(step, 0)
    starts = STARTS.get((router["maker"], router["kind"]), STARTS_S["unknown"]) / 60
    return 0.95 * min(1.0, minutes / starts) if minutes else 0.0


def solving(w, step, state, router, known):
    """How likely this step alone ends the fault."""
    cause, pending = state
    if pending:
        return waits_out(w, step, router)
    chance = w.solves(step, cause)
    # What a restart or a visit to the settings didn't bring, the same once more hardly brings.
    again = known["restarted"] and step in ("power", "do:restart_router") or step in known["visited"]
    return chance * (0.3 if again else 1)


def does_of(card, known):
    """What a person does for a card. After a restart, however it ended, no other one is asked for, as in A5."""
    return [step for step in DOES[card] if not (step == "power" and known["restarted"])]


def follows(shown, suggested=None):
    """{card: how many do what it says}, for the card of the verdict and one that was suggested besides."""
    both = {suggested: DOES_A_GUESS} if suggested else {}
    return both | {shown: max(DOES_IT[CARDS[shown]["sure"]], both.get(shown, 0))}


def doing(cards, known):
    """{what the person does: how likely}, for what `follows` says, in the order in which it's done."""
    does = {}
    for card, share in cards.items():
        for step in does_of(card, known):
            does[step] = max(share, does.get(step, 0))
    return does


def card_solves(w, does, state, router, known):
    """How likely it is that what the person does ends the fault."""
    fails = 1.0
    for step, share in does.items():
        fails *= 1 - share * solving(w, step, state, router, known)
    return 1 - fails


def weigh(w, s):
    """Bayes: {state: weight} for this situation. Sums to the chance of these signs, not to 1."""
    signs, router = set(s["signs"]), s["router"]
    known = {"restarted": False, "visited": (), "alone": False}
    group = MOBILE if "goal_mobile" in signs else OFF_WIFI if "off_wifi" in signs else SLOW if signs & TROUBLE else ON_WIFI
    weights = {}
    for cause, weight in w.causes(router["kind"], group).items():
        # What was tried, and that the fault is still there.
        here, pending = weight, 0.0
        for t in s["tried"]:
            step = "do:" + t["what"]
            if t["end"] == "failed" or step not in SOLVES:
                continue
            solved = w.solves(step, cause)
            if t["end"] in HELPS_LATER and step in RESTARTS:
                pending = (here + pending) * solved * HELPS_LATER[t["end"]]
                here *= 1 - solved
            else:
                here *= 1 - solved * (0.6 if t["end"] in HELPS_LATER else 1)
        for step in s["picked"]:
            if step.startswith("card:"):
                here *= 1 - card_solves(w, doing({step[5:]: DOES_A_GUESS}, known), (cause, False), router, known)
            elif step in WAITS:
                here *= 1 - w.solves(step, cause)
                pending *= 1 - waits_out(w, step, router)
        for state, weight in (((cause, False), here), ((cause, True), pending)):
            if weight <= 0:
                continue
            for about, chances in channels(w, state, signs, s["quick"], router["kind"], has_looked(s)):
                weight *= chances.get(frozenset(signs & about), 0) or 0.0005  # Never quite impossible.
            weights[state] = weight
    return weights


# ---- What a choice is worth ----


# What a card asks for, where the app opens the same settings.
VISITED = {
    "visit_wifi": "wifi_list", "visit_vpn": "vpn", "visit_network": "private_dns", "visit_app": "app", "visit_mobile": "mobile_data",
}  # fmt: skip


def known_of(s):
    done = {t["what"] for t in s["tried"] if t["end"] != "failed"}
    return {
        "restarted": "restart_router" in done,
        "visited": tuple(step for visit, same in VISITED.items() if visit in done for step in (same, "do:" + visit)),
        "alone": s["alone"],
    }


def trouble_of(w, does, state, router, known):
    """Each thing is done only if the ones before it didn't help: who waits first may have no need to call anybody."""
    trouble, left = 0, 1.0
    for step, share in does.items():
        trouble += left * share * w.cost(step)
        left *= 1 - share * solving(w, step, state, router, known)
    return trouble


def ends(w, does, state, router, known):
    """What it's worth to leave the person with these things to do."""
    with_call, without = WORTH[state[0]]
    # After a restart that didn't help, the app itself names whom to call.
    calls = max(does.get("call", 0), 0.5 if known["restarted"] else 0)
    rest = COMES_BACK if state[1] else calls * with_call + (1 - calls) * without
    solved = card_solves(w, does, state, router, known)
    return solved * 100 + (1 - solved) * rest


def blames(card, cause):
    """What the card on the screen costs in trust, if this is the cause."""
    who = CARDS[card]["who"]
    return NO_ANSWER if not who else 0 if who in WHO.get(cause, ()) else WRONG_BLAME * DOES_IT[CARDS[card]["sure"]]


def at_once(w, step, shown, weights, router, known):
    """One step, and then nothing more."""
    total, suggested = sum(weights.values()), step[5:] if step.startswith("card:") else None
    after = {**known, "restarted": known["restarted"] or step == "do:restart_router"}
    does = doing(follows(shown, suggested), after)
    value = trouble = trust = 0
    for state, weight in weights.items():
        solved = 0 if suggested or step in ("none", "look:router") or step.startswith("ask:") else solving(w, step, state, router, known)
        value += weight * (solved * 100 + (1 - solved) * ends(w, does, state, router, after))
        trouble += weight * (1 - solved) * trouble_of(w, does, state, router, after)
        trust += weight * (1 - solved) * blames(shown, state[0])
    value = (value - trouble - trust) / total
    if suggested:
        who = CARDS[suggested]["who"]
        wrong = sum(weight for state, weight in weights.items() if who and who not in WHO.get(state[0], ()))
        return value - wrong * WRONG_BLAME / total - w.cost("card")
    return value - (w.cost(step) if step != "none" else GIVES_UP["alone" if known["alone"] else "person"])


SOME, NO_CARD = [(c["id"], set(c["all"]), set(c["any"]), set(c["none"])) for c in CARDS.values()], "disagree"


@lru_cache(maxsize=None)
def verdict(signs):
    """A2's card for these signs: the first one that fits, as in `a2_rules::choose`."""
    fits = (card for card, every, some, no in SOME if every <= signs and (not some or some & signs) and not no & signs)
    return next(fits, NO_CARD)


def answers_of(w, step, state, kind):
    cause = state[0]
    return {
        "ask:light": lambda: light(w, cause, kind), "ask:home_seen": lambda: told_home_seen(w, cause),
        "ask:at_home": lambda: told_at_home(w, cause), "ask:others": lambda: others(w, cause), "ask:paid": lambda: paid(w, cause),
        "ask:join": lambda: joins(w, cause),
    }[step]()  # fmt: skip


def acting(w, step, later, shown, weights, router, known):
    """A step that does something, and then the best one of `later`."""
    solved = {state: weight * solving(w, step, state, router, known) for state, weight in weights.items()}
    then = {state: weight - solved[state] for state, weight in weights.items() if weight > solved[state]}
    after = {**known, "restarted": known["restarted"] or step == "do:restart_router"}
    now = "router_frozen" if step in ("check:full", "wait:router") and shown == "router_starting" else shown
    best = max(at_once(w, other, now, then, router, after) for other in later) if then else 0
    return (sum(solved.values()) * 100 + sum(then.values()) * best) / sum(weights.values()) - w.cost(step)


def informed(w, later, shown, weights, router, known):
    """The best of `later` once more is known. A look or a question only tells something, so as many steps that do something
    may follow it as follow any other: if not, whoever looks first would have one try less."""
    total, best = sum(weights.values()), -math.inf
    if total <= 0:
        return 0
    for step in later:
        if step == "none" or step.startswith(("card:", "ask:", "look:")):
            best = max(best, at_once(w, step, shown, weights, router, known))
        else:
            best = max(best, acting(w, step, [other for other in later if other != step], shown, weights, router, known))
    return best


def values(w, s, choices, card, weights=None):
    """The expected value of every choice: this step, and the best one after it."""
    weights, router = weights or weigh(w, s), s["router"]
    total, known, shown, signs = sum(weights.values()), known_of(s), card or NO_CARD, set(s["signs"])
    worth = {}
    for step in choices:
        if step == "none" or step.startswith("card:"):
            # Another card is for the person, and ends the app's part.
            worth[step] = at_once(w, step, shown, weights, router, known)
            continue
        later = [other for other in choices if other != step]
        cost = w.cost(step)
        if step.startswith("ask:"):
            value = 0
            told = {state: answers_of(w, step, state, router["kind"]) for state in weights}
            for answer in next(iter(told.values())):
                then = {state: weight * told[state][answer] for state, weight in weights.items()}
                now = verdict(frozenset(signs | {answer}))
                value += sum(then.values()) * informed(w, later, now, then, router, known)
            worth[step] = value / total - cost
            continue
        if step == "look:router":
            value = 0
            told = {state: sees_inside(w, state, signs) for state in weights}
            for says in {says for its in told.values() for says in its}:
                then = {state: weight * told[state].get(says, 0) for state, weight in weights.items()}
                if not sum(then.values()):
                    continue
                now = verdict(frozenset(signs - WIRES | says))
                # Where the app can do nothing by itself, the run ends with what is left for the person.
                can = [other for other in later if other == "none" or now not in NO_RUN]
                value += sum(then.values()) * informed(w, can, now, then, router, known)
            worth[step] = value / total - cost
            continue
        worth[step] = acting(w, step, later, shown, weights, router, known)
    return {step: round(value, 2) for step, value in worth.items()}


# ---- Inventing situations ----


def drawn(dice, chances):
    return dice.choices(list(chances), list(chances.values()))[0]


def invent(dice, w, alone, allowed):
    """One situation of this world, still without what A3 offers, and its cause. None if it came to nothing."""
    groups = [ON_WIFI, SLOW] if alone else [ON_WIFI, SLOW, OFF_WIFI, MOBILE]
    group = dice.choices(groups, [80, 12, 12, 6][: len(groups)])[0]
    # A run by itself is for a router that the app can sign in to, so most of its lines are about one.
    ours = alone and dice.random() < 0.65
    kind = "router" if ours else drawn(dice, KINDS)
    cause = drawn(dice, w.prior(kind, group))
    if dice.random() < w.hidden(cause):
        kind = "unknown"
    router = {"maker": "unknown", "kind": kind, "family": None}
    if kind != "unknown":
        weights = {maker: share for maker, (share, families) in ALL_MAKERS[kind].items() if families or not ours}
        router["maker"] = drawn(dice, weights)
        families = ALL_MAKERS[kind][router["maker"]][1]
        if families and (ours or dice.random() < 0.85):
            router["family"] = dice.choice(families)
    if not allowed(cause, router):
        return None

    # What happened before. It depends only on what anybody can see, never on the cause.
    tried, picked = [], []
    may_restart = router["family"] is not None
    if dice.random() < (0.45 if may_restart else 0.06) and group in (ON_WIFI, SLOW):
        end = dice.choices(["no-help", "not-yet", "unconfirmed", "failed"], [60, 18, 14, 8])[0]
        what = dice.choices(["restart_router", "reconnect_line"], [75, 25])[0] if may_restart else "restart_router"
        if group is SLOW:
            what = "restart_router"
        tried.append({"what": what, "end": end})
        if what == "reconnect_line" and dice.random() < 0.5:
            tried.append({"what": "restart_router", "end": dice.choice(["no-help", "not-yet"])})
        picked += [f"do:{t['what']}" for t in tried if dice.random() < (0.5 if alone else 0.25)]
    # A run with the router's password begins with a look inside.
    if alone and may_restart and dice.random() < 0.6:
        picked.insert(0, "look:router")
    w0 = {t["what"]: t["end"] for t in tried}
    for step, chance in (("wait:router", 0.12), ("check:full", 0.3), ("wait:line", 0.15)):
        if alone and dice.random() < chance:
            picked.append(step)
    if not alone and dice.random() < 0.12:
        picked.append("check:full")
    quick = "check:full" not in picked and dice.random() < (0.55 if alone else 0.35)
    s = {"signs": [], "router": router, "offers": [], "tried": tried, "quick": quick, "picked": picked}
    s |= {"again": dice.random() < 0.15, "alone": alone}

    # Is the fault still there after all that? If not, nobody asks.
    pending = False
    for t in tried:
        step = "do:" + t["what"]
        if t["end"] == "failed" or dice.random() >= w.solves(step, cause):
            continue
        if t["end"] not in HELPS_LATER or dice.random() >= HELPS_LATER[t["end"]]:
            return None
        pending = True
    for step in picked:
        chance = waits_out(w, step, router) if pending else w.solves(step, cause)
        if step in WAITS and dice.random() < chance:
            return None

    signs, state = set(), (cause, pending)
    if w0.get("restart_router", "failed") != "failed":
        signs.add("told_restarted")
    asked = set()
    if dice.random() < (0.4 if alone else 0.5) and group is ON_WIFI and cause not in NAMES_ONLY | PHONE_ONLY:
        asked |= LIGHT if kind != "sim_router" else set()
        asked |= OTHERS if dice.random() < 0.5 else set()
        asked |= PAID if dice.random() < 0.25 else set()
    if group is OFF_WIFI:
        asked |= (SEEN if dice.random() < 0.35 else set()) | (WHERE if dice.random() < 0.35 else set())
        asked |= JOIN if dice.random() < 0.3 else set()
    seen = set(asked)
    steps = iter(range(40))
    # Each channel may look at what the ones before it drew, so they are made anew each time.
    for at in steps:
        now = next((c for n, c in enumerate(channels(w, state, seen, quick, kind, has_looked(s))) if n == at), None)
        if not now:
            break
        about, chances = now
        its = drawn(dice, chances)
        seen = seen - about | its
        signs |= its
    if signs & LIGHT and "router_answers" not in signs:
        signs -= LIGHT
    # These are only asked about a router that answers, and about a Wi-Fi that is in sight.
    if not {"router_answers", "internet_down"} <= signs:
        signs -= OTHERS | PAID
    if not signs & {"home_visible", "told_home_seen"}:
        signs -= JOIN
    if kind == "sim_router" and "router_answers" in signs:
        signs.add("sim_router")
    # A run is only for the home's Wi-Fi, and these waits were only offered where they could help.
    if alone and "on_wifi" not in signs:
        return None
    if "wait:line" in picked and not {"internet_down", "router_answers"} <= signs:
        return None
    if "look:router" in picked and ("router_answers" not in signs or signs & {"hotspot", "portal"}):
        return None
    if "wait:router" in picked and not (w0 or signs & {"router_silent", "just_started"}):
        return None
    return add_notes(dice, s, signs), cause


def add_notes(dice, s, signs):
    """What the app notes besides, and the words that always go with others."""
    if "wifi_weak" in signs:
        signs.add("note:wifi_weak_signal")
    if "off_wifi" in signs:
        if "data_off" in signs or "goal_mobile" in signs:
            signs |= {"note:phone_mobile_data_off", "problem:phone_not_connected"} if "data_off" in signs else set()
            if signs & {"sim_absent", "sim_locked", "signal_none"}:
                signs.add("problem:phone_not_connected")
            elif "data_off" not in signs:
                signs.add("note:phone_on_mobile_data")
                signs |= set() if "portal" in signs else {"problem:internet_unreachable"}
        elif "signal_fine" in signs:
            signs.add("note:phone_on_mobile_data")
        else:
            signs |= {"internet_down", "problem:phone_not_connected"}
    else:
        # These say nothing about the cause.
        for sign, chance in (("note:wps_enabled", 0.6), ("battery_saver", 0.1), ("others_visible", 0.5), ("other_band_near", 0.2)):
            signs |= {sign} if dice.random() < chance else set()
    return {**s, "signs": sorted(signs)}


VISITS = {
    "phone_vpn_lock": "visit_vpn", "phone_app_blocked": "visit_app", "phone_fixed_address": "visit_wifi",
    "gateway_not_found": "visit_wifi", "dns_not_configured": "visit_wifi", "captive_portal": "visit_wifi",
    "phone_not_connected": "visit_wifi", "phone_on_mobile_data": "visit_wifi", "vpn_active": "visit_vpn",
    "phone_private_dns_broken": "visit_network", "phone_mobile_data_off": "visit_mobile",
}  # fmt: skip


SETS_CHANNEL = {"tenda_ac", "tenda_n_old", "tplink_cgi", "tplink_gdpr"}


def add_offers(dice, s, card):
    """What A3 would offer for this card, as `a3_fix::offers` and section 13 of the plan say. The two smaller repairs in the
    router are only in some: a group of routers may not have them."""
    offers, signs = [], set(s["signs"])
    if card and CARDS[card]["button"] is not False:
        rules = [sign.split(":")[1] for sign in s["signs"] if ":" in sign]
        offers += [VISITS[rule] for rule in CARDS[card]["finding"] if rule in rules and rule in VISITS][:1]
    if "note:phone_android_unsure" in signs:
        offers.append("retest")
    done = {t["what"] for t in s["tried"] if t["end"] != "failed"}
    if s["router"]["family"] and card and CARDS[card].get("restart") and not s["signs"].count("hotspot"):
        if "restart_router" not in done and dice.random() < 0.85:
            offers.append("restart_router")
        # The rest in the router only comes in a run.
        if s["alone"] and "reconnect_line" not in done and "internet_down" in signs and dice.random() < 0.55:
            offers.append("reconnect_line")
        if "wifi_channel" not in done and card == "crowded" and s["router"]["family"] in SETS_CHANNEL:
            offers.append("wifi_channel")
        if s["alone"] and "router_dns" not in done and "problem:dns_not_resolving" in signs and dice.random() < 0.6:
            offers.append("router_dns")
        if s["alone"] and "look:router" not in s["picked"] and dice.random() < 0.95:
            offers.append("look_router")
    # A visit to the settings that didn't help.
    if not s["alone"] and offers and offers[0].startswith("visit") and dice.random() < 0.3:
        s["tried"] = s["tried"] + [{"what": offers[0], "end": dice.choice(["not-yet", "not-yet", "no-help", "unconfirmed"])}]
    s["offers"] = offers


def no_run():
    """The cards for which manager.rs starts no run by itself."""
    code = (RUST / "manager.rs").read_text(encoding="utf-8")
    lists = [re.search(rf"const {name}: \[&str; (\d+)\] = \[(.*?)\];", code, re.S) for name in ("ONLY_COMPANY", "NOT_ALONE")]
    cards = [re.findall(r'"(\w+)"', its[2]) for its in lists]
    assert [len(part) for part in cards] == [int(its[1]) for its in lists]
    return {card for part in cards for card in part}


NO_RUN = no_run()


def is_asked(s, card, choices):
    """Whether the app would want a pick here at all."""
    if len(choices) < 2 or s["alone"] and card in NO_RUN:
        return False
    if s["alone"]:
        return True
    last = s["tried"][-1]["end"] if s["tried"] else None
    return bool(
        card
        and card not in try_model.NO_CASE
        and (CARDS[card]["sure"] == "unsure" or CARDS[card]["who"] is None or last in ("no-help", "unconfirmed", "not-yet") or s["again"])
    )


def ask_advisor(situations):
    """What the app itself says: its choices, its rule's pick, and the text."""
    lines = "".join(json.dumps(s) + "\n" for s in situations)
    done = subprocess.run([ADVISOR, "--prompt", "-"], input=lines, capture_output=True, encoding="utf-8")
    if done.returncode:
        sys.exit(f"ai1_advisor: {done.stderr.strip()}")
    return [json.loads(line) for line in done.stdout.splitlines()]


def shuffled(dice, choices):
    mixed = choices[:]
    dice.shuffle(mixed)
    return mixed


def same_as(s):
    """What makes two situations the same for a model, whatever the order of the choices."""
    signs = [sign for sign in s["signs"] if not sign.startswith(("brand:", "family:"))]
    tried = [(t["what"], t["end"]) for t in s["tried"]]
    return json.dumps([sorted(set(signs)), s["router"]["maker"], s["router"]["kind"], tried, s["picked"], s["quick"], s["alone"]])


def signs_and_router(signs, maker):
    """For the leak test. The note about WPS says nothing, so without it two can be the same."""
    return json.dumps([sorted({x for x in signs if not x.startswith(("brand:", "family:")) and x != "note:wps_enabled"}), maker])


def kept_back():
    """The pairs of signs and router that no training may see: all of picks.json, new_picks.json and cases_signs.json."""
    picks = json.loads((HERE.parent / "picks.json").read_text(encoding="utf-8"))
    pairs = set()
    for s in picks["situations"] + picks["held_out"]:
        pairs.add(signs_and_router(s["signs"], (s["router"] or {"brand": "unknown"})["brand"].lower()))
    for part in ("open", "exam"):
        pairs |= {signs_and_router(s["signs"], s["router"]["maker"]) for s, _ in of_new(part)}
    cases = json.loads((RUST / "tests" / "phone" / "cases_signs.json").read_text(encoding="utf-8"))
    for s in cases["situations"]:
        maker = next((sign[6:] for sign in s["signs"] if sign.startswith("brand:")), "unknown")
        pairs.add(signs_and_router(s["signs"], maker))
    return pairs


def unseen_pairs(seed):
    """For each cause two or three makers with which it is never in training. The held-out faults are only these."""
    dice, pairs = random.Random(f"pairs {seed}"), set()
    for cause in {**ON_WIFI, **SLOW}:
        for kind, of_kind in ALL_MAKERS.items():
            if cause in NOT_WITH.get(kind, ()):
                continue
            pairs |= {(cause, maker, kind) for maker in dice.sample(sorted(of_kind), 3 if kind == "router" else 2)}
    return pairs


def unsure_by(lines, worlds):
    """How much the gain over the app's rule moves from one world to the next, in points (the standard deviation). A gain
    smaller than that comes from our guesses and not from the situation."""
    spread = []
    for its in lines:
        each = [values(w, its["situation"], its["choices"], its["card"]) for w in worlds]
        mean = {step: sum(one_world[step] for one_world in each) / len(each) for step in its["choices"]}
        best = max(mean, key=mean.get)
        if best != its["rule"]:
            gains = [one_world[best] - one_world[its["rule"]] for one_world in each]
            middle = sum(gains) / len(gains)
            spread.append(sum((gain - middle) ** 2 for gain in gains) / (len(gains) - 1))
    return round(math.sqrt(sum(spread) / len(spread)), 2) if spread else 0.0


def mean_of(its):
    """What the choices of this line are worth in the mean of some worlds. In its own world alone, chance has too much to say."""
    each = [values(w, its["situation"], its["choices"], its["card"]) for w in SOME_WORLDS]
    return {step: sum(one_world[step] for one_world in each) / len(each) for step in its["choices"]}


SOME_WORLDS = [World(number) for number in range(1, WORLDS + 1, WORLDS // MEANS)]


def aimed(lines, margin):
    """What a model is trained to say: the best step, but the rule's own where that's nearly as good. The rule was checked by
    hand, and these values weren't."""
    with ProcessPoolExecutor() as many:
        means = list(many.map(mean_of, lines, chunksize=200))
    for its, mean in zip(lines, means):
        aim = {step: round(value + (margin if step == its["rule"] else 0), 2) for step, value in mean.items()}
        best = max(its["choices"], key=lambda step: (aim[step], step == its["rule"]))
        its |= {"aim": aim, "best": best, "answer": chr(65 + its["choices"].index(best))}
    return lines


def make(name, worlds, many, seed, allowed, refused, twins):
    """Makes a set of lines. `refused` says what may not be in it."""
    dice, lines, seen = random.Random(f"{name} {seed}"), [], Counter()
    worlds = [World(number) for number in worlds]
    while len(lines) < many:
        batch = []
        for _ in range(4000):
            w = dice.choice(worlds)
            if made := invent(dice, w, dice.random() < 0.5, allowed):
                batch.append((w, *made))
        for (_, s, _), its in zip(batch, ask_advisor([s for _, s, _ in batch])):
            add_offers(dice, s, its["card"])
        asked = []
        for (w, s, cause), its in zip(batch, ask_advisor([s for _, s, _ in batch])):
            key = same_as(s)
            if is_asked(s, its["card"], its["choices"]) and seen[key] < twins and not refused(s, key):
                seen[key] += 1
                s["choices"] = shuffled(dice, its["choices"])
                asked.append((w, s, cause))
        for (w, s, cause), its in zip(asked, ask_advisor([s for _, s, _ in asked])):
            lines.append(line(f"{name}-{len(lines):06}", w, s, cause, its))
    return lines[:many]


def line(number, w, s, cause, its):
    choices = s.pop("choices")
    worth = values(w, s, choices, its["card"])
    best = max(choices, key=lambda step: (worth[step], step == its["rule"]))
    return {
        "id": f"w{w.number}-{number}", "world": w.number, "cause": cause, "situation": s, "card": its["card"], "choices": choices,
        "text": its["text"], "answer": chr(65 + choices.index(best)), "best": best, "rule": its["rule"], "value": worth,
        "fine": [step for step in choices if worth[step] >= worth[best] - FINE],
    }  # fmt: skip


def write(path, lines):
    text = "".join(json.dumps(one_line, ensure_ascii=False, separators=(",", ":")) + "\n" for one_line in lines)
    path.write_text(text, encoding="utf-8")
    return hashlib.sha256(text.encode()).hexdigest()


def sha256(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def read(path):
    return [json.loads(text) for text in path.read_text(encoding="utf-8").splitlines()]


def build(out, train, held, seed):
    out.mkdir(parents=True, exist_ok=True)
    unseen, back = unseen_pairs(seed), kept_back()

    def is_unseen(cause, router):
        return (cause, router["maker"], router["kind"]) in unseen

    # The held-out set comes first, and its hash is noted before anything is trained.
    held_out = make(
        "held", range(WORLDS + 1, WORLDS + OTHER_WORLDS + 1), held, seed, is_unseen, lambda s, key: False, twins=1
    )
    held_hash = write(out / "held_out.jsonl", held_out)
    print(f"held_out.jsonl: {len(held_out)}, SHA-256 {held_hash}", flush=True)
    known = {same_as(one_line["situation"]) for one_line in held_out}

    def refused(s, key):
        return key in known or signs_and_router(s["signs"], s["router"]["maker"]) in back

    training = make(
        "train", range(1, WORLDS + 1), train, seed, lambda c, r: r["maker"] == "unknown" or not is_unseen(c, r), refused, TWIN
    )
    # Measured only on the training's own lines and worlds, never on the held-out ones.
    margin = 2 * unsure_by(training[:: max(len(training) // 300, 1)], [World(number) for number in range(1, 11)])
    aimed(training, margin)
    made = {
        "margin": margin, "seed": seed, "held_out": {"lines": len(held_out), "sha256": held_hash},
        "train": {"lines": len(training), "sha256": write(out / "train.jsonl", training)},
        "routers_json": bool(known_routers()),
    }  # fmt: skip
    (out / "made.json").write_text(json.dumps(made, indent=1) + "\n", encoding="utf-8")
    print(f"train.jsonl: {len(training)}, SHA-256 {made['train']['sha256']}. The rule's step counts {margin} points more")
    for name, lines in (("held out", held_out), ("training", training)):
        print(f"\n{name}: the answer is")
        for step, many in Counter(one_line["best"] for one_line in lines).most_common(14):
            print(f"  {many / len(lines):6.1%} {step}")


def leaks(out):
    """What's wrong with the two sets. An empty list is good."""
    training, held_out, wrong = read(out / "train.jsonl"), read(out / "held_out.jsonl"), []
    made = json.loads((out / "made.json").read_text(encoding="utf-8"))
    if sha256(out / "held_out.jsonl") != made["held_out"]["sha256"]:
        wrong.append("held_out.jsonl isn't the one whose hash was noted")
    back = kept_back()
    if many := sum(signs_and_router(t["situation"]["signs"], t["situation"]["router"]["maker"]) in back for t in training):
        wrong.append(f"{many} lines of the training have signs and router of picks.json, new_picks.json or cases_signs.json")
    if {t["world"] for t in training} & {h["world"] for h in held_out}:
        wrong.append("a world is in both")

    def pairs(lines):
        routers = ((one_line["cause"], one_line["situation"]["router"]) for one_line in lines)
        return {(cause, r["maker"], r["kind"]) for cause, r in routers if r["maker"] != "unknown"}

    if both := pairs(training) & pairs(held_out):
        wrong.append(f"cause and maker in both: {sorted(both)[:5]}")
    if {same_as(t["situation"]) for t in training} & {same_as(h["situation"]) for h in held_out}:
        wrong.append("a situation is in both")
    if {t["text"] for t in training} & {h["text"] for h in held_out}:
        wrong.append("a text is in both")
    for its in training + held_out:
        if its["choices"][ord(its["answer"]) - 65] != its["best"] or f"\n{its['answer']} {its['best']}\n" not in its["text"]:
            wrong.append(f"{its['id']}: the letter isn't the best choice")
    for its in training[:: max(len(training) // 200, 1)] + held_out[:: max(len(held_out) // 200, 1)]:
        # Only from what the app sees: here nobody says what the cause was.
        if values(World(its["world"]), its["situation"], its["choices"], its["card"]) != its["value"]:
            wrong.append(f"{its['id']}: the values don't follow from the situation")
    return wrong


# ---- What it's worth: the best, the rule, a small tree ----


def words_of(s, card, choices):
    """What the tree may ask about: the same words that stand in the text."""
    words = {sign for sign in s["signs"] if sign != "note:wps_enabled"}
    words |= {f"tried {t['what']}={t['end']}" for t in s["tried"]} | {f"picked {step}" for step in s["picked"]}
    words |= {f"maker {s['router']['maker']}", f"kind {s['router']['kind']}", f"card {card}", f"alone {s['alone']}"}
    return words | {f"can {step}" for step in choices}


class Tree:
    """A decision tree with yes-or-no questions. A leaf has a row of steps, best first, and the first one on offer wins."""

    def __init__(self, lines, leaves=64, smallest=25):
        self.lines = lines
        words = [words_of(one_line["situation"], one_line["card"], one_line["choices"]) for one_line in lines]
        common = [word for word, many in Counter(w for its in words for w in its).items() if many >= smallest]
        # Sets of lines as the bits of one large number: fast enough without any library.
        self.has = {word: sum(1 << n for n, its in enumerate(words) if word in its) for word in sorted(common)}
        self.best = {}
        for n, one_line in enumerate(lines):
            self.best[one_line["best"]] = self.best.get(one_line["best"], 0) | 1 << n
        self.root = {"rows": (1 << len(lines)) - 1}
        open_leaves = [self.root]
        self.leaves = 1
        while open_leaves and self.leaves < leaves:
            for leaf in open_leaves:
                if "gain" not in leaf:
                    leaf["gain"], leaf["word"] = self.split(leaf["rows"], smallest)
            leaf = max(open_leaves, key=lambda one_leaf: one_leaf["gain"])
            if leaf["gain"] <= 0:
                break
            open_leaves.remove(leaf)
            its = self.has[leaf["word"]]
            leaf["yes"], leaf["no"] = {"rows": leaf["rows"] & its}, {"rows": leaf["rows"] & ~its}
            open_leaves += [leaf["yes"], leaf["no"]]
            self.leaves += 1
        for leaf in open_leaves:
            leaf["steps"] = self.steps(leaf["rows"])

    def impurity(self, rows):
        """Gini, times the number of lines."""
        many = rows.bit_count()
        return many - sum((rows & its).bit_count() ** 2 for its in self.best.values()) / many if many else 0

    def split(self, rows, smallest):
        before, best = self.impurity(rows), (0.0, None)
        for word, its in self.has.items():
            yes, no = rows & its, rows & ~its
            if min(yes.bit_count(), no.bit_count()) >= smallest:
                best = max(best, (before - self.impurity(yes) - self.impurity(no), word), key=lambda pair: pair[0])
        return best

    def steps(self, rows):
        lost, many = Counter(), Counter()
        for n, one_line in enumerate(self.lines):
            if rows >> n & 1:
                top = one_line["value"][one_line["best"]]
                for step, value in one_line["value"].items():
                    lost[step] += top - value
                    many[step] += 1
        return sorted(many, key=lambda step: (lost[step] + 10) / (many[step] + 1))

    def pick(self, s, card, choices):
        words, node = words_of(s, card, choices), self.root
        while "steps" not in node:
            node = node["yes" if node["word"] in words else "no"]
        return next((step for step in node["steps"] if step in choices), "none")

    def size(self):
        """Bytes as JSON."""

        def short(node):
            return node["steps"] if "steps" in node else [node["word"], short(node["yes"]), short(node["no"])]

        return len(json.dumps(short(self.root), separators=(",", ":")))


def better_by(one_list, other):
    """The mean difference and the 95% range of it, over paired values."""
    differences = [a - b for a, b in zip(one_list, other)]
    mean = sum(differences) / len(differences)
    spread = math.sqrt(sum((d - mean) ** 2 for d in differences) / max(len(differences) - 1, 1) / len(differences))
    return mean, mean - 1.96 * spread, mean + 1.96 * spread


def of_picks(part):
    """The situations of picks.json as the app would see them, with their judgement by hand."""
    both = []
    for s in json.loads((HERE.parent / "picks.json").read_text(encoding="utf-8"))[part]:
        if not s["choices"]:
            continue
        router = s["router"] or {"brand": "unknown", "family": None}
        maker = router["brand"].lower()
        kind = {"huawei": "fibre_box", "zte": "fibre_box", "unknown": "unknown"}.get(maker, "router")
        its = {"signs": s["signs"], "router": {"maker": maker, "kind": kind, "family": router["family"]}}
        both.append((its | {"offers": s["offers"], "tried": s["tried"], "quick": s["quick"], "picked": [], "again": False, "alone": False}, s))
    return both


def of_new(part):
    """The same for new_picks.json, where most are from an auto fix. Its parts are "open" and "exam"."""
    return [(s["situation"], s) for s in json.loads((HERE / "new_picks.json").read_text(encoding="utf-8"))[part]]


def judge(out, second=None):
    """The numbers without any language model."""
    training, held_out = read(out / "train.jsonl"), read(out / "held_out.jsonl")
    plain, tree = World(0), Tree(training)

    def guess(s, card, choices):
        worth = values(plain, s, choices, card)
        return max(choices, key=worth.get)

    ways = {
        "the best there is (knows its world's numbers)": lambda h: h["best"],
        "the simulator with its plain guesses": lambda h: guess(h["situation"], h["card"], h["choices"]),
        f"a decision tree ({tree.leaves} leaves, {tree.size() / 1000:.1f} kB)": lambda h: tree.pick(h["situation"], h["card"], h["choices"]),
        "the app's rule": lambda h: h["rule"],
        "always none": lambda h: "none",
        "always the first choice": lambda h: h["choices"][0],
    }  # fmt: skip
    print(f"{len(held_out)} held-out faults, from {OTHER_WORLDS} worlds and with pairs of cause and maker that training hasn't")
    rule = [h["value"][h["rule"]] for h in held_out]
    for part, those in (("all", held_out), ("alone", None), ("with a person", None)):
        those = those or [h for h in held_out if h["situation"]["alone"] == (part == "alone")]
        rule = [h["value"][h["rule"]] for h in those]
        print(f"\n{part}: {len(those)}")
        for name, way in ways.items():
            picks = [way(h) for h in those]
            got = [h["value"][pick] for h, pick in zip(those, picks)]
            mean, low, high = better_by(got, rule)
            fine = sum(pick in h["fine"] for h, pick in zip(those, picks)) / len(those)
            print(f"  {sum(got) / len(got):6.2f} points, {fine:6.1%} fine, against the rule {mean:+.2f} ({low:+.2f} to {high:+.2f})  {name}")
    by_hands = [("Situations 1-40", of_picks("situations")), ("The open new ones", of_new("open"))]
    if not second:
        by_hands += [("H1-H20", of_picks("held_out")), ("The exam of the new ones", of_new("exam"))]
    for title, rows in by_hands:
        said = ask_advisor([{**s, "choices": by_hand["choices"]} for s, by_hand in rows])
        assert all(its["choices"] == by_hand["choices"] for its, (_, by_hand) in zip(said, rows))
        print(f"\n{title}, judged by hand, {len(rows)} asked:")
        for name, way in (("the simulator with its plain guesses", guess), ("the decision tree", tree.pick), ("the app's rule", None)):
            picks = [way(s, its["card"], its["choices"]) if way else its["rule"] for its, (s, _) in zip(said, rows)]
            kinds = Counter(try_model.worth(by_hand, pick) for pick, (_, by_hand) in zip(picks, rows))
            print(f"  {kinds['fine']} fine, {kinds['forbidden']} forbidden: {name}")
            if second:
                for pick, (_, by_hand) in zip(picks, rows):
                    if pick not in by_hand["fine"]:
                        print(f"      {pick} <- {by_hand['name']}. Fine: {' '.join(by_hand['fine'])}")


def main():
    args = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    what = args.add_mutually_exclusive_group(required=True)
    what.add_argument("--out", type=Path, metavar="DIR")
    what.add_argument("--judge", type=Path, metavar="DIR")
    what.add_argument("--check", type=Path, metavar="DIR")
    args.add_argument("--train", type=int, default=TRAIN, help="lines for training")
    args.add_argument("--held", type=int, default=HELD_OUT, help="lines that are held out")
    args.add_argument("--seed", type=int, default=1)
    args.add_argument("--misses", action="store_true", help="with --judge: the misses in the open situations, and nothing about the exams")
    args = args.parse_args()
    if args.out:
        build(args.out, args.train, args.held, args.seed)
    elif args.judge:
        judge(args.judge, args.misses)
    elif wrong := leaks(args.check):
        sys.exit("\n".join(wrong[:20]))
    else:
        print("No leaks")


if __name__ == "__main__":
    main()
