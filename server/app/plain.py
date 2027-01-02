"""The fixed words in plain English, for the owner's page. Only for showing: a word without a line here still works
and is shown as it is. What's allowed comes from our own programs, never from here."""

import re

SIGNS = {
    "on_wifi": "On a Wi-Fi", "off_wifi": "Not on a Wi-Fi", "hotspot": "The Wi-Fi comes from another phone",
    "goal_home": "Wants the internet at home", "goal_mobile": "Wants mobile data", "goal_open": "Hasn't said what to fix",
    "wifi_off": "Wi-Fi is switched off", "home_visible": "A Wi-Fi used before is in sight",
    "others_visible": "Other Wi-Fi networks are in sight", "home_missing": "The usual Wi-Fi isn't in sight",
    "sky_empty": "No Wi-Fi network in sight at all", "told_home_seen": "Says: my Wi-Fi is in the list",
    "told_home_unseen": "Says: my Wi-Fi isn't in the list", "told_at_home": "Says: I'm at home",
    "told_away": "Says: I'm not at home", "told_red": "Says: the LOS light is red",
    "told_no_red": "Says: the LOS light isn't red", "told_no_light": "Says: I can't find the LOS light",
    "told_restarted": "The router was restarted, and it didn't help", "sim_absent": "No SIM card",
    "sim_locked": "The SIM card is locked", "data_off": "Mobile data is switched off", "signal_none": "No mobile signal",
    "signal_weak": "Weak mobile signal", "signal_fine": "Good mobile signal", "internet_down": "Nothing from the internet arrives",
    "portal": "Another page answers in place of the websites", "router_answers": "The router answers",
    "router_silent": "The router answers nothing at all", "router_absent": "Nothing is at the router's address",
    "waited": "The app waited and asked the router again", "just_started": "The router began to answer during the check",
    "wifi_weak": "Weak Wi-Fi signal", "wifi_strong": "Strong Wi-Fi signal", "link_down": "Router: my internet side isn't plugged in",
    "link_up": "Router: my internet side is plugged in", "wan_up": "Router: I'm connected to the company",
    "wan_down": "Router: I have no connection to the company",
    "line_cable_out": "Inside the router: nothing in its internet port",
    "line_login_refused": "Inside the router: the company refused the line's name or password",
    "line_no_answer": "Inside the router: the company doesn't answer",
    "router_dns_bad": "Inside the router: its DNS doesn't work", "company_dns_bad": "Inside the router: the company's DNS doesn't work",
    "router_dhcp_off": "Inside the router: it gives out no addresses", "android_happy": "The phone itself says the internet works",
    "told_dark": "Says: the fibre box has no light at all", "told_dish": "Says: there's a dish on the roof",
    "told_slow": "Says: it's slow", "told_drops": "Says: it cuts out", "told_some": "Says: only some apps or sites don't work",
    "told_this_phone": "Says: only this phone has the trouble", "told_one_place": "Says: it's bad only in one place",
    "told_cant_join": "Says: a device can't join the Wi-Fi", "told_password": "Says: the Wi-Fi refuses the password",
    "told_no_ip": "Says: it joins but gets no address", "told_join_other": "Says: something else happens when joining",
    "told_others_out": "Says: others near have no internet either", "told_only_mine": "Says: others near have internet",
    "told_others_unknown": "Says: I don't know about the others", "told_ended": "Says: the subscription has ended",
    "told_paid": "Says: the subscription is paid", "told_paid_unknown": "Says: I don't know whether it's paid",
    "on_mobile": "The check was about mobile data", "on_5ghz": "On the fast Wi-Fi (5 GHz)", "on_24ghz": "On the far-reaching Wi-Fi (2.4 GHz)",
    "other_band_near": "The same Wi-Fi is there on the other band", "stronger_near": "The same Wi-Fi is there much stronger",
    "line_slow": "The download is slow", "below_plan": "Much slower than the speed paid for",
    "link_slow": "The phone's Wi-Fi link is slower than the speed paid for", "old_port": "The speed stops just below 100 Mbit/s", "far_slow": "The way after the router is slow",
    "router_slow": "The router answers slowly, with a good signal", "many_devices": "15 devices or more in this Wi-Fi",
    "sim_router": "The router works with a SIM card", "dhcp_other": "Another device gives out the addresses",
    "line_just_back": "The line came back a few minutes ago", "phone_busy": "The phone itself is loading a lot",
    "battery_saver": "Battery saver is on", "roaming": "The SIM card is in another company's network",
    "mobile_dead": "The phone's mobile data doesn't work either", "mobile_works": "The phone's mobile data works",
    "exam_hours": "It's a morning in the months of the school exams", "known_home": "This Wi-Fi worked here on other days",
    "router_moved": "The router has another address than before", "router_reset": "The router looks as new: somebody reset it",
    "drops_often": "The line cut out several times in 24 hours", "router_no_sim": "Inside the router: no SIM card",
    "lan_clash": "Inside the router: it and the box use the same addresses", "wifi_schedule": "Inside the router: the Wi-Fi sleeps at set hours",
    "wifi_filter": "Inside the router: a list of devices that may join",
}

PROBLEMS = {
    "phone_airplane_mode": "Airplane mode is on", "phone_not_connected": "The phone is on no network",
    "phone_on_mobile_data": "The phone is on mobile data", "phone_mobile_data_off": "Mobile data is off",
    "wifi_radio_software_off": "Wi-Fi is off", "gateway_not_found": "No address from the router",
    "gateway_unreachable": "The router doesn't answer", "gateway_packet_loss": "Messages to the router get lost",
    "gateway_high_latency": "The router answers slowly", "gateway_high_jitter": "The router answers unevenly",
    "phone_fixed_address": "Address set by hand", "phone_vpn_lock": "An always-on VPN blocks everything",
    "phone_app_blocked": "The phone keeps the app offline", "internet_unreachable": "No internet",
    "ip_pool_near_exhaustion": "Nearly no free addresses", "upnp_sanity_note": "Odd numbers from the router",
    "telnet_open": "Telnet is open", "wifi_channel_recommendation": "A better Wi-Fi channel",
    "dns_not_configured": "No DNS server set", "dns_not_resolving": "Names of websites aren't found (DNS)",
    "phone_private_dns_broken": "Private DNS doesn't work", "proxy_configured": "A proxy is set", "vpn_active": "A VPN is on",
    "pmtu_blackhole": "Large messages get lost", "captive_portal": "The network wants a sign-in",
    "wifi_weak_signal": "The Wi-Fi is weak", "wps_enabled": "WPS is on", "clock_not_synced": "The clock is wrong",
    "throughput_critically_low": "Very slow internet", "phone_android_unsure": "Android isn't sure about this Wi-Fi",
    "phone_data_saver": "Data Saver is on", "phone_wifi_open": "The Wi-Fi has no password",
    "wifi_crowded": "Too many Wi-Fi networks on one channel",
}

WHO = {"phone": "The phone", "router": "The router", "line": "The line", "company": "The internet company",
       "signal": "The mobile signal", "bundle": "The data bundle", "mobile": "The mobile company", "subscription": "The subscription", None: "Nobody"}
SURE = {"certain": "Certain", "probably": "Probably", "unsure": "Not sure"}
PLACES = {"phone": "At the phone", "link": "Between phone and router", "router": "At the router",
          "internet": "Between router and company", "websites": "At the websites", None: "Not shown"}
QUESTIONS = {"goal": "What do you want to fix?", "at_home": "Are you at home?", "home_seen": "Do you see your Wi-Fi?",
             "light": "What colour is the LOS light?", "join": "What happens when you join?",
             "others": "Do others near you have internet?", "paid": "Is the subscription paid?", "trouble": "What is wrong?", None: "No question"}
PICTURES = {"plug_out": "Plug out of the wall, 30 seconds", "plug_in": "Plug into the wall", "wait": "Wait, 2 minutes", "lights": "The router's lights", "los_light": "The LOS light",
            "fibre_wire": "The thin fibre wire", "cable_ends": "Both ends of the wire", "box_power": "Power of the fibre box", "wifi_button": "The router's Wi-Fi button",
            "wifi_list": "The phone's list of networks", "switch": "A switch in the settings", "airplane": "Airplane mode", "sim": "The SIM card", "phone_restart": "Restart the phone",
            "open_place": "A window or an open place", "browser": "Open a website", "call": "Call or write", "closer": "Closer to the router",
            "adapter": "A new power adapter", "forget": "Forget the network, join again", "two_names": "The network's two names",
            "two_phones": "Try it on another phone", "place_router": "A better place for the router", "other_device": "Another device",
            "pay": "Renew the subscription", None: "No drawing"}
TELL = {"company": "The internet company", "mobile": "The mobile company", None: "Nobody"}
SEVERITY = {"critical": "Serious (red)", "warning": "A warning (yellow)"}
STATES = {"new": "New", "later": "Later", "done": "Done", "ignored": "Ignored"}

HELPED = {"app": "The app's repair", "restart": "Restarted the router", "phone_restart": "Restarted the phone",
          "cable": "A wire was loose", "power": "The electricity came back", "company": "The company fixed it",
          "paid": "Paid or renewed", "settings": "Changed a setting", "router_changed": "New router or router setting",
          "itself": "Came back by itself", "other": "Something else", None: "No answer"}
RESULTS = {"solved": "Solved", "unsolved": "Not solved", "unknown": "Not known"}
TRIED = {"wifi_channel": "Gave the router's Wi-Fi another channel", "router_dhcp": "Switched on the router's address server",
         "retest": "Checked again", "restart_router": "Restarted the router with the app",
         "reconnect_line": "Made the router connect again", "router_dns": "Gave the router another DNS",
         "visit_wifi_panel": "Opened the Wi-Fi list",
         "visit_wifi": "Opened Wi-Fi settings", "visit_airplane": "Opened airplane mode", "visit_vpn": "Opened VPN settings",
         "visit_network": "Opened network settings", "visit_date": "Opened date settings",
         "visit_data_usage": "Opened data usage", "visit_mobile": "Opened mobile data settings", "visit_app": "Opened app settings"}
ENDS = {"fixed": "it worked", "already-gone": "was fine already", "not-yet": "not yet", "no-help": "didn't help",
        "unconfirmed": "couldn't tell", "failed": "failed"}
FIELDS = {"all": "must be there", "any": "one of these", "none": "must not be there", "text": "words", "who": "who",
          "sure": "how sure", "finding": "problem", "show": "signs shown", "place": "place in the picture",
          "severity": "how serious", "button": "button", "restart": "router restart", "question": "question", "tell": "message for"}


# What `a2_rules --check-library` says about a card, and what to do about it.
TROUBLE = {
    "needs no signs at all": "has no signs yet. Under “When it's shown”, choose at least one that must be there, or “one of these”.",
    "contradicts itself": "doesn't fit together. If nobody is to blame, “How sure” has to be “Not sure”. A button needs a problem under "
    "“The problem it belongs to”. A router restart needs “No internet” or “Names of websites aren't found” there.",
    "has no words": "has no words yet. Write a title and a meaning, or choose “The problem it belongs to”: then the app uses its own words.",
    "isn't in both languages": "has a text in only one language, or a meaning is missing. Title, meaning and every step need English and Arabic.",
}


def trouble(problem: str) -> tuple[str | None, str]:
    """The card that is meant, if one is, and a sentence that says what to do. What has no line above is shown as it is."""
    found = re.fullmatch(r'card "([a-z_]+)" (.+)', problem, re.DOTALL)
    if found:
        return found[1], TROUBLE.get(found[2], found[2] + ".")
    missing = re.fullmatch(r'the library has no card "([a-z_]+)"', problem)
    if missing:
        return None, f"The card “{missing[1]}” is missing. The app needs it. Get it back with “Go back to these cards” under Versions, or add it anew."
    return None, problem[:1].upper() + problem[1:] + "."


def sign(word: str) -> str:
    kind, _, rest = word.rpartition(":")
    match kind:
        case "":
            return SIGNS.get(word) or word.replace("_", " ")
        case "problem" | "note":
            return PROBLEMS.get(rest) or rest.replace("_", " ")
        case "brand":
            return f"Router brand: {rest.title()}"
        case "family":
            return f"Router family: {rest}"
    return word


def title(card: dict | None, card_id: str | None = None) -> str:
    """How the owner recognises a card. One without words of its own uses those of its problem."""
    if card is None:
        return card_id.replace("_", " ").capitalize() if card_id else "No card fits"
    if card["text"]:
        return card["text"]["title"]["en"]
    if card["question"]:
        return QUESTIONS.get(card["question"], card["question"])
    if card["finding"]:
        return sign(f"problem:{card['finding'][0]}")
    return card["id"]  # Not finished yet.
