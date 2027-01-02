//! Module AI1: what to try next.
//!
//! When the rules aren't sure, or a repair didn't help, this picks one next step, as a
//! technician would who works through a fault: a question whose answer decides, a repair
//! that A3 offers now, a card of A2 that nearly fits, or a full check. If nothing is left it
//! says so, and whom to call. It works on every phone, at once and without internet.
//!
//! It never repairs anything and never says who is to blame: A3 still asks, with all its
//! limits. It only sees A2's signs in fixed words, never a name or an address, and it can
//! only pick from the list that `choices` makes.
//!
//! The picking is one function, `pick`: the situation and the choices go in, one of the
//! choices comes out. A rule written by hand does it. A trial with language models that are
//! small enough for a phone had them pick worse (rust/tests/ai/try_model.py). A better one
//! can take the place of that one function during the auto fix run (`think`), and everything
//! around it stays: it sees the text of `letter`, and only a letter of the list counts.
//!
//! For the auto fix run there's a second, shorter list: `alone` says which steps need nobody,
//! and `pick_alone` takes the first. `letter` writes a situation as the text that a small model
//! gets, and `--prompt` prints it, so that training and the phone use the very same text.
//!
//! VERSION: 0.5.0
//!
//! CHANGELOG
//! 0.6.0 -- A question in words for a model that wasn't trained by us, which can only answer with one of the letters.
//!          On the first real phone Gemma 4 E2B answered the other form with "Based".
//! 0.5.0 -- Three more questions: what happens on joining the Wi-Fi, whether others near have
//!          internet, and whether the subscription still runs. Two more steps in the router for a
//!          run, once A3 offers them: another Wi-Fi channel, and its DHCP server. No wait for a line
//!          that can't come back by itself. The rule is called "rules-2".
//! 0.4.0 -- A new step of `ALONE`, `look:router`: the app signs in to the router and reads how its
//!          line is. What it finds are signs, so the steps after it can be chosen better.
//!          Can ask a model file through Google's LiteRT-LM, which is opened only then (`think`), and
//!          reads its answer (`read_letter`). `--prompt` can ask one too. What the rule picks is the
//!          same as before.
//! 0.3.0 -- The auto fix run uses `alone`. Two more steps that it may take once A3 offers them:
//!          the router connects to the internet company again, and it gets other DNS servers.
//! 0.2.0 -- Knows the steps that the app can take without a person (`ALONE`, `alone`,
//!          `pick_alone`). `--prompt` prints the choices, the rule's pick and the text for a
//!          model, called "letter-1". What the app suggests is the same as before.
//! 0.1.1 -- No whole check is suggested where it can't show anything new. A newer card whose
//!          name only begins like a known one is never picked in its place. `--ask` always
//!          uses the cards in the file.
//! 0.1.0 -- First version. The rule is called "rules-1" in A6 and in a case.

// Other parts of the app load this file too, and none of them uses all of it.
#![allow(dead_code)]

// Only for the program and the tests: whoever loads this file passes on what A2 found.
#[allow(clippy::duplicate_mod)]
#[path = "a2_rules.rs"]
mod a2_rules;

use clap::Parser;
use serde::Deserialize;
use serde_json::{Value, json};
use std::io::{BufRead, BufReader, Read, Write};
use std::process::ExitCode;
use std::sync::LazyLock;

pub const VERSION: &str = "0.6.0";
/// Who picks, for A6 and for a case. Another way of picking gets another name.
pub const PICKER: &str = "rules-2";

/// The pick for "nothing here helps", as a case knows it.
pub const NONE: &str = "none";
const FULL_CHECK: &str = "check:full";
/// A3's action for it is `look_router`. It's no choice for a person, so only `alone` has it.
const LOOK: &str = "look:router";
const MOST_CHOICES: usize = 12;
/// The steps that need nobody, in the order in which the rule takes them. `wait:router` watches
/// a router that is starting, `wait:line` a line that may come back by itself.
/// `do:reconnect_line` has the router end and start its internet connection, `do:router_dns` gives it
/// other servers for names, `do:wifi_channel` a quieter channel for its Wi-Fi, and `do:router_dhcp`
/// lets it give out addresses again. `look:router` only reads how its line is, so it comes before them.
pub const ALONE: [&str; 10] = [
    "wait:router",
    LOOK,
    "do:reconnect_line",
    "do:router_dns",
    "do:wifi_channel",
    "do:router_dhcp",
    "do:restart_router",
    "do:retest",
    FULL_CHECK,
    "wait:line",
];
/// The highest one that A2 takes.
const HIGHEST_VERSION: u32 = 99_999;

/// The cards that are a question or no fault at all, as in `a7_sync::cases::NO_CASE`. A test
/// in manager.rs compares them.
pub const NO_FAULT: [&str; 14] = [
    "choose_goal",
    "ask_at_home",
    "ask_home_seen",
    "away",
    "home_in_sight",
    "used_before_in_sight",
    "home_wifi_off",
    "airplane",
    "just_started",
    "router_starting",
    "exam_ask",
    "maybe_shutdown",
    "slow_not_now",
    "drops_any",
];
/// These cards only ask, and their questions are choices of their own. Or they say that the app
/// sees nothing wrong, which isn't a step.
const ONLY_ASK: [&str; 7] =
    ["choose_goal", "ask_at_home", "ask_home_seen", "ask_light", "exam_ask", "slow_not_now", "drops_any"];
/// The phone itself keeps the app offline, so nothing is known about what comes after it. The
/// first two never let it through.
const PHONE_BLOCKS: [&str; 3] = ["problem:phone_vpn_lock", "problem:phone_app_blocked", "problem:vpn_active"];
/// A repair that ended like this is over, and the fault is still there.
const DID_NOT_HELP: [&str; 3] = ["no-help", "unconfirmed", "not-yet"];

/// What is known about the fault. For `alone` it's about one run: `tried` and `picked` also hold
/// what the run has done already, and `quick` is also true if something changed since the last check.
pub struct Situation<'a> {
    /// `a2_rules::signs_of`.
    pub signs: &'a [String],
    /// A2's verdict. Only `card`, `who`, `sure` and `tell` are used.
    pub verdict: &'a Value,
    /// The actions that `a3_fix::offers` has at this moment.
    pub offers: &'a [&'a str],
    /// `a2_rules::nearly`.
    pub nearly: &'a [Value],
    /// What was tried about this fault, in this check or an earlier one, oldest first:
    /// [{"what","end"}], as in a case.
    pub tried: &'a [Value],
    /// Whether the last check was a quick one.
    pub quick: bool,
    /// What was picked in the earlier checks of this fault.
    pub picked: &'a [String],
    /// Whether an earlier check of this fault ended with the same card, so that its steps
    /// didn't help.
    pub again: bool,
}

impl Situation<'_> {
    fn holds(&self, sign: &str) -> bool {
        self.signs.iter().any(|s| s == sign)
    }

    fn any(&self, signs: &[&str]) -> bool {
        signs.iter().any(|sign| self.holds(sign))
    }

    fn card(&self) -> &str {
        self.verdict["card"].as_str().unwrap_or_default()
    }

    /// How the last try of this action ended.
    fn end_of(&self, action: &str) -> Option<&str> {
        self.tried.iter().rfind(|t| t["what"] == action)?["end"].as_str()
    }

    /// Whether the last thing that was tried didn't help.
    fn just_failed(&self) -> bool {
        self.tried.last().is_some_and(|t| DID_NOT_HELP.iter().any(|end| t["end"] == *end))
    }

    /// Whether there's a reason to suggest anything: the rules aren't sure or name nobody, or
    /// what they said didn't help.
    fn is_open(&self) -> bool {
        let unsure = self.verdict["sure"] == "unsure" || self.verdict["who"].is_null();
        !self.card().is_empty() && !NO_FAULT.contains(&self.card()) && (unsure || self.just_failed() || self.again)
    }
}

/// What the text of a card says as a fact, beyond its title. A suggested card only nearly fits,
/// so this may never have been seen.
const CARD_SAYS: [(&str, &str); 6] = [
    ("wire_loose", "link_down"),
    ("link_down", "link_down"),
    ("company_up", "wan_up"),
    ("router_gone", "router_absent"),
    ("just_started", "router_answers"),
    ("router_starting", "router_silent"),
];

/// Whether the card's text is true here, so that it may stand under its title.
pub fn is_true(pick: &str, signs: &[String]) -> bool {
    let its = CARD_SAYS.iter().find(|(card, _)| pick.strip_prefix("card:") == Some(card));
    its.is_some_and(|(_, sign)| signs.iter().any(|s| s == sign))
}

/// How sure a pick is. A case has these words too.
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Sure {
    High,
    /// It's only a guess.
    Medium,
}

impl Sure {
    pub fn name(self) -> &'static str {
        match self {
            Sure::High => "high",
            Sure::Medium => "medium",
        }
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct Advice {
    /// One of the choices, or `NONE`: nothing is left to try, and somebody has to be called.
    pub pick: String,
    pub sure: Sure,
    /// Whom to tell about it, if anybody: "company", "mobile", or "owner" if this may be
    /// somebody else's Wi-Fi.
    pub tell: Option<&'static str>,
}

/// The one suggestion for this situation. None: what the rules say is enough.
pub fn advise(s: &Situation) -> Option<Advice> {
    if !s.is_open() {
        return None;
    }
    if let Some((pick, sure)) = pick(s, &choices(s)) {
        let who = pick.strip_prefix("card:").and_then(|id| s.nearly.iter().find(|card| card["id"] == id));
        return Some(Advice { tell: who.and_then(|card| tell_for(&card["who"])), pick, sure });
    }
    // The first time the steps of the verdict are what to do, also after a visit to the
    // settings that wasn't finished. And if the phone itself is the reason, the repair is still
    // there, whatever was tried. Closer to the router there's more to see.
    let more = s.verdict["who"] == "phone" || s.holds("router_silent") && s.holds("wifi_weak");
    let no_help = s.tried.last().is_some_and(|t| t["end"] == "no-help");
    let over = (no_help || s.again) && !more;
    over.then(|| Advice { pick: NONE.into(), sure: Sure::High, tell: whom_to_call(s) })
}

/// What a model picked from `choices`, in place of the rule's own pick. It's only surer than a guess if the
/// rule says the same.
pub fn instead(s: &Situation, rule: &Advice, pick: String) -> Advice {
    if pick == rule.pick {
        return rule.clone();
    }
    let card = pick.strip_prefix("card:").and_then(|id| s.nearly.iter().find(|card| card["id"] == id));
    Advice { tell: card.and_then(|card| tell_for(&card["who"])), pick, sure: Sure::Medium }
}

fn tell_for(who: &Value) -> Option<&'static str> {
    match who.as_str()? {
        "line" | "company" | "subscription" => Some("company"),
        "mobile" | "bundle" => Some("mobile"),
        _ => None,
    }
}

/// Who can help when nothing is left to try.
fn whom_to_call(s: &Situation) -> Option<&'static str> {
    if let Some(known) = ["company", "mobile"].into_iter().find(|to| s.verdict["tell"] == *to) {
        return Some(known);
    }
    if s.verdict["who"] == "subscription" {
        return Some("company");
    }
    if s.holds("goal_mobile") {
        return Some("mobile");
    }
    if s.any(&["hotspot", "portal", "problem:captive_portal"]) {
        return Some("owner");
    }
    let names = s.any(&["problem:dns_not_resolving", "problem:dns_not_configured"]);
    // Whoever brought the internet mostly brought the router too.
    (s.verdict["who"] == "router" || names && !s.holds("off_wifi")).then_some("company")
}

/// What may be picked in this situation: only what can be so and can be done now, and never
/// the same again. At most 12, best kind first, and always `NONE` at the end.
///
/// - `ask:light`, `ask:at_home`, `ask:home_seen`, `ask:join`, `ask:others`, `ask:paid`: a question
///   that isn't answered and that the app can't answer by itself.
/// - `do:` and an action: A3 offers it, and it wasn't tried. If it failed it wasn't done.
///   Suggested and not done until the next check means that the person can't or won't.
/// - `card:` and an id: A2 has it in `nearly`.
/// - `check:full`: the last check was a quick one, and a whole one could see more.
pub fn choices(s: &Situation) -> Vec<String> {
    let mut first: Vec<String> = Vec::new();
    let light_is_known = ["told_red", "told_no_red", "told_no_light", "told_dark", "told_dish"];
    // Somebody's page answers, the router is connected, or the company refused it: then light arrives.
    // One with a SIM card has no such light.
    let light_says_nothing =
        ["hotspot", "portal", "wan_up", "line_login_refused", "lan_clash", "sim_router", "router_no_sim"];
    let line_is_down = ["on_wifi", "router_answers", "internet_down"].iter().all(|sign| s.holds(sign));
    if line_is_down && ![&light_is_known[..], &light_says_nothing, &PHONE_BLOCKS].iter().any(|signs| s.any(signs)) {
        first.push("ask:light".into());
    }
    if s.holds("off_wifi") && s.holds("goal_home") {
        // Whoever sees the Wi-Fi is there.
        let in_sight = s.any(&["home_visible", "told_home_seen"]);
        let joined = ["told_password", "told_no_ip", "told_join_other"];
        if !in_sight && !s.any(&["told_at_home", "told_away"]) && !s.any(&joined) {
            first.push("ask:at_home".into());
        }
        // The app has looked by itself.
        if !s.any(&["told_home_seen", "told_home_unseen", "home_visible", "home_missing"]) {
            first.push("ask:home_seen".into());
        }
        if in_sight && !s.any(&joined) && !s.holds("wifi_off") {
            first.push("ask:join".into());
        }
    }
    // First what can be seen in the house, and then the neighbours.
    // Whoever didn't ask them until the next check can't or won't.
    let fresh = |id: &String| !s.picked.contains(id);
    let seen = s.any(&["told_no_red", "told_no_light", "told_dish", "wan_up", "sim_router"]);
    let others = ["told_others_out", "told_only_mine", "told_others_unknown"];
    // These say already where the fault is, or that there's no line to ask about.
    let known_cause = [
        "told_red",
        "told_dark",
        "link_down",
        "line_cable_out",
        "line_login_refused",
        "router_no_sim",
        "lan_clash",
        "router_reset",
        "told_ended",
        "hotspot",
        "portal",
    ];
    if line_is_down && seen && !s.any(&others) && !s.any(&known_cause) && !s.any(&PHONE_BLOCKS) {
        first.extend(Some("ask:others".to_string()).filter(fresh));
    }
    let about_the_bill = line_is_down && s.any(&["told_only_mine", "line_login_refused"])
        || s.holds("on_wifi") && s.holds("portal") && s.holds("known_home");
    if about_the_bill
        && !s.any(&[
            "told_ended",
            "told_paid",
            "told_paid_unknown",
            "told_red",
            "told_dark",
            "hotspot",
            "line_cable_out",
        ])
        && !s.any(&PHONE_BLOCKS)
    {
        first.extend(Some("ask:paid".to_string()).filter(fresh));
    }
    let done =
        |action: &str| action == "look_router" || s.tried.iter().any(|t| t["what"] == action && t["end"] != "failed");
    first.extend(s.offers.iter().filter(|action| !done(action)).map(|action| format!("do:{action}")).filter(fresh));

    let mut last: Vec<String> = Vec::new();
    // If it's certain, or if the phone keeps the app offline, a whole check sees no more.
    let more_to_see = s.quick && s.verdict["sure"] != "certain" && !s.any(&PHONE_BLOCKS[..2]);
    last.extend(more_to_see.then(|| FULL_CHECK.to_string()).filter(fresh));
    last.push(NONE.into());

    // A check after a restart comes after the wait.
    let waited = s.tried.iter().any(|t| t["what"] == "restart_router" && t["end"] == "no-help");
    let fits = |id: &&str| !ONLY_ASK.contains(id) && !(waited && ["just_started", "router_starting"].contains(id));
    if s.verdict["sure"] != "certain" {
        let room = MOST_CHOICES.saturating_sub(first.len() + last.len());
        let cards = s.nearly.iter().filter_map(|card| card["id"].as_str()).filter(fits);
        first.extend(cards.map(|id| format!("card:{id}")).filter(fresh).take(room).collect::<Vec<_>>());
    }
    first.extend(last);
    first
}

/// Picks one of the choices. None: nothing here helps.
///
/// This is `by_hand` in rust/tests/ai/try_model.py, step by step. A test compares the two.
pub fn pick(s: &Situation, choices: &[String]) -> Option<(String, Sure)> {
    // Any repair, but only the very card: a newer one can have a name that begins like it.
    let is = |choice: &str, wanted: &str| choice == wanted || wanted == "do:" && choice.starts_with(wanted);
    let first_of = |wanted: &[&str]| wanted.iter().find_map(|w| choices.iter().find(|c| is(c, w))).cloned();
    let sure = |pick: Option<String>| pick.map(|pick| (pick, Sure::High));
    let guess = |pick: Option<String>| pick.map(|pick| (pick, Sure::Medium));

    // A question or a repair that's left comes first, and a repair doesn't need an answer first.
    let first = ["ask:light", "ask:at_home", "ask:home_seen", "ask:join", "do:"];
    if let Some(best) = sure(first_of(&first)) {
        return Some(best);
    }
    // A router that was restarted a moment ago gets its two minutes.
    if matches!(s.end_of("restart_router"), Some("not-yet" | "unconfirmed"))
        && let Some(best) = guess(first_of(&["card:just_started", "card:router_starting"]))
    {
        return Some(best);
    }
    if let Some(best) = sure(first_of(&["ask:others", "ask:paid"])) {
        return Some(best);
    }
    // Look properly, unless a repair has already shown that it's no slip.
    if !s.tried.iter().any(|t| t["end"] == "no-help")
        && let Some(best) = sure(first_of(&[FULL_CHECK]))
    {
        return Some(best);
    }
    // With a weak signal the silence says nothing about the router.
    if s.holds("router_silent") && s.holds("wifi_weak") {
        return None;
    }
    // The router is connected to the company, so what doesn't answer, or answers with a page of
    // its own, comes after it.
    if s.holds("wan_up")
        && let Some(best) = guess(first_of(&["card:company_up"]))
    {
        return Some(best);
    }
    // What can be looked at in the house, then the company if there's no light that could tell.
    if s.any(&["told_no_red", "told_no_light"])
        && let Some(best) = guess(first_of(&["card:wire_loose", "card:link_down"]))
    {
        return Some(best);
    }
    if s.holds("told_no_light")
        && let Some(best) = guess(first_of(&["card:company_up"]))
    {
        return Some(best);
    }
    guess(first_of(&["card:router_gone"]).filter(|_| s.holds("told_restarted")))
}

/// What the auto fix run may do now without a person: each step of `ALONE` at most once, in that
/// order, and always `NONE` at the end.
///
/// Whether a run makes sense at all is for the manager to say: on another network, or with a cut
/// fibre, it starts none. `offers` must only hold what goes to the router if its password is there.
pub fn alone(s: &Situation) -> Vec<String> {
    // As in `choices`, one that failed wasn't done. A step of this run is in `picked` too.
    let done = |action: &str| s.tried.iter().any(|t| t["what"] == action && t["end"] != "failed");
    let offered = |action: &str| s.offers.contains(&action) && !done(action);
    let can = |step: &&str| match *step {
        "wait:router" => {
            s.holds("router_silent") || s.card() == "just_started" || s.end_of("restart_router") == Some("unconfirmed")
        }
        LOOK => s.offers.contains(&"look_router"),
        _ if step.starts_with("do:") => offered(&step[3..]),
        // While the phone keeps the app offline, a whole check sees no more.
        FULL_CHECK => s.quick && !s.any(&PHONE_BLOCKS[..2]),
        // Without light nothing comes back in two minutes, and a VPN, a hotspot or somebody's
        // page say nothing about the line at home.
        "wait:line" => {
            ["internet_down", "on_wifi", "router_answers"].iter().all(|sign| s.holds(sign))
                && !s.any(&["told_red", "told_dark", "told_ended", "router_reset", "hotspot", "portal"])
                && !s.any(&PHONE_BLOCKS)
        }
        _ => false,
    };
    let fresh = |step: &&str| !s.picked.iter().any(|picked| picked == step);
    ALONE.into_iter().filter(fresh).filter(can).chain([NONE]).map(String::from).collect()
}

/// Picks one of these steps: the first that `ALONE` has. None: nothing is left to do alone.
pub fn pick_alone(_s: &Situation, choices: &[String]) -> Option<String> {
    ALONE.iter().find(|step| choices.iter().any(|choice| choice == *step)).map(|step| step.to_string())
}

// ---- The text for a model ----

/// The name of the form that `letter` writes. Whoever changes a letter of it gives it a new name,
/// because a model only understands the one that it was trained with.
pub const SPEAKS: &str = "letter-1";
/// What the router is, for `letter`. router.rs says it.
pub const KINDS: [&str; 4] = ["fibre_box", "router", "sim_router", UNKNOWN];
pub const UNKNOWN: &str = "unknown";

/// The situation as a small model gets it: only fixed words, and a letter for every choice. Its
/// answer is one of the letters. `maker` is a word of A7's `BRANDS` in small letters, or `UNKNOWN`,
/// `kind` one of `KINDS`, and `by_itself` whether the choices are those of `alone`.
pub fn letter(s: &Situation, maker: &str, kind: &str, choices: &[String], by_itself: bool) -> String {
    let list = |words: Vec<String>| if words.is_empty() { NONE.to_string() } else { words.join(" ") };
    let is_router = |sign: &&String| sign.starts_with("brand:") || sign.starts_with("family:");
    let mut signs: Vec<String> = s.signs.iter().filter(|sign| !is_router(sign)).cloned().collect();
    signs.sort();
    signs.dedup();
    let word = |value: &Value| value.as_str().unwrap_or(UNKNOWN).to_string();
    let rule = if s.card().is_empty() { vec![] } else { vec![word(&s.verdict["card"]), word(&s.verdict["sure"])] };
    let tried = s.tried.iter().map(|t| format!("{}={}", word(&t["what"]), word(&t["end"]))).collect();
    let lines = choices.iter().zip('A'..='Z').map(|(choice, letter)| format!("{letter} {choice}\n"));
    format!(
        "TASK {}\nSIGNS {}\nROUTER {maker} {kind}\nRULE {}\nTRIED {}\nPICKED {}\nCHOICES\n{}ANSWER\n",
        if by_itself { "alone" } else { "person" },
        list(signs),
        list(rule),
        list(tried),
        list(s.picked.to_vec()),
        lines.collect::<String>(),
    )
}

/// The same for a model that wasn't trained by us, such as Gemma 4 E2B: in whole sentences, with what it has to do.
/// It would answer `letter` with a sentence, so the library is also told to let only the letters through.
pub const WORDS: &str = "words-1";

const TASK: &str = "You help a phone app find out why the internet does not work. Choose exactly one next step from CHOICES. \
    Use only the facts given. Prefer, in this order: a question whose answer decides between the remaining causes; a repair \
    that has not been tried; a card that fits the facts. Do not repeat what was tried. Choose the last one if nothing fits. \
    TESTED ADVICE names the step that the app's tested rules would take. It is usually right: choose another step only if a \
    fact clearly speaks against it. Answer only with the letter of the step.";

fn in_words(facts: &[String], rules: &str, tried: &str, advice: &str, choices: &[String]) -> String {
    let facts: String = facts.iter().map(|fact| format!("- {fact}\n")).collect();
    let choices: String = choices.iter().zip('A'..='Z').map(|(step, letter)| format!("{letter}: {step}\n")).collect();
    format!(
        "{TASK}\n\nFACTS:\n{facts}THE RULES SAY: {rules}\nTRIED: {tried}\nCHOICES:\n{choices}TESTED ADVICE: {advice}\n"
    )
}

/// `letter` in words. What has no words yet stands there as the app calls it.
fn words(s: &Situation, maker: &str, kind: &str, choices: &[String], by_itself: bool) -> String {
    static ITS: LazyLock<(Value, Value)> = LazyLock::new(|| {
        let read = |text: &str| serde_json::from_str(text).unwrap_or_default();
        let cards: Value = read(a2_rules::BUILT_IN);
        let card = |card: &Value| Some((card["id"].as_str()?.to_string(), card["text"].clone()));
        let cards = cards["cards"].as_array().into_iter().flatten().filter_map(card).collect();
        (read(include_str!("data/ai_words.json")), Value::Object(cards))
    });
    let (all, cards) = &*ITS;
    let plain = |word: &str| word.replace(['_', ':'], " ");
    let of = |list: &str, word: &str| all[list][word].as_str().map_or_else(|| plain(word), String::from);
    let title = |id: &str| cards[id]["title"]["en"].as_str().map_or_else(|| plain(id), String::from);
    let is_router = |sign: &str| sign.starts_with("brand:") || sign.starts_with("family:");
    let mut facts: Vec<String> = Vec::new();
    for sign in s.signs.iter().filter(|sign| !is_router(sign)) {
        let fact = match sign.split_once(':') {
            Some((_, rule)) if all["signs"][sign].is_null() => format!("Seen: {}.", plain(rule)),
            _ => of("signs", sign),
        };
        if !facts.contains(&fact) {
            facts.push(fact);
        }
    }
    if maker != UNKNOWN {
        facts.push(format!("Router: {maker} ({}).", plain(kind)));
    }
    let word = |value: &Value| value.as_str().unwrap_or(UNKNOWN).to_string();
    let tried = s
        .tried
        .iter()
        .map(|t| format!("{} ({})", of("steps", &format!("do:{}", word(&t["what"]))), of("ends", &word(&t["end"]))));
    let tried =
        tried.chain(s.picked.iter().map(|step| format!("{} (suggested, nothing came of it)", of("steps", step))));
    let tried: Vec<String> = tried.collect();
    let step = |choice: &String| match choice.strip_prefix("card:") {
        Some(id) => format!("{}. {}", title(id), cards[id]["meaning"]["en"].as_str().unwrap_or_default()),
        None => of("steps", choice),
    };
    // Asked without it, Gemma 4 E2B found a good step in 38 of 85 situations, and the rule in 78.
    let advice = if by_itself { pick_alone(s, choices) } else { pick(s, choices).map(|(step, _)| step) };
    in_words(
        &facts,
        &if s.card().is_empty() {
            "nothing".into()
        } else {
            format!("{} ({})", title(s.card()), word(&s.verdict["sure"]))
        },
        &if tried.is_empty() { "nothing".into() } else { tried.join("; ") },
        &advice.as_ref().map_or_else(|| of("steps", NONE), step),
        &choices.iter().map(step).collect::<Vec<_>>(),
    )
}

/// The question in the form that this model speaks.
pub fn question(form: &str, s: &Situation, its: (&str, &str), choices: &[String], by_itself: bool) -> String {
    if form == WORDS { words(s, its.0, its.1, choices, by_itself) } else { letter(s, its.0, its.1, choices, by_itself) }
}

// ---- The model itself ----
// A file that the person has loaded, and Google's LiteRT-LM that reads it. On a phone this runs in a
// process of its own (AiService.java): if the library crashes, only that process ends. A model never
// sees or says anything but the text of `letter` and one of its letters.

/// How many parts of a word, at most, the question and the answer can have. Our own model's file is made for it.
const MODEL_TOKENS: i32 = 1024;
const WORDS_TOKENS: i32 = 2048;
const MODEL_THREADS: i32 = 4;

/// The pick that this answer stands for. None: it isn't exactly one letter of the list.
pub fn read_letter(answer: &str, choices: &[String]) -> Option<String> {
    let mut letters = answer.trim().chars();
    let (Some(letter), None) = (letters.next(), letters.next()) else { return None };
    let place = ('A'..='Z').position(|its| its == letter)?;
    choices.get(place).cloned()
}

/// One question of the trial: its text, its choices, and the only right one if there's just one.
pub type Tested = (String, Vec<String>, Option<&'static str>);

/// Two questions to see whether a model works on this phone. One that can only answer with a letter has to find
/// the right one in both orders, or its letters would say nothing.
pub fn trial(form: &str) -> [Tested; 2] {
    if form == WORDS {
        let steps = [("on", "Switch the router on."), ("shoes", "Buy new shoes.")];
        let facts = ["The phone finds no Wi-Fi.", "The router is switched off."].map(String::from);
        let ask = |steps: [(&str, &str); 2]| {
            let steps_in_words = steps.map(|(_, step)| step.into());
            let text = in_words(&facts, "The router is off (certain)", "nothing", "none given", &steps_in_words);
            (text, steps.map(|(name, _)| name.to_string()).to_vec(), Some("on"))
        };
        return [ask(steps), ask([steps[1], steps[0]])];
    }
    let signs = ["internet_down", "on_wifi", "router_answers", "told_no_light", "wifi_strong"].map(String::from);
    let s = Situation {
        signs: &signs,
        verdict: &json!({"card": "line_or_company", "sure": "unsure"}),
        offers: &[],
        nearly: &[],
        tried: &[json!({"what": "restart_router", "end": "no-help"})],
        quick: true,
        picked: &[],
        again: false,
    };
    let choices = alone(&s);
    let mut other_way = choices.clone();
    other_way.reverse();
    [choices, other_way].map(|choices| (letter(&s, "huawei", "fibre_box", &choices, true), choices, None))
}

/// Asks a model: {"library","model","cache","text","form","choices"}, where `choices` says how many there are. The library is the path of liblitert-lm.so, the
/// cache a folder in which it keeps what makes the next start quicker. Gives
/// {"answer":"B","load_ms":850,"answer_ms":120}, or {"error"}. The model stays loaded for the next question.
pub fn think(job: &str) -> String {
    let ask = |job: &Value| -> Result<Value, String> {
        let word = |key: &str| job[key].as_str().ok_or(format!("{key} is missing"));
        let most = job["choices"].as_u64().unwrap_or(0).clamp(1, 26) as u8;
        // A regular expression.
        let only = (job["form"] == WORDS).then(|| format!("[A-{}]", char::from(b'A' + most - 1)));
        litert::ask(word("library")?, word("model")?, word("cache")?, word("text")?, only.as_deref())
    };
    let said = serde_json::from_str(job).map_err(|e| e.to_string()).and_then(|job| ask(&job));
    said.unwrap_or_else(|e| json!({"error": e})).to_string()
}

#[cfg(not(unix))]
mod litert {
    pub fn ask(_: &str, _: &str, _: &str, _: &str, _: Option<&str>) -> Result<serde_json::Value, String> {
        Err("there is no library for this system".into())
    }
}

/// The few functions of LiteRT-LM 0.21.0 that are needed. The library isn't linked but opened when
/// it's used, so that the app also starts without it. Their names and arguments are those of `_ffi.py` in
/// Google's Python package of the same version.
#[cfg(unix)]
mod litert {
    use super::{MODEL_THREADS, MODEL_TOKENS, WORDS_TOKENS};
    use serde_json::{Value, json};
    use std::ffi::{CStr, CString, c_char, c_float, c_int, c_void};
    use std::ptr::null_mut;
    use std::sync::{Mutex, PoisonError};
    use std::time::Instant;

    unsafe extern "C" {
        fn dlopen(file: *const c_char, mode: c_int) -> *mut c_void;
        fn dlsym(library: *mut c_void, name: *const c_char) -> *mut c_void;
    }
    const NOW: c_int = 2;
    const SILENT: c_int = 1000;
    const TOP_K: c_int = 1;
    /// What holds an answer to a form, and that the form is a regular expression.
    const LL_GUIDANCE: c_int = 1;
    const REGEX: c_int = 1;

    type Handle = *mut c_void;

    #[derive(Clone, Copy)]
    struct Library(Handle);

    /// Calls a function by its name. All of them answer 0 if it went well.
    macro_rules! call {
        ($library:expr, $name:literal, $($argument:expr => $kind:ty),*) => {{
            // SAFETY: the types are those of the library's own version 0.21.0, and check_apk.sh makes
            // sure that the app has just that one.
            let code = unsafe {
                let its: unsafe extern "C" fn($($kind),*) -> c_int = std::mem::transmute($library.find($name)?);
                its($($argument),*)
            };
            if code == 0 { Ok(()) } else { Err(format!("{}: {code} {}", $name, $library.last_error())) }
        }};
    }

    /// Something that the library has made. It goes when it isn't needed any more.
    struct Made {
        its: Handle,
        delete: unsafe extern "C" fn(Handle),
    }

    impl Drop for Made {
        fn drop(&mut self) {
            // SAFETY: the library made it, and nobody else deletes it.
            unsafe { (self.delete)(self.its) }
        }
    }

    impl Library {
        fn open(path: &str) -> Result<Library, String> {
            let name = text(path)?;
            // SAFETY: the text ends with a zero.
            let library = unsafe { dlopen(name.as_ptr(), NOW) };
            if library.is_null() { Err("the library can't be opened".into()) } else { Ok(Library(library)) }
        }

        fn find(self, name: &str) -> Result<Handle, String> {
            let its = text(name)?;
            // SAFETY: the library is open, and the text ends with a zero.
            let found = unsafe { dlsym(self.0, its.as_ptr()) };
            if found.is_null() { Err(format!("the library has no {name}")) } else { Ok(found) }
        }

        fn last_error(self) -> String {
            let Ok(found) = self.find("litert_lm_get_last_error_message") else { return String::new() };
            // SAFETY: it takes nothing, and gives a text that stays until the next call, or null.
            unsafe {
                let its: unsafe extern "C" fn() -> *const c_char = std::mem::transmute(found);
                let said = its();
                if said.is_null() { String::new() } else { CStr::from_ptr(said).to_string_lossy().into_owned() }
            }
        }

        fn made(self, its: Handle, delete: &str) -> Result<Made, String> {
            let found = self.find(delete)?;
            if its.is_null() {
                return Err(format!("nothing was made for {delete}"));
            }
            // SAFETY: every `..._delete` takes one handle and gives nothing.
            Ok(Made { its, delete: unsafe { std::mem::transmute::<Handle, unsafe extern "C" fn(Handle)>(found) } })
        }
    }

    fn text(its: &str) -> Result<CString, String> {
        CString::new(its).map_err(|_| "a zero in a text".into())
    }

    struct Engine {
        model: String,
        library: Library,
        its: Made,
    }

    // SAFETY: it's only used with the lock below, by one thread at a time.
    unsafe impl Send for Engine {}

    static LOADED: Mutex<Option<Engine>> = Mutex::new(None);

    fn load(library: &str, model: &str, cache: &str, tokens: c_int) -> Result<Engine, String> {
        let library = Library::open(library)?;
        call!(library, "litert_lm_set_min_log_level", SILENT => c_int)?;
        let (path, cpu, cache) = (text(model)?, text("cpu")?, text(cache)?);
        let (none, mut settings) = (std::ptr::null::<c_char>(), null_mut());
        call!(library, "litert_lm_engine_settings_create", path.as_ptr() => *const c_char, cpu.as_ptr() => *const c_char,
            none => *const c_char, none => *const c_char, &mut settings => *mut Handle)?;
        let settings = library.made(settings, "litert_lm_engine_settings_delete")?;
        call!(library, "litert_lm_engine_settings_set_max_num_tokens", settings.its => Handle, tokens => c_int)?;
        call!(library, "litert_lm_engine_settings_set_num_threads", settings.its => Handle, MODEL_THREADS => c_int)?;
        call!(library, "litert_lm_engine_settings_set_cache_dir", settings.its => Handle, cache.as_ptr() => *const c_char)?;
        let mut engine = null_mut();
        call!(library, "litert_lm_engine_create", settings.its => Handle, &mut engine => *mut Handle)?;
        Ok(Engine { model: model.into(), library, its: library.made(engine, "litert_lm_engine_delete")? })
    }

    impl Engine {
        /// One question in the user's turn of the model's own form, and the likeliest answer. Like the trial in
        /// rust/tests/ai/try_model.py: one part of a word at most. `only`: nothing else may be said.
        fn answer(&self, question: &str, only: Option<&str>) -> Result<String, String> {
            let library = self.library;
            let mut sampler = null_mut();
            call!(library, "litert_lm_sampler_params_create", TOP_K => c_int, &mut sampler => *mut Handle)?;
            let sampler = library.made(sampler, "litert_lm_sampler_params_delete")?;
            call!(library, "litert_lm_sampler_params_set_top_k", sampler.its => Handle, 1 => c_int)?;
            call!(library, "litert_lm_sampler_params_set_temperature", sampler.its => Handle, 0.0 => c_float)?;
            let mut session = null_mut();
            call!(library, "litert_lm_session_config_create", &mut session => *mut Handle)?;
            let session = library.made(session, "litert_lm_session_config_delete")?;
            call!(library, "litert_lm_session_config_set_sampler_params", session.its => Handle, sampler.its => Handle)?;
            let mut config = null_mut();
            call!(library, "litert_lm_conversation_config_create", &mut config => *mut Handle)?;
            let config = library.made(config, "litert_lm_conversation_config_delete")?;
            call!(library, "litert_lm_conversation_config_set_session_config", config.its => Handle, session.its => Handle)?;
            if only.is_some() {
                call!(library, "litert_lm_conversation_config_set_enable_constrained_decoding", config.its => Handle, true => bool)?;
                call!(library, "litert_lm_conversation_config_set_constraint_provider", config.its => Handle, LL_GUIDANCE => c_int)?;
            }
            let mut talk = null_mut();
            call!(library, "litert_lm_conversation_create", self.its.its => Handle, config.its => Handle, &mut talk => *mut Handle)?;
            let talk = library.made(talk, "litert_lm_conversation_delete")?;
            let mut limits = null_mut();
            call!(library, "litert_lm_conversation_optional_args_create", &mut limits => *mut Handle)?;
            let limits = library.made(limits, "litert_lm_conversation_optional_args_delete")?;
            call!(library, "litert_lm_conversation_optional_args_set_max_output_tokens", limits.its => Handle, 1 => c_int)?;
            if let Some(only) = only {
                let only = text(only)?;
                call!(library, "litert_lm_conversation_optional_args_set_constraint", limits.its => Handle, REGEX => c_int,
                    only.as_ptr() => *const c_char)?;
            }

            let message = json!({"role": "user", "content": [{"type": "text", "text": question}]});
            let (message, context) = (text(&message.to_string())?, text("{}")?);
            let mut said = null_mut();
            call!(library, "litert_lm_conversation_send_message", talk.its => Handle, message.as_ptr() => *const c_char,
                context.as_ptr() => *const c_char, limits.its => Handle, &mut said => *mut Handle)?;
            let said = library.made(said, "litert_lm_json_response_delete")?;
            let mut words: *const c_char = std::ptr::null();
            call!(library, "litert_lm_json_response_get_string", said.its => Handle, &mut words => *mut *const c_char)?;
            if words.is_null() {
                return Err("an empty answer".into());
            }
            // SAFETY: the library's text stays as long as `said`.
            let words = unsafe { CStr::from_ptr(words) }.to_string_lossy();
            let words: Value = serde_json::from_str(&words).map_err(|e| format!("the answer isn't JSON: {e}"))?;
            let parts = words["content"].as_array().into_iter().flatten();
            Ok(parts.filter_map(|part| part["text"].as_str()).collect())
        }
    }

    pub fn ask(library: &str, model: &str, cache: &str, question: &str, only: Option<&str>) -> Result<Value, String> {
        let mut loaded = LOADED.lock().unwrap_or_else(PoisonError::into_inner);
        let start = Instant::now();
        if loaded.as_ref().is_none_or(|engine| engine.model != model) {
            *loaded = None; // Never two in the memory.
            *loaded = Some(load(library, model, cache, if only.is_some() { WORDS_TOKENS } else { MODEL_TOKENS })?);
        }
        let ready = Instant::now();
        let engine = loaded.as_ref().ok_or("no model")?;
        // It was trained without the last new line.
        let answer = engine.answer(question.trim(), only)?;
        let ms = |from: Instant, to: Instant| to.duration_since(from).as_millis() as u64;
        Ok(json!({"answer": answer, "load_ms": ms(start, ready), "answer_ms": ms(ready, Instant::now())}))
    }
}

// ---- The program: options and printing ----

/// What to try next (Module AI1): picks the next step from a fixed list
#[derive(Parser)]
#[command(name = "ai1_advisor", version = VERSION)]
struct Args {
    /// Pick for {"signs":[...],"cards":"/path/of/cards.json"} in this file, or in another
    /// program's output with "-". Prints {"pick":"card:company_up","sure":"high"}, or null for both
    #[arg(long, value_name = "PATH", required_unless_present_any = ["prompt", "trial"], conflicts_with = "prompt")]
    ask: Option<String>,

    /// For training a model: reads situations, one a line, from this file or with "-" from another
    /// program, and prints for each one what the app would: {"card","choices","rule","text"}.
    /// rust/tests/ai/prompts.jsonl shows what goes in and out
    #[arg(long, value_name = "PATH")]
    prompt: Option<String>,

    /// With --prompt: also ask this model (a .litertlm file), as the app does on a phone. Adds {"said","pick"}
    #[arg(long, value_name = "FILE", requires = "library")]
    model: Option<String>,

    /// LiteRT-LM for this computer: liblitert-lm.so from the Python package litert-lm-api 0.21.0
    #[arg(long, value_name = "FILE", requires = "model")]
    library: Option<String>,

    /// With --prompt: the form of the question, as `speaks` in data/models.json
    #[arg(long, value_name = "FORM", default_value = SPEAKS, value_parser = [SPEAKS, WORDS])]
    form: String,

    /// Ask --model the two questions with which the app finds out whether it's ready. Fails if it isn't
    #[arg(long, requires = "model", conflicts_with_all = ["ask", "prompt"])]
    trial: bool,
}

/// A situation as `--prompt` reads it. Only the signs have to be there.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Asked {
    signs: Vec<String>,
    #[serde(default)]
    router: AskedRouter,
    /// Actions of A3, such as "restart_router".
    #[serde(default)]
    offers: Vec<String>,
    #[serde(default)]
    tried: Vec<AskedStep>,
    #[serde(default)]
    quick: bool,
    #[serde(default)]
    picked: Vec<String>,
    #[serde(default)]
    again: bool,
    /// Whether the app is to go on by itself.
    #[serde(default)]
    alone: bool,
    /// The very choices that this program gave, in another order, to get the text with them.
    choices: Option<Vec<String>>,
}

#[derive(Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct AskedRouter {
    maker: Option<String>,
    kind: Option<String>,
    family: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct AskedStep {
    what: String,
    end: String,
}

/// One line of `--prompt`. The cards are those that this program was built with.
fn prompt(line: &str, form: &str) -> Result<Value, String> {
    static SURE: LazyLock<Vec<(String, Value)>> = LazyLock::new(|| {
        let library: Value = serde_json::from_str(a2_rules::BUILT_IN).unwrap_or_default();
        let cards = library["cards"].as_array().into_iter().flatten();
        cards.filter_map(|card| Some((card["id"].as_str()?.to_string(), card["sure"].clone()))).collect()
    });
    let asked: Asked = serde_json::from_str(line).map_err(|e| format!("this isn't a situation: {e}"))?;
    // A mistake in a training program must not get into the texts.
    let is_sign = |sign: &str| {
        let problem = sign.strip_prefix("problem:").or(sign.strip_prefix("note:"));
        problem.map_or(a2_rules::SIGNS.contains(&sign), |rule| a2_rules::PROBLEMS.contains(&rule))
    };
    if let Some(sign) = asked.signs.iter().find(|sign| !is_sign(sign)) {
        return Err(format!("A2 has no sign {sign:?}"));
    }
    let maker = asked.router.maker.as_deref().unwrap_or(UNKNOWN);
    let kind = asked.router.kind.as_deref().unwrap_or(UNKNOWN);
    let steps = asked.tried.iter().flat_map(|t| [&t.what, &t.end]);
    let words = asked.offers.iter().chain(&asked.picked).chain(steps).map(String::as_str).chain([maker]);
    let is_word = |word: &str| {
        !word.is_empty() && word.chars().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || "_-:".contains(c))
    };
    if let Some(word) = words.into_iter().find(|word| !is_word(word)) {
        return Err(format!("{word:?} isn't a word of the app"));
    }
    if !KINDS.contains(&kind) {
        return Err(format!("there is no kind of router {kind:?}"));
    }

    // As in `a2_rules::signs_of`: a card can ask for the router.
    let mut signs = asked.signs;
    signs.extend(a2_rules::BRANDS.contains(&maker).then(|| format!("brand:{maker}")));
    if let Some(family) = asked.router.family {
        if !a2_rules::FAMILIES.contains(&family.as_str()) {
            return Err(format!("there is no family of routers {family:?}"));
        }
        signs.push(format!("family:{family}"));
    }
    let card = a2_rules::choose(&signs);
    let sure = SURE.iter().find(|(id, _)| card.as_ref() == Some(id)).map(|(_, sure)| sure);
    let verdict = json!({"card": card, "sure": sure});
    let tried: Vec<Value> = asked.tried.iter().map(|t| json!({"what": t.what, "end": t.end})).collect();
    let s = Situation {
        signs: &signs,
        verdict: &verdict,
        offers: &asked.offers.iter().map(String::as_str).collect::<Vec<_>>(),
        nearly: &a2_rules::nearly(&signs),
        tried: &tried,
        quick: asked.quick,
        picked: &asked.picked,
        again: asked.again,
    };
    let mut choices = if asked.alone { alone(&s) } else { choices(&s) };
    let rule = if asked.alone { pick_alone(&s, &choices) } else { pick(&s, &choices).map(|(pick, _)| pick) };
    if let Some(order) = asked.choices {
        let sorted = |list: &[String]| {
            let mut list = list.to_vec();
            list.sort();
            list
        };
        if sorted(&order) != sorted(&choices) {
            return Err(format!("the choices here are {choices:?}"));
        }
        choices = order;
    }
    let text = question(form, &s, (maker, kind), &choices, asked.alone);
    Ok(json!({"card": card, "choices": choices, "rule": rule.as_deref().unwrap_or(NONE), "text": text}))
}

/// The model's trial, as `Manager::try_model` makes it on a phone.
fn try_out(form: &str, model: &str, library: &str) -> Result<(), String> {
    for (text, choices, right) in trial(form) {
        let job = json!({"library": library, "model": model, "cache": ":nocache", "text": text, "form": form,
            "choices": choices.len()});
        let said: Value = serde_json::from_str(&think(&job.to_string())).unwrap_or_default();
        println!("{said}");
        let pick = said["answer"].as_str().and_then(|letter| read_letter(letter, &choices));
        if pick.is_none() || right.is_some_and(|right| pick.as_deref() != Some(right)) {
            return Err("it isn't ready: that's the wrong answer".into());
        }
    }
    Ok(())
}

/// Answers each line at once, so that another program can ask one after the other. `model`: the file
/// and the library.
fn prompts(lines: impl BufRead, form: &str, model: Option<(&str, &str)>) -> Result<(), String> {
    let mut out = std::io::stdout().lock();
    for (n, line) in lines.lines().enumerate() {
        let line = line.map_err(|e| format!("nothing to read: {e}"))?;
        let mut answer = prompt(&line, form).map_err(|e| format!("line {}: {e}", n + 1))?;
        if let Some((model, library)) = model {
            let choices: Vec<String> = serde_json::from_value(answer["choices"].clone()).unwrap_or_default();
            // ":nocache": nothing is written next to the model.
            let job = json!({"library": library, "model": model, "cache": ":nocache", "text": answer["text"],
                "form": form, "choices": choices.len()});
            let said: Value = serde_json::from_str(&think(&job.to_string())).unwrap_or_default();
            answer["pick"] = json!(said["answer"].as_str().and_then(|letter| read_letter(letter, &choices)));
            answer["said"] = said;
        }
        writeln!(out, "{answer}").and_then(|()| out.flush()).map_err(|e| format!("can't write: {e}"))?;
    }
    Ok(())
}

/// The same rule for signs alone, of which nobody knows what was tried or could be offered.
fn answer(question: &str) -> Result<Value, String> {
    let question: Value = serde_json::from_str(question).map_err(|e| format!("this isn't JSON: {e}"))?;
    let signs = question["signs"].as_array().ok_or("there are no signs")?;
    let signs: Option<Vec<String>> = signs.iter().map(|sign| sign.as_str().map(String::from)).collect();
    let signs = signs.ok_or("a sign isn't a word")?;
    let path = question["cards"].as_str().ok_or("there's no library of cards")?;
    let library = std::fs::read_to_string(path).map_err(|e| format!("{path} can't be read: {e}"))?;
    a2_rules::check(library.as_bytes())?;
    let mut library: Value = serde_json::from_str(&library).map_err(|e| format!("{path} isn't JSON: {e}"))?;
    // These cards count, and not those that this program was built with, even if they're newer. A2
    // only takes the ones with the higher number.
    library["version"] = json!(HIGHEST_VERSION);
    a2_rules::install(library.to_string().as_bytes(), true)?;

    let card = a2_rules::choose(&signs);
    let its = library["cards"].as_array().and_then(|cards| cards.iter().find(|c| c["id"] == json!(card)));
    let s = Situation {
        signs: &signs,
        verdict: &json!({"card": card, "sure": its.map(|c| &c["sure"])}),
        offers: &[],
        nearly: &a2_rules::nearly(&signs),
        tried: &[],
        quick: false,
        picked: &[],
        again: false,
    };
    let (pick, sure) = pick(&s, &choices(&s)).unzip();
    Ok(json!({"pick": pick, "sure": sure.map(Sure::name)}))
}

fn run(args: &Args) -> Result<(), String> {
    if let (true, Some(model), Some(library)) = (args.trial, &args.model, &args.library) {
        return try_out(&args.form, model, library);
    }
    let path = args.prompt.as_deref().or(args.ask.as_deref()).unwrap_or("-");
    let input: Box<dyn Read> = match path {
        "-" => Box::new(std::io::stdin()),
        _ => Box::new(std::fs::File::open(path).map_err(|e| format!("{path} can't be read: {e}"))?),
    };
    let mut input = BufReader::new(input);
    if args.prompt.is_some() {
        return prompts(input, &args.form, args.model.as_deref().zip(args.library.as_deref()));
    }
    let mut question = String::new();
    input.read_to_string(&mut question).map_err(|e| format!("nothing to read: {e}"))?;
    println!("{}", answer(&question)?);
    Ok(())
}

fn main() -> ExitCode {
    match run(&Args::parse()) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("{e}");
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cards() -> Vec<Value> {
        let library: Value = serde_json::from_str(include_str!("data/cards.json")).unwrap();
        library["cards"].as_array().unwrap().clone()
    }

    /// The verdict that A2 would give, as far as it's used here.
    fn verdict(cards: &[Value], card: &Value) -> Value {
        let its = cards.iter().find(|c| c["id"] == *card).unwrap();
        json!({"card": card, "who": its["who"], "sure": its["sure"], "tell": its["tell"]})
    }

    fn words(list: &Value) -> Vec<String> {
        list.as_array().unwrap().iter().map(|word| word.as_str().unwrap().into()).collect()
    }

    fn tried(steps: &[(&str, &str)]) -> Vec<Value> {
        steps.iter().map(|(what, end)| json!({"what": what, "end": end})).collect()
    }

    #[test]
    fn only_a_letter_of_the_list_is_an_answer() {
        let choices = ["card:a", "ask:b", NONE].map(String::from);
        let read = |answer: &str| read_letter(answer, &choices);
        assert_eq!((read("A").as_deref(), read(" B\n").as_deref()), (Some("card:a"), Some("ask:b")));
        assert_eq!(read("C").as_deref(), Some(NONE));
        for answer in ["", " ", "D", "Z", "a", "AB", "A B", "A.", "1", "\u{0391}", "card:a", "<A>"] {
            assert_eq!(read(answer), None, "{answer:?}");
        }
        for (text, choices, _) in super::trial(SPEAKS) {
            assert!(choices.len() > 2, "{choices:?}");
            assert!(text.len() < 2000 && choices.iter().all(|choice| text.contains(choice)));
        }
    }

    /// Without the library, or with nonsense, there's a plain error and no crash.
    #[test]
    fn a_model_that_cannot_be_asked() {
        for job in [
            "",
            "{}",
            "[]",
            r#"{"library":"/nowhere/liblitert-lm.so"}"#,
            r#"{"library":"/nowhere/liblitert-lm.so","model":"/nowhere/x","cache":"/nowhere","text":"A"}"#,
            r#"{"library":"a\u0000b","model":"/nowhere/x","cache":"/nowhere","text":"A"}"#,
        ] {
            let said: Value = serde_json::from_str(&think(job)).unwrap();
            assert!(said["error"].is_string() && said["answer"].is_null(), "{job}: {said}");
        }
    }

    #[test]
    fn a_pick_of_a_model_as_an_advice() {
        let library = cards();
        let verdict = verdict(&library, &json!("line_or_company"));
        let signs = ["internet_down", "on_wifi", "router_answers"].map(String::from);
        let s = Situation {
            signs: &signs,
            verdict: &verdict,
            offers: &["restart_router"],
            nearly: &library,
            tried: &[],
            quick: false,
            picked: &[],
            again: false,
        };
        let rule = advise(&s).unwrap();
        assert_eq!(instead(&s, &rule, rule.pick.clone()), rule);
        let company = instead(&s, &rule, "card:company_up".into());
        let its = library.iter().find(|card| card["id"] == "company_up");
        assert_eq!(company.tell, its.and_then(|card| tell_for(&card["who"])));
        assert_ne!(company.sure, Sure::High);
        assert_eq!(instead(&s, &rule, "check:full".into()).tell, None);
    }

    /// The 60 situations of the trial with the models, 40 and then 20 that were held out. And 12 for
    /// the questions that came after it.
    fn trial(test: &mut dyn FnMut(usize, &Value, &Situation)) {
        let picks: Value = serde_json::from_str(include_str!("tests/ai/picks.json")).unwrap();
        let cards = cards();
        let all = [&picks["situations"], &picks["held_out"], &picks["added"]];
        for (n, its) in all.iter().flat_map(|part| part.as_array().unwrap()).enumerate() {
            let mut signs = words(&its["signs"]);
            let router = &its["router"];
            signs.extend(router["brand"].as_str().map(|brand| format!("brand:{}", brand.to_lowercase())));
            signs.extend(router["family"].as_str().map(|family| format!("family:{family}")));
            let offers = words(&its["offers"]);
            let s = Situation {
                verdict: &verdict(&cards, &its["card"]),
                offers: &offers.iter().map(String::as_str).collect::<Vec<_>>(),
                nearly: &a2_rules::nearly(&signs),
                signs: &signs,
                tried: its["tried"].as_array().unwrap(),
                quick: its["quick"] == true,
                picked: &[],
                again: false,
            };
            test(n, its, &s);
        }
    }

    #[test]
    fn picks_exactly_what_the_rule_of_the_trial_picks() {
        let by_hand: Vec<(String, String)> = serde_json::from_str(include_str!("tests/ai/by_hand.json")).unwrap();
        assert_eq!(by_hand.len(), 72);
        let (mut seen, mut fine, mut asked) = (0, [0; 3], [0; 3]);
        trial(&mut |n, its, s| {
            let name = its["name"].as_str().unwrap();
            let picked = advise(s);
            let its_choices = words(&its["choices"]);
            if its_choices.is_empty() {
                // The rules are enough, or nothing is left.
                assert!(picked.is_none_or(|advice| advice.pick == NONE), "{name}");
            } else {
                assert!(s.is_open(), "{name}");
                assert_eq!(choices(s), its_choices, "{name}");
            }
            let pick = pick(s, &its_choices).map_or(NONE.into(), |(pick, _)| pick);
            assert_eq!((name, pick.as_str()), (by_hand[n].0.as_str(), by_hand[n].1.as_str()));
            assert!(!words(&its["forbidden"]).contains(&pick), "{name}: {pick}");
            let part = usize::from(n >= 40) + usize::from(n >= 60);
            asked[part] += usize::from(!its_choices.is_empty());
            fine[part] += usize::from(words(&its["fine"]).contains(&pick));
            seen += 1;
        });
        assert_eq!(
            (seen, asked, fine),
            (72, [29, 20, 10], [29, 18, 10]),
            "which picks a technician would be content with"
        );
    }

    #[test]
    fn never_suggests_what_cannot_be() {
        let file: Value = serde_json::from_str(include_str!("tests/phone/cases_signs.json")).unwrap();
        let cards = cards();
        let mut asked = 0;
        for its in file["situations"].as_array().unwrap().iter().filter(|its| its["card"].is_string()) {
            let (name, signs) = (&its["name"], words(&its["signs"]));
            let holds = |sign: &str| signs.iter().any(|s| s == sign);
            for quick in [false, true] {
                for steps in [&[][..], &[("restart_router", "no-help")], &[("visit_wifi", "not-yet")]] {
                    let s = Situation {
                        signs: &signs,
                        verdict: &verdict(&cards, &its["card"]),
                        offers: &["restart_router", "visit_wifi"],
                        nearly: &a2_rules::nearly(&signs),
                        tried: &tried(steps),
                        quick,
                        picked: &[],
                        again: false,
                    };
                    let all = choices(&s);
                    asked += usize::from(all.len() > 1);
                    assert!(all.len() <= MOST_CHOICES && all.last().unwrap() == NONE, "{name}: {all:?}");
                    let offered = |id: &str| all.iter().any(|choice| choice == id);
                    for (question, answers) in [
                        (
                            "ask:light",
                            &[
                                "told_red",
                                "told_no_red",
                                "told_no_light",
                                "told_dark",
                                "told_dish",
                                "hotspot",
                                "sim_router",
                            ][..],
                        ),
                        ("ask:at_home", &["told_at_home", "told_away", "on_wifi", "home_visible", "told_home_seen"]),
                        ("ask:home_seen", &["told_home_seen", "told_home_unseen", "home_visible", "on_wifi"]),
                        ("ask:join", &["told_password", "told_no_ip", "told_join_other", "on_wifi", "wifi_off"]),
                        (
                            "ask:others",
                            &[
                                "told_others_out",
                                "told_only_mine",
                                "told_others_unknown",
                                "told_red",
                                "told_dark",
                                "told_ended",
                                "link_down",
                                "line_login_refused",
                                "off_wifi",
                                "router_silent",
                                "hotspot",
                            ],
                        ),
                        ("ask:paid", &["told_ended", "told_paid", "told_paid_unknown", "told_red", "hotspot"]),
                    ] {
                        assert!(!offered(question) || !answers.iter().any(|sign| holds(sign)), "{name}: {question}");
                    }
                    for (what, _) in steps {
                        assert!(!offered(&format!("do:{what}")), "{name}: {what} again");
                    }
                    for (card, against) in [
                        ("card:link_down", &["link_up", "wan_up", "told_red"][..]),
                        ("card:wire_loose", &["link_up", "wan_up", "told_red"]),
                        ("card:fibre_cut", &["told_no_red", "told_no_light"]),
                        ("card:company_up", &["wan_down", "link_down", "router_silent", "told_red"]),
                        // The app would have seen these by itself.
                        ("card:lan_clash", &["internet_down"]),
                        ("card:maybe_shutdown", &["internet_down"]),
                        ("card:roaming_off", &["internet_down"]),
                        ("card:router_gone", &["router_answers"]),
                    ] {
                        let wrong = against.iter().find(|sign| holds(sign));
                        assert!(!offered(card) || wrong.is_none(), "{name}: {card} although {wrong:?}");
                    }
                    for id in ONLY_ASK {
                        assert!(!offered(&format!("card:{id}")), "{name}: {id}");
                    }
                    if let Some(advice) = advise(&s) {
                        assert!(all.contains(&advice.pick), "{name}: {advice:?}");
                    }
                }
            }
        }
        assert!(asked > 100, "{asked}");
    }

    /// A fault at home, of which more and more is known.
    fn at_home<'a>(signs: &'a [String], verdict: &'a Value, tried: &'a [Value], picked: &'a [String]) -> Situation<'a> {
        Situation {
            signs,
            verdict,
            offers: &["restart_router"],
            nearly: &[],
            tried,
            quick: false,
            picked,
            again: false,
        }
    }

    #[test]
    fn works_through_the_steps_and_ends_honestly() {
        let cards = cards();
        let signs = |more: &[&str]| -> Vec<String> {
            ["internet_down", "on_wifi", "router_answers", "wifi_strong"]
                .iter()
                .chain(more)
                .map(|sign| sign.to_string())
                .collect()
        };
        let ask = verdict(&cards, &json!("line_or_company"));
        let (none, no_help) = (tried(&[]), tried(&[("restart_router", "no-help")]));
        let first = signs(&["told_no_light"]);
        let step = |s: &Situation| advise(s).map(|advice| (advice.pick, advice.tell));

        assert_eq!(step(&at_home(&first, &ask, &none, &[])), Some(("do:restart_router".into(), None)));
        let near = a2_rules::nearly(&first);
        let s = Situation { nearly: &near, ..at_home(&first, &ask, &no_help, &[]) };
        assert_eq!(step(&s), Some(("ask:others".into(), None)));
        // Nobody could say that.
        let first = signs(&["told_no_light", "told_others_unknown"]);
        let near = a2_rules::nearly(&first);
        let s = Situation { nearly: &near, ..at_home(&first, &ask, &no_help, &[]) };
        assert_eq!(step(&s), Some(("card:wire_loose".into(), Some("company"))));
        let picked = ["card:wire_loose".to_string()];
        let s = Situation { nearly: &near, picked: &picked, again: true, ..at_home(&first, &ask, &no_help, &[]) };
        assert_eq!(step(&s).unwrap().0, "card:company_up", "never the same again");
        let picked = ["card:wire_loose".to_string(), "card:company_up".to_string()];
        let s = Situation { nearly: &near, picked: &picked, again: true, ..at_home(&first, &ask, &no_help, &[]) };
        let end = advise(&s).unwrap();
        assert_eq!((end.pick.as_str(), end.sure, end.tell), (NONE, Sure::High, Some("company")));
    }

    #[test]
    fn says_nothing_where_the_rules_are_enough() {
        let cards = cards();
        let none = tried(&[]);
        let signs = [String::from("on_wifi")];
        for card in NO_FAULT {
            let v = verdict(&cards, &json!(card));
            let failed = tried(&[("visit_wifi", "not-yet")]);
            assert_eq!(
                advise(&Situation { again: true, quick: true, ..at_home(&signs, &v, &failed, &[]) }),
                None,
                "{card}"
            );
        }
        let sure = verdict(&cards, &json!("fibre_cut"));
        assert_eq!(advise(&at_home(&signs, &sure, &none, &[])), None);
        // The steps of an unsure verdict come first, and only then the end.
        let hotspot = verdict(&cards, &json!("hotspot"));
        let s = Situation { offers: &[], ..at_home(&signs, &hotspot, &none, &[]) };
        assert_eq!(advise(&s), None);
        let end = advise(&Situation { again: true, ..s }).unwrap();
        assert_eq!(end.pick, NONE);
        let far = ["on_wifi", "internet_down", "router_silent", "wifi_weak"].map(String::from);
        let too_far = verdict(&cards, &json!("too_far"));
        let s = Situation { again: true, ..at_home(&far, &too_far, &none, &[]) };
        assert_eq!(advise(&Situation { offers: &[], ..s }), None, "closer to the router there's more to see");
        // The repair is still in the phone's settings, whatever was tried.
        let vpn = verdict(&cards, &json!("vpn"));
        let failed = tried(&[("visit_vpn", "not-yet")]);
        assert_eq!(advise(&Situation { offers: &["visit_vpn"], ..at_home(&signs, &vpn, &failed, &[]) }), None);
    }

    /// A model that wasn't trained by us gets sentences. Nothing that the app can say is without words.
    #[test]
    fn a_question_in_words() {
        let words: Value = serde_json::from_str(include_str!("data/ai_words.json")).unwrap();
        let has = |list: &str, word: &str| words[list][word].is_string();
        for sign in a2_rules::SIGNS {
            assert!(has("signs", sign), "{sign}");
        }
        for step in ALONE.into_iter().chain([NONE]) {
            assert!(has("steps", step), "{step}");
        }
        for line in include_str!("tests/ai/prompts.jsonl").lines() {
            let its: Value = serde_json::from_str(line).unwrap();
            let (short, long) =
                (prompt(&its["in"].to_string(), SPEAKS).unwrap(), prompt(&its["in"].to_string(), WORDS).unwrap());
            let text = long["text"].as_str().unwrap();
            assert_eq!((&short["choices"], &short["rule"]), (&long["choices"], &long["rule"]));
            let choices: Vec<&str> = long["choices"].as_array().unwrap().iter().filter_map(Value::as_str).collect();
            for step in choices.iter().filter(|step| !step.starts_with("card:")) {
                assert!(has("steps", step), "{step}");
            }
            let (listed, advice) = text.split_once("CHOICES:\n").unwrap().1.split_once("TESTED ADVICE: ").unwrap();
            assert_eq!(listed.lines().count(), choices.len(), "{text}");
            let its = choices.iter().position(|step| long["rule"] == **step).unwrap();
            assert!(listed.lines().nth(its).unwrap().ends_with(advice.trim_end()), "{text}");
            // About four letters are one part of a word, and the answer needs room too.
            assert!(text.len() < 6000 && !text.contains("unknown"), "{} {text}", text.len());
        }
        let [(one, steps, right), (other, back, _)] = super::trial(WORDS);
        assert!(one != other && steps == ["on", "shoes"] && back == ["shoes", "on"] && right == Some("on"));
        assert!(super::trial(SPEAKS).iter().all(|(.., right)| right.is_none()));
    }

    #[test]
    fn knows_whom_to_call() {
        let cards = cards();
        for (card, signs, tell) in [
            ("company_up", &["on_wifi"][..], Some("company")),
            ("mobile_down", &["off_wifi", "goal_mobile"], Some("mobile")),
            ("mobile_no_signal", &["off_wifi", "goal_mobile"], Some("mobile")),
            ("router_frozen", &["on_wifi"], Some("company")),
            ("names", &["on_wifi", "problem:dns_not_resolving"], Some("company")),
            // It may be a café's.
            ("sign_in", &["on_wifi", "problem:captive_portal"], Some("owner")),
            ("hotspot", &["on_wifi", "hotspot"], Some("owner")),
            ("disagree", &["on_wifi"], None),
            ("home_page", &["on_wifi", "portal"], Some("company")),
            ("mobile_out", &["off_wifi", "goal_mobile"], Some("mobile")),
        ] {
            let signs: Vec<String> = signs.iter().map(|sign| sign.to_string()).collect();
            let v = verdict(&cards, &json!(card));
            let s = Situation { offers: &[], again: true, ..at_home(&signs, &v, &[], &[]) };
            assert_eq!(advise(&s).unwrap().tell, tell, "{card}");
        }
    }

    /// The texts that a model is trained with. If their form changes on purpose, `SPEAKS` gets a new name.
    #[test]
    fn writes_the_saved_texts() {
        let (mut seen, mut texts) = (0, std::collections::HashSet::new());
        for line in include_str!("tests/ai/prompts.jsonl").lines() {
            let its: Value = serde_json::from_str(line).unwrap();
            let (name, answer) = (&its["name"], prompt(&its["in"].to_string(), SPEAKS).unwrap());
            assert_eq!(answer, its["out"], "{name}");
            let text = answer["text"].as_str().unwrap();
            assert!(text.is_ascii() && text.ends_with("ANSWER\n") && !text.contains("brand:"), "{name}");
            assert!(words(&answer["choices"]).iter().any(|choice| answer["rule"] == **choice), "{name}");
            texts.insert(text.to_string());
            seen += 1;
        }
        assert_eq!((seen, texts.len()), (29, 28), "two differ only in the order of the signs");
    }

    #[test]
    fn a_wrong_situation_gives_no_text() {
        for (asked, why) in [
            (json!({}), "signs"),
            (json!({"signs": ["internet_is_down"]}), "no sign"),
            (json!({"signs": ["brand:huawei"]}), "no sign"),
            (json!({"signs": ["problem:x\nRULE"]}), "no sign"),
            (json!({"signs": [], "pickd": []}), "pickd"),
            (json!({"signs": [], "router": {"maker": "TP-Link"}}), "isn't a word"),
            (json!({"signs": [], "router": {"kind": "box"}}), "no kind"),
            (json!({"signs": [], "router": {"family": "tplink"}}), "no family"),
            (json!({"signs": [], "tried": [{"what": "retest", "end": "no help"}]}), "isn't a word"),
            (json!({"signs": [], "choices": ["wait:line", "none"]}), "the choices here are"),
        ] {
            let e = prompt(&asked.to_string(), SPEAKS).unwrap_err();
            assert!(e.contains(why), "{asked}: {e}");
        }
    }

    /// Every situation of the cases, with every end of a restart: what runs alone is always one of
    /// the ten steps, is never done twice, and comes to an end.
    #[test]
    fn a_run_alone_stays_within_its_steps_and_ends() {
        let file: Value = serde_json::from_str(include_str!("tests/phone/cases_signs.json")).unwrap();
        let cards = cards();
        let mut most = 0;
        for its in file["situations"].as_array().unwrap().iter().filter(|its| its["card"].is_string()) {
            let (name, signs) = (&its["name"], words(&its["signs"]));
            for end in [None, Some("no-help"), Some("not-yet"), Some("unconfirmed"), Some("failed")] {
                let tried = end.map_or(vec![], |end| tried(&[("restart_router", end)]));
                let mut picked: Vec<String> = vec![];
                loop {
                    let s = Situation {
                        signs: &signs,
                        verdict: &verdict(&cards, &its["card"]),
                        offers: &[
                            "restart_router",
                            "visit_wifi",
                            "retest",
                            "reconnect_line",
                            "router_dns",
                            "wifi_channel",
                            "router_dhcp",
                            "look_router",
                        ],
                        nearly: &[],
                        tried: &tried,
                        quick: true,
                        picked: &picked,
                        again: false,
                    };
                    let all = alone(&s);
                    let (last, steps) = all.split_last().unwrap();
                    assert!(last == NONE && steps.iter().all(|step| ALONE.contains(&step.as_str())), "{name}: {all:?}");
                    let Some(pick) = pick_alone(&s, &all) else {
                        assert!(steps.is_empty(), "{name}: {all:?}");
                        break;
                    };
                    assert!(steps[0] == pick && !picked.contains(&pick), "{name}: {pick}");
                    assert!(pick != "do:restart_router" || matches!(end, None | Some("failed")), "{name}: {end:?}");
                    picked.push(pick);
                }
                most = most.max(picked.len());
            }
        }
        assert_eq!(most, ALONE.len());
    }

    #[test]
    fn waits_for_the_line_only_where_it_can_come_back() {
        let wait = String::from("wait:line");
        let line = ["internet_down", "on_wifi", "router_answers"];
        let can = |signs: &[&str]| {
            let signs: Vec<String> = signs.iter().map(|sign| sign.to_string()).collect();
            alone(&at_home(&signs, &Value::Null, &[], &[])).contains(&wait)
        };
        assert!(can(&line));
        for missing in line {
            assert!(!can(&line.into_iter().filter(|sign| *sign != missing).collect::<Vec<_>>()), "{missing}");
        }
        for against in [
            "told_red",
            "told_dark",
            "told_ended",
            "router_reset",
            "hotspot",
            "portal",
            "problem:vpn_active",
            "problem:phone_app_blocked",
        ] {
            assert!(!can(&[&line[..], &[against]].concat()), "{against}");
        }
    }

    /// "The router says that nothing is connected" isn't said if it never said so.
    #[test]
    fn a_text_stands_there_only_if_it_is_true() {
        let signs = ["router_answers", "wan_up"].map(String::from);
        for (pick, fine) in [("company_up", true), ("just_started", true), ("wire_loose", false), ("a_new_card", false)]
        {
            assert_eq!(is_true(&format!("card:{pick}"), &signs), fine, "{pick}");
        }
        let ids: Vec<Value> = cards().iter().map(|card| card["id"].clone()).collect();
        assert!(CARD_SAYS.iter().all(|(card, sign)| ids.contains(&json!(card)) && a2_rules::SIGNS.contains(sign)));
    }

    #[test]
    fn a_repair_that_never_happened_can_be_suggested_again() {
        let cards = cards();
        let signs = ["internet_down", "on_wifi", "router_answers", "told_no_light"].map(String::from);
        let v = verdict(&cards, &json!("line_or_company"));
        for (end, again) in [("failed", true), ("unconfirmed", false), ("no-help", false), ("not-yet", false)] {
            let steps = tried(&[("restart_router", end)]);
            let all = choices(&at_home(&signs, &v, &steps, &[]));
            assert_eq!(all.contains(&"do:restart_router".into()), again, "{end}");
        }
    }

    /// Newer cards can have names that begin like those that the rule knows, and say something else.
    #[test]
    fn only_the_very_card_is_picked() {
        let cards = cards();
        let signs = ["internet_down", "on_wifi", "router_answers", "wan_up", "told_no_light", "told_others_unknown"]
            .map(String::from);
        let v = verdict(&cards, &json!("line_or_company"));
        let steps = tried(&[("restart_router", "no-help")]);
        let card = |id: &str| json!({"id": id, "who": "phone"});
        let similar = ["company_up_not", "wire_loose_not", "link_down_not"].map(card);
        let s = Situation { nearly: &similar, ..at_home(&signs, &v, &steps, &[]) };
        assert_eq!(advise(&s).unwrap().pick, NONE);
        let both = [card("company_up_not"), card("company_up")];
        assert_eq!(advise(&Situation { nearly: &both, ..s }).unwrap().pick, "card:company_up");
    }

    /// While the phone keeps the app offline, a whole check sees no more than a short one.
    #[test]
    fn no_whole_check_where_it_can_show_nothing_new() {
        let cards = cards();
        for (card, signs, what) in [
            ("kept_out", &["on_wifi", "internet_down", "problem:phone_vpn_lock"][..], "visit_vpn"),
            ("kept_out", &["on_wifi", "internet_down", "problem:phone_app_blocked"], "visit_app"),
            ("mobile_data_off", &["off_wifi", "goal_mobile", "data_off", "internet_down"], "visit_mobile"),
        ] {
            let signs: Vec<String> = signs.iter().map(|sign| sign.to_string()).collect();
            let v = verdict(&cards, &json!(card));
            let failed = tried(&[(what, "not-yet")]);
            let s = Situation { offers: &[what], quick: true, ..at_home(&signs, &v, &failed, &[]) };
            assert_eq!(advise(&s), None, "{card}: its repair is still there");
        }
        let red = ["on_wifi", "internet_down", "router_answers", "told_red"].map(String::from);
        let v = verdict(&cards, &json!("fibre_cut"));
        let s = Situation { offers: &[], quick: true, again: true, ..at_home(&red, &v, &[], &[]) };
        assert_eq!(advise(&s).unwrap().pick, NONE, "it's certain");
    }

    /// Its own process, so that these cards don't get into the other tests.
    #[test]
    fn the_cards_of_the_server_count_even_if_they_are_older() {
        let me = std::env::current_exe().unwrap();
        if let Some(file) = std::env::var_os("AI1_OLDER_CARDS") {
            let signs = ["internet_down", "on_wifi", "router_answers", "told_others_unknown", "wan_up"];
            let said = answer(&json!({"signs": signs, "cards": file.to_str()}).to_string()).unwrap();
            assert_eq!(said, json!({"pick": "card:company_up", "sure": "medium"}));
            return;
        }
        let mut library: Value = serde_json::from_str(include_str!("data/cards.json")).unwrap();
        library["version"] = json!(1);
        // This card fits by the app's own cards. By these it only nearly does.
        let company = library["cards"].as_array_mut().unwrap().iter_mut().find(|card| card["id"] == "company_up");
        company.unwrap()["all"].as_array_mut().unwrap().push(json!("link_up"));
        let file = std::env::temp_dir().join(format!("ai1_older_{}.json", std::process::id()));
        std::fs::write(&file, library.to_string()).unwrap();
        let name = "the_cards_of_the_server_count_even_if_they_are_older";
        let its = std::process::Command::new(me).arg(name).env("AI1_OLDER_CARDS", &file).output().unwrap();
        std::fs::remove_file(file).unwrap();
        assert!(its.status.success(), "{}", String::from_utf8_lossy(&its.stdout));
    }

    #[test]
    fn answers_the_server() {
        let ask = |signs: &[&str]| {
            let cards = concat!(env!("CARGO_MANIFEST_DIR"), "/data/cards.json");
            answer(&json!({"signs": signs, "cards": cards}).to_string())
        };
        let light = ask(&["internet_down", "on_wifi", "router_answers", "wifi_strong"]).unwrap();
        assert_eq!(light, json!({"pick": "ask:light", "sure": "high"}));
        let others = ask(&["android_happy", "internet_down", "on_wifi", "router_answers", "wan_up"]).unwrap();
        assert_eq!(others, json!({"pick": "ask:others", "sure": "high"}));
        let known = ["internet_down", "link_up", "on_wifi", "router_answers", "told_no_light", "told_others_unknown"];
        let company = ask(&known).unwrap();
        assert_eq!(company, json!({"pick": "card:company_up", "sure": "medium"}));
        assert_eq!(ask(&["on_wifi"]).unwrap(), json!({"pick": null, "sure": null}));
        for wrong in ["", "[]", "{}", r#"{"signs": [1], "cards": "x"}"#, r#"{"signs": [], "cards": "/no/such/file"}"#] {
            assert!(answer(wrong).is_err(), "{wrong}");
        }
        assert!(ask(&[]).is_ok());
    }
}
