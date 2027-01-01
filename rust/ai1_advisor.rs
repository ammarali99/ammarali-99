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
//! could take the place of that one function, and everything around it would stay.
//!
//! For the auto fix run there's a second, shorter list: `alone` says which steps need nobody,
//! and `pick_alone` takes the first. `letter` writes a situation as the text that a small model
//! gets, and `--prompt` prints it, so that training and the phone use the very same text.
//!
//! VERSION: 0.4.0
//!
//! CHANGELOG
//! 0.4.0 -- A new step of `ALONE`, `look:router`: the app signs in to the router and reads how its
//!          line is. What it finds are signs, so the steps after it can be chosen better.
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

pub const VERSION: &str = "0.4.0";
/// Who picks, for A6 and for a case. Another way of picking gets another name.
pub const PICKER: &str = "rules-1";

/// The pick for "nothing here helps", as a case knows it.
pub const NONE: &str = "none";
const FULL_CHECK: &str = "check:full";
/// A3's action for it is `look_router`. It's no choice for a person, so only `alone` has it.
const LOOK: &str = "look:router";
const MOST_CHOICES: usize = 12;
/// The steps that need nobody, in the order in which the rule takes them. `wait:router` watches
/// a router that is starting, `wait:line` a line that may come back by itself.
/// `do:reconnect_line` has the router end and start its internet connection, `do:router_dns` gives it
/// other servers for names. `look:router` only reads how its line is, so it comes before them.
pub const ALONE: [&str; 8] = [
    "wait:router",
    LOOK,
    "do:reconnect_line",
    "do:router_dns",
    "do:restart_router",
    "do:retest",
    FULL_CHECK,
    "wait:line",
];
/// The highest one that A2 takes.
const HIGHEST_VERSION: u32 = 99_999;

/// The cards that are a question or no fault at all, as in `a7_sync::cases::NO_CASE`. A test
/// in manager.rs compares them.
pub const NO_FAULT: [&str; 10] = [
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
];
/// These cards only ask, and their questions are choices of their own.
const ONLY_ASK: [&str; 4] = ["choose_goal", "ask_at_home", "ask_home_seen", "ask_light"];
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

fn tell_for(who: &Value) -> Option<&'static str> {
    match who.as_str()? {
        "line" | "company" => Some("company"),
        "mobile" | "bundle" => Some("mobile"),
        _ => None,
    }
}

/// Who can help when nothing is left to try.
fn whom_to_call(s: &Situation) -> Option<&'static str> {
    if let Some(known) = ["company", "mobile"].into_iter().find(|to| s.verdict["tell"] == *to) {
        return Some(known);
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
/// - `ask:light`, `ask:at_home`, `ask:home_seen`: a question that isn't answered and that the
///   app can't answer by itself.
/// - `do:` and an action: A3 offers it, and it wasn't tried. If it failed it wasn't done.
///   Suggested and not done until the next check means that the person can't or won't.
/// - `card:` and an id: A2 has it in `nearly`.
/// - `check:full`: the last check was a quick one, and a whole one could see more.
pub fn choices(s: &Situation) -> Vec<String> {
    let mut first: Vec<String> = Vec::new();
    let light_is_known = ["told_red", "told_no_red", "told_no_light"];
    // Somebody's page answers, or the router is connected: then light arrives.
    let light_says_nothing = ["hotspot", "portal", "wan_up"];
    if ["on_wifi", "router_answers", "internet_down"].iter().all(|sign| s.holds(sign))
        && ![&light_is_known[..], &light_says_nothing, &PHONE_BLOCKS].iter().any(|signs| s.any(signs))
    {
        first.push("ask:light".into());
    }
    if s.holds("off_wifi") && s.holds("goal_home") {
        if !s.any(&["told_at_home", "told_away"]) {
            first.push("ask:at_home".into());
        }
        // The app has looked by itself.
        if !s.any(&["told_home_seen", "told_home_unseen", "home_visible", "home_missing"]) {
            first.push("ask:home_seen".into());
        }
    }
    let done =
        |action: &str| action == "look_router" || s.tried.iter().any(|t| t["what"] == action && t["end"] != "failed");
    let fresh = |id: &String| !s.picked.contains(id);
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
    if let Some(best) = sure(first_of(&["ask:light", "ask:at_home", "ask:home_seen", "do:"])) {
        return Some(best);
    }
    // A router that was restarted a moment ago gets its two minutes.
    if matches!(s.end_of("restart_router"), Some("not-yet" | "unconfirmed"))
        && let Some(best) = guess(first_of(&["card:just_started", "card:router_starting"]))
    {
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
                && !s.any(&["told_red", "hotspot", "portal"])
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

// ---- The program: options and printing ----

/// What to try next (Module AI1): picks the next step from a fixed list
#[derive(Parser)]
#[command(name = "ai1_advisor", version = VERSION)]
struct Args {
    /// Pick for {"signs":[...],"cards":"/path/of/cards.json"} in this file, or in another
    /// program's output with "-". Prints {"pick":"card:company_up","sure":"high"}, or null for both
    #[arg(long, value_name = "PATH", required_unless_present = "prompt", conflicts_with = "prompt")]
    ask: Option<String>,

    /// For training a model: reads situations, one a line, from this file or with "-" from another
    /// program, and prints for each one what the app would: {"card","choices","rule","text"}.
    /// rust/tests/ai/prompts.jsonl shows what goes in and out
    #[arg(long, value_name = "PATH")]
    prompt: Option<String>,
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
fn prompt(line: &str) -> Result<Value, String> {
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
    let text = letter(&s, maker, kind, &choices, asked.alone);
    Ok(json!({"card": card, "choices": choices, "rule": rule.as_deref().unwrap_or(NONE), "text": text}))
}

/// Answers each line at once, so that another program can ask one after the other.
fn prompts(lines: impl BufRead) -> Result<(), String> {
    let mut out = std::io::stdout().lock();
    for (n, line) in lines.lines().enumerate() {
        let line = line.map_err(|e| format!("nothing to read: {e}"))?;
        let answer = prompt(&line).map_err(|e| format!("line {}: {e}", n + 1))?;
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
    let path = args.prompt.as_deref().or(args.ask.as_deref()).unwrap_or("-");
    let input: Box<dyn Read> = match path {
        "-" => Box::new(std::io::stdin()),
        _ => Box::new(std::fs::File::open(path).map_err(|e| format!("{path} can't be read: {e}"))?),
    };
    let mut input = BufReader::new(input);
    if args.prompt.is_some() {
        return prompts(input);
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

    /// The 60 situations of the trial with the models, 40 and then 20 that were held out.
    fn trial(test: &mut dyn FnMut(usize, &Value, &Situation)) {
        let picks: Value = serde_json::from_str(include_str!("tests/ai/picks.json")).unwrap();
        let cards = cards();
        let both = [&picks["situations"], &picks["held_out"]];
        for (n, its) in both.iter().flat_map(|part| part.as_array().unwrap()).enumerate() {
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
        assert_eq!(by_hand.len(), 60);
        let (mut seen, mut fine, mut asked) = (0, [0; 2], [0; 2]);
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
            let part = n / 40;
            asked[part] += usize::from(!its_choices.is_empty());
            fine[part] += usize::from(words(&its["fine"]).contains(&pick));
            seen += 1;
        });
        assert_eq!((seen, asked, fine), (60, [26, 20], [26, 17]), "which picks a technician would be content with");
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
                        ("ask:light", &["told_red", "told_no_red", "told_no_light", "hotspot"][..]),
                        ("ask:at_home", &["told_at_home", "told_away", "on_wifi"]),
                        ("ask:home_seen", &["told_home_seen", "told_home_unseen", "home_visible", "on_wifi"]),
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
        ] {
            let signs: Vec<String> = signs.iter().map(|sign| sign.to_string()).collect();
            let v = verdict(&cards, &json!(card));
            let s = Situation { offers: &[], again: true, ..at_home(&signs, &v, &[], &[]) };
            assert_eq!(advise(&s).unwrap().tell, tell, "{card}");
        }
    }

    /// The texts that a model is trained with. If one changes on purpose, `SPEAKS` gets a new name.
    #[test]
    fn writes_the_saved_texts() {
        let (mut seen, mut texts) = (0, std::collections::HashSet::new());
        for line in include_str!("tests/ai/prompts.jsonl").lines() {
            let its: Value = serde_json::from_str(line).unwrap();
            let (name, answer) = (&its["name"], prompt(&its["in"].to_string()).unwrap());
            assert_eq!(answer, its["out"], "{name}");
            let text = answer["text"].as_str().unwrap();
            assert!(text.is_ascii() && text.ends_with("ANSWER\n") && !text.contains("brand:"), "{name}");
            assert!(words(&answer["choices"]).iter().any(|choice| answer["rule"] == **choice), "{name}");
            texts.insert(text.to_string());
            seen += 1;
        }
        assert_eq!((seen, texts.len()), (22, 21), "two differ only in the order of the signs");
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
            let e = prompt(&asked.to_string()).unwrap_err();
            assert!(e.contains(why), "{asked}: {e}");
        }
    }

    /// Every situation of the cases, with every end of a restart: what runs alone is always one of
    /// the seven steps, is never done twice, and comes to an end.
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
        for against in ["told_red", "hotspot", "portal", "problem:vpn_active", "problem:phone_app_blocked"] {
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
        let signs = ["internet_down", "on_wifi", "router_answers", "wan_up", "told_no_light"].map(String::from);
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
            let signs = ["internet_down", "on_wifi", "router_answers", "wan_up"];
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
        let company = ask(&["android_happy", "internet_down", "on_wifi", "router_answers", "wan_up"]).unwrap();
        assert_eq!(company, json!({"pick": "card:company_up", "sure": "medium"}));
        assert_eq!(ask(&["on_wifi"]).unwrap(), json!({"pick": null, "sure": null}));
        for wrong in ["", "[]", "{}", r#"{"signs": [1], "cards": "x"}"#, r#"{"signs": [], "cards": "/no/such/file"}"#] {
            assert!(answer(wrong).is_err(), "{wrong}");
        }
        assert!(ask(&[]).is_ok());
    }
}
