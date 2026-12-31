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
//! VERSION: 0.1.1
//!
//! CHANGELOG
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
use serde_json::{Value, json};
use std::io::Read;
use std::process::ExitCode;

pub const VERSION: &str = "0.1.1";
/// Who picks, for A6 and for a case. Another way of picking gets another name.
pub const PICKER: &str = "rules-1";

/// The pick for "nothing here helps", as a case knows it.
pub const NONE: &str = "none";
const FULL_CHECK: &str = "check:full";
const MOST_CHOICES: usize = 12;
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

/// What is known about the fault.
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
    let done = |action: &str| s.tried.iter().any(|t| t["what"] == action && t["end"] != "failed");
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

// ---- The program: options and printing ----

/// What to try next (Module AI1): picks the next step from a fixed list
#[derive(Parser)]
#[command(name = "ai1_advisor", version = VERSION)]
struct Args {
    /// Pick for {"signs":[...],"cards":"/path/of/cards.json"} in this file, or in another
    /// program's output with "-". Prints {"pick":"card:company_up","sure":"high"}, or null for both
    #[arg(long, value_name = "PATH")]
    ask: String,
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

fn main() -> ExitCode {
    let args = Args::parse();
    let read = || {
        if args.ask != "-" {
            return std::fs::read_to_string(&args.ask).map_err(|e| format!("{} can't be read: {e}", args.ask));
        }
        let mut text = String::new();
        std::io::stdin().read_to_string(&mut text).map_err(|e| format!("nothing to read: {e}"))?;
        Ok(text)
    };
    match read().and_then(|question| answer(&question)) {
        Ok(answer) => {
            println!("{answer}");
            ExitCode::SUCCESS
        }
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
