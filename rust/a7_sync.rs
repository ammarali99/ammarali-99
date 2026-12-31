//! Module A7: the sync layer.
//!
//! The only part of the app that talks to our own server, and only on a phone: it brings
//! finished faults there if the person agreed, and newer cards back. Nothing ever waits
//! for it. Without internet, without a server or after a "no", everything else works as
//! before. What may leave the phone is a fixed list of words, see `cases`.
//!
//! It loads A6 for itself, as A5 does, and knows nothing about A2: the manager passes on
//! how a library is checked.
//!
//! NOT BUILT YET. These are the agreed calls, and none of them does anything: there is no
//! server, so nothing connects anywhere. The plan has the details.
//!
//! VERSION: 0.1.0
//!
//! CHANGELOG
//! 0.1.0 -- First version.

// Other parts of the app load this file too, and none of them uses all of it.
#![allow(dead_code)]
// Until the bodies are there.
#![allow(unused_variables)]

#[path = "a6_cache.rs"]
mod a6_cache;

use chrono::{DateTime, Utc};
use clap::{CommandFactory, Parser};
use serde_json::{Value, json};
use std::path::Path;
use std::process::ExitCode;

pub const VERSION: &str = "0.1.0";

const NOT_BUILT: &str = "this isn't built yet";

/// Where A6 is.
pub struct Store<'a> {
    pub db: &'a Path,
    pub key: &'a Path,
}

/// Our server, as the app was built for it.
pub struct Server {
    address: String,
    /// The public keys, the one in use and the spare one.
    keys: Vec<[u8; 32]>,
}

impl Server {
    /// None if the app was built without an address or without a valid key. Then A7 never
    /// connects.
    pub fn built_in() -> Option<Server> {
        None
    }
}

/// Why something didn't arrive.
#[derive(Clone, Copy, PartialEq, Debug)]
pub enum Trouble {
    Offline,
    Refused,
    NotGenuine,
    NotUnderstood,
    TooLarge,
    DiskFull,
    Stopped,
}

#[derive(Debug, Default)]
pub struct Synced {
    pub sent: u32,
    /// A new library that was checked. It's already saved in A6.
    pub library: Option<Vec<u8>>,
}

/// One round: at most one case, then the question for a newer library than the one
/// `in_use`. `check` says whether A2 understands it.
pub fn sync(
    server: &Server,
    store: &Store,
    now: DateTime<Utc>,
    in_use: u32,
    check: &dyn Fn(&[u8]) -> Result<u32, String>,
) -> Result<Synced, Trouble> {
    Err(Trouble::Offline)
}

/// The stored libraries, newest first, for the start of the app.
pub fn stored_libraries(store: &Store) -> Result<Vec<Vec<u8>>, String> {
    Ok(vec![])
}

// ---- What may leave the phone ----

/// A fault from its first check to its end, for others to learn from.
pub mod cases {
    use super::*;

    pub const FORMAT: u32 = 1;
    /// The makers of routers. Any other is "other".
    pub const BRANDS: [&str; 14] = [
        "Tenda",
        "TP-Link",
        "Mercusys",
        "Huawei",
        "ZTE",
        "FiberHome",
        "Nokia",
        "D-Link",
        "MikroTik",
        "Xiaomi",
        "ASUS",
        "TOTOLINK",
        "Netis",
        "other",
    ];
    /// What A3 can do on a phone, and how it can end.
    pub const TRIED: [&str; 11] = [
        "retest",
        "restart_router",
        "visit_wifi_panel",
        "visit_wifi",
        "visit_airplane",
        "visit_vpn",
        "visit_network",
        "visit_date",
        "visit_data_usage",
        "visit_mobile",
        "visit_app",
    ];
    pub const ENDS: [&str; 6] = ["fixed", "already-gone", "not-yet", "no-help", "unconfirmed", "failed"];
    /// How sure the smart helper can be about a suggestion that is shown.
    pub const HELPER_SURE: [&str; 2] = ["high", "medium"];
    pub const RESULTS: [&str; 3] = ["solved", "unsolved", "unknown"];
    pub const SOLVED_BY: [&str; 11] = [
        "app",
        "restart",
        "phone_restart",
        "cable",
        "power",
        "company",
        "paid",
        "settings",
        "router_changed",
        "itself",
        "other",
    ];

    /// The cards that are a question or no fault at all. They open no case, and the smart
    /// helper isn't asked about them.
    pub const NO_CASE: [&str; 10] = [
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

    /// What a check on a phone found.
    pub struct Seen<'a> {
        /// The Wi-Fi's name without endings, or "mobile". It stays on the phone.
        pub place: &'a str,
        pub app: &'a str,
        pub library: u32,
        /// `router::for_case`.
        pub router: Value,
        pub signs: Vec<String>,
        /// Null: no fault.
        pub verdict: &'a Value,
    }

    pub fn note_check(s: &Store, seen: &Seen, now: DateTime<Utc>) -> Result<(), String> {
        Ok(())
    }

    /// `what` and `end` as A6 has them. Words that aren't in `TRIED` and `ENDS` are left out.
    pub fn note_repair(s: &Store, place: &str, what: &str, end: &str) -> Result<(), String> {
        Ok(())
    }

    /// What the smart helper suggested.
    pub fn note_advice(s: &Store, place: &str, advice: &Value) -> Result<(), String> {
        Ok(())
    }

    /// {"case":7,"kind":"what_helped"|"is_it_back"}, if there's something to ask now.
    pub fn question(s: &Store, now: DateTime<Utc>) -> Result<Option<Value>, String> {
        Ok(None)
    }

    pub fn answer(s: &Store, case: i64, word: &str, now: DateTime<Utc>) -> Result<(), String> {
        Err(NOT_BUILT.into())
    }

    /// Whether the person wants to share. A no also drops all waiting cases.
    pub fn agree(s: &Store, yes: bool, now: DateTime<Utc>) -> Result<(), String> {
        Err(NOT_BUILT.into())
    }

    /// {"share":bool|null,"waiting":[{"id":7,"case":{..}}],"sent":[{..}],"newest":{..}|null}
    pub fn overview(s: &Store) -> Result<Value, String> {
        Ok(json!({"share": null, "waiting": [], "sent": [], "newest": null}))
    }

    pub fn drop_waiting(s: &Store, case: i64) -> Result<(), String> {
        Err(NOT_BUILT.into())
    }

    /// Whether a case holds nothing but the fixed list. Also asked right before sending.
    pub fn is_clean(case: &Value) -> Result<(), String> {
        Err(NOT_BUILT.into())
    }

    /// The fixed words that only this file knows, for the server.
    pub fn words() -> Value {
        json!({
            "format": FORMAT, "brands": BRANDS, "tried": TRIED, "ends": ENDS, "helper_sure": HELPER_SURE,
            "results": RESULTS, "solved_by": SOLVED_BY,
        })
    }
}

// ---- The program: options and printing ----

/// The sync layer (Module A7): what a phone may send to our server, and what it gets from there
#[derive(Parser)]
#[command(name = "a7_sync", version = VERSION)]
struct Args {
    /// Print all the fixed words of a case as JSON
    #[arg(long)]
    words: bool,
}

fn main() -> ExitCode {
    if Args::parse().words {
        println!("{}", cases::words());
    } else {
        let _ = Args::command().print_help();
    }
    ExitCode::SUCCESS
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn without_a_server_nothing_happens() {
        assert!(Server::built_in().is_none());
        assert_eq!(cases::words()["solved_by"][0], "app");
        assert!(cases::is_clean(&json!({})).is_err(), "nothing may be sent yet");
    }

    #[test]
    fn the_models_facts_can_be_read() {
        let model = model::Model::built_in();
        assert!(model.urls.iter().all(|url| url.starts_with("https://") && url.ends_with(&model.file)));
        assert!(model.sha256.len() == 64 && model.sha256.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')));
        assert!(!model.file.contains(['/', '\\']) && !model.urls.is_empty() && model.size > 0);
        // Only once it has shown that it's good enough.
        assert!(!model.offer);
    }
}

// ---- The smart helper's model (owner C) ----

/// Loads the one large file of the smart helper, over a Wi-Fi that costs nothing.
pub mod model {
    use super::Trouble;
    use serde::Deserialize;
    use std::path::{Path, PathBuf};

    /// data/model.json.
    #[derive(Deserialize, Clone, Debug)]
    #[serde(deny_unknown_fields)]
    pub struct Model {
        /// The word for it in a case and in an advice.
        pub id: String,
        pub file: String,
        pub size: u64,
        pub sha256: String,
        pub urls: Vec<String>,
        /// The version of liblitert-lm.so that it was tried with.
        pub runtime: String,
        /// The least memory and the oldest Android.
        pub ram_mb: u64,
        pub api: i64,
        /// Whether customers get to see it.
        pub offer: bool,
    }

    impl Model {
        pub fn built_in() -> Model {
            serde_json::from_str(include_str!("data/model.json")).expect("a test reads the app's own file")
        }
    }

    /// How many bytes are there already.
    pub fn have(folder: &Path, m: &Model) -> u64 {
        0
    }

    /// Loads one more part. Returns how many bytes are there now.
    pub fn next_part(folder: &Path, m: &Model, stop: &dyn Fn() -> bool) -> Result<u64, Trouble> {
        Err(Trouble::Stopped)
    }

    /// Checks the whole file and gives it its name.
    pub fn finish(folder: &Path, m: &Model, stop: &dyn Fn() -> bool) -> Result<PathBuf, Trouble> {
        Err(Trouble::Stopped)
    }

    /// Deletes everything of it, also half a file.
    pub fn remove(folder: &Path) -> Result<(), String> {
        Ok(())
    }
}
