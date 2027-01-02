//! Module A7: the sync layer.
//!
//! The only part of the app that talks to our own server, and only on a phone: it brings
//! finished faults there if the person agreed, and newer cards back. Nothing ever waits
//! for it. Without internet, without a server or after a "no", everything else works as
//! before. If the app was built without `A7_SERVER` and `A7_KEYS`, it never connects.
//!
//! What may leave the phone is a fixed list of words, see `cases`: never a text that
//! somebody typed or that a device sent. `cases::is_clean` compares every case with that
//! list again right before it's sent. The person sees the same case on the screen first.
//!
//! New cards are only words for the screen. They're used if they carry a signature of one
//! of the two keys that the app was built with, if A2 understands them completely, and if
//! their number is higher than that of the present ones, but not by more than 1000. So whoever
//! takes over the server still can't send any. The second key is the spare one, for when the
//! first is stolen or lost: cards signed with it count more than any signed with the first,
//! whatever their number. From then on this phone takes nothing from the first key any more.
//!
//! It loads A6 for itself, as A5 does, and knows nothing about A2: the manager passes on
//! how a library is checked.
//!
//! It also loads the file of a model for AI1 (`model`), from a public address and not from our
//! server, and only after the person's yes for that.
//!
//! And it loads what is known about the routers of this network (`packs`): small files from the
//! public place where the app's code is, one for each model. That goes by itself, unless the person
//! switched it off. The place sees which file is asked for, and this phone's internet address.
//! Each word in such a file is checked against a fixed list, so it can't bring a text, an address or a command.
//!
//! VERSION: 0.4.0
//!
//! CHANGELOG
//! 0.6.0 -- The files of all routers, if the person wants them.
//! 0.5.0 -- A model says which form of the question it speaks.
//! 0.4.0 -- Loads a pack for each router model of the network, or for its whole maker, and drops
//!          it once that router wasn't seen for 30 days.
//! 0.3.0 -- The new signs, questions and steps as fixed words of a case. Cases of older apps, with
//!          the rule "rules-1", still count.
//! 0.2.0 -- Can load a model for AI1, in parts of 4 MB that go on where they stopped. data/models.json
//!          says which ones there are. None is offered to customers yet.
//! 0.1.2 -- Six signs from inside the router, and two more things that can be tried there.
//!           Never what stands there: no name, password, number or address.
//! 0.1.1 -- Four more makers of routers, and how seventeen of them write their models.
//! 0.1.0 -- First version: the life of a case, sending it, and fetching cards.

// Other parts of the app load this file too, and none of them uses all of it.
#![allow(dead_code)]

#[path = "a6_cache.rs"]
mod a6_cache;

use a6_cache::{Cache, CaseRow};
use aws_lc_rs::signature::{ED25519, UnparsedPublicKey};
use base64::prelude::{BASE64_STANDARD, Engine as _};
use chrono::{DateTime, NaiveDate, TimeDelta, Utc};
use clap::{CommandFactory, Parser};
use regex::Regex;
use serde::Deserialize;
use serde_json::{Value, json};
use std::io::Read;
use std::path::Path;
use std::process::ExitCode;
use std::sync::{LazyLock, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

pub const VERSION: &str = "0.6.0";

/// To connect, and for one request with its answer.
const CONNECT: Duration = Duration::from_secs(if cfg!(test) { 2 } else { 10 });
const PATIENCE: Duration = Duration::from_secs(if cfg!(test) { 3 } else { 20 });
/// Nothing about the phone or the app's version.
const USER_AGENT: &str = "network-app";
/// Between two rounds. So also no more than one case.
const BETWEEN: TimeDelta = TimeDelta::hours(1);
const LARGEST_SIGNED: usize = 400 * 1024;
const LARGEST_LIBRARY: usize = 256 * 1024;
const LARGEST_CASE: usize = 8 * 1024;
/// So far can the number of a library be above the one in use. With a huge one nothing newer
/// could ever follow.
const LARGEST_STEP: u32 = 1000;
/// The signature stands for this and the library behind it, so it's worth nothing for anything else.
const SIGNED_TEXT: &[u8] = b"network-app cards 1\n";

/// Where A6 is.
#[derive(Clone, Copy)]
pub struct Store<'a> {
    pub db: &'a Path,
    pub key: &'a Path,
}

impl Store<'_> {
    fn open(&self) -> Result<Cache, String> {
        Cache::open(self.db, self.key)
    }
}

/// The check, the page and the thread that syncs all change cases. One after the other.
fn alone() -> MutexGuard<'static, ()> {
    static ONE: Mutex<()> = Mutex::new(());
    ONE.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Our server, as the app was built for it.
#[derive(Clone)]
pub struct Server {
    address: String,
    /// The public keys, the one in use and the spare one.
    keys: Vec<[u8; 32]>,
    proxy: Option<String>,
}

impl Server {
    /// None if the app was built without an address or without a valid key. Then A7 never
    /// connects.
    pub fn built_in() -> Option<Server> {
        let (address, keys) = (option_env!("A7_SERVER"), option_env!("A7_KEYS"));
        #[cfg(feature = "test-server")]
        {
            // check_apk.sh looks for these words, so that no customer gets such an app.
            let marked = !std::hint::black_box("test-server-build").is_empty();
            let now = |name: &str, built: Option<&str>| std::env::var(name).ok().or(built.map(String::from));
            let (address, keys) = (now("A7_SERVER", address), now("A7_KEYS", keys));
            Server::read(address.as_deref()?, keys.as_deref()?, marked)
        }
        #[cfg(not(feature = "test-server"))]
        Server::read(address?, keys?, false)
    }

    /// `testing` also allows a server on this computer, without encryption.
    fn read(address: &str, keys: &str, testing: bool) -> Option<Server> {
        static HTTPS: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"^https://[a-z0-9.-]+(:[0-9]{1,5})?$").unwrap());
        static NEAR: LazyLock<Regex> =
            LazyLock::new(|| Regex::new(r"^http://(127\.0\.0\.1|10\.0\.2\.2)(:[0-9]{1,5})?$").unwrap());
        let address = address.trim().trim_end_matches('/');
        if !(HTTPS.is_match(address) || testing && NEAR.is_match(address)) {
            return None;
        }
        // One that can't be read is a mistake of whoever built the app: then none counts.
        let keys: Option<Vec<[u8; 32]>> = keys.split(',').map(|key| key_from_hex(key.trim())).collect();
        let keys = keys.filter(|keys| (1..=2).contains(&keys.len()))?;
        Some(Server { address: address.into(), keys, proxy: None })
    }

    /// Through the proxy that the phone's network asks for, as in A1.
    pub fn through(self, proxy: Option<String>) -> Server {
        Server { proxy, ..self }
    }

    /// The library in a signed file, if one of our keys signed exactly these bytes.
    fn genuine(&self, signed: &[u8]) -> Result<Cards, Trouble> {
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Signed {
            format: u32,
            library: String,
            signature: String,
        }
        if signed.len() > LARGEST_SIGNED {
            return Err(Trouble::TooLarge);
        }
        let file: Signed = serde_json::from_slice(signed).map_err(|_| Trouble::NotUnderstood)?;
        let decoded = |text: &str| BASE64_STANDARD.decode(text).map_err(|_| Trouble::NotUnderstood);
        let (library, signature) = (decoded(&file.library)?, decoded(&file.signature)?);
        if file.format != 1 {
            return Err(Trouble::NotUnderstood);
        }
        if library.len() > LARGEST_LIBRARY {
            return Err(Trouble::TooLarge);
        }
        let message = [SIGNED_TEXT, &library].concat();
        let is_ours = |key: &[u8; 32]| UnparsedPublicKey::new(&ED25519, key).verify(&message, &signature).is_ok();
        let its_key = self.keys.iter().position(is_ours).ok_or(Trouble::NotGenuine)?;
        Ok(Cards { library, by_spare: its_key > 0 })
    }

    fn client(&self) -> ureq::Agent {
        client(self.proxy.as_deref())
    }
}

/// A new one each time, so no connection stays open and nothing is remembered: no
/// cookies, no redirects.
fn client(proxy: Option<&str>) -> ureq::Agent {
    use ureq::tls::{RootCerts, TlsConfig};
    // As in A1: asking Android for its certificates needs a Java part of its own.
    let roots = if cfg!(target_os = "android") { RootCerts::WebPki } else { RootCerts::PlatformVerifier };
    ureq::Agent::config_builder()
        .timeout_connect(Some(CONNECT))
        .timeout_global(Some(PATIENCE))
        .proxy(proxy.and_then(|proxy| ureq::Proxy::new(proxy).ok()))
        .user_agent(USER_AGENT)
        .http_status_as_error(false)
        .max_redirects(0)
        .max_redirects_will_error(false)
        .max_idle_connections(0)
        .tls_config(TlsConfig::builder().root_certs(roots).build())
        .build()
        .new_agent()
}

/// A library that one of our keys signed.
#[derive(Debug, PartialEq)]
pub struct Cards {
    pub library: Vec<u8>,
    /// Signed with the spare key: it takes the place of any that the first one signed.
    pub by_spare: bool,
}

fn key_from_hex(text: &str) -> Option<[u8; 32]> {
    if text.len() != 64 || !text.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    let mut key = [0; 32];
    for (i, byte) in key.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&text[2 * i..2 * i + 2], 16).ok()?;
    }
    Some(key)
}

/// Why something didn't arrive.
#[derive(Clone, Copy, PartialEq, Debug)]
pub enum Trouble {
    /// No connection, or it broke.
    Offline,
    /// The server doesn't want to talk now.
    Refused,
    /// Not signed by us, not newer than what's here, or with a number that can't be right.
    NotGenuine,
    NotUnderstood,
    TooLarge,
    /// It couldn't be saved.
    DiskFull,
    Stopped,
}

#[derive(Debug, Default)]
pub struct Synced {
    pub sent: u32,
    /// A new library that was checked. It's already saved in A6.
    pub library: Option<Cards>,
}

/// Whether enough time has passed since the last round. A last one in the future means that
/// the clock was wrong, and counts as none.
pub fn is_due(store: &Store, now: DateTime<Utc>) -> Result<bool, String> {
    let last = store.open()?.kept("sync")?.and_then(|sync| time_in(&sync["last_try"]));
    Ok(last.is_none_or(|last| last > now || now - last >= BETWEEN))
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
    let cache = store.open().map_err(|_| Trouble::DiskFull)?;
    let last_ok = cache.kept("sync").ok().flatten().map_or(Value::Null, |sync| sync["last_ok"].clone());
    // Also for a round that fails: a server in trouble needs rest.
    let note = |last_ok: Value| cache.keep("sync", &json!({"last_try": now.to_rfc3339(), "last_ok": last_ok}));
    note(last_ok).map_err(|_| Trouble::DiskFull)?;
    let sent = send_one(server, &cache)?;
    let best = stored(server, &cache).map_err(|_| Trouble::DiskFull)?.into_iter().next();
    let spare_in_use = best.as_ref().is_some_and(|(_, cards)| cards.by_spare);
    let library = fetch(server, in_use, spare_in_use, check)?;
    if let Some((version, signed, cards)) = &library {
        // The one before stays as a second choice, but none from a key that doesn't count any more.
        let second = best.filter(|(_, other)| other.by_spare == cards.by_spare).map(|(version, _)| version);
        cache.write_library(*version, signed, second).map_err(|_| Trouble::DiskFull)?;
    }
    let _ = note(json!(now.to_rfc3339()));
    Ok(Synced { sent, library: library.map(|(_, _, library)| library) })
}

/// Sends the oldest waiting case. Returns how many arrived.
fn send_one(server: &Server, cache: &Cache) -> Result<u32, Trouble> {
    let next = || -> Result<Option<(CaseRow, String)>, String> {
        let _alone = alone();
        // Asked here once more: the person may just have said no.
        if cases::shares(cache)? != Some(true) {
            return Ok(None);
        }
        for row in cache.cases(Some("waiting"), 1000)?.into_iter().rev() {
            match cases::is_clean(&row.payload["case"]) {
                Ok(()) => {
                    let body = row.payload["case"].to_string();
                    return Ok(Some((row, body)));
                }
                // This can't happen. If it does, it isn't sent.
                Err(_) => cache.write_case(Some(row.id), "dropped", &json!({})).map(|_| ())?,
            }
        }
        Ok(None)
    };
    let Some((row, body)) = next().map_err(|_| Trouble::DiskFull)? else { return Ok(0) };
    let still = || -> Result<bool, String> {
        let _alone = alone();
        let waits = cache.cases(Some("waiting"), 1000)?.iter().any(|other| other.id == row.id);
        Ok(waits && cases::shares(cache)? == Some(true))
    };
    let mut letter = Letter { left: body.as_bytes(), still: &|| still() == Ok(true), asked: false };
    let answer = server
        .client()
        .post(format!("{}/v1/cases", server.address))
        .header("Content-Type", "application/json")
        .header("Content-Length", body.len().to_string())
        .send(ureq::SendBody::from_reader(&mut letter))
        .map_err(|_| Trouble::Offline)?;
    let _alone = alone();
    let mark = |state: &str| cache.write_case(Some(row.id), state, &row.payload).map_err(|_| Trouble::DiskFull);
    match answer.status().as_u16() {
        200..=299 => {
            mark("sent")?;
            let before = cache.kept("sent_count").ok().flatten().and_then(|n| n.as_u64()).unwrap_or(0);
            let _ = cache.keep("sent_count", &json!(before + 1));
            Ok(1)
        }
        // The server doesn't understand it, and won't next time either.
        400 | 413 | 422 => mark("refused").map(|_| 0),
        // Too many at the moment, or it's in trouble. The case goes in a later round.
        _ => Ok(0),
    }
}

/// A case on its way out. It's read only once the connection stands, which can take ten seconds.
/// So whether the person still wants it to go is asked here again: after a no, nothing of it goes.
struct Letter<'a> {
    left: &'a [u8],
    still: &'a dyn Fn() -> bool,
    asked: bool,
}

impl Read for Letter<'_> {
    fn read(&mut self, buffer: &mut [u8]) -> std::io::Result<usize> {
        if !self.asked && !(self.still)() {
            return Err(std::io::Error::other("the person said no"));
        }
        self.asked = true;
        self.left.read(buffer)
    }
}

/// Its version, the signed file and the library.
type Fetched = Option<(u32, Vec<u8>, Cards)>;

/// Asks for a newer library, and checks it.
fn fetch(
    server: &Server,
    in_use: u32,
    spare_in_use: bool,
    check: &dyn Fn(&[u8]) -> Result<u32, String>,
) -> Result<Fetched, Trouble> {
    let address = format!("{}/v1/cards?have={in_use}", server.address);
    let mut answer = server.client().get(address).call().map_err(|_| Trouble::Offline)?;
    match answer.status().as_u16() {
        200 => {}
        204 => return Ok(None),
        _ => return Err(Trouble::Refused),
    }
    let mut signed = Vec::new();
    let most = LARGEST_SIGNED as u64 + 1;
    answer.body_mut().as_reader().take(most).read_to_end(&mut signed).map_err(|_| Trouble::Offline)?;
    let cards = server.genuine(&signed)?;
    let version = check(&cards.library).map_err(|_| Trouble::NotUnderstood)?;
    // With the stolen first key somebody can have sent any number.
    let newer = if cards.by_spare == spare_in_use { version > in_use } else { cards.by_spare };
    if !newer || version > in_use.saturating_add(LARGEST_STEP) {
        return Err(Trouble::NotGenuine);
    }
    Ok(Some((version, signed, cards)))
}

/// The stored libraries, the best first, for the start of the app. Their signatures are checked
/// again; one that isn't right is left out.
pub fn stored_libraries(server: &Server, store: &Store) -> Result<Vec<Cards>, String> {
    Ok(stored(server, &store.open()?)?.into_iter().map(|(_, cards)| cards).collect())
}

/// Those with the spare key first, and of these the newest.
fn stored(server: &Server, cache: &Cache) -> Result<Vec<(u32, Cards)>, String> {
    let genuine = |(version, signed): (u32, Vec<u8>)| Some((version, server.genuine(&signed).ok()?));
    let mut all: Vec<_> = cache.libraries()?.into_iter().filter_map(genuine).collect();
    all.sort_by_key(|(version, cards)| std::cmp::Reverse((cards.by_spare, *version)));
    Ok(all)
}

fn time_in(value: &Value) -> Option<DateTime<Utc>> {
    DateTime::parse_from_rfc3339(value.as_str()?).ok().map(|time| time.to_utc())
}

// ---- What may leave the phone ----

/// A fault from its first check to its end, for others to learn from.
///
/// In A6 a case is {"place", "scan", "first", "last", "solved_at", "fixed", "case"}. Only "case" is
/// ever sent, and once it's finished the rest is thrown away. A6's states: `open` (the fault
/// was there at the last check), `asking` (it's over, and nobody has said why), `waiting`
/// (finished), `sent`, `refused` (by the server) and `dropped` (then nothing of it is kept).
pub mod cases {
    use super::*;

    pub const FORMAT: u32 = 1;
    /// The makers of routers. Any other is "other".
    pub const BRANDS: [&str; 18] = [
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
        "VSOL",
        "C-Data",
        "Linksys",
        "Cudy",
        "other",
    ];
    /// What A3 can do on a phone, and how it can end.
    pub const TRIED: [&str; 15] = [
        "retest",
        "restart_router",
        "reconnect_line",
        "router_dns",
        "wifi_channel",
        "router_dhcp",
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
    /// Who can suggest a next step besides the model: AI1's own rule, `PICKER` there.
    pub const RULE: &str = "rules-2";
    /// Its name in older apps, whose cases still come.
    const OLD_RULE: &str = "rules-1";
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
    pub const NO_CASE: [&str; 14] = [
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
    /// The words that A2 has too. This file doesn't load A2, and what may leave the phone
    /// should stand in one place. A test in manager.rs compares them.
    pub const SIGNS: [&str; 91] = [
        "on_wifi",
        "off_wifi",
        "hotspot",
        "goal_home",
        "goal_mobile",
        "goal_open",
        "wifi_off",
        "home_visible",
        "others_visible",
        "home_missing",
        "sky_empty",
        "told_home_seen",
        "told_home_unseen",
        "told_at_home",
        "told_away",
        "told_red",
        "told_no_red",
        "told_no_light",
        "told_restarted",
        "sim_absent",
        "sim_locked",
        "data_off",
        "signal_none",
        "signal_weak",
        "signal_fine",
        "internet_down",
        "portal",
        "router_answers",
        "router_silent",
        "router_absent",
        "waited",
        "just_started",
        "wifi_weak",
        "wifi_strong",
        "link_down",
        "link_up",
        "wan_up",
        "wan_down",
        "line_cable_out",
        "line_login_refused",
        "line_no_answer",
        "router_dns_bad",
        "company_dns_bad",
        "router_dhcp_off",
        "android_happy",
        "told_dark",
        "told_dish",
        "told_slow",
        "told_drops",
        "told_some",
        "told_this_phone",
        "told_one_place",
        "told_cant_join",
        "told_password",
        "told_no_ip",
        "told_join_other",
        "told_others_out",
        "told_only_mine",
        "told_others_unknown",
        "told_ended",
        "told_paid",
        "told_paid_unknown",
        "on_mobile",
        "on_5ghz",
        "on_24ghz",
        "other_band_near",
        "stronger_near",
        "line_slow",
        "below_plan",
        "link_slow",
        "old_port",
        "far_slow",
        "router_slow",
        "many_devices",
        "sim_router",
        "dhcp_other",
        "line_just_back",
        "phone_busy",
        "battery_saver",
        "roaming",
        "mobile_dead",
        "mobile_works",
        "exam_hours",
        "known_home",
        "router_moved",
        "router_reset",
        "drops_often",
        "router_no_sim",
        "lan_clash",
        "wifi_schedule",
        "wifi_filter",
    ];
    pub const PROBLEMS: [&str; 33] = [
        "phone_airplane_mode",
        "phone_not_connected",
        "phone_on_mobile_data",
        "phone_mobile_data_off",
        "wifi_radio_software_off",
        "gateway_not_found",
        "gateway_unreachable",
        "gateway_packet_loss",
        "gateway_high_latency",
        "phone_fixed_address",
        "phone_vpn_lock",
        "phone_app_blocked",
        "internet_unreachable",
        "ip_pool_near_exhaustion",
        "upnp_sanity_note",
        "telnet_open",
        "wifi_channel_recommendation",
        "wifi_crowded",
        "dns_not_configured",
        "phone_private_dns_broken",
        "dns_not_resolving",
        "proxy_configured",
        "vpn_active",
        "pmtu_blackhole",
        "captive_portal",
        "wifi_weak_signal",
        "wps_enabled",
        "clock_not_synced",
        "gateway_high_jitter",
        "throughput_critically_low",
        "phone_android_unsure",
        "phone_data_saver",
        "phone_wifi_open",
    ];
    pub const FAMILIES: [&str; 11] = [
        "tenda_ac",
        "tenda_n",
        "tenda_n_old",
        "tenda_stok",
        "tplink_rpm",
        "tplink_cgi",
        "tplink_gdpr",
        "tplink_luci",
        "tplink_c80",
        "tplink_mr",
        "tplink_deco",
    ];
    pub const WHO: [&str; 8] = ["phone", "router", "line", "company", "signal", "bundle", "mobile", "subscription"];
    pub const SURE: [&str; 3] = ["certain", "probably", "unsure"];
    /// How each maker writes its models, as in router.rs. Anything else isn't a model. Only
    /// groups of letters that exist, so that a serial number doesn't pass as one.
    pub const MODELS: [(&str, &str); 17] = [
        (
            "Tenda",
            r"(?:(?:AC|RX|TX|FH|F|N|W)\d{1,4}(?:[DEGLMRSU]| Pro)?|HG\d{1,2}[Cc]?|[45]G\d{2,3}(?: Pro)?)(?:\s?[vV]\d{1,2}(?:\.\d)?)?",
        ),
        (
            "TP-Link",
            r"(?:Archer (?:A|AX|AXE|BE|C|D|GE|GX|MR|NX|VR|XR)\d{1,4}(?:HP|[UXv])?|TL-(?:ER|MR|R|W|WA|WDR|WPA|WR|XDR)\d{3,4}(?:AC|HP|N|ND|RE|VPN|X)?|Deco (?:BE|E|HX|M|P|PX|S|W|X|XE)\d{1,3}|T[DX]-W?\d{4}(?:B|N|ND)?|X[CNXZ]\d{3}(?:-G\d{1,2})?v?)(?:\s?[vV]\d{1,2}(?:\.\d)?)?",
        ),
        ("Mercusys", r"(?:MW|AC|MR|MF)\d{2,4}(?:BE|G|HP|R|RE|X)?"),
        (
            "Huawei",
            r"(?:(?:HG|HS|EG|DG)\d{3,4}(?:[A-Za-z]\d?)?(?:-\d{1,2}T?)?|WS\d{3,4}|AX\d|B\d{3}[a-z]?(?:-\d{2,3})?|K\d{3}[a-z]?)",
        ),
        ("ZTE", r"(?:(?:ZXHN )?[FH]\d{3,4}(?:[A-Z]|V\d)?|MF\d{3}[A-Z]?)"),
        ("FiberHome", r"(?:AN55\d{2}-\d{2}(?:-?[A-Z]{1,2}\d?)?|HG6\d{3}[A-Z]?\d?)"),
        ("Nokia", r"(?:G|XS)-\d{3,4}[A-Z]{1,2}-[A-Z]"),
        ("VSOL", r"(?:V28\d{2}[A-Z]{0,3}(?:-RGW)?|HG\d{3,4}[A-Z]{0,3})"),
        ("C-Data", r"FD\d{3,4}[A-Z]{0,3}\d?(?:-[GX])?(?:-(?:F|FA|R)\d{2,3}S?)?"),
        ("D-Link", r"(?:DIR|DWR|DSL)-X?\d{3,4}[A-Z]{0,2}"),
        (
            "MikroTik",
            r"(?:hAP(?: (?:lite|mini|ac lite|ac2|ac3|ac|ax lite|ax2|ax3))?|RB\d{3,4}(?:Ui)?-(?:5ac)?2[Hn]n?D|L41G-2axD)",
        ),
        ("Xiaomi", r"(?:R\d[A-Z]{0,2}|R[A-D]\d{2}|AX\d{4}T?)"),
        ("ASUS", r"(?:RT|TUF|GT)-(?:AC|AX|BE|N)\d{1,5}[A-Z]{0,2}"),
        ("TOTOLINK", r"(?:A|LR|N|T|X)\d{1,4}[A-Z]{0,2}"),
        ("Netis", r"(?:DL|MW|N|NC|NX|WF)\d{1,4}[A-Z]{0,2}"),
        ("Linksys", r"(?:E|EA|LN|MR|MX|WRT)\d{3,4}[A-Z]{0,2}"),
        ("Cudy", r"(?:AC|LT|M|P|TR|WR|X)\d{1,4}[A-Z]?"),
    ];

    /// The questions that the smart helper can suggest, and its other fixed ids. Besides
    /// these: `do:` with a word of `TRIED`, and `card:` with a card.
    pub const PICKS: [&str; 8] =
        ["ask:light", "ask:at_home", "ask:home_seen", "ask:join", "ask:others", "ask:paid", "check:full", "none"];
    /// Only an answer, not a way in which something was solved.
    pub const NOT_YET: &str = "not_yet";

    /// The text that a person agreed to. If it changes, everybody is asked again.
    const TEXT: u32 = 1;
    /// After the last fault. Until then the person probably still works on it.
    const ASK_AFTER: TimeDelta = TimeDelta::hours(20);
    /// Nobody answers any more.
    const GIVE_UP: TimeDelta = TimeDelta::days(7);
    /// Longer than this didn't pass: the clock was wrong and has been set.
    const NO_WAY: TimeDelta = TimeDelta::days(60);
    const MOST_WAITING: usize = 20;
    const MOST_SIGNS: usize = 40;
    const MOST_TRIED: usize = 10;

    /// What a check on a phone found.
    pub struct Seen<'a> {
        /// Its number in A6.
        pub scan: i64,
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

    /// Whether the person wants to share. None: nobody has asked yet.
    pub(super) fn shares(cache: &Cache) -> Result<Option<bool>, String> {
        let kept = cache.kept("share")?.unwrap_or_default();
        Ok(kept["yes"].as_bool().filter(|yes| !yes || kept["text"] == TEXT))
    }

    /// The cases that aren't finished, newest first.
    pub(super) fn unfinished(cache: &Cache) -> Result<Vec<CaseRow>, String> {
        let rows = cache.cases(None, 1000)?;
        Ok(rows.into_iter().filter(|row| ["open", "asking"].contains(&row.state.as_str())).collect())
    }

    fn day(now: DateTime<Utc>) -> String {
        now.format("%Y-%m-%d").to_string()
    }

    /// Nobody answered for a week: it's finished as it is.
    fn give_up(cache: &Cache, now: DateTime<Utc>) -> Result<(), String> {
        for mut row in unfinished(cache)? {
            let asking = row.state == "asking";
            let since = if asking { &row.payload["solved_at"] } else { &row.payload["last"] };
            let since = time_in(since).unwrap_or(now);
            if since > now || now - since > NO_WAY {
                // The clock was wrong then or is wrong now. Counting starts anew.
                row.payload[if asking { "solved_at" } else { "last" }] = json!(now.to_rfc3339());
                row.payload["case"]["day"] = json!(day(now));
                cache.write_case(Some(row.id), &row.state, &row.payload)?;
            } else if now - since >= if asking { GIVE_UP } else { ASK_AFTER + GIVE_UP } {
                finish(cache, row, if asking { "solved" } else { "unknown" }, None, now)?;
            }
        }
        Ok(())
    }

    /// The last word on a case. From now on there's nothing in it that couldn't be sent.
    fn finish(
        cache: &Cache,
        row: CaseRow,
        result: &str,
        solved_by: Option<&str>,
        now: DateTime<Utc>,
    ) -> Result<(), String> {
        let mut case = row.payload["case"].clone();
        let mut id = [0u8; 16];
        getrandom::fill(&mut id).map_err(|e| format!("no random numbers: {e}"))?;
        case["id"] = json!(id.iter().map(|b| format!("{b:02x}")).collect::<String>());
        case["result"] = json!(result);
        case["solved_by"] = json!(solved_by);
        if is_clean(&case).is_err() {
            return cache.write_case(Some(row.id), "dropped", &json!({})).map(|_| ());
        }
        // Without an agreement only the newest is kept, to show what would be sent.
        let most = if shares(cache)? == Some(true) { MOST_WAITING } else { 1 };
        let mut others = cache.cases(Some("waiting"), 1000)?;
        others.sort_by_key(|other| std::cmp::Reverse(time_in(&other.payload["finished"])));
        for old in others.iter().skip(most - 1) {
            cache.write_case(Some(old.id), "dropped", &json!({}))?;
        }
        cache.write_case(Some(row.id), "waiting", &json!({"finished": now.to_rfc3339(), "case": case})).map(|_| ())
    }

    pub fn note_check(s: &Store, seen: &Seen, now: DateTime<Utc>) -> Result<(), String> {
        let _alone = alone();
        let cache = s.open()?;
        give_up(&cache, now)?;
        let mut its = unfinished(&cache)?.into_iter().find(|row| row.payload["place"] == seen.place);

        let Some(card) = seen.verdict["card"].as_str() else {
            // It works here.
            let Some(mut row) = its.filter(|row| row.state == "open") else { return Ok(()) };
            if row.payload["fixed"] == true {
                return finish(&cache, row, "solved", Some("app"), now);
            }
            // Most routers have the same address, so this can be another place. The question of
            // the next day doesn't claim anything.
            if seen.place.parse::<std::net::IpAddr>().is_ok() {
                return Ok(());
            }
            row.payload["solved_at"] = json!(now.to_rfc3339());
            return cache.write_case(Some(row.id), "asking", &row.payload).map(|_| ());
        };
        if NO_CASE.contains(&card) {
            return Ok(());
        }
        if let Some(row) = its.take_if(|row| row.state == "asking") {
            // Was it really over? If it was for long, this is a new fault.
            match time_in(&row.payload["solved_at"]) {
                Some(over) if now - over >= ASK_AFTER => finish(&cache, row, "solved", None, now)?,
                _ => its = Some(row),
            }
        }
        let new = json!({
            "place": seen.place, "first": now.to_rfc3339(), "last": null, "fixed": false,
            "case": {
                "format": FORMAT, "id": null, "app": seen.app, "day": day(now), "library": 0,
                "router": null, "signs": [], "card": null, "who": null, "sure": null, "tried": [], "ai": null,
                "result": "unknown", "solved_by": null,
            }
        });
        let (id, mut payload) = its.map_or((None, new), |row| (Some(row.id), row.payload));
        payload["last"] = json!(now.to_rfc3339());
        payload["fixed"] = json!(false);
        // Every check asks about the light anew, also the one after a restart. What the person
        // said about this fault counts more than that nobody has answered again. In the same
        // check it means that the person took the answer back.
        let knew = |sign: &Value| {
            ["told_red", "told_no_red", "told_no_light", "told_dark", "told_dish"].iter().any(|told| sign == told)
        };
        let same_check = payload["scan"] == seen.scan;
        payload["scan"] = json!(seen.scan);
        if card == "ask_light"
            && !same_check
            && payload["case"]["signs"].as_array().is_some_and(|signs| signs.iter().any(knew))
        {
            return cache.write_case(id, "open", &payload).map(|_| ());
        }
        // The router says its name only while the phone is on its Wi-Fi.
        if payload["case"]["router"].is_null() || !seen.router["brand"].is_null() {
            payload["case"]["router"] = seen.router.clone();
        }
        // Which router it is stands in the case already.
        let mut signs: Vec<&String> = seen.signs.iter().filter(|sign| is_sign(sign)).collect();
        signs.sort();
        signs.dedup();
        signs.truncate(MOST_SIGNS);
        payload["case"]["signs"] = json!(signs);
        payload["case"]["library"] = json!(seen.library);
        for word in ["card", "who", "sure"] {
            payload["case"][word] = seen.verdict[word].clone();
        }
        cache.write_case(id, "open", &payload)?;
        // As many places at once would be odd. The oldest go.
        for old in unfinished(&cache)?.iter().skip(MOST_WAITING) {
            cache.write_case(Some(old.id), "dropped", &json!({}))?;
        }
        Ok(())
    }

    /// Changes the case that is open at this place, if there's one. What happens after the end of
    /// a fault doesn't belong to it.
    fn change(s: &Store, place: &str, change: impl FnOnce(&mut Value)) -> Result<(), String> {
        let _alone = alone();
        let cache = s.open()?;
        let its = unfinished(&cache)?.into_iter().find(|row| row.state == "open" && row.payload["place"] == place);
        let Some(mut row) = its else { return Ok(()) };
        change(&mut row.payload);
        cache.write_case(Some(row.id), &row.state, &row.payload).map(|_| ())
    }

    /// `what` and `end` as A6 has them. Words that aren't in `TRIED` and `ENDS` are left out.
    pub fn note_repair(s: &Store, place: &str, what: &str, end: &str) -> Result<(), String> {
        change(s, place, |payload| {
            payload["fixed"] = json!(end == "fixed");
            if let (true, Some(tried)) = (is_step(what, end), payload["case"]["tried"].as_array_mut()) {
                tried.push(json!({"what": what, "end": end}));
                let too_many = tried.len().saturating_sub(MOST_TRIED);
                tried.drain(..too_many);
            }
        })
    }

    /// What the smart helper suggested.
    pub fn note_advice(s: &Store, place: &str, advice: &Value) -> Result<(), String> {
        let ai = json!({"model": advice["model"], "pick": advice["pick"], "sure": advice["sure"]});
        if !is_advice(&ai) {
            return Ok(());
        }
        change(s, place, |payload| payload["case"]["ai"] = ai)
    }

    /// {"case":7,"kind":"what_helped"|"is_it_back","place":".."}, if there's something to ask
    /// now. Nobody who doesn't share is asked. The place is for the manager, not for the page.
    pub fn question(s: &Store, now: DateTime<Utc>) -> Result<Option<Value>, String> {
        let _alone = alone();
        let cache = s.open()?;
        let _ = give_up(&cache, now); // Without room for it the page is still right.
        if shares(&cache)? == Some(false) {
            return Ok(None);
        }
        let ask = |row: &CaseRow| Some(json!({"case": row.id, "kind": kind(row, now)?, "place": row.payload["place"]}));
        Ok(unfinished(&cache)?.iter().find_map(ask))
    }

    /// What can be asked about a case now.
    fn kind(row: &CaseRow, now: DateTime<Utc>) -> Option<&'static str> {
        if row.state == "asking" {
            return Some("what_helped");
        }
        let last = time_in(&row.payload["last"])?;
        (row.state == "open" && now - last >= ASK_AFTER).then_some("is_it_back")
    }

    /// The words that answer a question of this kind.
    pub fn answers(kind: &str) -> Vec<&'static str> {
        let helped = SOLVED_BY.into_iter().filter(|word| *word != "app"); // The app knows that itself.
        match kind {
            "what_helped" => helped.collect(),
            "is_it_back" => helped.chain([NOT_YET]).collect(),
            _ => vec![],
        }
    }

    /// `word` None: don't ask about this one.
    pub fn answer(s: &Store, case: i64, word: Option<&str>, now: DateTime<Utc>) -> Result<(), String> {
        let _alone = alone();
        let cache = s.open()?;
        let row = unfinished(&cache)?.into_iter().find(|row| row.id == case).ok_or("there's no such case")?;
        let kind = kind(&row, now).ok_or("nothing was asked about this case")?;
        match word {
            None if kind == "what_helped" => finish(&cache, row, "solved", None, now),
            None => finish(&cache, row, "unknown", None, now),
            Some(word) if !answers(kind).contains(&word) => Err("that's no answer to this question".into()),
            Some(NOT_YET) => finish(&cache, row, "unsolved", None, now),
            Some(word) => finish(&cache, row, "solved", Some(word), now),
        }
    }

    /// Whether the person wants to share. A no also drops all waiting cases.
    pub fn agree(s: &Store, yes: bool, now: DateTime<Utc>) -> Result<(), String> {
        let _alone = alone();
        let cache = s.open()?;
        cache.keep("share", &json!({"yes": yes, "text": TEXT, "at": now.to_rfc3339()}))?;
        if !yes {
            for row in cache.cases(Some("waiting"), 1000)? {
                cache.write_case(Some(row.id), "dropped", &json!({}))?;
            }
        }
        Ok(())
    }

    /// {"share":bool|null,"waiting":[{"id":7,"case":{..}}],"sent":[{..}],"sent_count":3,
    /// "newest":{..}|null}. `waiting` is empty as long as nobody agreed. `newest` is the last
    /// finished one that wasn't sent, or else the last one that was.
    pub fn overview(s: &Store) -> Result<Value, String> {
        let _alone = alone();
        let cache = s.open()?;
        let share = shares(&cache)?;
        let mut waiting = cache.cases(Some("waiting"), 1000)?;
        waiting.sort_by_key(|row| std::cmp::Reverse(time_in(&row.payload["finished"])));
        let sent: Vec<Value> = cache.cases(Some("sent"), 20)?.iter().map(|row| row.payload["case"].clone()).collect();
        let newest = waiting.first().map(|row| &row.payload["case"]).or(sent.first()).cloned();
        let listed = waiting.iter().filter(|_| share == Some(true));
        Ok(json!({
            "share": share,
            "waiting": listed.map(|row| json!({"id": row.id, "case": row.payload["case"]})).collect::<Vec<_>>(),
            "sent": sent,
            "sent_count": cache.kept("sent_count")?.and_then(|n| n.as_u64()).unwrap_or(0),
            "newest": newest,
        }))
    }

    pub fn drop_waiting(s: &Store, case: i64) -> Result<(), String> {
        let _alone = alone();
        let cache = s.open()?;
        if !cache.cases(Some("waiting"), 1000)?.iter().any(|row| row.id == case) {
            return Err("this case isn't waiting".into());
        }
        cache.write_case(Some(case), "dropped", &json!({})).map(|_| ())
    }

    fn is_one_of(value: &Value, words: &[&str]) -> bool {
        value.as_str().is_some_and(|word| words.contains(&word))
    }

    fn is_sign(sign: &str) -> bool {
        match sign.split_once(':') {
            None => SIGNS.contains(&sign),
            Some((kind, problem)) => ["problem", "note"].contains(&kind) && PROBLEMS.contains(&problem),
        }
    }

    fn is_step(what: &str, end: &str) -> bool {
        TRIED.contains(&what) && ENDS.contains(&end)
    }

    fn is_card(word: &str) -> bool {
        (1..=40).contains(&word.len()) && word.bytes().all(|b| b.is_ascii_lowercase() || b == b'_')
    }

    fn is_advice(ai: &Value) -> bool {
        let pick = ai["pick"].as_str().is_some_and(|pick| {
            PICKS.contains(&pick)
                || pick.strip_prefix("do:").is_some_and(|what| TRIED.contains(&what))
                || pick.strip_prefix("card:").is_some_and(is_card)
        });
        let known = [RULE, OLD_RULE].iter().any(|rule| ai["model"] == *rule)
            || model::built_in().iter().any(|model| ai["model"] == model.id);
        pick && known && is_one_of(&ai["sure"], &HELPER_SURE)
    }

    /// Whether this is a model as this maker writes them, and nothing else.
    fn is_model(brand: &Value, text: &str) -> bool {
        static WHOLE: LazyLock<Vec<(&str, Regex)>> = LazyLock::new(|| {
            MODELS.iter().map(|(maker, models)| (*maker, Regex::new(&format!("^(?:{models})$")).unwrap())).collect()
        });
        let fits = |(maker, models): &(&str, Regex)| brand == maker && models.is_match(text);
        text.is_ascii() && text.len() <= 24 && WHOLE.iter().any(fits)
    }

    fn has_exactly(value: &Value, fields: &[&str]) -> bool {
        value.as_object().is_some_and(|o| o.len() == fields.len() && fields.iter().all(|field| o.contains_key(*field)))
    }

    /// The fields of a case, in the order in which they're sent and shown.
    pub const FIELDS: [&str; 14] = [
        "format",
        "id",
        "app",
        "day",
        "library",
        "router",
        "signs",
        "card",
        "who",
        "sure",
        "tried",
        "ai",
        "result",
        "solved_by",
    ];

    /// Whether a case holds nothing but the fixed list. Also asked right before sending. The
    /// error names the field, never what's in it.
    pub fn is_clean(case: &Value) -> Result<(), String> {
        static APP: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"^[0-9]{1,4}\.[0-9]{1,4}\.[0-9]{1,4}$").unwrap());
        let text = |field: &str| case[field].as_str().unwrap_or_default();
        let list = |field: &str| case[field].as_array().map(Vec::as_slice).unwrap_or_default();
        if !has_exactly(case, &FIELDS) {
            return Err("the case has other fields".into());
        }
        let (router, ai) = (&case["router"], &case["ai"]);
        let (brand, model) = (&router["brand"], &router["model"]);
        let its_day = text("day").len() == 10 && NaiveDate::parse_from_str(text("day"), "%Y-%m-%d").is_ok();
        let id = text("id");
        let its_id = id.len() == 32 && id.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'));
        let signs: Vec<&str> = list("signs").iter().filter_map(Value::as_str).collect();
        let its_signs = case["signs"].is_array()
            && signs.len() == list("signs").len()
            && signs.len() <= MOST_SIGNS
            && signs.iter().all(|sign| is_sign(sign))
            && signs.is_sorted_by(|a, b| a < b);
        let step = |t: &Value| {
            has_exactly(t, &["what", "end"])
                && is_step(t["what"].as_str().unwrap_or_default(), t["end"].as_str().unwrap_or_default())
        };
        let tried = case["tried"].is_array() && list("tried").len() <= MOST_TRIED && list("tried").iter().all(step);
        let solved_by = &case["solved_by"];
        let checks = [
            ("format", case["format"] == FORMAT),
            ("id", its_id),
            ("app", APP.is_match(text("app"))),
            ("day", its_day),
            ("library", case["library"].as_u64().is_some_and(|n| (1..=99_999).contains(&n))),
            ("router", has_exactly(router, &["brand", "family", "model"])),
            ("router.brand", brand.is_null() || is_one_of(brand, &BRANDS)),
            ("router.family", router["family"].is_null() || is_one_of(&router["family"], &FAMILIES)),
            ("router.model", model.is_null() || model.as_str().is_some_and(|text| is_model(brand, text))),
            ("signs", its_signs),
            ("card", is_card(text("card"))),
            ("who", case["who"].is_null() || is_one_of(&case["who"], &WHO)),
            ("sure", is_one_of(&case["sure"], &SURE)),
            ("tried", tried),
            ("ai", ai.is_null() || has_exactly(ai, &["model", "pick", "sure"]) && is_advice(ai)),
            ("result", is_one_of(&case["result"], &RESULTS)),
            ("solved_by", solved_by.is_null() || case["result"] == "solved" && is_one_of(solved_by, &SOLVED_BY)),
            ("size", case.to_string().len() <= LARGEST_CASE),
        ];
        match checks.iter().find(|(_, fine)| !fine) {
            Some((field, _)) => Err(format!("the case has something else in {field}")),
            None => Ok(()),
        }
    }

    /// The fixed words that only this file knows, for the server.
    pub fn words() -> Value {
        let models: serde_json::Map<String, Value> =
            MODELS.iter().map(|(maker, models)| (maker.to_string(), json!(models))).collect();
        let ai_models: Vec<&str> =
            [RULE, OLD_RULE].into_iter().chain(model::built_in().iter().map(|model| &*model.id)).collect();
        json!({
            "format": FORMAT, "brands": BRANDS, "tried": TRIED, "ends": ENDS, "helper_sure": HELPER_SURE,
            "results": RESULTS, "solved_by": SOLVED_BY, "models": models, "ai_models": ai_models,
            "picks": PICKS,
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
pub(crate) mod tests {
    use super::cases::Seen;
    use super::*;
    use aws_lc_rs::signature::{Ed25519KeyPair, KeyPair};
    use std::io::Write;
    use std::net::{TcpListener, TcpStream};
    use std::path::PathBuf;
    use std::sync::{Arc, atomic::AtomicU32, atomic::Ordering};
    use std::time::Instant;

    #[test]
    fn the_models_facts_can_be_read() {
        let all = model::built_in();
        let ids: Vec<&str> = all.iter().map(|model| &*model.id).collect();
        assert_eq!(ids, ["functiongemma-270m-net-1", "gemma-4-e2b-1"]);
        for model in all {
            assert!(model.urls.iter().all(|url| url.starts_with("https://") && url.ends_with(&model.file)));
            assert!(model.is_complete() || model.shown == model::Shown::Nobody, "{}: it has no file yet", model.id);
            assert!(model.runtime == model::RUNTIME && model::SPEAKS.contains(&&*model.speaks));
            // Only once it has shown that it's good enough.
            assert!(model.shown != model::Shown::Everybody);
        }
        assert!(!all[0].is_complete() && all[1].is_complete());
    }

    // ---- Loading a model ----

    /// What the server with the model does with its next request, instead of sending the part.
    #[derive(Clone)]
    pub enum Trick {
        /// It sends so many bytes and hangs up.
        Cut(usize),
        /// It sends so many bytes, and then nothing any more, but stays there.
        Silent(usize),
        /// Any other answer, such as the sign-in page of a hotel.
        Says(Vec<u8>),
    }

    /// A web server with one file, which gives the part that is asked for.
    pub struct FileWeb {
        pub web: Web,
        pub tricks: Arc<Mutex<Vec<Trick>>>,
    }

    impl FileWeb {
        pub fn new(file: Vec<u8>) -> FileWeb {
            let tricks = Arc::new(Mutex::new(Vec::<Trick>::new()));
            let listener = TcpListener::bind("127.0.0.1:0").unwrap();
            let port = listener.local_addr().unwrap().port();
            let seen = Arc::new(Mutex::new(Vec::new()));
            let (list, its_tricks, file) = (seen.clone(), tricks.clone(), Arc::new(file));
            std::thread::spawn(move || {
                for stream in listener.incoming().flatten() {
                    let (list, tricks, file) = (list.clone(), its_tricks.clone(), file.clone());
                    std::thread::spawn(move || while FileWeb::serve(&stream, &list, &tricks, &file).is_some() {});
                }
            });
            FileWeb { web: Web { port, seen }, tricks }
        }

        /// None: the connection is over.
        fn serve(
            mut stream: &TcpStream,
            seen: &Mutex<Vec<String>>,
            tricks: &Mutex<Vec<Trick>>,
            file: &[u8],
        ) -> Option<()> {
            let (mut head, mut byte) = (Vec::new(), [0]);
            while !head.ends_with(b"\r\n\r\n") {
                stream.read_exact(&mut byte).ok()?;
                head.push(byte[0]);
            }
            let request = String::from_utf8(head).unwrap();
            let asked = request.to_lowercase();
            let range = asked.lines().find_map(|line| line.strip_prefix("range: bytes=")?.split_once('-'));
            let (from, to): (usize, usize) = range.map(|(a, b)| (a.parse().unwrap(), b.parse().unwrap())).unwrap();
            seen.lock().unwrap().push(request);
            let trick = Some(&mut *tricks.lock().unwrap()).filter(|all| !all.is_empty()).map(|all| all.remove(0));
            let part = file.get(from..=to)?;
            let head = format!(
                "HTTP/1.1 206 Partial Content\r\nContent-Length: {}\r\nContent-Range: bytes {from}-{to}/{}\r\n\r\n",
                part.len(),
                file.len()
            );
            let (most, stays) = match trick {
                None => (part.len(), true),
                Some(Trick::Cut(most)) => (most, false),
                Some(Trick::Silent(most)) => (most, true),
                Some(Trick::Says(answer)) => {
                    stream.write_all(&answer).ok()?;
                    return None;
                }
            };
            stream.write_all(head.as_bytes()).ok()?;
            stream.write_all(&part[..most.min(part.len())]).ok()?;
            if !stays {
                let _ = stream.shutdown(std::net::Shutdown::Both);
                return None;
            }
            Some(())
        }
    }

    /// Bytes that aren't the same anywhere.
    pub fn some_file(size: usize) -> Vec<u8> {
        (0..size as u32).flat_map(|n| (n.wrapping_mul(2_654_435_761)).to_le_bytes()).take(size).collect()
    }

    /// The facts about a model whose file is at these ports.
    pub fn model_of(file: &[u8], ports: &[u16]) -> model::Model {
        let sha256 = hex(aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, file).as_ref());
        serde_json::from_value(json!({
            "id": "test-1", "name": "Test", "file": "test-1.litertlm", "size": file.len(), "sha256": sha256,
            "urls": ports.iter().map(|port| format!("http://127.0.0.1:{port}/test-1.litertlm")).collect::<Vec<_>>(),
            "runtime": model::RUNTIME, "speaks": model::SPEAKS[0], "ram_mb": 2000, "free_ram_mb": 500, "api": 29,
            "spare_mb": 100, "load_s": 2, "answer_s": 1, "licence": "apache-2.0", "shown": "everybody",
        }))
        .unwrap()
    }

    const PART: usize = model::PART as usize;

    #[test]
    fn a_model_is_loaded_part_by_part_and_goes_on_where_it_was_cut() {
        let (folder, file) = (Folder::new(), some_file(2 * PART + 12_345));
        let web = FileWeb::new(file.clone());
        let m = model_of(&file, &[web.web.port]);
        assert!(m.is_complete() && m.is_shown());
        *web.tricks.lock().unwrap() = vec![Trick::Cut(1000), Trick::Cut(0), Trick::Cut(PART - 1)];
        let loader = model::Loader::new(None);
        let mut ends = vec![];
        while model::have(&folder.0, &m) < m.size {
            let before = model::have(&folder.0, &m);
            ends.push(loader.next_part(&folder.0, &m, 0, &|| false));
            assert!(model::have(&folder.0, &m) >= before && !model::is_ready(&folder.0, &m));
            assert!(ends.len() < 20);
        }
        let cut = Err(Trouble::Offline);
        assert_eq!(ends[..3], [cut, cut, cut]);
        assert!(ends[3..].iter().all(Result::is_ok), "{ends:?}");
        // A part in the middle of a file is never asked for twice.
        let asked = web.web.got();
        let from = |n: usize| asked[n].to_lowercase().split_once("range: bytes=").unwrap().1.to_string();
        assert!(from(0).starts_with("0-") && from(1).starts_with("1000-") && from(2).starts_with("1000-"));
        // Nothing but the plain request for the file leaves the phone.
        for request in &asked {
            let mut names: Vec<String> = request
                .lines()
                .skip(1)
                .filter_map(|line| line.split_once(": "))
                .map(|(name, _)| name.to_lowercase())
                .collect();
            names.sort();
            assert_eq!(names, ["accept", "accept-encoding", "host", "range", "user-agent"], "{request}");
            assert!(request.starts_with("GET /test-1.litertlm HTTP/1.1\r\n"), "{request}");
        }

        assert_eq!(model::finish(&folder.0, &m, &|| true), Err(Trouble::Stopped));
        let whole = model::finish(&folder.0, &m, &|| false).unwrap();
        assert_eq!(std::fs::read(&whole).unwrap(), file);
        assert!(model::is_ready(&folder.0, &m) && model::have(&folder.0, &m) == m.size);
        assert_eq!(model::finish(&folder.0, &m, &|| false), Ok(whole));
        model::remove(&folder.0).unwrap();
        model::remove(&folder.0).unwrap();
        assert!(!folder.0.join(model::FOLDER).exists());
    }

    #[test]
    fn a_wrong_file_is_never_used() {
        let (folder, file) = (Folder::new(), some_file(100_000));
        let mut other = file.clone();
        other[70_000] ^= 1;
        let web = FileWeb::new(other);
        let m = model_of(&file, &[web.web.port]);
        assert_eq!(model::Loader::new(None).next_part(&folder.0, &m, 0, &|| false), Ok(m.size));
        assert!(!model::is_ready(&folder.0, &m));
        assert_eq!(model::finish(&folder.0, &m, &|| false), Err(Trouble::NotGenuine));
        assert!(!model::is_ready(&folder.0, &m) && model::have(&folder.0, &m) == 0, "it's deleted");
        // Something longer that another app version left there.
        std::fs::write(folder.0.join(model::FOLDER).join("test-1.litertlm.part"), some_file(100_001)).unwrap();
        assert_eq!(model::Loader::new(None).next_part(&folder.0, &m, 0, &|| false), Err(Trouble::NotGenuine));
        assert_eq!(model::have(&folder.0, &m), 0);
    }

    #[test]
    fn strange_answers_leave_no_byte_of_a_model() {
        let (folder, file) = (Folder::new(), some_file(50_000));
        let web = FileWeb::new(file.clone());
        let m = model_of(&file, &[web.web.port]);
        let range = |range: &str| {
            let head = format!("HTTP/1.1 206 OK\r\nContent-Length: 50000\r\nContent-Range: {range}\r\n\r\n");
            [head.as_bytes(), &file].concat()
        };
        let strange = [
            reply("200 OK", b"<html>Please sign in</html>").unwrap(),
            reply("200 OK", &file).unwrap(),
            reply("404 Not Found", b"").unwrap(),
            reply("500 Oh", b"").unwrap(),
            reply("206 Partial Content", &file).unwrap(),
            range("bytes 1-50000/50001"),
            range("bytes 0-49999/50001"),
            range("bytes 0-49999/*"),
        ];
        for answer in strange {
            web.tricks.lock().unwrap().push(Trick::Says(answer.clone()));
            let end = model::Loader::new(None).next_part(&folder.0, &m, 0, &|| false);
            assert_eq!(end, Err(Trouble::Refused), "{}", String::from_utf8_lossy(&answer[..60.min(answer.len())]));
            assert_eq!(model::have(&folder.0, &m), 0);
        }
        // No web server at all.
        let dead = TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port();
        let both = model_of(&file, &[dead, web.web.port]);
        let loader = model::Loader::new(None);
        assert_eq!(loader.next_part(&folder.0, &both, 0, &|| false), Err(Trouble::Offline));
        assert_eq!(loader.next_part(&folder.0, &both, 1, &|| false), Ok(both.size), "the second address");
    }

    #[test]
    fn a_silent_server_and_a_stop_end_the_loading() {
        let (folder, file) = (Folder::new(), some_file(50_000));
        let web = FileWeb::new(file.clone());
        let m = model_of(&file, &[web.web.port]);
        let loader = model::Loader::new(None);
        web.tricks.lock().unwrap().push(Trick::Silent(777));
        let start = Instant::now();
        assert_eq!(loader.next_part(&folder.0, &m, 0, &|| false), Err(Trouble::Offline));
        assert!(start.elapsed() < Duration::from_secs(10));
        assert_eq!(model::have(&folder.0, &m), 777, "what came stays");
        web.tricks.lock().unwrap().push(Trick::Silent(23));
        let start = Instant::now();
        let end = loader.next_part(&folder.0, &m, 0, &|| start.elapsed() > Duration::from_millis(500));
        assert_eq!(end, Err(Trouble::Stopped));
        assert!(start.elapsed() < Duration::from_millis(1500), "a check doesn't wait for a dead connection");
        assert_eq!(model::have(&folder.0, &m), 800);
        assert_eq!(loader.next_part(&folder.0, &m, 0, &|| false), Ok(m.size));
        assert!(model::finish(&folder.0, &m, &|| false).is_ok());
    }

    #[test]
    fn another_address_may_send_us_on() {
        let (folder, file) = (Folder::new(), some_file(50_000));
        let store = FileWeb::new(file.clone());
        let there = format!("http://127.0.0.1:{}/store/7?sign=1", store.web.port);
        let door = Web::new(move |_| {
            Some(format!("HTTP/1.1 302 Found\r\nLocation: {there}\r\nContent-Length: 0\r\n\r\n").into())
        });
        let m = model_of(&file, &[door.port]);
        assert_eq!(model::Loader::new(None).next_part(&folder.0, &m, 0, &|| false), Ok(m.size));
        assert!(model::finish(&folder.0, &m, &|| false).is_ok());
        assert!(store.web.got()[0].starts_with("GET /store/7?sign=1 "));
        let round = Web::new(|_| reply("302 Found\r\nLocation: /again", b""));
        let m = model_of(&file, &[round.port]);
        model::remove(&folder.0).unwrap();
        assert!(model::Loader::new(None).next_part(&folder.0, &m, 0, &|| false).is_err());
        assert!(round.got().len() <= 7);
    }

    #[test]
    fn which_model_fits_which_phone() {
        let of = |id: &str, size: u64, ram: u64, spare: u64| model::Model {
            id: id.into(),
            size,
            ram_mb: ram,
            spare_mb: spare,
            ..model_of(b"x", &[1])
        };
        let all = [of("small", 300_000_000, 2800, 300), of("large", 2_600_000_000, 7000, 1500)];
        let phone = |ram: u64, free: u64| json!({"library": "/x/liblitert-lm.so", "ram_mb": ram, "free_ram_mb": 1, "low_ram": false, "api": 29, "free_mb": free});
        let best = |strength: &Value, all: &[model::Model]| model::best_for(strength, all).map(|m| m.id.clone());
        for (ram, free, which) in [
            (2799, 99_999, None),
            (2800, 99_999, Some("small")),
            (6999, 99_999, Some("small")),
            (7000, 99_999, Some("large")),
            (7000, 4100, Some("large")),
            (7000, 4099, Some("small")),
            (7000, 10, Some("small")), // The page says how much is missing.
        ] {
            assert_eq!(best(&phone(ram, free), &all).as_deref(), which, "{ram} {free}");
        }
        for (key, value) in
            [("library", Value::Null), ("low_ram", json!(true)), ("api", json!(28)), ("ram_mb", Value::Null)]
        {
            let mut strength = phone(8000, 99_999);
            strength[key] = value;
            assert_eq!(best(&strength, &all), None, "{key}");
        }
        // Anything that isn't known for certain, and nobody gets it.
        type Spoil = fn(&mut model::Model);
        let spoils: [Spoil; 10] = [
            |m| m.size = 0,
            |m| m.sha256.clear(),
            |m| m.sha256 = m.sha256.to_uppercase().replace(|c: char| c.is_ascii_digit(), "A"),
            |m| m.urls.clear(),
            |m| m.urls.push("http://example.com/x".into()),
            |m| m.file = "../network_cache.db".into(),
            |m| m.file = ".x".into(),
            |m| m.runtime = "0.22.0".into(),
            |m| m.speaks = "letter-2".into(),
            |m| m.shown = model::Shown::Nobody,
        ];
        for (n, spoil) in spoils.iter().enumerate() {
            let mut one = all[0].clone();
            spoil(&mut one);
            assert_eq!(best(&phone(8000, 99_999), &[one]), None, "{n}");
        }
        let mut strong = phone(64_000, 99_999);
        strong["api"] = json!(36);
        let built_in = best(&strong, model::built_in());
        let for_testers = cfg!(feature = "testers").then_some("gemma-4-e2b-1");
        assert_eq!(built_in.as_deref(), for_testers, "no customer is offered one of them yet");
    }

    // ---- A folder, a server and keys for a test ----

    struct Folder(PathBuf);

    impl Folder {
        fn new() -> Folder {
            static NEXT: AtomicU32 = AtomicU32::new(0);
            let name = format!("a7_{}_{}", std::process::id(), NEXT.fetch_add(1, Ordering::SeqCst));
            let folder = std::env::temp_dir().join(name);
            std::fs::create_dir_all(&folder).unwrap();
            Folder(folder)
        }

        fn with<T>(&self, work: impl FnOnce(&Store) -> T) -> T {
            let (db, key) = (self.0.join("cache.db"), self.0.join("cache.key"));
            work(&Store { db: &db, key: &key })
        }
    }

    impl Drop for Folder {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    pub type Answer = dyn Fn(&str) -> Option<Vec<u8>> + Send + Sync;

    /// Our server, on this computer. Remembers every byte that it gets.
    pub struct Web {
        pub port: u16,
        seen: Arc<Mutex<Vec<String>>>,
    }

    impl Web {
        /// `answer` gets the first line. None: it hangs up without a word.
        pub fn new(answer: impl Fn(&str) -> Option<Vec<u8>> + Send + Sync + 'static) -> Web {
            let listener = TcpListener::bind("127.0.0.1:0").unwrap();
            let port = listener.local_addr().unwrap().port();
            let seen = Arc::new(Mutex::new(Vec::new()));
            let (list, answer): (_, Arc<Answer>) = (seen.clone(), Arc::new(answer));
            std::thread::spawn(move || {
                for stream in listener.incoming().flatten() {
                    let (list, answer) = (list.clone(), answer.clone());
                    std::thread::spawn(move || Web::serve(stream, &list, &*answer));
                }
            });
            Web { port, seen }
        }

        fn serve(mut stream: TcpStream, seen: &Mutex<Vec<String>>, answer: &Answer) {
            let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
            let (mut whole, mut buffer) = (Vec::new(), [0; 4096]);
            loop {
                let text = String::from_utf8_lossy(&whole).to_string();
                if let Some((head, body)) = text.split_once("\r\n\r\n") {
                    let length = |line: &str| line.to_lowercase().strip_prefix("content-length:")?.trim().parse().ok();
                    if body.len() >= head.lines().find_map(length).unwrap_or(0) {
                        break;
                    }
                }
                match stream.read(&mut buffer) {
                    Ok(0) | Err(_) => return,
                    Ok(n) => whole.extend(&buffer[..n]),
                }
            }
            let request = String::from_utf8(whole).unwrap();
            let first = request.lines().next().unwrap().to_string();
            seen.lock().unwrap().push(request);
            if let Some(reply) = answer(&first) {
                let _ = stream.write_all(&reply);
            }
        }

        /// What came since the last time.
        pub fn got(&self) -> Vec<String> {
            std::mem::take(&mut self.seen.lock().unwrap())
        }

        pub fn server(&self, keys: &[&Ed25519KeyPair]) -> Server {
            let keys: Vec<String> = keys.iter().map(|key| hex(key.public_key().as_ref())).collect();
            Server::read(&format!("http://127.0.0.1:{}", self.port), &keys.join(","), true).unwrap()
        }
    }

    pub fn reply(status: &str, body: &[u8]) -> Option<Vec<u8>> {
        let head = format!("HTTP/1.1 {status}\r\nContent-Length: {}\r\nSet-Cookie: phone=7\r\n\r\n", body.len());
        Some([head.as_bytes(), body].concat())
    }

    fn hex(bytes: &[u8]) -> String {
        bytes.iter().map(|b| format!("{b:02x}")).collect()
    }

    pub fn key(n: u8) -> Ed25519KeyPair {
        Ed25519KeyPair::from_seed_unchecked(&[n; 32]).unwrap()
    }

    pub fn signed(key: &Ed25519KeyPair, library: &[u8]) -> Vec<u8> {
        let signature = key.sign(&[SIGNED_TEXT, library].concat());
        let encode = |bytes: &[u8]| BASE64_STANDARD.encode(bytes);
        json!({"format": 1, "library": encode(library), "signature": encode(signature.as_ref())}).to_string().into()
    }

    /// In place of A2: any JSON with a version. The real one is tried in manager.rs.
    fn check(library: &[u8]) -> Result<u32, String> {
        let library: Value = serde_json::from_slice(library).map_err(|e| e.to_string())?;
        library["version"].as_u64().map(|n| n as u32).ok_or("no version".into())
    }

    fn at(time: &str) -> DateTime<Utc> {
        DateTime::parse_from_rfc3339(time).unwrap().to_utc()
    }

    fn start() -> DateTime<Utc> {
        at("2027-01-10T10:00:00Z")
    }

    fn hours(n: i64) -> DateTime<Utc> {
        start() + TimeDelta::hours(n)
    }

    fn fault() -> Value {
        json!({"card": "company_light", "who": "company", "sure": "probably", "text": {"title": "MarkerTitle"}})
    }

    fn seen<'a>(place: &'a str, verdict: &'a Value) -> Seen<'a> {
        let signs = ["internet_down", "on_wifi", "problem:internet_unreachable", "router_answers", "told_no_red"];
        static CHECKS: AtomicU32 = AtomicU32::new(1);
        Seen {
            scan: CHECKS.fetch_add(1, Ordering::SeqCst).into(),
            place,
            app: "0.4.0",
            library: 4,
            router: json!({"brand": "TP-Link", "family": "tplink_gdpr", "model": "TL-WR840N"}),
            signs: signs.map(String::from).into(),
            verdict,
        }
    }

    /// The case in the plan, 4.1.
    fn example() -> Value {
        json!({
            "format": 1, "id": "5f0c6a1e9b7d4c02a3e8f1d6b94c7720", "app": "0.4.0", "day": "2027-01-10", "library": 4,
            "router": {"brand": "TP-Link", "family": "tplink_gdpr", "model": "TL-WR840N"},
            "signs": ["internet_down", "on_wifi", "problem:internet_unreachable", "router_answers", "told_no_red"],
            "card": "company_light", "who": "company", "sure": "probably",
            "tried": [{"what": "restart_router", "end": "no-help"}],
            "ai": {"model": "gemma-4-e2b-1", "pick": "card:company_up", "sure": "medium"},
            "result": "solved", "solved_by": "paid"
        })
    }

    /// A case that is finished at `now`.
    fn finished(s: &Store, place: &str, now: DateTime<Utc>) {
        cases::note_check(s, &seen(place, &fault()), now).unwrap();
        cases::note_check(s, &seen(place, &Value::Null), now).unwrap();
        let question = cases::question(s, now).unwrap().unwrap();
        cases::answer(s, question["case"].as_i64().unwrap(), Some("company"), now).unwrap();
    }

    fn waiting(s: &Store) -> Vec<Value> {
        cases::overview(s).unwrap()["waiting"].as_array().unwrap().clone()
    }

    // ---- What may leave the phone ----

    #[test]
    fn only_the_fixed_list_is_clean() {
        cases::is_clean(&example()).unwrap();
        let with = |path: &str, value: Value| {
            let mut case = example();
            *case.pointer_mut(path).unwrap() = value;
            cases::is_clean(&case)
        };
        let markers = ["MyHome", "192.168.1.1", "a4:2b:b0:11:22:33", "Umm Ali's phone", "07701234567", "secret!", ""];
        let many = |n: usize| json!(vec![json!({"what": "retest", "end": "failed"}); n]);
        for (path, good, bad) in [
            ("/format", vec![], vec![json!(0), json!(2), json!("1"), json!(true), json!(null)]),
            (
                "/id",
                vec![json!("0".repeat(32))],
                vec![
                    json!("0".repeat(31)),
                    json!("0".repeat(33)),
                    json!("A".repeat(32)),
                    json!("g".repeat(32)),
                    json!(null),
                ],
            ),
            (
                "/app",
                vec![json!("0.4.0"), json!("12.0.1")],
                vec![json!("0.4"), json!("0.4.0-ali"), json!("0.4.0\n"), json!(null)],
            ),
            (
                "/day",
                vec![json!("2028-02-29")],
                vec![
                    json!("2027-01-10T10:00"),
                    json!("2027-13-01"),
                    json!("2027-1-10"),
                    json!("10.01.2027"),
                    json!(null),
                ],
            ),
            (
                "/library",
                vec![json!(1), json!(99_999)],
                vec![json!(0), json!(100_000), json!(-1), json!(1.5), json!("4"), json!(null)],
            ),
            ("/router/brand", vec![], vec![json!("tp-link"), json!("Netgear"), json!("other"), json!(5)]),
            ("/router/family", vec![json!(null), json!("tenda_ac")], vec![json!("tplink_new"), json!(5)]),
            (
                "/router/model",
                vec![json!(null), json!("Archer C6 v2")],
                vec![json!("AC10"), json!("TL-WR840N 192.168.1.1"), json!("tl-wr840n"), json!("TL-WR840N\n"), json!(5)],
            ),
            (
                "/signs",
                vec![json!([]), json!(["note:wps_enabled", "on_wifi"])],
                vec![
                    json!(null),
                    json!(["on_wifi", "note:wps_enabled"]),
                    json!(["on_wifi", "on_wifi"]),
                    json!(["on_wifi", 5]),
                    json!(["brand:tp-link"]),
                    json!(["family:tplink_gdpr"]),
                    json!(["problem:myhome"]),
                    json!(["problem:"]),
                    json!(["wifi:MyHome"]),
                    json!(cases::SIGNS.iter().chain(&cases::PROBLEMS).collect::<Vec<_>>()),
                ],
            ),
            (
                "/card",
                vec![json!("a".repeat(40))],
                vec![json!("a".repeat(41)), json!("Company"), json!("a b"), json!(null)],
            ),
            ("/who", vec![json!(null), json!("line")], vec![json!("neighbour")]),
            ("/sure", vec![json!("certain")], vec![json!(null), json!("high")]),
            (
                "/tried",
                vec![json!([]), many(10)],
                vec![
                    many(11),
                    json!(null),
                    json!([{"what": "retest"}]),
                    json!([{"what": "retest", "end": "fixed", "at": "10:00"}]),
                    json!([{"what": "repair", "end": "fixed"}]),
                    json!([{"what": "retest", "end": "well"}]),
                ],
            ),
            ("/ai", vec![json!(null)], vec![json!({}), json!({"model": "gemma-4-e2b-1", "pick": "none"})]),
            ("/ai/model", vec![], vec![json!("gpt"), json!(null)]),
            (
                "/ai/pick",
                vec![json!("ask:light"), json!("do:restart_router"), json!("none")],
                vec![json!("ask:name"), json!("do:repair"), json!("card:"), json!("card:My Home"), json!(null)],
            ),
            ("/ai/sure", vec![json!("high")], vec![json!("low"), json!(null)]),
            ("/result", vec![json!("solved")], vec![json!("unsolved"), json!("fine"), json!(null)]),
            ("/solved_by", vec![json!(null), json!("app")], vec![json!("not_yet"), json!("my son")]),
        ] {
            for value in good {
                assert_eq!(with(path, value.clone()), Ok(()), "{path} {value}");
            }
            for value in bad.into_iter().chain(markers.map(|marker| json!(marker))) {
                let error = with(path, value.clone()).expect_err(&format!("{path} {value}"));
                let what = value.as_str().unwrap_or("MyHome");
                assert!(what.is_empty() || !error.contains(what) || path.contains(what), "{error} repeats it");
            }
        }
        // Any field more or less, everywhere.
        for path in ["", "/router", "/ai", "/tried/0"] {
            let mut case = example();
            case.pointer_mut(path).unwrap()["more"] = json!(1);
            assert!(cases::is_clean(&case).is_err(), "{path}: one more");
            let fields: Vec<String> = example().pointer(path).unwrap().as_object().unwrap().keys().cloned().collect();
            for field in fields {
                let mut case = example();
                case.pointer_mut(path).unwrap().as_object_mut().unwrap().remove(&field);
                assert!(cases::is_clean(&case).is_err(), "{path}: no {field}");
            }
        }
        for odd in [json!(null), json!([]), json!("x"), json!({})] {
            assert!(cases::is_clean(&odd).is_err());
        }
        // Without a solution nobody says what helped.
        for result in ["unsolved", "unknown"] {
            let mut case = example();
            (case["result"], case["solved_by"]) = (json!(result), json!(null));
            assert_eq!(cases::is_clean(&case), Ok(()));
        }
        // The other makers have models too, and "other" has none.
        for (brand, model, fine) in [
            ("Huawei", "HG8145V5", true),
            ("ZTE", "ZXHN F670L", true),
            ("Mercusys", "MW305R", true),
            ("Tenda", "AC10U V1.0", true),
            ("Tenda", "٣", false),
            ("Nokia", "HG8145V5", false),
            ("other", "AC10", false),
            ("VSOL", "V2802DAC", true),
            ("D-Link", "DIR-615", true),
            ("TP-Link", "XC220-G3v", true),
            ("Nokia", "G-240W-A", true),
            ("Nokia", "ALCLB3F4821Q", false),
            ("VSOL", "GPON0048213A", false),
            ("FiberHome", "FHTT4821Q93X", false),
            ("TOTOLINK", "A48213ABC", false),
            // Long enough for a serial number.
            ("TP-Link", "TL-QXZK48213ABC v17.93", false),
            ("TP-Link", "TL-WR48213ABC", false),
            ("TP-Link", "Archer QXZ4821ABC", false),
            ("TP-Link", "Deco QX482", false),
            ("TP-Link", "TL-WR840N v17.93", false),
            ("Tenda", "AC4821QXZ", false),
            ("Tenda", "AC10U V17.93", false),
            ("Mercusys", "MW4821QXZ", false),
            ("Huawei", "HG4821Q93XZ", false),
            ("ZTE", "ZXHN F4821QX9", false),
        ] {
            let mut case = example();
            case["router"] = json!({"brand": brand, "family": null, "model": model});
            assert_eq!(cases::is_clean(&case).is_ok(), fine, "{brand} {model}");
        }
    }

    #[test]
    fn the_words_for_the_server() {
        let words = cases::words();
        for list in ["brands", "tried", "ends", "helper_sure", "results", "solved_by", "ai_models", "picks"] {
            assert!(words[list].as_array().is_some_and(|words| !words.is_empty()), "{list}");
        }
        assert!(words["ai_models"].as_array().unwrap().contains(&json!("rules-1")), "a server refuses what isn't here");
        assert!(words["models"].as_object().unwrap().keys().all(|maker| cases::BRANDS.contains(&maker.as_str())));
        assert_eq!(cases::answers("is_it_back").len(), 11);
        assert_eq!(cases::answers("what_helped").len(), 10);
        assert!(!cases::answers("what_helped").contains(&"app") && cases::answers("x").is_empty());
    }

    // ---- The life of a case ----

    #[test]
    fn a_fault_from_its_first_check_to_the_answer_of_the_next_day() {
        let folder = Folder::new();
        folder.with(|s| {
            let ask = json!({"card": "ask_light", "who": null, "sure": "unsure"});
            cases::note_check(s, &seen("home", &ask), start()).unwrap();
            cases::note_check(s, &seen("home", &fault()), start()).unwrap();
            cases::note_repair(s, "home", "restart_router", "no-help").unwrap();
            cases::note_repair(s, "elsewhere", "retest", "failed").unwrap();
            cases::note_repair(s, "home", "repair", "fixed-by-ali").unwrap();
            cases::note_advice(
                s,
                "home",
                &json!({"model": "gemma-4-e2b-1", "pick": "card:company_up", "sure": "high", "took_s": 5}),
            )
            .unwrap();
            cases::note_advice(s, "home", &json!({"model": "gemma-4-e2b-1", "pick": null, "sure": null})).unwrap();
            assert_eq!(cases::question(s, hours(19)).unwrap(), None, "too early");
            assert_eq!(cases::overview(s).unwrap()["newest"], Value::Null);
            // The fault is still there in the evening, so the day after counts from then.
            cases::note_check(s, &seen("home", &fault()), hours(10)).unwrap();
            assert_eq!(cases::question(s, hours(21)).unwrap(), None);
            let question = cases::question(s, hours(30)).unwrap().unwrap();
            assert_eq!(question["kind"], "is_it_back");
            let id = question["case"].as_i64().unwrap();
            for wrong in ["app", "MyHome", "solved", ""] {
                assert!(cases::answer(s, id, Some(wrong), hours(30)).is_err(), "{wrong}");
            }
            assert!(cases::answer(s, id + 1, Some("paid"), hours(30)).is_err());
            assert!(cases::answer(s, id, Some("paid"), hours(11)).is_err(), "nobody was asked yet");
            cases::answer(s, id, Some("paid"), hours(30)).unwrap();
            assert!(cases::answer(s, id, Some("paid"), hours(30)).is_err(), "only once");
            assert_eq!(cases::question(s, hours(30)).unwrap(), None);

            let overview = cases::overview(s).unwrap();
            assert_eq!((&overview["share"], &overview["waiting"]), (&json!(null), &json!([])), "nobody agreed yet");
            let mut newest = overview["newest"].clone();
            cases::is_clean(&newest).unwrap();
            assert_eq!(newest["id"].as_str().unwrap().len(), 32);
            newest["id"] = example()["id"].clone();
            let mut expected = example();
            expected["ai"]["sure"] = json!("high");
            assert_eq!(newest, expected, "the day of the first check, and nothing that isn't in the list");
        });
    }

    #[test]
    fn how_a_case_can_end() {
        let folder = Folder::new();
        folder.with(|s| {
            cases::agree(s, true, start()).unwrap();
            let last = |s: &Store| {
                let case = waiting(s)[0]["case"].clone();
                (case["result"].as_str().unwrap().to_string(), case["solved_by"].clone())
            };
            let note = |verdict: &Value, now| cases::note_check(s, &seen("home", verdict), now).unwrap();
            let ask = |now| cases::question(s, now).unwrap();
            let id = |now| ask(now).unwrap()["case"].as_i64().unwrap();
            // The app repaired it. Nobody has to say so.
            note(&fault(), hours(0));
            cases::note_repair(s, "home", "visit_wifi", "fixed").unwrap();
            note(&Value::Null, hours(1));
            assert_eq!((last(s), ask(hours(1))), (("solved".into(), json!("app")), None));
            // An earlier repair doesn't count.
            note(&fault(), hours(2));
            cases::note_repair(s, "home", "visit_wifi", "fixed").unwrap();
            cases::note_repair(s, "home", "retest", "not-yet").unwrap();
            note(&Value::Null, hours(3));
            assert_eq!(ask(hours(3)).unwrap()["kind"], "what_helped");
            assert!(cases::answer(s, id(hours(3)), Some("not_yet"), hours(3)).is_err(), "it works already");
            // It wasn't over after all.
            note(&fault(), hours(4));
            assert_eq!(ask(hours(4)), None);
            note(&Value::Null, hours(5));
            cases::answer(s, id(hours(5)), Some("restart"), hours(5)).unwrap();
            assert_eq!((last(s), waiting(s).len()), (("solved".into(), json!("restart")), 2));
            // Don't ask about this one.
            note(&fault(), hours(6));
            note(&Value::Null, hours(7));
            cases::answer(s, id(hours(7)), None, hours(7)).unwrap();
            assert_eq!(last(s), ("solved".into(), json!(null)));
            note(&fault(), hours(8));
            cases::answer(s, id(hours(28)), Some("not_yet"), hours(28)).unwrap();
            assert_eq!(last(s), ("unsolved".into(), json!(null)));
            note(&fault(), hours(29));
            cases::answer(s, id(hours(49)), None, hours(49)).unwrap();
            assert_eq!(last(s), ("unknown".into(), json!(null)));
            // Nobody answers for a week.
            note(&fault(), hours(50));
            assert!(ask(hours(50 + 20 + 7 * 24 - 1)).is_some());
            assert!(ask(hours(50 + 20 + 7 * 24)).is_none());
            assert_eq!((last(s), waiting(s).len()), (("unknown".into(), json!(null)), 6));
            note(&fault(), hours(300));
            note(&Value::Null, hours(301));
            assert!(ask(hours(301 + 7 * 24 - 1)).is_some());
            assert!(ask(hours(301 + 7 * 24)).is_none());
            assert_eq!(last(s), ("solved".into(), json!(null)));
            // Long over without an answer, and then a new fault: that's another case.
            note(&fault(), hours(500));
            note(&Value::Null, hours(501));
            note(&fault(), hours(530));
            assert_eq!((last(s), waiting(s).len()), (("solved".into(), json!(null)), 8));
            assert!(ask(hours(551)).is_some());
        });
    }

    #[test]
    fn what_opens_no_case_and_what_closes_none() {
        let folder = Folder::new();
        folder.with(|s| {
            for card in cases::NO_CASE {
                cases::note_check(s, &seen("home", &json!({"card": card, "who": null, "sure": "unsure"})), start())
                    .unwrap();
            }
            cases::note_check(s, &seen("home", &Value::Null), start()).unwrap();
            cases::note_repair(s, "home", "retest", "fixed").unwrap();
            assert_eq!(cases::question(s, hours(30)).unwrap(), None);
            // Another place is another case, and its internet doesn't close this one.
            cases::note_check(s, &seen("home", &fault()), hours(40)).unwrap();
            cases::note_check(s, &seen("mobile", &fault()), hours(40)).unwrap();
            cases::note_check(s, &seen("office", &Value::Null), hours(41)).unwrap();
            assert_eq!(cases::question(s, hours(41)).unwrap(), None);
            // No fault, but a question in between: still the same case.
            cases::note_check(
                s,
                &seen("home", &json!({"card": "router_starting", "who": null, "sure": "unsure"})),
                hours(41),
            )
            .unwrap();
            cases::note_check(s, &seen("home", &Value::Null), hours(42)).unwrap();
            assert_eq!(cases::question(s, hours(42)).unwrap().unwrap()["kind"], "what_helped");
        });
    }

    /// After a restart the app checks again and hasn't asked about the light yet. What the
    /// person said before isn't lost by that, but a new answer counts.
    #[test]
    fn an_answer_outlives_the_next_check() {
        let folder = Folder::new();
        folder.with(|s| {
            let card = || {
                let case = s.open().unwrap().cases(Some("open"), 9).unwrap().pop().unwrap().payload["case"].clone();
                (case["card"].as_str().unwrap().to_string(), case["signs"].to_string())
            };
            let ask = json!({"card": "ask_light", "who": null, "sure": "unsure"});
            let unasked = |verdict| Seen { signs: vec!["on_wifi".into()], ..seen("home", verdict) };
            cases::note_check(s, &unasked(&ask), start()).unwrap();
            assert_eq!(card(), ("ask_light".into(), r#"["on_wifi"]"#.into()));
            cases::note_check(s, &seen("home", &fault()), start()).unwrap();
            cases::note_repair(s, "home", "restart_router", "no-help").unwrap();
            cases::note_check(s, &unasked(&ask), hours(1)).unwrap();
            let (id, signs) = card();
            assert!(id == "company_light" && signs.contains("told_no_red"), "{id} {signs}");
            assert_eq!(cases::question(s, hours(20)).unwrap(), None, "the last fault was an hour later");
            let other = json!({"card": "fibre_cut", "who": "line", "sure": "certain"});
            cases::note_check(s, &Seen { signs: vec!["told_red".into()], ..seen("home", &other) }, hours(2)).unwrap();
            assert_eq!(card(), ("fibre_cut".into(), r#"["told_red"]"#.into()));
            // Pressed by mistake, and taken back: then nobody said it.
            let check = Seen { signs: vec!["told_red".into()], ..seen("home", &other) };
            let back = Seen { scan: check.scan, ..unasked(&ask) };
            cases::note_check(s, &check, hours(3)).unwrap();
            cases::note_check(s, &back, hours(3)).unwrap();
            assert_eq!(card(), ("ask_light".into(), r#"["on_wifi"]"#.into()));
        });
    }

    /// A phone whose battery was empty begins in 1970 or at the day of its Android, and learns the
    /// time only with the internet. That isn't a week without an answer.
    #[test]
    fn a_clock_that_was_set_again() {
        let folder = Folder::new();
        folder.with(|s| {
            for (n, wrong) in
                ["1970-01-01T00:03:00Z", "2025-03-01T08:00:00Z", "2099-01-01T00:00:00Z"].into_iter().enumerate()
            {
                let (place, now) = (format!("home {n}"), hours(100 * n as i64));
                cases::note_check(s, &seen(&place, &fault()), at(wrong)).unwrap();
                cases::note_check(s, &seen(&place, &Value::Null), now).unwrap();
                let question = cases::question(s, now).unwrap().expect(wrong);
                assert_eq!(question["kind"], "what_helped", "{wrong}");
                cases::answer(s, question["case"].as_i64().unwrap(), Some("power"), now).unwrap();
                let newest = cases::overview(s).unwrap()["newest"].clone();
                assert_eq!((&newest["result"], &newest["solved_by"]), (&json!("solved"), &json!("power")), "{wrong}");
                assert_eq!(newest["day"], now.format("%Y-%m-%d").to_string(), "{wrong}");
            }
            // The other way round: only for a moment.
            cases::note_check(s, &seen("home", &fault()), hours(400)).unwrap();
            assert_eq!(cases::question(s, at("1970-01-01T00:03:00Z")).unwrap(), None);
            assert_eq!(cases::question(s, hours(401)).unwrap(), None);
            assert_eq!(cases::question(s, hours(421)).unwrap().unwrap()["kind"], "is_it_back");
        });
    }

    /// Without the right to see names a place is only an address, and most routers have the same
    /// one. If it works there, nobody knows whether that is the place of the fault.
    #[test]
    fn an_address_is_no_place() {
        let folder = Folder::new();
        folder.with(|s| {
            cases::note_check(s, &seen("192.168.1.1", &fault()), hours(0)).unwrap();
            cases::note_check(s, &seen("192.168.1.1", &Value::Null), hours(1)).unwrap();
            assert_eq!(cases::question(s, hours(1)).unwrap(), None, "'it works again' could be wrong");
            assert_eq!(cases::question(s, hours(20)).unwrap().unwrap()["kind"], "is_it_back");
            // Right after a repair of the app it is the same one.
            cases::note_check(s, &seen("192.168.1.1", &fault()), hours(21)).unwrap();
            cases::note_repair(s, "192.168.1.1", "restart_router", "fixed").unwrap();
            cases::note_check(s, &seen("192.168.1.1", &Value::Null), hours(21)).unwrap();
            assert_eq!(cases::overview(s).unwrap()["newest"]["solved_by"], "app");
        });
    }

    /// What's tried after a fault is over belongs to something else.
    #[test]
    fn a_repair_after_the_end() {
        let folder = Folder::new();
        folder.with(|s| {
            cases::note_check(s, &seen("home", &fault()), hours(0)).unwrap();
            cases::note_check(s, &seen("home", &Value::Null), hours(1)).unwrap();
            cases::note_repair(s, "home", "visit_date", "fixed").unwrap();
            let question = cases::question(s, hours(2)).unwrap().unwrap();
            cases::answer(s, question["case"].as_i64().unwrap(), Some("company"), hours(2)).unwrap();
            assert_eq!(cases::overview(s).unwrap()["newest"]["tried"], json!([]));
        });
    }

    /// A connection can take ten seconds. Whoever says no in the meantime, or deletes the case,
    /// isn't overruled by it.
    /// Only on Linux a full queue lets the phone knock again. Elsewhere it would be refused.
    #[cfg(target_os = "linux")]
    #[test]
    fn a_no_while_it_connects() {
        for deletes in [false, true] {
            let folder = Folder::new();
            // Somebody else is being served and one waits, so the phone has to wait at the door.
            let door = socket2::Socket::new(socket2::Domain::IPV4, socket2::Type::STREAM, None).unwrap();
            door.bind(&std::net::SocketAddr::from(([127, 0, 0, 1], 0)).into()).unwrap();
            door.listen(0).unwrap();
            let door = TcpListener::from(door);
            let port = door.local_addr().unwrap().port();
            let before = TcpStream::connect(("127.0.0.1", port)).unwrap();
            let web = Web { port, seen: Default::default() };
            folder.with(|s| {
                cases::agree(s, true, start()).unwrap();
                finished(s, "home", start());
                let round = std::thread::scope(|scope| {
                    let round = scope.spawn(|| sync(&web.server(&[&key(1)]), s, start(), 3, &check));
                    std::thread::sleep(Duration::from_millis(500));
                    assert!(!round.is_finished());
                    if deletes {
                        cases::drop_waiting(s, waiting(s)[0]["id"].as_i64().unwrap()).unwrap();
                    } else {
                        cases::agree(s, false, start()).unwrap();
                    }
                    drop((door.accept().unwrap(), before));
                    let (mut phone, _) = door.accept().unwrap();
                    let mut sent = Vec::new();
                    phone.set_read_timeout(Some(Duration::from_secs(1))).unwrap();
                    let _ = phone.read_to_end(&mut sent);
                    let _ = phone.write_all(&reply("202 Accepted", b"").unwrap());
                    let sent = String::from_utf8_lossy(&sent).to_string();
                    assert!(sent.starts_with("POST ") && !sent.contains("company"), "deletes: {deletes}, {sent}");
                    drop(phone);
                    round.join().unwrap()
                });
                assert_eq!(round.unwrap_err(), Trouble::Offline);
                assert_eq!(cases::overview(s).unwrap()["sent_count"], 0);
                assert_eq!(s.open().unwrap().cases(Some("dropped"), 9).unwrap().len(), 1);
            });
        }
    }

    /// The clock of a phone without internet can be anywhere.
    #[test]
    fn a_wrong_clock() {
        let folder = Folder::new();
        folder.with(|s| {
            cases::note_check(s, &seen("home", &fault()), at("2099-01-01T00:00:00Z")).unwrap();
            assert_eq!(cases::question(s, hours(0)).unwrap(), None, "a clock that went back: not yet time");
            assert_eq!(cases::question(s, hours(19)).unwrap(), None);
            assert_eq!(cases::question(s, hours(20)).unwrap().unwrap()["kind"], "is_it_back", "but not never");
            assert_eq!(cases::question(s, at("1970-01-01T00:00:00Z")).unwrap(), None);

            assert!(is_due(s, start()).unwrap());
            let web = Web::new(|_| reply("204 No Content", b""));
            sync(&web.server(&[&key(1)]), s, start(), 3, &check).unwrap();
            assert!(!is_due(s, start()).unwrap() && !is_due(s, start() + TimeDelta::minutes(59)).unwrap());
            assert!(is_due(s, hours(1)).unwrap());
            assert!(is_due(s, hours(-1)).unwrap(), "a round in the future is none");
        });
    }

    #[test]
    fn not_too_many() {
        let folder = Folder::new();
        folder.with(|s| {
            // Without an agreement only the newest is kept.
            for n in 0..3 {
                finished(s, &format!("place {n}"), hours(n));
            }
            let newest = cases::overview(s).unwrap()["newest"].clone();
            assert!(newest.is_object());
            cases::agree(s, true, hours(3)).unwrap();
            assert_eq!(waiting(s).len(), 1);
            assert_eq!(waiting(s)[0]["case"], newest, "just what was shown");
            for n in 0..25 {
                finished(s, "home", hours(4 + n));
            }
            let all = waiting(s);
            assert_eq!(all.len(), 20);
            assert!(all.iter().all(|row| row["case"] != newest), "the oldest go first");
            let ids: std::collections::BTreeSet<&str> =
                all.iter().map(|row| row["case"]["id"].as_str().unwrap()).collect();
            assert_eq!(ids.len(), 20, "every case has a number of its own");
            for n in 0..30 {
                cases::note_check(s, &seen(&format!("cafe {n}"), &fault()), hours(50)).unwrap();
            }
            assert_eq!(cases::unfinished(&s.open().unwrap()).unwrap().len(), 20);
            for _ in 0..15 {
                cases::note_repair(s, "cafe 29", "retest", "failed").unwrap();
            }
            cases::note_check(s, &seen("cafe 29", &Value::Null), hours(51)).unwrap();
            let id = cases::question(s, hours(51)).unwrap().unwrap()["case"].as_i64().unwrap();
            cases::answer(s, id, Some("other"), hours(51)).unwrap();
            assert_eq!(waiting(s)[0]["case"]["tried"].as_array().unwrap().len(), 10);
        });
    }

    /// Of a case that is dropped nothing is kept, not even on the phone.
    #[test]
    fn taken_back() {
        let folder = Folder::new();
        folder.with(|s| {
            let web = Web::new(|_| reply("202 Accepted", b"{}"));
            let server = web.server(&[&key(1)]);
            finished(s, "home", hours(0));
            let _ = sync(&server, s, hours(1), 3, &check);
            assert!(web.got().iter().all(|request| request.starts_with("GET /v1/cards?have=3 ")), "nobody agreed");
            cases::agree(s, true, hours(2)).unwrap();
            finished(s, "office", hours(2));
            let one = waiting(s)[0]["id"].as_i64().unwrap();
            cases::drop_waiting(s, one).unwrap();
            assert!(cases::drop_waiting(s, one).is_err() && cases::drop_waiting(s, 999).is_err());
            assert_eq!(waiting(s).len(), 1);
            cases::agree(s, false, hours(3)).unwrap();
            let overview = cases::overview(s).unwrap();
            assert_eq!(
                (&overview["share"], &overview["waiting"], &overview["newest"]),
                (&json!(false), &json!([]), &json!(null))
            );
            for row in s.open().unwrap().cases(Some("dropped"), 100).unwrap() {
                assert_eq!(row.payload, json!({}));
            }
            let _ = sync(&server, s, hours(4), 3, &check);
            // Afterwards nobody is asked, and a new fault stays here.
            cases::note_check(s, &seen("home", &fault()), hours(5)).unwrap();
            cases::note_check(s, &seen("home", &Value::Null), hours(5)).unwrap();
            assert_eq!(cases::question(s, hours(5)).unwrap(), None);
            cases::question(s, hours(5 + 7 * 24)).unwrap();
            assert!(cases::overview(s).unwrap()["newest"].is_object());
            let _ = sync(&server, s, hours(200), 3, &check);
            assert!(web.got().iter().all(|request| request.starts_with("GET ")), "nothing was sent");
        });
    }

    /// If the text of the question changes, an old yes counts no more. An old no does.
    #[test]
    fn a_yes_is_for_one_text() {
        let folder = Folder::new();
        folder.with(|s| {
            let share = |kept: Value| {
                s.open().unwrap().keep("share", &kept).unwrap();
                cases::overview(s).unwrap()["share"].clone()
            };
            assert_eq!(share(json!({"yes": true, "text": 1})), json!(true));
            assert_eq!(share(json!({"yes": true, "text": 0})), json!(null));
            assert_eq!(share(json!({"yes": false, "text": 0})), json!(false));
            for odd in [json!(null), json!(5), json!({"yes": "yes", "text": 1}), json!([])] {
                assert_eq!(share(odd), json!(null));
            }
        });
    }

    // ---- Sending ----

    /// Every byte that leaves the phone, after a scan full of private words.
    #[test]
    fn nothing_private_is_in_any_byte() {
        let folder = Folder::new();
        let web = Web::new(|_| reply("202 Accepted", b"{}"));
        folder.with(|s| {
            cases::agree(s, true, start()).unwrap();
            let markers =
                ["MarkerWifi", "a4:2b:b0:11:22:33", "192.168.77.1", "MARKER-LAPTOP", "MARKERSERIAL", "Marker7!"];
            let all = markers.join(" ");
            let mut verdict = fault();
            for field in ["wifi", "finding_id", "place", "covers", "answered"] {
                verdict[field] = json!(all);
            }
            let mut check = seen(&all, &verdict);
            check.signs.extend(markers.map(String::from));
            check.signs.push(format!("brand:{all}"));
            check.signs.push("problem:MarkerWifi".into());
            check.signs.push("brand:tp-link".into());
            cases::note_check(s, &check, start()).unwrap();
            cases::note_repair(s, &all, &all, "fixed").unwrap();
            cases::note_repair(s, &all, "restart_router", &all).unwrap();
            cases::note_advice(s, &all, &json!({"model": all, "pick": all, "sure": "high"})).unwrap();
            let id = cases::question(s, hours(21)).unwrap().unwrap()["case"].as_i64().unwrap();
            assert!(cases::answer(s, id, Some(&all), hours(21)).is_err());
            cases::answer(s, id, Some("other"), hours(21)).unwrap();
            // Words in places where only fixed ones may be: then there's no case at all.
            for (n, field) in ["who", "sure", "card"].iter().enumerate() {
                let mut verdict = fault();
                verdict[*field] = json!(all);
                let place = format!("place {n}");
                cases::note_check(s, &seen(&place, &verdict), hours(22)).unwrap();
            }
            for (n, router) in [
                json!({"brand": all, "family": null, "model": null}),
                json!({"brand": "Tenda", "family": null, "model": all}),
                json!(all),
            ]
            .iter()
            .enumerate()
            {
                let (verdict, place) = (fault(), format!("router {n}"));
                let check = Seen { router: router.clone(), ..seen(&place, &verdict) };
                cases::note_check(s, &check, hours(22)).unwrap();
            }
            cases::question(s, hours(400)).unwrap();
            assert_eq!(waiting(s).len(), 1);
            let server = web.server(&[&key(1)]);
            for n in 0..5 {
                let _ = sync(&server, s, hours(400 + n), 3, &check_none);
            }
            let sent = web.got();
            assert_eq!(sent.iter().filter(|request| request.starts_with("POST /v1/cases ")).count(), 1);
            for request in &sent {
                let small = request.to_lowercase();
                for marker in markers.iter().chain(&["marker", "cookie", "android", "0.1.0"]) {
                    assert!(!small.contains(&marker.to_lowercase()), "{marker} in {request}");
                }
                let mut names: Vec<&str> = request
                    .split("\r\n\r\n")
                    .next()
                    .unwrap()
                    .lines()
                    .skip(1)
                    .map(|l| l.split(':').next().unwrap())
                    .collect();
                names.sort_unstable();
                let allowed = ["accept", "accept-encoding", "content-length", "content-type", "host", "user-agent"];
                assert!(names.iter().all(|name| allowed.contains(&name.to_lowercase().as_str())), "{names:?}");
                assert!(small.contains("user-agent: network-app\r\n"));
            }
            let body: Value = serde_json::from_str(sent[0].split_once("\r\n\r\n").unwrap().1).unwrap();
            cases::is_clean(&body).unwrap();
            assert_eq!(body, cases::overview(s).unwrap()["sent"][0], "the person can see what was sent");
            assert_eq!(cases::overview(s).unwrap()["sent_count"], 1);
        });
    }

    fn check_none(_: &[u8]) -> Result<u32, String> {
        Err("no library in this test".into())
    }

    /// If somebody changed what waits in A6, it isn't sent, and the next one is.
    #[test]
    fn checked_again_right_before_it_is_sent() {
        let folder = Folder::new();
        let web = Web::new(|_| reply("202 Accepted", b"{}"));
        folder.with(|s| {
            cases::agree(s, true, start()).unwrap();
            let mut dirty = example();
            dirty["wifi"] = json!("MarkerWifi");
            s.open().unwrap().write_case(None, "waiting", &json!({"finished": "x", "case": dirty})).unwrap();
            s.open().unwrap().write_case(None, "waiting", &json!({"case": example()})).unwrap();
            let _ = sync(&web.server(&[&key(1)]), s, start(), 3, &check);
            let sent = web.got();
            assert!(sent[0].ends_with(&example().to_string()) && !sent.concat().contains("Marker"), "{sent:?}");
            assert_eq!(waiting(s), Vec::<Value>::new());
        });
    }

    #[test]
    fn an_answer_that_gets_lost_and_other_answers() {
        let folder = Folder::new();
        folder.with(|s| {
            cases::agree(s, true, start()).unwrap();
            finished(s, "home", start());
            // It arrives, but the phone never hears that: the same again, with the same number.
            let web = Web::new(|_| None);
            assert_eq!(sync(&web.server(&[&key(1)]), s, start(), 3, &check).unwrap_err(), Trouble::Offline);
            let first = web.got();
            assert_eq!((first.len(), waiting(s).len()), (1, 1), "without a connection nothing else is tried");
            let body = |request: &str| request.split_once("\r\n\r\n").unwrap().1.to_string();
            // Too many at the moment, or it's in trouble: later.
            for later in ["429 Too Many Requests", "500 Oh", "503 Busy", "302 Found"] {
                let web = Web::new(
                    move |line| if line.starts_with("POST") { reply(later, b"") } else { reply("204 No", b"") },
                );
                let synced = sync(&web.server(&[&key(1)]), s, start(), 3, &check).unwrap();
                let got = web.got();
                assert_eq!((synced.sent, waiting(s).len(), got.len()), (0, 1, 2), "{later}: the cards still come");
                assert_eq!(body(&got[0]), body(&first[0]), "{later}");
            }
            let web =
                Web::new(
                    |line| if line.starts_with("POST") { reply("202 Accepted", b"{}") } else { reply("204 No", b"") },
                );
            assert_eq!(sync(&web.server(&[&key(1)]), s, start(), 3, &check).unwrap().sent, 1);
            assert_eq!((body(&web.got()[0]), waiting(s).len()), (body(&first[0]), 0));
            // The server doesn't understand it: never again.
            for never in ["400 Bad", "413 Large", "422 No"] {
                finished(s, "home", start());
                let web = Web::new(
                    move |line| if line.starts_with("POST") { reply(never, b"") } else { reply("204 No", b"") },
                );
                for _ in 0..2 {
                    assert_eq!(sync(&web.server(&[&key(1)]), s, start(), 3, &check).unwrap().sent, 0);
                }
                assert_eq!(web.got().iter().filter(|request| request.starts_with("POST")).count(), 1, "{never}");
                assert_eq!(waiting(s).len(), 0);
            }
            assert_eq!(cases::overview(s).unwrap()["sent_count"], 1);
        });
    }

    #[test]
    fn a_dead_a_silent_and_a_leading_server() {
        let folder = Folder::new();
        folder.with(|s| {
            cases::agree(s, true, start()).unwrap();
            finished(s, "home", start());
            let dead = TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port();
            let dead = Web { port: dead, seen: Arc::default() };
            assert_eq!(sync(&dead.server(&[&key(1)]), s, start(), 3, &check).unwrap_err(), Trouble::Offline);
            let silent = Web::new(|_| {
                std::thread::sleep(Duration::from_secs(8));
                None
            });
            let began = Instant::now();
            assert_eq!(sync(&silent.server(&[&key(1)]), s, start(), 3, &check).unwrap_err(), Trouble::Offline);
            assert!(began.elapsed() < Duration::from_secs(6));
            // It leads somewhere else, which must never hear of us.
            let other = Web::new(|_| reply("200 OK", b"{}"));
            let to = format!(
                "HTTP/1.1 302 Found\r\nLocation: http://127.0.0.1:{}/\r\nContent-Length: 0\r\n\r\n",
                other.port
            );
            let leading = Web::new(move |_| Some(to.clone().into_bytes()));
            assert_eq!(sync(&leading.server(&[&key(1)]), s, start(), 3, &check).unwrap_err(), Trouble::Refused);
            assert!(other.got().is_empty() && waiting(s).len() == 1);
        });
    }

    // ---- New cards ----

    #[test]
    fn only_genuine_and_newer_cards() {
        let folder = Folder::new();
        folder.with(|s| {
            let good = br#"{"version": 5}"#;
            let round = |answer: Vec<u8>, keys: &[&Ed25519KeyPair]| {
                let web = Web::new(move |_| reply("200 OK", &answer));
                sync(&web.server(keys), s, start(), 3, &check).map(|synced| synced.library.unwrap().library)
            };
            let stored = |keys: &[&Ed25519KeyPair]| -> Vec<Vec<u8>> {
                let all = stored_libraries(&Web::new(|_| None).server(keys), s).unwrap();
                all.into_iter().map(|cards| cards.library).collect()
            };
            let (one, spare, other) = (key(1), key(2), key(3));
            let ours = [&one, &spare];
            let mut tampered = signed(&one, good);
            let at_five =
                String::from_utf8(tampered.clone()).unwrap().find(&BASE64_STANDARD.encode(good)[..10]).unwrap();
            tampered[at_five + 5] ^= 1;
            let twice = |mut file: Value, field: &str, value: Value| {
                file[field] = value;
                file.to_string().into_bytes()
            };
            let file: Value = serde_json::from_slice(&signed(&one, good)).unwrap();
            // Signed, but only the library without our text in front.
            let bare = twice(file.clone(), "signature", json!(BASE64_STANDARD.encode(one.sign(good).as_ref())));
            for (name, answer, trouble) in [
                ("another key", signed(&other, good), Trouble::NotGenuine),
                ("a byte changed", tampered, Trouble::NotGenuine),
                ("a bare signature", bare, Trouble::NotGenuine),
                ("no signature", twice(file.clone(), "signature", json!("")), Trouble::NotGenuine),
                ("not base64", twice(file.clone(), "library", json!("%%")), Trouble::NotUnderstood),
                ("another format", twice(file.clone(), "format", json!(2)), Trouble::NotUnderstood),
                ("a field more", twice(file.clone(), "more", json!(2)), Trouble::NotUnderstood),
                ("older", signed(&one, br#"{"version": 2}"#), Trouble::NotGenuine),
                ("the same number", signed(&one, br#"{"version": 3}"#), Trouble::NotGenuine),
                ("far too high a number", signed(&one, br#"{"version": 1004}"#), Trouble::NotGenuine),
                ("the same with the spare key", signed(&spare, br#"{"version": 1004}"#), Trouble::NotGenuine),
                ("not understood by A2", signed(&one, br#"{"cards": 5}"#), Trouble::NotUnderstood),
                ("257 KB", signed(&one, &vec![b' '; 257 * 1024]), Trouble::TooLarge),
                ("much too large", vec![b' '; 900 * 1024], Trouble::TooLarge),
                ("junk", b"<html>Hello".to_vec(), Trouble::NotUnderstood),
                ("nothing", vec![], Trouble::NotUnderstood),
            ] {
                assert_eq!(round(answer, &ours).unwrap_err(), trouble, "{name}");
                assert!(stored(&ours).is_empty(), "{name}: nothing is saved");
            }
            // The app is closed right after it was saved: it's there at the next start.
            assert_eq!(round(signed(&one, good), &ours).unwrap(), good);
            assert_eq!(stored(&ours), [good.to_vec()]);
            // The one before stays as a second choice.
            assert_eq!(round(signed(&one, br#"{"version": 6}"#), &ours).unwrap(), br#"{"version": 6}"#);
            assert_eq!(stored(&ours), [br#"{"version": 6}"#.to_vec(), good.to_vec()]);
            // An app with other keys, or something else in A6: not used.
            assert!(stored(&[&other]).is_empty());
            s.open().unwrap().write_library(9, b"damaged", Some(6)).unwrap();
            assert_eq!(stored(&ours), [br#"{"version": 6}"#.to_vec()]);
            // What can't be used any more makes no difference, also with a higher number.
            assert_eq!(round(signed(&one, br#"{"version": 7}"#), &ours).unwrap(), br#"{"version": 7}"#);
            assert_eq!(stored(&ours), [br#"{"version": 7}"#.to_vec(), br#"{"version": 6}"#.to_vec()]);
        });
    }

    /// Somebody has the first key and the server, and climbs as high as he can. Then the owner signs
    /// with the spare key, and his server knows nothing of those numbers.
    #[test]
    fn the_spare_key_wins_over_the_first() {
        let folder = Folder::new();
        folder.with(|s| {
            let (one, spare) = (key(1), key(2));
            let library = |version: u32| format!("{{\"version\": {version}}}").into_bytes();
            let round = |by: &Ed25519KeyPair, version: u32, in_use: u32| {
                let answer = signed(by, &library(version));
                let web = Web::new(move |_| reply("200 OK", &answer));
                sync(&web.server(&[&one, &spare]), s, start(), in_use, &check).map(|synced| synced.library.unwrap())
            };
            let stored = || stored_libraries(&Web::new(|_| None).server(&[&one, &spare]), s).unwrap();
            let cards = |version: u32, by_spare: bool| Cards { library: library(version), by_spare };
            assert_eq!(round(&one, 1003, 3), Ok(cards(1003, false)));
            assert_eq!(round(&one, 2003, 1003), Ok(cards(2003, false)));
            assert_eq!(stored(), [cards(2003, false), cards(1003, false)]);

            assert_eq!(round(&spare, 5, 2003), Ok(cards(5, true)));
            assert_eq!(stored(), [cards(5, true)], "nothing of the first key is left");
            // It stays so, and among those of the spare key the number counts as always.
            for (by, version) in [(&one, 6), (&one, 900), (&spare, 5), (&spare, 4), (&spare, 1006)] {
                assert_eq!(round(by, version, 5), Err(Trouble::NotGenuine), "{version}");
            }
            assert_eq!(round(&spare, 6, 5), Ok(cards(6, true)));
            assert_eq!(stored(), [cards(6, true), cards(5, true)]);
            // The next app: the spare key is the first one now, and there's a new spare key.
            let new = Web::new(|_| None).server(&[&spare, &key(3)]);
            assert_eq!(stored_libraries(&new, s).unwrap(), [cards(6, false), cards(5, false)]);
            // Whatever else is in A6, the spare key's comes first.
            s.open().unwrap().write_library(7, &signed(&one, &library(7)), Some(6)).unwrap();
            assert_eq!(stored(), [cards(6, true), cards(7, false)]);
        });
    }

    #[test]
    fn which_servers_and_keys_count() {
        let (one, two) = ("ab".repeat(32), "CD".repeat(32));
        let read = |address: &str, keys: &str, testing| {
            Server::read(address, keys, testing).map(|s| (s.address, s.keys.len()))
        };
        let real = "https://cards.example.org";
        assert_eq!(read(real, &one, false), Some((real.into(), 1)));
        assert_eq!(read(&format!("{real}:8443/"), &format!("{one}, {two}"), false), Some((format!("{real}:8443"), 2)));
        for address in [
            "",
            "cards.example.org",
            "http://cards.example.org",
            "https://",
            "https://a/b",
            "https://me@a.org",
            "https://a.org?x",
            "http://127.0.0.1:8000",
            "http://10.0.2.2:8000",
            "HTTPS://A.ORG",
            "https://a.org\nHost: b",
        ] {
            assert_eq!(read(address, &one, false), None, "{address}");
        }
        for address in ["http://127.0.0.1:8000", "http://10.0.2.2:8000", "http://10.0.2.2"] {
            assert!(read(address, &one, true).is_some(), "{address}");
        }
        for address in
            ["http://10.0.2.20:8000", "http://127.0.0.1.example.org", "http://192.168.1.1", "http://127.0.0.1:8000/x"]
        {
            assert_eq!(read(address, &one, true), None, "{address}");
        }
        for keys in [
            "",
            ",",
            "ab",
            &one[1..],
            &"xy".repeat(32),
            &format!("{one},"),
            &format!("{one},{one},{two}"),
            &"é".repeat(32),
        ] {
            assert_eq!(read(real, keys, false), None, "{keys}");
        }
        // This build has none, unless somebody sets it.
        if option_env!("A7_SERVER").is_none() && std::env::var_os("A7_SERVER").is_none() {
            assert!(Server::built_in().is_none());
        }
    }
}

// ---- The model for AI1 ----

/// Loads the one large file of a model, after the person's yes. Nothing of the app needs it. What
/// goes out is a plain request for a file at an address that is in the app, like a browser's, and nothing
/// about the phone or the person. Only the file's SHA-256 decides whether it's the right one.
pub mod model {
    use super::{CONNECT, Trouble, USER_AGENT};
    use aws_lc_rs::digest;
    use serde::Deserialize;
    use serde_json::Value;
    use std::fs::{self, File, OpenOptions};
    use std::io::{ErrorKind, Read, Write};
    use std::path::{Path, PathBuf};
    use std::sync::LazyLock;
    use std::sync::mpsc::{RecvTimeoutError, sync_channel};
    use std::time::{Duration, Instant};

    /// LiteRT-LM's version, for which android.yml has the hash. Each file was made for and tried with it.
    pub const RUNTIME: &str = "0.21.0";
    /// The forms of the question that AI1 writes, `ai1_advisor::SPEAKS` and `WORDS`. manager.rs compares them.
    pub const SPEAKS: [&str; 2] = ["letter-1", "words-1"];
    /// So much is asked for at once.
    pub const PART: u64 = 4 * 1024 * 1024;
    /// Without a single byte for so long the connection is dead.
    const SILENCE: Duration = Duration::from_secs(if cfg!(test) { 2 } else { 30 });
    /// Its folder in the app's folder.
    pub const FOLDER: &str = "model";
    /// Shorter than this it isn't a licence. (The texts of Google's own terms aren't here yet.)
    const SHORTEST_LICENCE: usize = 3000;

    #[derive(Deserialize, Clone, Copy, Debug, PartialEq)]
    #[serde(rename_all = "kebab-case")]
    pub enum Shown {
        Nobody,
        /// Only in an app that was built with the feature `testers`.
        Testers,
        Everybody,
    }

    #[derive(Deserialize, Clone, Copy, Debug, PartialEq)]
    pub enum Licence {
        #[serde(rename = "apache-2.0")]
        Apache,
        /// Google's own terms, which also say what nobody may do with the model.
        #[serde(rename = "gemma")]
        Gemma,
    }

    impl Licence {
        /// What the person can read in the app, also offline: a title and the text, as their makers published it.
        pub fn texts(self) -> &'static [(&'static str, &'static str)] {
            match self {
                Licence::Apache => &[("Apache License 2.0", include_str!("data/apache-2.0.txt"))],
                Licence::Gemma => &[
                    ("Gemma Terms of Use", include_str!("data/gemma-terms.txt")),
                    ("Gemma Prohibited Use Policy", include_str!("data/gemma-prohibited-use.txt")),
                ],
            }
        }
    }

    /// One of data/models.json.
    #[derive(Deserialize, Clone, Debug)]
    #[serde(deny_unknown_fields)]
    pub struct Model {
        /// The word for it in a case, in an advice and in a run.
        pub id: String,
        /// What its maker calls it.
        pub name: String,
        pub file: String,
        pub size: u64,
        pub sha256: String,
        /// The second one only if the first doesn't answer.
        pub urls: Vec<String>,
        pub runtime: String,
        pub speaks: String,
        /// The least memory and the oldest Android.
        pub ram_mb: u64,
        pub api: i64,
        /// So much memory has to be free to load it, and so much storage to stay free.
        pub free_ram_mb: u64,
        pub spare_mb: u64,
        /// Seconds. What takes longer doesn't help anybody.
        pub load_s: u64,
        pub answer_s: u64,
        pub licence: Licence,
        pub shown: Shown,
    }

    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct List {
        format: u32,
        models: Vec<Model>,
    }

    /// The models that the app knows, whether it offers them or not.
    pub fn built_in() -> &'static [Model] {
        static ALL: LazyLock<Vec<Model>> = LazyLock::new(|| {
            let list: List =
                serde_json::from_str(include_str!("data/models.json")).expect("a test reads the app's own file");
            assert_eq!(list.format, 1);
            list.models
        });
        &ALL
    }

    /// The models for this app. An app for tests can have others, from a file in its folder.
    #[allow(unused_variables)]
    pub fn all(folder: &Path) -> Vec<Model> {
        #[cfg(any(test, feature = "test-server"))]
        // check_apk.sh looks for this name, so that no customer gets such an app.
        if let Ok(text) = fs::read(folder.join(std::hint::black_box("test-models.json"))) {
            return serde_json::from_slice::<List>(&text).expect("a test's models").models;
        }
        built_in().to_vec()
    }

    /// Whether this app is one for testers.
    fn for_testers() -> bool {
        #[cfg(feature = "testers")]
        return !std::hint::black_box("build-for-testers").is_empty(); // check_apk.sh looks for these words too.
        #[cfg(not(feature = "testers"))]
        false
    }

    fn is_allowed(url: &str) -> bool {
        let near = ["http://127.0.0.1:", "http://10.0.2.2:"].iter().any(|start| url.starts_with(start));
        url.starts_with("https://") || cfg!(any(test, feature = "test-server")) && near
    }

    impl Model {
        /// Whether it can be loaded and used at all. One without its final file, or whose terms the app
        /// doesn't have, is never offered, whatever `shown` says.
        pub fn is_complete(&self) -> bool {
            let hex = self.sha256.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'));
            let plain = |word: &str| {
                word.starts_with(|c: char| c.is_ascii_alphanumeric())
                    && word.chars().all(|c| c.is_ascii_alphanumeric() || "-_.".contains(c))
            };
            self.size > 0
                && (self.sha256.len(), hex) == (64, true)
                && plain(&self.file)
                && !self.urls.is_empty()
                && self.urls.iter().all(|url| is_allowed(url))
                && self.runtime == RUNTIME
                && SPEAKS.contains(&self.speaks.as_str())
                && self.licence.texts().iter().all(|(_, text)| text.len() > SHORTEST_LICENCE)
        }

        pub fn is_shown(&self) -> bool {
            match self.shown {
                Shown::Nobody => false,
                Shown::Testers => for_testers(),
                Shown::Everybody => true,
            }
        }

        /// Whether this phone is strong enough. `strength` is what Android says, see `Machine::strength`.
        pub fn fits(&self, strength: &Value) -> bool {
            let number = |key: &str| strength[key].as_i64().unwrap_or(0);
            strength["library"].is_string()
                && strength["low_ram"] != true
                && number("ram_mb") >= self.ram_mb as i64
                && number("api") >= self.api
        }

        /// Whether there's storage for what is still missing of it.
        pub fn has_room(&self, strength: &Value, have: u64) -> bool {
            strength["free_mb"]
                .as_u64()
                .is_some_and(|free| free >= self.size.saturating_sub(have) / 1_000_000 + self.spare_mb)
        }
    }

    /// The model for this phone: the largest that it can carry, and for which it has room. If there's room
    /// for none, the smallest, so that the page can say how much is missing.
    pub fn best_for<'a>(strength: &Value, models: &'a [Model]) -> Option<&'a Model> {
        let fine = |m: &&Model| m.is_complete() && m.is_shown() && m.fits(strength);
        let with_room = models.iter().filter(fine).filter(|m| m.has_room(strength, 0)).max_by_key(|m| m.size);
        with_room.or_else(|| models.iter().filter(fine).min_by_key(|m| m.size))
    }

    /// Where the whole file is once it was checked.
    pub fn path(folder: &Path, m: &Model) -> PathBuf {
        folder.join(FOLDER).join(&m.file)
    }

    fn part_path(folder: &Path, m: &Model) -> PathBuf {
        folder.join(FOLDER).join(format!("{}.part", m.file))
    }

    fn length(path: &Path) -> Option<u64> {
        fs::metadata(path).ok().filter(fs::Metadata::is_file).map(|about| about.len())
    }

    /// Whether it's all there, and was checked.
    pub fn is_ready(folder: &Path, m: &Model) -> bool {
        length(&path(folder, m)) == Some(m.size)
    }

    /// How many bytes are there already.
    pub fn have(folder: &Path, m: &Model) -> u64 {
        if is_ready(folder, m) { m.size } else { length(&part_path(folder, m)).unwrap_or(0) }
    }

    /// The connection for one download. Between two parts it stays open.
    pub struct Loader {
        agent: ureq::Agent,
    }

    impl Loader {
        /// `proxy`: the one that the phone's network asks for, as in A1.
        pub fn new(proxy: Option<&str>) -> Loader {
            use ureq::tls::{RootCerts, TlsConfig};
            // As for our server.
            let roots = if cfg!(target_os = "android") { RootCerts::WebPki } else { RootCerts::PlatformVerifier };
            let agent = ureq::Agent::config_builder()
                .timeout_connect(Some(CONNECT))
                .timeout_recv_response(Some(SILENCE))
                .timeout_per_read(Some(SILENCE))
                .proxy(proxy.and_then(|proxy| ureq::Proxy::new(proxy).ok()))
                .user_agent(USER_AGENT)
                .http_status_as_error(false)
                .max_redirects(5)
                .https_only(!cfg!(any(test, feature = "test-server")))
                .tls_config(TlsConfig::builder().root_certs(roots).build())
                .build()
                .new_agent();
            Loader { agent }
        }

        /// Loads one more part from the address with this number. Returns how many bytes are there now. What
        /// arrived before a break stays. `stop` is looked at ten times a second, also while nothing arrives.
        pub fn next_part(
            &self,
            folder: &Path,
            m: &Model,
            which: usize,
            stop: &dyn Fn() -> bool,
        ) -> Result<u64, Trouble> {
            let have = have(folder, m);
            if have > m.size {
                let _ = fs::remove_file(part_path(folder, m)); // Not ours.
                return Err(Trouble::NotGenuine);
            }
            if have == m.size {
                return Ok(have);
            }
            let url = m.urls.get(which % m.urls.len().max(1)).ok_or(Trouble::Refused)?.clone();
            let want = PART.min(m.size - have);
            let (agent, range) = (self.agent.clone(), format!("bytes={have}-{}", have + want - 1));
            let its_range = format!("bytes {have}-{}/{}", have + want - 1, m.size);
            // The network has a thread of its own, which ends by itself when nobody listens any more. So a
            // check never waits for a dead connection, and nothing is written after this function has returned.
            let (send, arrives) = sync_channel::<Result<Vec<u8>, Trouble>>(8);
            std::thread::spawn(move || {
                let work = || -> Result<(), Trouble> {
                    let request = agent.get(&url).header("Range", &range).header("Accept-Encoding", "identity");
                    let mut answer = request.call().map_err(|_| Trouble::Offline)?;
                    let says = answer.headers().get("content-range").and_then(|its| its.to_str().ok());
                    // Somebody's sign-in page, or a server that only gives everything at once.
                    if answer.status().as_u16() != 206 || says != Some(its_range.as_str()) {
                        return Err(Trouble::Refused);
                    }
                    let mut body = answer.body_mut().as_reader();
                    let mut left = want;
                    while left > 0 {
                        let mut piece = vec![0; 64 * 1024];
                        let many = match body.read(&mut piece) {
                            Ok(0) => return Err(Trouble::Offline),
                            Ok(many) => (many as u64).min(left),
                            Err(e) if e.kind() == ErrorKind::Interrupted => continue,
                            Err(_) => return Err(Trouble::Offline),
                        };
                        piece.truncate(many as usize);
                        left -= many;
                        if send.send(Ok(piece)).is_err() {
                            return Ok(()); // Nobody wants it any more.
                        }
                    }
                    // Only a body that was read to its end leaves the connection open for the next part.
                    let _ = body.read(&mut [0]);
                    Ok(())
                };
                if let Err(trouble) = work() {
                    let _ = send.send(Err(trouble));
                }
            });

            let disk = |_| Trouble::DiskFull;
            fs::create_dir_all(folder.join(FOLDER)).map_err(disk)?;
            let mut file = OpenOptions::new().create(true).append(true).open(part_path(folder, m)).map_err(disk)?;
            let (mut there, mut heard) = (have, Instant::now());
            while there < have + want {
                if stop() {
                    return Err(Trouble::Stopped);
                }
                match arrives.recv_timeout(Duration::from_millis(100)) {
                    Ok(piece) => {
                        let piece = piece?;
                        file.write_all(&piece).map_err(disk)?;
                        (there, heard) = (there + piece.len() as u64, Instant::now());
                    }
                    Err(RecvTimeoutError::Timeout) if heard.elapsed() < SILENCE => {}
                    Err(_) => return Err(Trouble::Offline),
                }
            }
            file.sync_data().map_err(disk)?;
            Ok(there)
        }
    }

    /// Checks the whole file and gives it its name. A wrong one is deleted.
    pub fn finish(folder: &Path, m: &Model, stop: &dyn Fn() -> bool) -> Result<PathBuf, Trouble> {
        let (part, whole) = (part_path(folder, m), path(folder, m));
        if is_ready(folder, m) {
            return Ok(whole);
        }
        let broken = |_| Trouble::DiskFull;
        let mut file = File::open(&part).map_err(broken)?;
        let (mut sum, mut piece, mut size) = (digest::Context::new(&digest::SHA256), vec![0; 1024 * 1024], 0);
        loop {
            if stop() {
                return Err(Trouble::Stopped);
            }
            match file.read(&mut piece) {
                Ok(0) => break,
                Ok(many) => {
                    sum.update(&piece[..many]);
                    size += many as u64;
                }
                Err(e) if e.kind() == ErrorKind::Interrupted => {}
                Err(e) => return Err(broken(e)),
            }
        }
        let its: String = sum.finish().as_ref().iter().map(|byte| format!("{byte:02x}")).collect();
        if size != m.size || its != m.sha256 {
            fs::remove_file(&part).map_err(broken)?;
            return Err(Trouble::NotGenuine);
        }
        fs::rename(&part, &whole).map_err(broken)?;
        Ok(whole)
    }

    /// Deletes everything of every model, also half a file, and what the library kept to start quicker.
    pub fn remove(folder: &Path) -> Result<(), String> {
        match fs::remove_dir_all(folder.join(FOLDER)) {
            Err(e) if e.kind() != ErrorKind::NotFound => Err(format!("the model can't be deleted: {e}")),
            _ => Ok(()),
        }
    }
}

// ---- What is known about the routers of this network ----

/// One small file for each router model, loaded only for the models that a check saw. If there's none for a model,
/// the one for its whole maker comes instead. The app's own list stays the safety net: it's there in an
/// outage, on a phone that never had internet since the app came.
pub mod packs {
    use super::{Trouble, client, time_in};
    use aws_lc_rs::digest;
    use chrono::{DateTime, TimeDelta, Utc};
    use regex::Regex;
    use serde::{Deserialize, Serialize};
    use serde_json::json;
    use std::collections::BTreeMap;
    use std::io::Read;
    use std::path::Path;
    use std::sync::LazyLock;

    /// The place of the code, which everybody can read. The second is for the time before the first one has them.
    const HOMES: [&str; 2] = [
        "https://raw.githubusercontent.com/ammarali99/ammarali-99/master/rust/data/packs",
        "https://raw.githubusercontent.com/ammarali99/ammarali-99/claude/project-thread-d9v6e2/rust/data/packs",
    ];
    const LARGEST: usize = 256 * 1024;
    /// A router that no check saw for so long is gone, and what was loaded for it goes too.
    pub const GONE: TimeDelta = TimeDelta::days(30);
    /// More routers than this aren't kept. A device on the Wi-Fi can claim to be any number of them.
    const MOST: usize = 8;
    /// After so long the list of packs is asked for again, in case that something was corrected.
    const OLD: TimeDelta = TimeDelta::days(7);
    /// And after so long for a router that the list doesn't have.
    const MISSING: TimeDelta = TimeDelta::days(1);

    /// One file of the list. Without models it's for everything of this maker.
    #[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
    #[serde(deny_unknown_fields)]
    pub struct Pack {
        pub maker: String,
        pub models: Vec<String>,
        pub file: String,
        pub size: usize,
        pub sha256: String,
    }

    #[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
    #[serde(deny_unknown_fields)]
    pub struct Index {
        format: u32,
        packs: Vec<Pack>,
    }

    impl Index {
        /// The pack for this model, otherwise the one for its maker.
        fn best(&self, maker: &str, model: Option<&str>) -> Option<&Pack> {
            let exact = |pack: &&Pack| model.is_some_and(|model| pack.models.iter().any(|its| its == model));
            let of_maker = || self.packs.iter().filter(|pack| pack.maker == maker);
            of_maker().find(exact).or_else(|| of_maker().find(|pack| pack.models.is_empty()))
        }
    }

    #[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
    pub struct Loaded {
        pub sha256: String,
        /// For exactly this model, and not for its whole maker.
        pub exact: bool,
        pub text: String,
    }

    /// A router that a check saw.
    #[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
    pub struct Router {
        pub maker: String,
        pub model: Option<String>,
        pub name: String,
        pub last: String,
        pub pack: Option<Loaded>,
    }

    /// Every pack of the list, by its file, for whoever wants them all.
    pub type Shelf = BTreeMap<String, Loaded>;

    /// What A6 keeps of all this.
    #[derive(Serialize, Deserialize, Clone, Debug, Default, PartialEq)]
    #[serde(default)]
    pub struct Kept {
        pub off: bool,
        /// Not only the files for the routers that were seen, but all. They're in a place of their own (`Shelf`).
        pub all: bool,
        /// So many files of them all are here.
        pub files: usize,
        index: Option<Index>,
        index_at: String,
        pub routers: BTreeMap<String, Router>,
    }

    fn since(time: &str, now: DateTime<Utc>) -> Option<TimeDelta> {
        // One in the future means that the clock was wrong.
        time_in(&json!(time)).map(|time| now - time).filter(|since| *since >= TimeDelta::zero())
    }

    impl Kept {
        /// A check saw these routers: (maker, model, name), the one that the phone uses first. Those that weren't seen
        /// for 30 days go. So they do if the clock is a month ahead, but then they only have to be loaded again.
        pub fn saw(&mut self, routers: &[(String, Option<String>, String)], now: DateTime<Utc>) {
            let today = now.to_rfc3339();
            let routers = &routers[..routers.len().min(MOST)];
            for (maker, model, name) in routers {
                let its = self.routers.entry(name.clone()).or_insert_with(|| Router {
                    maker: maker.clone(),
                    model: model.clone(),
                    name: name.clone(),
                    last: today.clone(),
                    pack: None,
                });
                its.last = today.clone();
            }
            self.routers.retain(|_, its| match since(&its.last, now) {
                Some(since) => since < GONE,
                None => {
                    its.last = today.clone();
                    true
                }
            });
            self.keep_few(routers);
        }

        /// Those of this check stay, and of the others the latest.
        fn keep_few(&mut self, now: &[(String, Option<String>, String)]) {
            while self.routers.len() > MOST {
                let others = self.routers.values().filter(|its| now.iter().all(|(_, _, name)| *name != its.name));
                let Some(oldest) = others.min_by_key(|its| time_in(&json!(its.last))).map(|its| its.name.clone())
                else {
                    return;
                };
                self.routers.remove(&oldest);
            }
        }

        /// `all`: the files for every router, and not only for those that were seen.
        pub fn switch(&mut self, on: bool, all: bool) {
            (self.off, self.all) = (!on, on && all);
            if !self.all {
                self.files = 0;
            }
            if self.off {
                self.index = None;
                self.routers.values_mut().for_each(|its| its.pack = None);
            }
        }

        /// The texts of all packs, those for an exact model first.
        pub fn texts<'a>(&'a self, shelf: &'a Shelf) -> Vec<&'a str> {
            let mut all: Vec<&Loaded> = self.routers.values().filter_map(|its| its.pack.as_ref()).collect();
            all.extend(shelf.values().filter(|_| self.all));
            all.sort_by_key(|pack| (!pack.exact, &pack.sha256));
            all.dedup_by_key(|pack| &pack.sha256);
            all.into_iter().map(|pack| pack.text.as_str()).collect()
        }

        fn needs_index(&self, now: DateTime<Utc>) -> bool {
            let age = since(&self.index_at, now);
            let Some((index, age)) = self.index.as_ref().zip(age) else { return true };
            let missing = |its: &Router| {
                index
                    .best(&its.maker, its.model.as_deref())
                    .is_none_or(|pack| its.model.is_some() && pack.models.is_empty())
            };
            age >= OLD || age >= MISSING && self.routers.values().any(missing)
        }

        /// What `load` has to bring for the list in here: each router with its pack.
        fn wanted(&self) -> Vec<(String, Pack)> {
            let Some(index) = &self.index else { return vec![] };
            let pack = |(key, its): (&String, &Router)| {
                let best = index.best(&its.maker, its.model.as_deref())?;
                let have = its.pack.as_ref().is_some_and(|have| have.sha256 == best.sha256);
                (!have).then(|| (key.clone(), best.clone()))
            };
            self.routers.iter().filter_map(pack).collect()
        }

        /// Loads what is missing and returns whether anything changed. Nothing of it waits for a check or
        /// stops one. `check` says whether the app understands a pack completely, `still` whether the person still wants it.
        pub fn load(
            &mut self,
            homes: &[String],
            proxy: Option<&str>,
            now: DateTime<Utc>,
            check: &dyn Fn(&str) -> Result<(), String>,
            still: &dyn Fn() -> bool,
        ) -> Result<bool, Trouble> {
            if self.off || self.routers.is_empty() && !self.all || homes.is_empty() {
                return Ok(false);
            }
            let before = self.clone();
            if self.needs_index(now) {
                let index = ask(homes, proxy, "index.json", read_index)?;
                (self.index, self.index_at) = (Some(index), now.to_rfc3339());
            }
            for (key, pack) in self.wanted() {
                if !still() {
                    break;
                }
                let is_it = |text: &str| {
                    let same = text.len() == pack.size && sha256(text) == pack.sha256;
                    (same && check(text).is_ok()).then(|| text.to_string())
                };
                // One that can't be had now doesn't keep the others from coming. The next check tries again.
                let text = match ask(homes, proxy, &pack.file, is_it) {
                    Ok(text) => text,
                    Err(Trouble::Offline) => break,
                    Err(_) => continue,
                };
                if let Some(its) = self.routers.get_mut(&key) {
                    its.pack = Some(Loaded { sha256: pack.sha256, exact: !pack.models.is_empty(), text });
                }
            }
            Ok(*self != before)
        }

        /// Brings every pack of the list that isn't on the shelf yet, and takes away what the list doesn't have any
        /// more. `load` has to come first, for the list. Returns whether anything changed.
        pub fn fill(
            &self,
            shelf: &mut Shelf,
            homes: &[String],
            proxy: Option<&str>,
            check: &dyn Fn(&str) -> Result<(), String>,
            still: &dyn Fn() -> bool,
        ) -> bool {
            let Some(index) = self.index.as_ref().filter(|_| self.all && !self.off) else { return false };
            let listed =
                |file: &str, its: &Loaded| index.packs.iter().any(|p| p.file == file && p.sha256 == its.sha256);
            let before = shelf.len();
            shelf.retain(|file, its| listed(file, its));
            let mut changed = shelf.len() != before;
            for pack in &index.packs {
                if shelf.contains_key(&pack.file) {
                    continue;
                }
                if !still() {
                    break;
                }
                let is_it = |text: &str| {
                    let same = text.len() == pack.size && sha256(text) == pack.sha256;
                    (same && check(text).is_ok()).then(|| text.to_string())
                };
                match ask(homes, proxy, &pack.file, is_it) {
                    Ok(text) => {
                        let exact = !pack.models.is_empty();
                        shelf.insert(pack.file.clone(), Loaded { sha256: pack.sha256.clone(), exact, text });
                        changed = true;
                    }
                    Err(Trouble::Offline) => break, // The next check goes on from here.
                    Err(_) => {}
                }
            }
            changed
        }

        /// Takes over what another copy of this loaded in the meantime.
        pub fn take(&mut self, loaded: Kept) {
            if self.off {
                return;
            }
            (self.index, self.index_at) = (loaded.index, loaded.index_at);
            for (key, its) in loaded.routers {
                if let Some(mine) = self.routers.get_mut(&key) {
                    mine.pack = its.pack;
                }
            }
        }
    }

    fn sha256(text: &str) -> String {
        digest::digest(&digest::SHA256, text.as_bytes()).as_ref().iter().map(|b| format!("{b:02x}")).collect()
    }

    fn read_index(text: &str) -> Option<Index> {
        static FILE: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"^[a-z0-9_]{1,60}\.json$").unwrap());
        let index: Index = serde_json::from_str(text).ok()?;
        let fine = |pack: &Pack| FILE.is_match(&pack.file) && pack.size <= LARGEST;
        (index.format == 1 && index.packs.iter().all(fine)).then_some(index)
    }

    /// Asks one place after the other, until one has what `read` takes.
    fn ask<T>(
        homes: &[String],
        proxy: Option<&str>,
        file: &str,
        read: impl Fn(&str) -> Option<T>,
    ) -> Result<T, Trouble> {
        let mut trouble = Trouble::Offline;
        for home in homes {
            let Ok(mut answer) = client(proxy).get(format!("{home}/{file}")).call() else { continue };
            trouble = Trouble::Refused;
            if answer.status().as_u16() != 200 {
                continue;
            }
            let mut text = String::new();
            if answer.body_mut().as_reader().take(LARGEST as u64 + 1).read_to_string(&mut text).is_err() {
                trouble = Trouble::Offline;
                continue;
            }
            match read(&text).filter(|_| text.len() <= LARGEST) {
                Some(found) => return Ok(found),
                None => trouble = Trouble::NotUnderstood,
            }
        }
        Err(trouble)
    }

    /// Where the packs are. A test has its own place, in a file in the app's folder, and without that none.
    #[allow(unused_variables)]
    pub fn homes(folder: &Path) -> Vec<String> {
        #[cfg(any(test, feature = "test-server"))]
        if let Ok(text) = std::fs::read_to_string(folder.join("test-packs.txt")) {
            return text.lines().map(String::from).collect();
        }
        if cfg!(test) { vec![] } else { HOMES.map(String::from).to_vec() }
    }

    #[cfg(test)]
    mod tests {
        use super::super::tests::{Web, reply};
        use super::*;

        fn day(n: i64) -> DateTime<Utc> {
            DateTime::parse_from_rfc3339("2027-01-01T10:00:00Z").unwrap().to_utc() + TimeDelta::days(n)
        }

        fn router(maker: &str, model: Option<&str>) -> (String, Option<String>, String) {
            (maker.into(), model.map(String::from), format!("{maker} {}", model.unwrap_or("")).trim().into())
        }

        /// A server with these packs: (maker, model or "" for all, the text).
        fn server(packs: &[(&str, &str, &str)]) -> (Web, Vec<String>) {
            let list: Vec<_> = packs
                .iter()
                .enumerate()
                .map(|(i, (maker, model, text))| {
                    let models: Vec<&str> = Some(*model).filter(|m| !m.is_empty()).into_iter().collect();
                    json!({"maker": maker, "models": models, "file": format!("f{i}.json"), "size": text.len(), "sha256": sha256(text)})
                })
                .collect();
            let index = json!({"format": 1, "packs": list}).to_string();
            let texts: Vec<String> = packs.iter().map(|(_, _, text)| text.to_string()).collect();
            let web = Web::new(move |request| {
                let path = request.split(' ').nth(1).unwrap_or_default();
                let text = match path.strip_prefix("/f").and_then(|rest| rest.strip_suffix(".json")) {
                    Some(i) => texts.get(i.parse::<usize>().ok()?)?,
                    None if path == "/index.json" => &index,
                    None => return reply("404 Not Found", b""),
                };
                reply("200 OK", text.as_bytes())
            });
            let home = vec![format!("http://127.0.0.1:{}", web.port)];
            (web, home)
        }

        const ANY: &dyn Fn(&str) -> Result<(), String> = &|_| Ok(());
        const YES: &dyn Fn() -> bool = &|| true;

        /// Ammar's choice (2027-01-02): the files of every router, or only of their own.
        #[test]
        fn all_files_or_only_ones_own() {
            let (_web, home) = server(&[("Tenda", "AC10", "a"), ("Tenda", "", "b"), ("Huawei", "EG8145V5", "bad")]);
            let check = |text: &str| if text == "bad" { Err("no".to_string()) } else { Ok(()) };
            let (mut kept, mut shelf) = (Kept::default(), Shelf::new());
            kept.load(&home, None, day(0), &check, YES).unwrap();
            assert!(!kept.fill(&mut shelf, &home, None, &check, YES) && shelf.is_empty(), "only when it's wanted");
            kept.switch(true, true);
            kept.load(&home, None, day(0), &check, YES).unwrap();
            assert!(!kept.fill(&mut shelf, &home, None, &check, &|| false), "the person changed their mind");
            assert!(kept.fill(&mut shelf, &home, None, &check, YES), "also without any router in sight");
            assert_eq!(kept.texts(&shelf), ["a", "b"], "and never one that the app doesn't understand");
            assert!(!kept.fill(&mut shelf, &home, None, &check, YES), "nothing twice");
            shelf.insert("gone.json".into(), Loaded { sha256: "x".into(), exact: true, text: "old".into() });
            assert!(kept.fill(&mut shelf, &home, None, &check, YES) && shelf.len() == 2);
            kept.files = 2;
            kept.switch(true, false);
            assert!(kept.texts(&shelf).is_empty() && kept.files == 0);
        }

        #[test]
        fn each_router_gets_its_own_pack_or_that_of_its_maker() {
            let (web, home) =
                server(&[("Tenda", "AC10", "ten"), ("Tenda", "", "all of Tenda"), ("ZTE", "F660", "zte")]);
            let mut kept = Kept::default();
            assert_eq!(kept.load(&home, None, day(0), ANY, YES), Ok(false), "no router, no question");
            assert!(web.got().is_empty());

            kept.saw(&[router("Tenda", Some("AC10")), router("Tenda", Some("AC99")), router("Cudy", None)], day(0));
            assert_eq!(kept.load(&home, None, day(0), ANY, YES), Ok(true));
            let of =
                |kept: &Kept, name: &str| kept.routers[name].pack.as_ref().map(|pack| (pack.text.clone(), pack.exact));
            assert_eq!(of(&kept, "Tenda AC10"), Some(("ten".into(), true)));
            assert_eq!(of(&kept, "Tenda AC99"), Some(("all of Tenda".into(), false)));
            assert_eq!(of(&kept, "Cudy"), None);
            assert_eq!(kept.texts(&Shelf::new()), ["ten", "all of Tenda"]);
            // What goes out is the name of a file and nothing else.
            let asked = web.got();
            assert_eq!(asked.len(), 3, "never ZTE's: {asked:?}");

            // A list that is young enough does for a new router, and nothing comes twice.
            kept.saw(&[router("ZTE", Some("F660"))], day(0) + TimeDelta::hours(1));
            assert_eq!(kept.load(&home, None, day(0) + TimeDelta::hours(1), ANY, YES), Ok(true));
            assert_eq!(of(&kept, "ZTE F660"), Some(("zte".into(), true)));
            assert_eq!(web.got().len(), 1);
            assert_eq!(kept.load(&home, None, day(0) + TimeDelta::hours(2), ANY, YES), Ok(false));
            // The list is asked for again a day later, because it had nothing for two of them.
            kept.load(&home, None, day(1), ANY, YES).unwrap();
            assert_eq!(web.got().len(), 1);
        }

        #[test]
        fn a_router_that_is_gone_for_a_month_takes_its_pack_with_it() {
            let (_web, home) = server(&[("Tenda", "AC10", "ten"), ("ZTE", "F660", "zte")]);
            let (tenda, zte) = (router("Tenda", Some("AC10")), router("ZTE", Some("F660")));
            let mut kept = Kept::default();
            kept.saw(&[tenda.clone(), zte.clone()], day(0));
            kept.load(&home, None, day(0), ANY, YES).unwrap();
            kept.saw(std::slice::from_ref(&zte), day(29));
            assert_eq!(kept.texts(&Shelf::new()).len(), 2);
            kept.saw(std::slice::from_ref(&zte), day(30));
            assert_eq!(kept.texts(&Shelf::new()), ["zte"]);
            assert!(!serde_json::to_string(&kept.routers).unwrap().contains("ten"), "nothing of it stays");
            // It's back: loaded again by itself.
            kept.saw(std::slice::from_ref(&tenda), day(31));
            kept.load(&home, None, day(31), ANY, YES).unwrap();
            assert_eq!(kept.texts(&Shelf::new()), ["zte", "ten"]);
            // A clock that was wrong removes nothing.
            kept.saw(&[], day(-400));
            assert_eq!(kept.texts(&Shelf::new()).len(), 2);
            kept.saw(&[], day(-371));
            assert_eq!(kept.texts(&Shelf::new()).len(), 2);
        }

        #[test]
        fn a_device_that_claims_to_be_many_routers() {
            let (web, home) = server(&[("TP-Link", "", "all"), ("ZTE", "F660", "zte")]);
            let own = router("ZTE", Some("F660"));
            let mut kept = Kept::default();
            for n in 0..5 {
                let many = (0..30).map(|i| router("TP-Link", Some(&format!("C{n}{i}"))));
                let all: Vec<_> = [own.clone()].into_iter().chain(many).collect();
                kept.saw(&all, day(n));
                assert_eq!(kept.routers.len(), MOST);
                assert!(kept.routers.contains_key("ZTE F660"));
            }
            kept.load(&home, None, day(5), ANY, YES).unwrap();
            assert_eq!(kept.texts(&Shelf::new()), ["zte", "all"], "the same text only once");
            // Switched off in the middle of it.
            let mut again = Kept::default();
            again.saw(std::slice::from_ref(&own), day(5));
            web.got();
            assert_eq!(again.load(&home, None, day(5), ANY, &|| false), Ok(true), "only the list");
            assert!(again.texts(&Shelf::new()).is_empty() && web.got().len() == 1);
        }

        #[test]
        fn nothing_strange_is_taken() {
            let (_web, home) = server(&[("Tenda", "AC10", "ten")]);
            let mut kept = Kept::default();
            kept.saw(&[router("Tenda", Some("AC10"))], day(0));
            // One that the app doesn't understand.
            kept.load(&home, None, day(0), &|_| Err("no".into()), YES).unwrap();
            assert!(kept.texts(&Shelf::new()).is_empty());
            // One that isn't the one of the list.
            let other = Web::new(|request| {
                let list = json!({"format": 1, "packs": [
                    {"maker": "Tenda", "models": ["AC10"], "file": "a.json", "size": 3, "sha256": "00"}]});
                reply("200 OK", if request.contains("index") { list.to_string() } else { "ten".into() }.as_bytes())
            });
            let mut wrong = Kept { routers: kept.routers.clone(), ..Kept::default() };
            wrong.load(&[format!("http://127.0.0.1:{}", other.port)], None, day(0), ANY, YES).unwrap();
            assert!(wrong.texts(&Shelf::new()).is_empty());
            // Lists that lead elsewhere.
            for file in ["../a.json", "a/b.json", "https://example.com/a.json", "A.json", "index"] {
                let pack = json!({"maker": "Tenda", "models": [], "file": file, "size": 3, "sha256": "00"});
                assert_eq!(read_index(&json!({"format": 1, "packs": [pack]}).to_string()), None, "{file}");
            }
            // The first place is silent, and the second has it.
            let two = [String::from("http://127.0.0.1:1"), home[0].clone()];
            assert_eq!(kept.load(&two, None, day(8), ANY, YES), Ok(true));
            assert_eq!(kept.texts(&Shelf::new()), ["ten"]);
            assert_eq!(
                Kept { index: None, ..kept.clone() }.load(&two[..1], None, day(8), ANY, YES),
                Err(Trouble::Offline)
            );

            // Switched off: gone, and nothing is asked for.
            let loaded = kept.clone();
            kept.switch(false, false);
            assert!(kept.texts(&Shelf::new()).is_empty());
            assert_eq!(kept.load(&home, None, day(9), ANY, YES), Ok(false));
            kept.take(loaded);
            assert!(kept.texts(&Shelf::new()).is_empty(), "also if it was just being loaded");
        }
    }
}
