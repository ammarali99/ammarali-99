//! Module A2: the rule engine.
//!
//! A Rust port of `a2_rule_engine_v0.9.0.py`. It reads one A1 scan and says
//! what's wrong in plain language, how serious it is, and whether the app
//! could fix it. A1 gathers facts, A2 judges them, and A3/A4 act.
//!
//! Each rule is one small function. A rule only exists where there's a safe
//! way to tell "wrong" from "unusual": for example nothing judges MTU, link
//! speed or NAT type, because odd values there are often fine.
//!
//! A scan of a phone has a part called "phone": what Android says. There are
//! rules only for that, and some of the others judge a phone differently.
//!
//! On a phone A2 also says who is at fault: `diagnose` collects signs from the scan
//! and from what the person answered, and takes the first card in data/cards.json
//! whose signs are all there. A card is only data. What a sign means, and which
//! signs exist, is decided here.
//!
//! VERSION: 0.19.0
//!
//! CHANGELOG
//! 0.20.0 -- On a phone: compares the speed with the subscription, and three more cards that
//! say where it gets lost. The router's own page means that it has no internet.
//! 0.19.1 -- On a phone: no note about the router's odd answers any more, the box in front is in the picture.
//! 0.19.0 -- 40 more cards, for faults that had no steps of their own: slow or cut-out internet,
//!          a device that can't join, a whole quarter without internet, a subscription that ended,
//!          a dish on the roof, a router with a SIM card, a router that was reset, and others.
//!          Four more questions (`trouble`, `join`, `others`, `paid`), two more answers about the
//!          light, and 43 more signs. A new rule for a crowded Wi-Fi channel.
//! 0.18.0 -- What the router says about its line when the app has signed in to it
//!           (`seen_inside`): six new signs, which weigh more than what it says over UPnP.
//!           Five new cards say whether the fault is the router or above it.
//! 0.17.0 -- Each step of a card names its drawing (`PICTURES`): format 4. Cards of format 3
//!           still work, and a drawing that this app doesn't know is left out. The router
//!           without power is three steps, and "Check again" is none: that's the button.
//! 0.16.0 -- The cards can be newer than the app: `install` takes a library that A7
//!           brought, if it's understood completely and its version is higher (or the spare
//!           key signed it). Cards can ask for the router (`brand:`, `family:`) and for a
//!           problem that's only a note (`note:`): format 3. No links, numbers or hidden
//!           letters in their texts, and nobody is blamed without a sign of a fault.
//!           `choose` picks a card from the signs alone, with the same code as `diagnose`,
//!           and `--check-library` tries a library on known situations. What the person said
//!           about the light now counts more than Android's word that the internet works.
//! 0.15.0 -- A verdict says whether a restart of the router can help (`restart`): five
//!           cards say so, unless the app has just done that. Then that's a sign of its
//!           own (`told_restarted`). The cards have format 2.
//! 0.14.0 -- A verdict on a scan of a phone: who is at fault, how sure that is, the
//!           signs it comes from, and one question if a look can tell more. A new
//!           rule for mobile data that is switched off. The phone is no longer
//!           blamed for a router that froze while Android was still content.
//!           Nothing changes for a computer.
//! 0.13.1 -- On a phone: says so when a VPN or a setting keeps this app offline, instead
//!           of blaming the router. A VPN without internet and an address set by hand
//!           are the main problem. A dead Private DNS server is always recognised.
//! 0.13.0 -- Scans of a phone: 8 problems of their own, and no two problems for one
//!           cause. Nothing changes for a computer.
//! 0.12.0 -- A redirect in the hosts file is also found when it's in capitals, and
//!           impossible signal numbers no longer stop the Wi-Fi rule.
//! 0.11.0 -- A router that ignores pings is only worth a note when the internet
//!           works: the connection goes through it, so it can't be unreachable.
//!           A firewall rule is no longer called critical because of it either.
//! 0.10.0 -- First Rust version, with the same 27 rules. Firewall rules that
//!           only affect incoming or forwarded traffic, or only HTTP/3, are no
//!           longer blamed for a failure they can't cause. A Mac's proxy is
//!           now recognised. See rust/README.md.

// Other engines load this file too, and none of them uses all of it.
#![allow(dead_code)]

#[path = "a6_cache.rs"]
pub mod a6_cache;

use a6_cache::{Cache, DEFAULT_DB, DEFAULT_KEY, to_ascii_json};
use clap::Parser;
use serde::Deserialize;
use serde_json::{Map, Value, json};
use sha2::{Digest, Sha256};
use std::io::{IsTerminal, Read};
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::{Arc, LazyLock, PoisonError, RwLock};

pub const VERSION: &str = "0.20.0";

pub const FIX_AUTO: &str = "auto-fix";
pub const FIX_GUIDED: &str = "guided-fix";
pub const FIX_NONE: &str = "not-fixable";

pub const CRITICAL: &str = "critical";
pub const WARNING: &str = "warning";
pub const INFO: &str = "info";

/// Most to least urgent.
pub const SEVERITIES: [&str; 3] = [CRITICAL, WARNING, INFO];

type Findings = Vec<Value>;

/// The same problem on the same target always gets the same id, so a later
/// scan can recognise it.
fn finding_id(rule: &str, target: &str) -> String {
    Sha256::digest(format!("{rule}:{target}"))[..6].iter().map(|b| format!("{b:02x}")).collect()
}

/// Builds one finding, in the shape A6 stores.
#[allow(clippy::too_many_arguments)]
fn finding(
    rule: &str,
    category: &str,
    severity: &str,
    target: &str,
    summary: String,
    detail: impl ToString,
    fix: &str,
    evidence: Value,
) -> Value {
    json!({
        "finding_id": finding_id(rule, target),
        "rule_id": rule,
        "category": category,
        "severity": severity,
        "target": target,
        "summary": summary,
        "detail": detail.to_string(),
        "fix_classification": fix,
        "evidence": evidence,
        "detected_at": a6_cache::now_utc(),
    })
}

/// A field that should be an object. Missing or empty reads as `{}`.
fn object(v: &Value) -> Value {
    if v.is_object() { v.clone() } else { json!({}) }
}

/// A field that should be a list. Missing reads as empty.
fn list(v: &Value) -> &[Value] {
    v.as_array().map_or(&[], Vec::as_slice)
}

/// Text that is present and not empty.
fn text(v: &Value) -> Option<&str> {
    v.as_str().filter(|s| !s.is_empty())
}

fn text_or<'a>(v: &'a Value, default: &'a str) -> &'a str {
    text(v).unwrap_or(default)
}

fn names<'a>(items: impl Iterator<Item = &'a Value>) -> String {
    items.filter_map(Value::as_str).collect::<Vec<_>>().join(", ")
}

#[derive(Clone, Copy, PartialEq)]
enum Internet {
    Working,
    Down,
    /// The check was skipped, so there's no way to know.
    Unknown,
}

impl Internet {
    fn of(scan: &Value) -> Internet {
        match scan["internet"]["reachable"].as_bool() {
            Some(true) => Internet::Working,
            Some(false) => Internet::Down,
            None => Internet::Unknown,
        }
    }

    fn label(self) -> &'static str {
        match self {
            Internet::Working => "ok",
            Internet::Down => "broken",
            Internet::Unknown => "unknown",
        }
    }
}

/// What Android said, if this is the scan of a phone.
fn phone(scan: &Value) -> Option<&Value> {
    Some(&scan["phone"]).filter(|p| p.is_object())
}

/// The network of the phone that was checked: "wifi", "cable", "mobile" or "none".
fn checked(phone: &Value) -> &str {
    phone["checked"].as_str().unwrap_or("none")
}

/// Whether the phone is in a home or office network, so that there's a router to
/// look at. Behind a VPN it can't be seen.
fn at_home(phone: &Value) -> bool {
    ["wifi", "cable"].contains(&checked(phone)) && phone["vpn"] != true
}

/// A router that ignores pings but accepts or refuses a connection is there.
fn router_answers(scan: &Value) -> bool {
    let latency = &scan["gateway_latency"];
    latency["received"].as_f64().is_some_and(|n| n > 0.0) || latency["answers_tcp"] == true
}

/// Wi-Fi switched off. Only alarming if the internet isn't working anyway:
/// a computer on a cable with Wi-Fi off is fine.
fn wifi_radio_off(scan: &Value) -> Findings {
    let radio = object(&scan["wifi_radio_state"]);
    let mut internet = Internet::of(scan);
    if let Some(phone) = phone(scan) {
        // Airplane mode is a problem of its own, and mobile data is a connection too.
        if phone["airplane"] == true && checked(phone) == "none" {
            return vec![];
        }
        internet = if checked(phone) == "none" { Internet::Down } else { Internet::Working };
    }
    let kinds = [
        ("software", "in software (Airplane Mode or an Fn-key toggle)"),
        ("hardware", "at the hardware level -- check for a physical Wi-Fi switch"),
    ];
    kinds
        .iter()
        .filter(|(kind, _)| radio[*kind] == "off")
        .map(|(kind, phrase)| {
            let (severity, summary) = match internet {
                Internet::Working => (
                    INFO,
                    format!(
                        "Wi-Fi is off {phrase}, but this isn't affecting your connection right now -- your internet \
                         is working (probably via another connection)."
                    ),
                ),
                Internet::Down => {
                    (CRITICAL, format!("Wi-Fi is off {phrase} -- likely why there's no internet connection."))
                }
                Internet::Unknown => (CRITICAL, format!("Wi-Fi is off {phrase}.")),
            };
            finding(
                &format!("wifi_radio_{kind}_off"),
                "wifi",
                severity,
                "wifi_radio",
                summary,
                format!("wifi_radio_state.{kind} == 'off', connectivity_context={}", internet.label()),
                FIX_GUIDED,
                json!({"wifi_radio_state": radio, "internet": scan["internet"]}),
            )
        })
        .collect()
}

/// An adapter that's switched off, or on but not connected. Scaled the same
/// way as Wi-Fi being off. An unknown link state is not reported.
fn interfaces(scan: &Value) -> Findings {
    let internet = Internet::of(scan);
    let mut out = Findings::new();
    for iface in list(&scan["interfaces"]) {
        let name = text_or(&iface["name"], "unknown");
        let (rule, problem, detail) = match (iface["admin_enabled"].as_bool(), iface["connected"].as_bool()) {
            (Some(false), _) => ("interface_disabled", "is disabled", "admin_enabled == False"),
            (Some(true), Some(false)) => {
                ("interface_not_connected", "is enabled but not connected", "admin_enabled == True, connected == False")
            }
            _ => continue,
        };
        let disabled = rule == "interface_disabled";
        let reason = if disabled { "" } else { " (cable unplugged, or nothing in Wi-Fi range)" };
        let other = if disabled { "" } else { " (probably via another connection)" };
        let (severity, summary) = match internet {
            Internet::Working => (
                INFO,
                format!(
                    "Network adapter '{name}' {problem}, but this isn't affecting your connection right now -- your \
                     internet is working{other}."
                ),
            ),
            Internet::Down => (
                WARNING,
                format!("Network adapter '{name}' {problem}{reason} -- possibly why there's no internet connection."),
            ),
            Internet::Unknown => (WARNING, format!("Network adapter '{name}' {problem}{reason}.")),
        };
        out.push(finding(
            rule,
            "interface",
            severity,
            name,
            summary,
            format!("{detail}, connectivity_context={}", internet.label()),
            FIX_GUIDED,
            json!({"interface": iface, "internet": scan["internet"]}),
        ));
    }
    out
}

fn gateway_missing(scan: &Value) -> Findings {
    if text(&scan["gateway"]).is_some() {
        return vec![];
    }
    // Mobile data has no router, and a phone that isn't connected has another problem.
    if phone(scan).is_some_and(|p| !at_home(p) || Internet::of(scan) == Internet::Working) {
        return vec![];
    }
    vec![finding(
        "gateway_not_found",
        "lan",
        CRITICAL,
        "network",
        "No default gateway/router was found on this network.".into(),
        "gateway is None/empty",
        FIX_GUIDED,
        json!({}),
    )]
}

fn gateway_latency(scan: &Value) -> Findings {
    let latency = object(&scan["gateway_latency"]);
    let Some(target) = text(&latency["target"]) else { return vec![] };
    let mut out = Findings::new();
    let mut add = |rule, severity, summary, fix| {
        out.push(finding(rule, "lan", severity, target, summary, &latency, fix, json!({"gateway_latency": latency})));
    };
    let loss = latency["loss_percent"].as_f64().unwrap_or(0.0);
    if loss == 100.0 && latency["answers_tcp"] == true {
        // Only a phone tries that. This router just ignores pings.
    } else if loss == 100.0 {
        let mut summary = format!("The router ({target}) did not answer any of {} pings.", latency["sent"]);
        // Many routers ignore ping on purpose.
        let works = Internet::of(scan) == Internet::Working;
        if works {
            summary += " The internet works, so this router just ignores pings.";
        }
        add("gateway_unreachable", if works { INFO } else { CRITICAL }, summary, FIX_GUIDED);
    } else if loss >= 20.0 {
        let summary = format!(
            "Losing {}% of pings to the router -- possible interference or cabling issue.",
            latency["loss_percent"]
        );
        add("gateway_packet_loss", WARNING, summary, FIX_GUIDED);
    }
    if latency["avg_ms"].as_f64().is_some_and(|ms| ms > 100.0) {
        let summary = format!(
            "Average latency to the router is {}ms, higher than normal for a local network.",
            latency["avg_ms"]
        );
        add("gateway_high_latency", INFO, summary, FIX_NONE);
    }
    out
}

fn internet_unreachable(scan: &Value) -> Findings {
    if Internet::of(scan) != Internet::Down {
        return vec![];
    }
    if phone(scan).is_some_and(|p| checked(p) == "none") {
        return vec![]; // Why it isn't connected is the problem to report.
    }
    let latency = object(&scan["gateway_latency"]);
    let (summary, fix) = if router_answers(scan) {
        ("No internet connection, but the router itself is reachable -- looks like a WAN/ISP-side issue.", FIX_GUIDED)
    } else {
        (
            "No internet connection, and the router itself isn't reachable either -- looks like a local network issue.",
            FIX_NONE,
        )
    };
    vec![finding(
        "internet_unreachable",
        "wan",
        CRITICAL,
        "internet",
        summary.into(),
        &scan["internet"],
        fix,
        json!({"internet": scan["internet"], "gateway_latency": latency}),
    )]
}

fn pool_usage(scan: &Value) -> Findings {
    let pool = &scan["pool_usage"];
    if pool["percent_used"].as_f64().is_none_or(|p| p < 90.0) {
        return vec![];
    }
    // The network that another phone shares has room for a few only.
    if phone(scan).is_some() && pool["total_usable"].as_i64().is_none_or(|total| total < 14) {
        return vec![];
    }
    vec![finding(
        "ip_pool_near_exhaustion",
        "dhcp",
        WARNING,
        text_or(&pool["subnet"], "subnet"),
        format!(
            "IP address pool is {}% used ({}/{}) -- may run out of addresses soon.",
            pool["percent_used"], pool["used"], pool["total_usable"]
        ),
        pool,
        FIX_GUIDED,
        json!({"pool_usage": pool}),
    )]
}

/// Passes on A1's own notes about answers from the router that can't be right
/// (double NAT, impossible uptime), rather than judging them twice.
fn upnp_notes(scan: &Value) -> Findings {
    if scan["phone"].is_object() {
        return vec![]; // The phone's picture shows the box in front of the router, and the rest helps nobody there.
    }
    let mut router = object(&scan["upnp_gateway"]);
    let notes = router.as_object_mut().and_then(|r| r.shift_remove("notes")).unwrap_or_default();
    let notes = list(&notes).iter().enumerate().filter_map(|(i, note)| Some((i, note.as_str()?)));
    notes
        .map(|(i, note)| {
            let detail = format!("flagged by A1's UPnP sanity check (note #{i})");
            let evidence = json!({"upnp_gateway": router});
            finding("upnp_sanity_note", "wan", INFO, "router", note.into(), detail, FIX_NONE, evidence)
        })
        .collect()
}

fn telnet_open(scan: &Value) -> Findings {
    let open = list(&scan["devices"]).iter().filter(|d| list(&d["open_ports"]).contains(&json!(23)));
    open.map(|device| {
        let ip = text_or(&device["ip"], "unknown");
        let vendor = text_or(&device["vendor"], "unknown vendor");
        finding(
            "telnet_open",
            "security",
            WARNING,
            ip,
            format!("Telnet (insecure, unencrypted) is open on {ip} ({vendor})."),
            device,
            FIX_GUIDED,
            json!({"device": device}),
        )
    })
    .collect()
}

fn wifi_channel(scan: &Value) -> Findings {
    let bands = scan["channel_recommendation"].as_object().into_iter().flatten();
    // On a phone only for the Wi-Fi it's on, and only if that's a crowded place.
    let worth_it = |band: &str, info: &Value| {
        let wifi = &scan["wifi_connection"];
        let scores = &info["congestion_by_channel"];
        let score = |channel: &Value| scores[channel.to_string()].as_f64();
        let used = text_or(&wifi["band"], "").to_lowercase().replace(' ', "") == band;
        let own = score(&wifi["channel"]).or((band == "2.4ghz").then_some(f64::MAX)).unwrap_or(0.0);
        used && !wifi["channel"].is_null() && own > score(&info["recommended_channel"]).unwrap_or(0.0) + 0.5
    };
    bands
        .filter(|(band, info)| phone(scan).is_none() || worth_it(band, info))
        .map(|(band, info)| {
            finding(
                "wifi_channel_recommendation",
                "wifi",
                INFO,
                band,
                format!("For {band}, channel {} looks least congested nearby.", info["recommended_channel"]),
                info,
                FIX_GUIDED,
                json!({"channel_recommendation": info}),
            )
        })
        .collect()
}

/// A phone on 2.4 GHz whose channel is full of neighbours, another channel is much better, and the
/// connection really suffers.
fn wifi_crowded(scan: &Value) -> Findings {
    let (wifi, latency) = (&scan["wifi_connection"], &scan["gateway_latency"]);
    let advice = &scan["channel_recommendation"]["2.4ghz"];
    let on_it = phone(scan).is_some_and(|p| checked(p) == "wifi" && p["look"] == "fresh") && wifi["band"] == "2.4 GHz";
    let (Some(ours), Some(best), true) = (wifi["channel"].as_i64(), advice["recommended_channel"].as_i64(), on_it)
    else {
        return vec![];
    };
    let near = |n: &&Value| {
        n["band"] == "2.4 GHz"
            && !(n["ssid"] == wifi["ssid"] && n["channel"] == wifi["channel"])
            && n["signal"].as_i64().is_some_and(|dbm| dbm > -80)
            && n["channel"].as_i64().is_some_and(|channel| channel.abs_diff(ours) <= 2)
    };
    let neighbours = list(&scan["wifi_networks"]).iter().filter(near).count();
    // Only 1, 6 and 11 have a number. A channel between two of them hears both.
    let scores = advice["congestion_by_channel"].as_object().into_iter().flatten();
    let scores: Vec<(i64, f64)> = scores.filter_map(|(c, score)| Some((c.parse().ok()?, score.as_f64()?))).collect();
    let nearest = scores.iter().filter(|(c, _)| c.abs_diff(ours) <= 3).map(|(_, score)| *score).reduce(f64::max);
    let of_best = scores.iter().find(|(c, _)| *c == best).map(|(_, score)| *score);
    let better = nearest.zip(of_best).is_some_and(|(ours, best)| best <= ours / 2.0);
    let suffers = latency["loss_percent"].as_f64().is_some_and(|l| (10.0..100.0).contains(&l))
        || latency["jitter_ms"].as_f64().is_some_and(|j| j > 30.0)
        || scan["throughput"]["mbps"].as_f64().is_some_and(|m| m < 5.0);
    let strong = wifi["signal_dbm"].as_i64().is_some_and(|dbm| dbm > -67);
    if !(strong && neighbours >= 4 && better && suffers) {
        return vec![];
    }
    vec![finding(
        "wifi_crowded",
        "wifi",
        WARNING,
        "wifi",
        format!("{neighbours} other networks share Wi-Fi channel {ours}. Channel {best} is much quieter."),
        advice,
        FIX_NONE,
        json!({"channel": ours, "best_channel": best, "neighbours": neighbours, "gateway_latency": latency}),
    )]
}

fn dns_missing(scan: &Value) -> Findings {
    if !list(&scan["dns_servers"]).is_empty() || phone(scan).is_some_and(|p| checked(p) == "none") {
        return vec![];
    }
    vec![finding(
        "dns_not_configured",
        "dhcp",
        WARNING,
        "network",
        "No DNS server is configured on this machine.".into(),
        &scan["dns_scan_errors"],
        FIX_GUIDED,
        json!({"dns_scan_errors": scan["dns_scan_errors"]}),
    )]
}

/// A working adapter with a fixed IP but no DNS. Not checked for DHCP, where
/// an empty list can just mean the tool doesn't show DHCP-provided servers.
fn interface_dns_missing(scan: &Value) -> Findings {
    let mut out = Findings::new();
    for (name, config) in scan["interface_network_config"].as_object().into_iter().flatten() {
        let Some(iface) = list(&scan["interfaces"]).iter().find(|i| i["name"] == **name) else { continue };
        let up = iface["admin_enabled"] == true && iface["connected"] == true;
        if !up || config["ip_assignment_mode"] != "static" || !list(&config["dns_servers"]).is_empty() {
            continue;
        }
        out.push(finding(
            "interface_dns_missing",
            "dhcp",
            WARNING,
            name,
            format!("Network adapter '{name}' is set to a static IP but has no DNS server configured."),
            config,
            FIX_GUIDED,
            json!({"interface_network_config": config, "interface": iface}),
        ));
    }
    out
}

fn dns_is_broken(scan: &Value) -> bool {
    Internet::of(scan) == Internet::Working && scan["dns_resolution"]["any_working"] == false
}

/// Internet works but names don't resolve. Looks like "no internet" to a
/// customer, but has a different fix. Auto-fixable because clearing the DNS
/// cache (A4) is harmless.
fn dns_not_resolving(scan: &Value) -> Findings {
    if !dns_is_broken(scan) || private_dns_is_broken(scan) {
        return vec![];
    }
    let resolution = &scan["dns_resolution"];
    let tested = names(list(&resolution["servers_tested"]).iter().map(|s| &s["server"]));
    let servers = if tested.is_empty() { "the configured server(s)" } else { &tested };
    vec![finding(
        "dns_not_resolving",
        "dhcp",
        WARNING,
        "dns",
        format!(
            "Internet is working, but DNS isn't resolving names ({servers}) -- try switching to a different DNS server."
        ),
        resolution,
        FIX_AUTO,
        json!({"dns_resolution": resolution, "internet": scan["internet"]}),
    )]
}

/// Links a blocking firewall rule to the one symptom it would cause, and
/// reports it only if that symptom is there. HTTP rules are never reported:
/// A1 has no check that uses port 80 to link them to.
fn firewall_blocking(scan: &Value) -> Findings {
    let internet_down = Internet::of(scan) == Internet::Down;
    // With working internet, a router that ignores pings isn't a symptom.
    let router_silent =
        Internet::of(scan) != Internet::Working && scan["gateway_latency"]["loss_percent"].as_f64() == Some(100.0);
    let no_gateway = text(&scan["gateway"]).is_none();
    let symptoms = [
        (no_gateway, "no gateway/router could be found"),
        (internet_down, "the internet is unreachable"),
        (router_silent, "the router isn't responding to pings"),
        (dns_is_broken(scan), "DNS isn't resolving"),
    ];
    let [dhcp, https, icmp, dns] = symptoms.map(|(present, context)| present.then_some(context));

    let mut out = Findings::new();
    for rule in list(&scan["firewall_rules"]) {
        let service = rule["service"].as_str().unwrap_or("");
        // A rule on traffic coming in, or passing through, can't stop this
        // machine from reaching a DNS server or website.
        let direction = rule["direction"].as_str().unwrap_or("");
        let outgoing = direction != "in" && direction != "forward";
        let (severity, context) = match service {
            "DNS" if outgoing => (WARNING, dns),
            // The internet check is TCP; a UDP rule only blocks HTTP/3.
            "HTTPS" if outgoing && rule["protocol"] != "udp" => (CRITICAL, https),
            "ICMP" if direction != "forward" => (CRITICAL, icmp),
            "DHCP (server)" | "DHCP (client)" => (CRITICAL, dhcp),
            "ALL" if outgoing => (CRITICAL, dhcp.or(https).or(icmp).or(dns)),
            _ => continue,
        };
        let Some(context) = context else { continue };
        let what = if service == "ALL" { "all outbound traffic" } else { service };
        out.push(finding(
            "firewall_blocking_connectivity",
            "security",
            severity,
            text_or(&rule["name"], "firewall rule"),
            format!(
                "A local firewall rule ({}) blocks {what} -- likely why {context}.",
                text_or(&rule["name"], "unnamed")
            ),
            rule,
            FIX_GUIDED,
            json!({
                "firewall_rule": rule,
                "internet": object(&scan["internet"]),
                "dns_resolution": object(&scan["dns_resolution"]),
                "gateway_latency": object(&scan["gateway_latency"]),
                "gateway": scan["gateway"],
            }),
        ));
    }
    out
}

fn rogue_dhcp(scan: &Value) -> Findings {
    let rogue = &scan["rogue_dhcp_servers"];
    let count = rogue["count"].as_i64().unwrap_or(0);
    if count <= 1 {
        return vec![];
    }
    let found = names(list(&rogue["responding_servers"]).iter());
    let servers = if found.is_empty() { "unknown addresses" } else { &found };
    vec![finding(
        "rogue_dhcp_servers",
        "dhcp",
        CRITICAL,
        "network",
        format!(
            "More than one device on your network is trying to hand out IP addresses ({count} DHCP servers responded: \
             {servers}) -- this usually means a second router or a misconfigured device is plugged in, and can cause \
             random, intermittent connection problems."
        ),
        rogue,
        FIX_GUIDED,
        json!({"rogue_dhcp_servers": rogue}),
    )]
}

fn duplicate_ip(scan: &Value) -> Findings {
    let duplicates = &scan["duplicate_ip"];
    let conflicts = list(&duplicates["conflicts"]).iter();
    conflicts
        .map(|conflict| {
            let ip = text_or(&conflict["ip"], "unknown");
            finding(
                "duplicate_ip",
                "lan",
                WARNING,
                ip,
                format!(
                    "{ip} appears to have been used by more than one device on your network recently -- this can cause \
                     one or both devices to drop off the network intermittently."
                ),
                conflict,
                FIX_GUIDED,
                json!({"conflict": conflict, "note": duplicates["note"]}),
            )
        })
        .collect()
}

fn multiple_default_routes(scan: &Value) -> Findings {
    let is_default = |r: &&Value| {
        r["family"] == "ipv4" && matches!(r["destination"].as_str(), Some("default" | "0.0.0.0" | "0.0.0.0/0"))
    };
    let defaults: Vec<&Value> = list(&scan["routing_table"]).iter().filter(is_default).collect();
    if defaults.len() < 2 {
        return vec![];
    }
    vec![finding(
        "multiple_default_routes",
        "lan",
        WARNING,
        "network",
        format!(
            "This machine has {} default routes configured at once -- usually caused by more than one active network \
             connection (e.g. Wi-Fi and Ethernet both configured with a gateway), which can cause unpredictable \
             routing.",
            defaults.len()
        ),
        json!(defaults),
        FIX_NONE,
        json!({"routing_table": defaults}),
    )]
}

/// Sites A1's own checks use. Kept this short on purpose: without the
/// internet there's no way to tell other redirects from an ad-block list.
const WATCHED_HOSTS: [&str; 3] = ["example.com", "connectivitycheck.gstatic.com", "speed.cloudflare.com"];

/// The hosts file sending a watched site to another machine. Pointing it at
/// this computer (127.0.0.1, 0.0.0.0) is how ad blocking works, so that's fine.
fn hosts_file_hijack(scan: &Value) -> Findings {
    let mut out = Findings::new();
    for entry in list(&scan["hosts_file"]) {
        let Some(ip) = text(&entry["ip"]).filter(|_| entry["active"] == true) else { continue };
        if ip.parse::<IpAddr>().is_ok_and(|a| a.is_loopback() || a.is_unspecified()) {
            continue;
        }
        let hosts = list(&entry["hostnames"]).iter().filter_map(Value::as_str);
        for host in WATCHED_HOSTS.iter().filter(|w| hosts.clone().any(|h| h.eq_ignore_ascii_case(w))) {
            out.push(finding(
                "hosts_file_hijack",
                "security",
                CRITICAL,
                host,
                format!(
                    "Your computer's hosts file redirects '{host}' (a site this app uses to test your connection) to \
                     {ip} instead of its real address -- this can be a sign of malware or a hijacked network \
                     configuration."
                ),
                entry,
                FIX_GUIDED,
                json!({"hosts_file_entry": entry}),
            ));
        }
    }
    out
}

/// Windows reports a yes/no, Linux an address, macOS "1" for on.
fn proxy_active(proxy: &Value) -> bool {
    proxy["proxy_enabled"] == true
        || ["http_proxy", "https_proxy"].iter().any(|k| text(&proxy[*k]).is_some())
        || ["HTTPEnable", "HTTPSEnable"].iter().any(|k| proxy[*k] == "1")
}

/// A proxy or VPN is normal, so it's only worth a warning when the internet is
/// down and it might be why.
fn proxy_configured(scan: &Value) -> Findings {
    let proxy = &scan["system_proxy_config"];
    // Mobile companies set one themselves.
    if !proxy_active(proxy) || phone(scan).is_some_and(|p| checked(p) == "mobile") {
        return vec![];
    }
    let down = Internet::of(scan) == Internet::Down;
    let mut summary = "A system-wide proxy is configured on this machine.".to_string();
    if down {
        summary +=
            " Your internet isn't working right now -- if this proxy is stale or misconfigured, that could be why.";
    }
    vec![finding(
        "proxy_configured",
        "lan",
        if down { WARNING } else { INFO },
        "system_proxy",
        summary,
        proxy,
        FIX_GUIDED,
        json!({"system_proxy_config": proxy, "internet": scan["internet"]}),
    )]
}

fn vpn_active(scan: &Value) -> Findings {
    let vpns = &scan["vpn_interfaces"];
    if list(vpns).is_empty() {
        return vec![];
    }
    let down = Internet::of(scan) == Internet::Down;
    let mut summary = format!("A VPN/tunnel interface is active ({}).", names(list(vpns).iter().map(|v| &v["name"])));
    if down {
        summary += " Your internet isn't working right now -- if the VPN is stuck or misconfigured, that could be why.";
    }
    vec![finding(
        "vpn_active",
        "lan",
        if down { WARNING } else { INFO },
        "vpn",
        summary,
        vpns,
        FIX_NONE,
        json!({"vpn_interfaces": vpns, "internet": scan["internet"]}),
    )]
}

fn pmtu_blackhole(scan: &Value) -> Findings {
    let check = &scan["pmtu_check"];
    if check["blackhole_suspected"] != true {
        return vec![];
    }
    vec![finding(
        "pmtu_blackhole",
        "wan",
        WARNING,
        "pmtu",
        "A network path problem (a 'PMTU blackhole') may be silently dropping some of your traffic -- lowering this \
         connection's MTU is usually the workaround."
            .into(),
        check,
        FIX_GUIDED,
        json!({"pmtu_check": check}),
    )]
}

/// Critical even though the internet looks reachable: nothing works until the
/// customer signs in.
fn captive_portal(scan: &Value) -> Findings {
    let portal = &scan["captive_portal"];
    if portal["portal_detected"] != true {
        return vec![];
    }
    vec![finding(
        "captive_portal",
        "wan",
        CRITICAL,
        "captive_portal",
        "This network is showing a login/sign-in page before it will let you online -- open a web browser and look for \
         a login page (common on hotel, cafe, and guest Wi-Fi networks)."
            .into(),
        portal,
        FIX_GUIDED,
        json!({"captive_portal": portal}),
    )]
}

/// A signal less than 15 dB above the noise is unreliable by any survey guide.
fn wifi_weak_signal(scan: &Value) -> Findings {
    let wifi = &scan["wifi_connection"];
    if phone(scan).is_some() {
        return phone_weak_signal(scan, wifi);
    }
    let (signal, noise) = (&wifi["signal_dbm"], &wifi["noise_dbm"]);
    // Whole numbers stay whole in the message.
    let ratio = match (signal.as_i64(), noise.as_i64(), signal.as_f64(), noise.as_f64()) {
        (Some(s), Some(n), ..) => json!(s.saturating_sub(n)),
        (.., Some(s), Some(n)) => json!(s - n),
        _ => return vec![],
    };
    if ratio.as_f64().is_none_or(|r| r >= 15.0) {
        return vec![];
    }
    vec![finding(
        "wifi_weak_signal",
        "wifi",
        INFO,
        text_or(&wifi["ssid"], "wifi"),
        format!(
            "Wi-Fi signal quality is poor ({signal}dBm signal vs {noise}dBm noise, a {ratio}dB signal-to-noise ratio) \
             -- try moving closer to the router or reducing interference."
        ),
        wifi,
        FIX_NONE,
        json!({"wifi_connection": wifi}),
    )]
}

/// Android doesn't tell the noise. A weak signal alone is only worth a note, and
/// a warning when messages to the router really suffer.
fn phone_weak_signal(scan: &Value, wifi: &Value) -> Findings {
    let Some(signal) = wifi["signal_dbm"].as_i64() else { return vec![] };
    let latency = &scan["gateway_latency"];
    let loss = latency["loss_percent"].as_f64().filter(|l| *l < 100.0).unwrap_or(0.0);
    let suffers = loss >= 20.0 || latency["jitter_ms"].as_f64().is_some_and(|j| j > 30.0);
    let severity = match signal {
        ..=-75 if suffers => WARNING,
        ..=-80 => INFO,
        _ => return vec![],
    };
    vec![finding(
        "wifi_weak_signal",
        "wifi",
        severity,
        "wifi",
        format!("The Wi-Fi signal is weak ({signal} dBm) -- try moving closer to the router."),
        wifi,
        FIX_NONE,
        json!({"wifi_connection": wifi, "gateway_latency": latency}),
    )]
}

/// Power saving is normal on its own, so it's only reported along with the
/// drops or delays it's known to cause.
fn wifi_power_saving(scan: &Value) -> Findings {
    if scan["wifi_power_save"] != "on" {
        return vec![];
    }
    let latency = object(&scan["gateway_latency"]);
    let (loss, jitter) = (&latency["loss_percent"], &latency["jitter_ms"]);
    let symptom = match (loss.as_f64().is_some_and(|l| l >= 20.0), jitter.as_f64().is_some_and(|j| j > 50.0)) {
        (true, true) => format!("{loss}% packet loss and {jitter}ms of jitter to the router"),
        (true, false) => format!("{loss}% packet loss to the router"),
        (false, true) => format!("{jitter}ms of jitter to the router"),
        (false, false) => return vec![],
    };
    vec![finding(
        "wifi_power_saving_enabled",
        "wifi",
        WARNING,
        "wifi_power_save",
        format!(
            "Wi-Fi power-saving mode is on, and this machine is also seeing {symptom} -- power saving can cause exactly \
             this kind of intermittent drop/latency, especially on older or budget Wi-Fi adapters."
        ),
        json!({"wifi_power_save": "on", "gateway_latency": latency}),
        FIX_GUIDED,
        json!({"gateway_latency": latency}),
    )]
}

/// Only for the network this computer is on, not the neighbours'.
fn wps_enabled(scan: &Value) -> Findings {
    let Some(ssid) = text(&scan["wifi_connection"]["ssid"]) else { return vec![] };
    let own = list(&scan["wifi_networks"]).iter().filter(|n| n["ssid"] == ssid && n["wps_enabled"] == true);
    own.map(|network| {
        finding(
            "wps_enabled",
            "security",
            WARNING,
            ssid,
            format!(
                "Your Wi-Fi network ('{ssid}') has WPS (Wi-Fi Protected Setup) turned on -- a known weaker way to \
                 connect to a router. Fixing this means logging into the router directly and turning WPS off; this app \
                 can't do it for you."
            ),
            network,
            FIX_NONE,
            json!({"wifi_network": network}),
        )
    })
    .collect()
}

/// Only when the system says "not synchronized", never when it can't tell.
fn clock_not_synced(scan: &Value) -> Findings {
    let clock = &scan["clock_drift"];
    if clock["synchronized"] != false {
        return vec![];
    }
    vec![finding(
        "clock_not_synced",
        "lan",
        WARNING,
        "system_clock",
        "This computer's clock is not synchronized with an internet time server -- a wrong system clock can cause \
         secure website connections, banking apps, and other services to fail in confusing ways."
            .into(),
        clock,
        FIX_AUTO,
        json!({"clock_drift": clock}),
    )]
}

/// 30 ms is where voice and video calls start to suffer.
fn high_jitter(scan: &Value) -> Findings {
    let latency = &scan["gateway_latency"];
    let jitter = &latency["jitter_ms"];
    if jitter.as_f64().is_none_or(|j| j <= 30.0) {
        return vec![];
    }
    vec![finding(
        "gateway_high_jitter",
        "lan",
        INFO,
        "gateway_jitter",
        format!(
            "Latency to your router is inconsistent (jitter of {jitter}ms) -- this can cause choppy voice/video calls \
             even when your overall connection speed looks fine."
        ),
        latency,
        FIX_NONE,
        json!({"gateway_latency": latency}),
    )]
}

/// Under this part of what the person pays for, something is wrong. Wi-Fi and the time of day always take a part of it.
const ENOUGH_OF_PLAN: f64 = 0.6;

/// (measured, paid for) in Mbps, if the person said what they pay for and it was measured long enough to compare.
fn with_plan(scan: &Value) -> Option<(f64, f64)> {
    let its = &scan["throughput"];
    let plan = its["plan_mbps"].as_f64().filter(|plan| *plan >= 1.0 && its["full"] == true)?;
    Some((its["mbps"].as_f64()?, plan))
}

/// The cable or the router's socket lets through 100 Mbps and no more, and so a faster line stops a little below that.
fn is_old_port(mbps: f64, plan: f64) -> bool {
    plan >= 120.0 && (85.0..=97.0).contains(&mbps)
}

fn below_plan(scan: &Value) -> bool {
    with_plan(scan).is_some_and(|(mbps, plan)| mbps < plan * ENOUGH_OF_PLAN || is_old_port(mbps, plan))
}

/// Under 1 Mbps is broken on any plan. Anything above might be what the customer pays for, unless they told that.
fn throughput_low(scan: &Value) -> Findings {
    let throughput = &scan["throughput"];
    let mbps = &throughput["mbps"];
    let broken = mbps.as_f64().is_some_and(|m| m < 1.0);
    if !broken && !below_plan(scan) {
        return vec![];
    }
    vec![finding(
        "throughput_critically_low",
        "wan",
        WARNING,
        "throughput",
        if broken {
            format!(
                "Download speed measured at only {mbps} Mbps -- your internet connection is barely working right now, \
                 regardless of what speed you're paying for."
            )
        } else {
            let plan = &throughput["plan_mbps"];
            format!("Download speed measured at {mbps} Mbps, far below the {plan} Mbps of the subscription.")
        },
        throughput,
        FIX_NONE,
        json!({"throughput": throughput}),
    )]
}

// ---- Rules only for a phone ----

/// A finding about what Android says.
fn phone_finding(rule: &str, category: &str, severity: &str, phone: &Value, summary: &str) -> Vec<Value> {
    vec![finding(rule, category, severity, "phone", summary.into(), "", FIX_GUIDED, json!({"phone": phone}))]
}

/// Why the phone isn't on the Wi-Fi: the first of these that's true. Wi-Fi that
/// is off is `wifi_radio_off`.
fn phone_not_on_wifi(scan: &Value) -> Findings {
    let Some(phone) = phone(scan) else { return vec![] };
    // Android's own way to have Wi-Fi in airplane mode is fine.
    if phone["airplane"] == true && checked(phone) == "none" {
        let summary = "Airplane mode is on, so the phone has no connection at all.";
        return phone_finding("phone_airplane_mode", "wifi", CRITICAL, phone, summary);
    }
    match checked(phone) {
        "none" if phone["wifi_on"] == true => {
            let summary = "Wi-Fi is on, but the phone isn't connected to any network.";
            phone_finding("phone_not_connected", "wifi", CRITICAL, phone, summary)
        }
        "mobile" if phone["wifi_on"] == true && phone["vpn"] != true => {
            let summary = "The phone uses mobile data, so the router and the Wi-Fi weren't checked.";
            phone_finding("phone_on_mobile_data", "wifi", INFO, phone, summary)
        }
        _ => vec![],
    }
}

/// Without a Wi-Fi the phone could use mobile data, but may not. That can be on
/// purpose, so it's only a note until somebody says that mobile data should work.
fn phone_mobile_data(scan: &Value) -> Findings {
    let Some(phone) = phone(scan) else { return vec![] };
    let mobile = &phone["mobile"];
    let off = checked(phone) == "none" && mobile["sim"] == "ready" && mobile["data_on"] == false;
    if !off || phone["airplane"] == true || phone["vpn"] == true {
        return vec![];
    }
    phone_finding("phone_mobile_data_off", "wan", INFO, phone, "Mobile data is switched off on this phone.")
}

/// An address typed in by hand is fine as long as it works. When neither the
/// router nor the internet answers, it may be from another network.
fn phone_fixed_address(scan: &Value) -> Findings {
    let Some(phone) = phone(scan) else { return vec![] };
    let silent = scan["gateway_latency"]["loss_percent"].as_f64() == Some(100.0) && !router_answers(scan);
    let fixed = checked(phone) == "wifi" && phone["vpn"] != true && phone["link"]["fixed_address"] == true;
    if !fixed || !silent || held_back(scan) || Internet::of(scan) != Internet::Down {
        return vec![];
    }
    let summary = "This Wi-Fi is set to a fixed address, and neither the router nor the internet answers.";
    phone_finding("phone_fixed_address", "dhcp", CRITICAL, phone, summary)
}

/// Whether the phone itself keeps this app offline: Android says so, or refused
/// to send something to the router.
fn held_back(scan: &Value) -> bool {
    scan["phone"]["blocked"] == true || scan["gateway_latency"]["held_back"] == true
}

/// Nothing answers this app, and the phone itself is the reason. Then the router
/// and the provider are not to blame. That Android is content with the network
/// proves nothing: it stays so for minutes after a router has frozen. If Android
/// doesn't say whether it blocks the app, "this app has no network" has to do.
fn phone_shut_out(scan: &Value) -> Findings {
    let Some(phone) = phone(scan) else { return vec![] };
    // Without an address from the router there's another problem.
    let connected = checked(phone) == "mobile" || at_home(phone) && text(&scan["gateway"]).is_some();
    if !connected
        || phone["vpn"] == true
        || Internet::of(scan) != Internet::Down
        || router_answers(scan)
        || phone["captive"] == true
    {
        return vec![];
    }
    if !held_back(scan) && (phone["default"] != "none" || phone["blocked"] == false) {
        return vec![];
    }
    if phone["default"] == "none" && checked(phone) != "mobile" {
        let summary = "The phone is connected, but gives this app no network. An always-on VPN that isn't running does \
                       that.";
        return phone_finding("phone_vpn_lock", "wan", CRITICAL, phone, summary);
    }
    let summary = "The phone is connected, but nothing answers this app, so a setting may keep it offline.";
    phone_finding("phone_app_blocked", "wan", CRITICAL, phone, summary)
}

/// The phone looks for websites through a server that somebody typed in, and
/// finds none. The network's own servers aren't asked then, so whether they
/// work says nothing. If Android doesn't tell about such a server, but the
/// network's own ones work and the phone still finds nothing, it must be one.
fn private_dns_is_broken(scan: &Value) -> bool {
    let Some(phone) = phone(scan) else { return false };
    let typed_in = text(&phone["link"]["private_dns_name"]).is_some();
    let passed_by = phone["vpn"] != true && scan["dns_resolution"]["raw_working"] == true;
    dns_is_broken(scan) && (typed_in || passed_by)
}

fn phone_private_dns(scan: &Value) -> Findings {
    match phone(scan) {
        Some(phone) if private_dns_is_broken(scan) => {
            let summary = "Internet is working, but the Private DNS server set on this phone finds no names.";
            // Without a name it's only the likeliest reason.
            let severity = if phone["link"]["private_dns_name"].is_string() { CRITICAL } else { WARNING };
            phone_finding("phone_private_dns_broken", "dhcp", severity, phone, summary)
        }
        _ => vec![],
    }
}

/// Our tests all passed, but Android still thinks this Wi-Fi has no internet, and
/// uses mobile data instead or warns about it. It can be asked to look again.
fn phone_android_unsure(scan: &Value) -> Findings {
    let Some(phone) = phone(scan) else { return vec![] };
    let works = Internet::of(scan) == Internet::Working
        && scan["dns_resolution"]["any_working"] == true
        && scan["captive_portal"]["portal_detected"] == false
        && scan["captive_portal"]["status_code"] == 204;
    if !(works && phone["validated"] == false && checked(phone) == "wifi" && phone["vpn"] != true) {
        return vec![];
    }
    let severity = if phone["default"] == "mobile" { WARNING } else { INFO };
    let summary = "The Wi-Fi's internet works, but Android hasn't noticed and may use mobile data instead.";
    phone_finding("phone_android_unsure", "wan", severity, phone, summary)
}

fn phone_data_saver(scan: &Value) -> Findings {
    match phone(scan) {
        Some(phone) if phone["data_saver"] == true && phone["metered"] == true => {
            let summary = "Data Saver is on, so apps get no data while they aren't open.";
            phone_finding("phone_data_saver", "wan", INFO, phone, summary)
        }
        _ => vec![],
    }
}

/// A public network with a sign-in page has no password on purpose.
fn phone_wifi_open(scan: &Value) -> Findings {
    match phone(scan) {
        Some(phone) if phone["wifi"]["open"] == true && scan["captive_portal"]["portal_detected"] != true => {
            let summary = "This Wi-Fi has no password, or only the old WEP kind, so anybody nearby can join it.";
            phone_finding("phone_wifi_open", "security", INFO, phone, summary)
        }
        _ => vec![],
    }
}

/// Problems that the person solves in the phone's own settings. A3 has the screen
/// for each.
pub const PHONE_VISITS: [&str; 16] = [
    "phone_airplane_mode",
    "wifi_radio_software_off",
    "phone_not_connected",
    "phone_on_mobile_data",
    "phone_mobile_data_off",
    "phone_fixed_address",
    "phone_private_dns_broken",
    "phone_data_saver",
    "phone_vpn_lock",
    "phone_app_blocked",
    "gateway_not_found",
    "dns_not_configured",
    "proxy_configured",
    "vpn_active",
    "captive_portal",
    "clock_not_synced",
];

/// What's different about the findings on a phone.
fn for_a_phone(findings: &mut Findings, phone: &Value) {
    let there =
        |findings: &Findings, rule: &str| findings.iter().any(|f| f["rule_id"] == rule && f["severity"] != INFO);
    // One cause is one problem. What only follows from it is left out: who gave no
    // address gave no DNS servers either, and without those no name is found.
    const NO_ANSWER: &[&str] = &["gateway_not_found", "gateway_unreachable", "internet_unreachable"];
    let causes: [(&str, &[&str]); 9] = [
        ("phone_vpn_lock", NO_ANSWER),
        ("phone_app_blocked", NO_ANSWER),
        ("phone_fixed_address", &["phone_vpn_lock", "phone_app_blocked"]),
        ("phone_fixed_address", NO_ANSWER),
        ("vpn_active", &["internet_unreachable"]),
        ("captive_portal", &["internet_unreachable"]),
        ("gateway_not_found", &["internet_unreachable", "dns_not_configured"]),
        ("gateway_unreachable", &["internet_unreachable"]),
        ("wifi_crowded", &["wifi_channel_recommendation"]),
    ];
    for (cause, follows) in causes.into_iter().chain([("dns_not_configured", &["dns_not_resolving"][..])]) {
        if there(findings, cause) {
            findings.retain(|f| follows.iter().all(|rule| f["rule_id"] != *rule));
        }
    }
    for f in findings {
        let rule = f["rule_id"].as_str().unwrap_or_default().to_string();
        f["fix_classification"] = json!(match rule.as_str() {
            "phone_android_unsure" => FIX_AUTO,
            visit if PHONE_VISITS.contains(&visit) => FIX_GUIDED,
            _ => FIX_NONE,
        });
        match rule.as_str() {
            // Most home routers are sold like this, so it's no reason for alarm.
            "wps_enabled" => {
                f["severity"] = json!(INFO);
                f["summary"] = json!("The phone's Wi-Fi has WPS turned on, a known weaker way to connect to a router.");
            }
            // Behind a VPN nothing else can be seen, so it's the first thing to try.
            "vpn_active" if f["severity"] != INFO => f["severity"] = json!(CRITICAL),
            _ => {}
        }
        let words = [
            ("this machine", "this phone"),
            ("This computer", "This phone"),
            (" in software (Airplane Mode or an Fn-key toggle)", ""),
            (" or cabling issue", ""),
        ];
        let summary = f["summary"].as_str().unwrap_or_default();
        f["summary"] = json!(words.iter().fold(summary.to_string(), |s, (from, to)| s.replace(from, to)));
        let evidence = &mut f["evidence"];
        evidence["device"] = json!("phone");
        evidence["connection"] = json!(checked(phone));
        evidence["vpn"] = json!(phone["vpn"] == true);
        evidence["auto_time"] = phone["auto_time"].clone();
        evidence["mobile_instead"] = json!(checked(phone) == "wifi" && phone["default"] == "mobile");
    }
}

/// Every rule, in the order findings are reported.
const RULES: [fn(&Value) -> Findings; 36] = [
    phone_not_on_wifi,
    phone_mobile_data,
    wifi_radio_off,
    interfaces,
    gateway_missing,
    gateway_latency,
    phone_fixed_address,
    phone_shut_out,
    internet_unreachable,
    pool_usage,
    upnp_notes,
    telnet_open,
    wifi_channel,
    wifi_crowded,
    dns_missing,
    interface_dns_missing,
    phone_private_dns,
    dns_not_resolving,
    firewall_blocking,
    rogue_dhcp,
    duplicate_ip,
    multiple_default_routes,
    hosts_file_hijack,
    proxy_configured,
    vpn_active,
    pmtu_blackhole,
    captive_portal,
    wifi_weak_signal,
    wifi_power_saving,
    wps_enabled,
    clock_not_synced,
    high_jitter,
    throughput_low,
    phone_android_unsure,
    phone_data_saver,
    phone_wifi_open,
];

const LISTS: [&str; 8] = [
    "interfaces",
    "devices",
    "dns_servers",
    "firewall_rules",
    "routing_table",
    "hosts_file",
    "vpn_interfaces",
    "wifi_networks",
];
const OBJECTS: [&str; 16] = [
    "wifi_radio_state",
    "internet",
    "gateway_latency",
    "pool_usage",
    "upnp_gateway",
    "channel_recommendation",
    "interface_network_config",
    "dns_resolution",
    "rogue_dhcp_servers",
    "duplicate_ip",
    "system_proxy_config",
    "pmtu_check",
    "captive_portal",
    "wifi_connection",
    "clock_drift",
    "throughput",
];

/// Runs every rule on one A1 scan. Returns the findings, and a message for
/// each field that isn't the kind of data the rules expect: a rule that can't
/// read its field finds nothing, which must not look like "no problem".
pub fn evaluate(scan: &Value) -> (Findings, Vec<String>) {
    let Some(fields) = scan.as_object() else {
        return (vec![], vec!["this isn't an A1 scan, so nothing could be checked".into()]);
    };
    let errors = unexpected(fields, &LISTS, Value::is_array, "a list")
        .chain(unexpected(fields, &OBJECTS, Value::is_object, "an object"))
        .collect();
    let mut findings: Findings = RULES.iter().flat_map(|rule| rule(scan)).collect();
    if let Some(phone) = phone(scan) {
        for_a_phone(&mut findings, phone);
    }
    (findings, errors)
}

fn unexpected<'a>(
    fields: &'a Map<String, Value>,
    keys: &'a [&str],
    ok: fn(&Value) -> bool,
    kind: &'a str,
) -> impl Iterator<Item = String> + 'a {
    keys.iter()
        .filter(move |k| fields.get(**k).is_some_and(|v| !v.is_null() && !ok(v)))
        .map(move |k| format!("'{k}' in this scan isn't {kind}, so the rules that need it were skipped"))
}

// ---- Who is at fault, on a phone ----

/// A signal this weak loses so much that silence says nothing about the router.
const WEAK_WIFI: f64 = -75.0;

/// Every sign that a card can ask for, besides four kinds with a word behind them:
/// `problem:` and a rule means that this problem was found and is more than a note, `note:`
/// that it's only a note. `brand:` and `family:` say which router it is.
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

/// Every problem (`rule_id`) that a phone can have. The others are about things that no
/// app can see there.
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

/// The questions that a card can ask, and `trouble`, which the page asks when nothing was found.
const QUESTIONS: [&str; 8] = ["goal", "at_home", "home_seen", "light", "trouble", "join", "others", "paid"];

/// What a person can answer to a question of the app. Empty for a question that
/// doesn't exist.
pub fn allowed_answers(question: &str) -> &'static [&'static str] {
    match question {
        "goal" => &["home", "mobile"],
        "at_home" => &["yes", "no", "other"],
        "home_seen" => &["yes", "no"],
        "light" => &["red", "fine", "none", "dark", "dish"],
        "trouble" => &["slow", "drops", "some", "phone", "place", "join"],
        "join" => &["password", "no_ip", "other"],
        "others" => &["no", "yes", "unknown"],
        "paid" => &["ended", "yes", "unknown"],
        RESTARTED => &["yes"],
        LINE_INSIDE => &["up", "up_private", "down", "cable_out", "login_refused", "no_answer"],
        NAMES_INSIDE => &["router_bad", "company_bad"],
        DHCP_INSIDE => &["off"],
        MORE_INSIDE => &["no_sim", "clash", "timer", "filter"],
        ROUTER_HISTORY => &["home", "moved", "reset"],
        LINE_HISTORY => &["drops"],
        _ => &[],
    }
}

/// Not a question for a person: the app writes it down when it has restarted the router.
pub const RESTARTED: &str = "restarted";
/// Nor are these: what the app saw in the router's own pages, as `seen_inside` puts it.
pub const LINE_INSIDE: &str = "router_line";
pub const NAMES_INSIDE: &str = "router_names";
pub const DHCP_INSIDE: &str = "router_dhcp";
pub const MORE_INSIDE: &str = "router_more";
/// What the app knows from earlier checks of the same Wi-Fi.
pub const ROUTER_HISTORY: &str = "router_history";
pub const LINE_HISTORY: &str = "line_history";

/// Whether the app writes this answer down, and no person.
pub fn is_own_answer(question: &str) -> bool {
    [RESTARTED, LINE_INSIDE, NAMES_INSIDE, DHCP_INSIDE, MORE_INSIDE, ROUTER_HISTORY, LINE_HISTORY].contains(&question)
}

/// What a look inside the router (`router::look_inside`) says, as answers: fixed words without
/// an address. `names_down`: plain addresses work and names don't. `its_dns`: whether the DNS
/// servers that the router uses answer this phone, None if that wasn't asked.
pub fn seen_inside(look: &Value, names_down: bool, its_dns: Option<bool>) -> Vec<(&'static str, &'static str)> {
    let mut seen = Vec::new();
    // With an address of its own on a PPPoE line, or a public one, it's the company that answers.
    let to_company = look["kind"] == "pppoe" || look["address"] == "public";
    let line = match (look["line"].as_str(), look["why"].as_str()) {
        (Some("up"), _) => Some(if to_company { "up" } else { "up_private" }),
        (Some("down" | "trying"), Some("cable_out")) => Some("cable_out"),
        (Some("down" | "trying"), Some("login_refused")) => Some("login_refused"),
        (Some("down" | "trying"), Some("no_answer" | "no_address")) => Some("no_answer"),
        (Some("down" | "trying"), _) => Some("down"),
        _ => None,
    };
    seen.extend(line.map(|line| (LINE_INSIDE, line)));
    if names_down && look["line"] == "up" {
        // Servers that answer the phone answer the router too, so then it's the router that
        // doesn't pass it on. And dead ones that a person typed in aren't the company's. Many
        // routers don't say whose they are: then nobody is blamed.
        let bad = match its_dns {
            Some(true) => Some("router_bad"),
            Some(false) if look["dns_by_hand"] == true => Some("router_bad"),
            Some(false) if look["dns_by_hand"] == false => Some("company_bad"),
            _ => None,
        };
        seen.extend(bad.map(|bad| (NAMES_INSIDE, bad)));
    }
    if look["lan_dhcp"] == false {
        seen.push((DHCP_INSIDE, "off"));
    }
    let more = [
        (look["why"] == "no_sim", "no_sim"),
        (look["why"] == "same_addresses", "clash"),
        (look["wifi_timer"] == true, "timer"),
        (look["filter_on"] == true, "filter"),
    ];
    seen.extend(more.iter().find(|(is_so, _)| *is_so).map(|(_, word)| (MORE_INSIDE, *word)));
    seen
}

/// The Wi-Fi networks this phone used before, the likeliest home first: the most
/// frequent, and of those the latest. `scans` are earlier ones, newest first. A
/// network with a sign-in page, without a password or from another phone is probably not
/// the one at home.
pub fn usual_wifi(scans: &[Value]) -> Vec<String> {
    let mut names: Vec<(String, usize)> = Vec::new();
    for scan in scans {
        let Some(phone) = phone(scan) else { continue };
        let at_home = checked(phone) == "wifi" && phone["vpn"] != true && text(&scan["gateway"]).is_some();
        let public = scan["captive_portal"]["portal_detected"] == true
            || phone["wifi"]["open"] == true
            || phone["metered"] == true;
        if let (true, false, Some(name)) = (at_home, public, text(&scan["wifi_connection"]["ssid"])) {
            match names.iter_mut().find(|(n, _)| n == name) {
                Some((_, times)) => *times += 1,
                None => names.push((name.into(), 1)),
            }
        }
    }
    names.sort_by_key(|(_, times)| std::cmp::Reverse(*times)); // Keeps the newest first.
    names.into_iter().map(|(name, _)| name).collect()
}

/// Which network a check was about, for `a7_sync::cases`: the Wi-Fi's name without endings,
/// or "mobile". It stays on the phone. Without a right to see names it's what the router
/// says about itself, and in the worst case only its address, which many routers share.
/// Off the Wi-Fi it's the home that the person means.
pub fn place(scan: &Value, answers: &Value, usual: &[String]) -> Option<String> {
    let phone = phone(scan)?;
    let signs = signs(scan, phone, answers, usual);
    match checked(phone) {
        "wifi" => {
            let name = text(&scan["wifi_connection"]["ssid"]).map(family);
            name.or_else(|| text(&scan["router"]["id"]).or(text(&scan["gateway"])).map(String::from))
        }
        "cable" => None,
        _ if signs.contains(&"goal_mobile") => Some("mobile".into()),
        _ if signs.contains(&"goal_home") => Some(usual.first().map_or("home".into(), |name| family(name))),
        _ => None,
    }
}

/// A network's name without what a router or an extender puts behind it for its
/// second network.
pub fn family(ssid: &str) -> String {
    const APART: [char; 4] = [' ', '-', '_', '.'];
    let mut name = ssid.trim().to_lowercase();
    loop {
        let band = ["5ghz", "2.4ghz", "2.4g", "5g"].iter().find_map(|end| name.strip_suffix(end));
        // These can also be the end of an ordinary word.
        let extender = ["ext", "extender", "plus"].iter().find_map(|end| name.strip_suffix(end));
        let shorter = band.or(extender.filter(|name| name.ends_with(APART))).map(|name| name.trim_end_matches(APART));
        match shorter.filter(|name| !name.is_empty()) {
            Some(shorter) => name = shorter.into(),
            None => return name,
        }
    }
}

/// The signs in a scan. What isn't known gives no sign, neither for nor against.
fn signs(scan: &Value, phone: &Value, answers: &Value, usual: &[String]) -> Vec<&'static str> {
    let mut signs = Vec::new();
    let mut mark = |is_so: bool, sign: &'static str| {
        if is_so {
            signs.push(sign);
        }
    };
    let told = |is: &str| is.split_once('=').is_some_and(|(question, answer)| answers[question] == answer);
    let down = Internet::of(scan) == Internet::Down;

    let on_wifi = at_home(phone);
    let off_wifi = phone["vpn"] != true && ["mobile", "none"].contains(&checked(phone));
    mark(on_wifi, "on_wifi");
    mark(off_wifi, "off_wifi");
    // Both kinds of phone say that their hotspot costs data, and an iPhone always has
    // the same addresses.
    let iphone = text(&scan["gateway"]) == Some("172.20.10.1");
    mark(checked(phone) == "wifi" && on_wifi && (phone["metered"] == true || iphone), "hotspot");
    let answered = told("goal=home") || told("goal=mobile");
    // Without a SIM card nobody means mobile data.
    let only_home = checked(phone) == "none" && phone["mobile"]["sim"] != "ready";
    mark(off_wifi && (told("goal=home") || !answered && only_home), "goal_home");
    mark(off_wifi && told("goal=mobile"), "goal_mobile");
    mark(off_wifi && !answered && !only_home, "goal_open");
    mark(phone["wifi_on"] == false, "wifi_off");

    // An old list proves nothing: the router may have been on then.
    let fresh = phone["look"] == "fresh";
    let around: Vec<&str> = list(&scan["wifi_networks"]).iter().filter_map(|n| text(&n["ssid"])).collect();
    // Only the likeliest home counts: a neighbour's or an office's network that was used
    // too doesn't show that the router at home is on.
    let home = usual.first().filter(|_| !told("at_home=other"));
    let home_visible = fresh && home.is_some_and(|home| around.iter().any(|n| family(n) == family(home)));
    let others_visible = fresh && !around.is_empty() && !around.contains(&"(hidden)");
    mark(home_visible, "home_visible");
    mark(others_visible, "others_visible");
    let missing = others_visible && !home_visible && home.is_some();
    mark(missing, "home_missing");
    mark(fresh && list(&scan["wifi_networks"]).is_empty(), "sky_empty");

    mark(told("home_seen=yes"), "told_home_seen");
    mark(told("home_seen=no"), "told_home_unseen");
    mark(told("at_home=yes"), "told_at_home");
    mark(told("at_home=no"), "told_away");
    mark(told("light=red"), "told_red");
    mark(told("light=fine"), "told_no_red");
    mark(told("light=none"), "told_no_light");
    mark(told("restarted=yes"), "told_restarted");

    let mobile = &phone["mobile"];
    mark(mobile["sim"] == "absent", "sim_absent");
    mark(mobile["sim"] == "locked", "sim_locked");
    mark(mobile["data_on"] == false, "data_off");
    let level = mobile["level"].as_i64();
    mark(level == Some(0), "signal_none");
    mark(level == Some(1), "signal_weak");
    mark(level.is_some_and(|l| l >= 2), "signal_fine");

    mark(down, "internet_down");
    mark(scan["captive_portal"]["portal_detected"] == true, "portal");

    let latency = &scan["gateway_latency"];
    let router = on_wifi && text(&scan["gateway"]).is_some();
    // One that says something over UPnP is awake, also if it ignores everything else.
    let silent = router && !router_answers(scan) && text(&scan["upnp_gateway"]["control_url"]).is_none();
    let waited = latency["waited_s"].as_f64().is_some_and(|s| s > 0.0);
    mark(router && !silent, "router_answers");
    mark(silent, "router_silent");
    mark(silent && latency["present"] == false, "router_absent");
    mark(silent && waited, "waited");
    mark(router && router_answers(scan) && waited, "just_started");
    let signal = scan["wifi_connection"]["signal_dbm"].as_f64().filter(|_| checked(phone) == "wifi");
    mark(signal.is_some_and(|dbm| dbm <= WEAK_WIFI), "wifi_weak");
    mark(signal.is_some_and(|dbm| dbm > WEAK_WIFI), "wifi_strong");

    // Many routers say "Down" only because they have no address yet, so that
    // counts only if nothing else they say speaks against it.
    let upnp = &scan["upnp_gateway"];
    let (status, address) = (text(&upnp["connection_status"]), text(&upnp["external_ip"]));
    let real = address.is_some_and(|ip| ip.parse().is_ok_and(|ip: IpAddr| !ip.is_unspecified()));
    let connected = status == Some("Connected");
    // What its own pages say about the line weighs more than that.
    let inside = text(&answers[LINE_INSIDE]).filter(|_| on_wifi);
    let link_down = match inside {
        Some(line) => line == "cable_out",
        None => upnp["link_status"] == "Down" && !connected && !real,
    };
    mark(link_down, "link_down");
    let link_up = match inside {
        Some(line) => ["up", "up_private", "login_refused"].contains(&line),
        None => upnp["link_status"] == "Up",
    };
    mark(link_up, "link_up");
    // Behind another router or a fibre box with an address of its own, "Connected" only
    // means the wire to that. Some companies give out private addresses too, but then
    // one look at the light tells more than a wrong guess.
    let outside = address.and_then(|ip| ip.parse::<IpAddr>().ok()).is_some_and(|ip| match ip {
        IpAddr::V4(ip) => !ip.is_private() && !ip.is_link_local() && !ip.is_loopback(),
        IpAddr::V6(ip) => !ip.is_unique_local() && !ip.is_unicast_link_local() && !ip.is_loopback(),
    });
    let (wan_up, wan_down) = match inside {
        Some(line) => (line == "up", ["down", "login_refused", "no_answer"].contains(&line)),
        None => (connected && real && outside, status.is_some() && !connected || address.is_some() && !real),
    };
    // A router that shows its own page in the place of every website has no internet itself, whatever UPnP
    // still says about it.
    let shows = inside.is_none() && down && scan["captive_portal"]["router_page"] == true;
    let (wan_up, wan_down) = (wan_up && !shows, wan_down || shows);
    mark(wan_up, "wan_up");
    mark(!link_down && wan_down, "wan_down");
    mark(inside == Some("cable_out"), "line_cable_out");
    // Some routers also say it over UPnP. An old refusal stays there, so not while the line is up.
    let refused = router && upnp["last_connection_error"] == "ERROR_AUTHENTICATION_FAILURE" && !connected && !real;
    mark(inside == Some("login_refused") || inside.is_none() && refused, "line_login_refused");
    mark(inside == Some("no_answer"), "line_no_answer");
    mark(on_wifi && told("router_names=router_bad"), "router_dns_bad");
    mark(on_wifi && told("router_names=company_bad"), "company_dns_bad");
    mark(on_wifi && told("router_dhcp=off"), "router_dhcp_off");
    mark(phone["validated"] == true && down, "android_happy");

    mark(told("light=dark"), "told_dark");
    mark(told("light=dish"), "told_dish");
    mark(told("trouble=slow") || below_plan(scan), "told_slow");
    mark(told("trouble=drops"), "told_drops");
    mark(told("trouble=some"), "told_some");
    mark(told("trouble=phone"), "told_this_phone");
    mark(told("trouble=place"), "told_one_place");
    mark(told("trouble=join"), "told_cant_join");
    mark(told("join=password"), "told_password");
    mark(told("join=no_ip"), "told_no_ip");
    mark(told("join=other"), "told_join_other");
    mark(told("others=no"), "told_others_out");
    mark(told("others=yes"), "told_only_mine");
    mark(told("others=unknown"), "told_others_unknown");
    mark(told("paid=ended"), "told_ended");
    mark(told("paid=yes"), "told_paid");
    mark(told("paid=unknown"), "told_paid_unknown");

    mark(checked(phone) == "mobile", "on_mobile");
    let wifi = &scan["wifi_connection"];
    let band = text(&wifi["band"]).filter(|_| checked(phone) == "wifi");
    mark(band == Some("5 GHz"), "on_5ghz");
    mark(band == Some("2.4 GHz"), "on_24ghz");
    let name = text(&wifi["ssid"]);
    let other_band = |n: &Value| match (band, text(&n["band"]), n["signal"].as_i64()) {
        (Some("2.4 GHz"), Some("5 GHz"), Some(dbm)) => dbm >= -65,
        (Some("5 GHz"), Some("2.4 GHz"), Some(dbm)) => dbm >= -70,
        _ => false,
    };
    let second_name = |n: &Value| {
        let (Some(name), Some(its)) = (name, text(&n["ssid"])) else { return false };
        its != name && family(its) == family(name)
    };
    mark(fresh && list(&scan["wifi_networks"]).iter().any(|n| other_band(n) && second_name(n)), "other_band_near");
    let stronger = |n: &Value| {
        let elsewhere = n["channel"] != wifi["channel"] || n["band"] != wifi["band"];
        let much = n["signal"].as_f64().zip(signal).is_some_and(|(its, ours)| ours < -65.0 && its >= ours + 15.0);
        name.is_some() && text(&n["ssid"]) == name && elsewhere && much
    };
    mark(fresh && list(&scan["wifi_networks"]).iter().any(stronger), "stronger_near");
    let mbps = scan["throughput"]["mbps"].as_f64();
    // Who pays for 4 Mbps and gets them has no fault. Who pays for 100 and gets 20 has one, also without saying it.
    let (plan, below) = (with_plan(scan), below_plan(scan));
    mark(below || plan.is_none() && mbps.is_some_and(|m| m < 5.0), "line_slow");
    mark(below, "below_plan");
    // The Wi-Fi itself carries a little more than half of the rate that it names.
    let rate = [&wifi["rx_rate_mbps"], &wifi["tx_rate_mbps"]].into_iter().filter_map(Value::as_f64).reduce(f64::max);
    let narrow = plan.zip(rate).is_some_and(|((_, plan), rate)| rate > 0.0 && rate * ENOUGH_OF_PLAN < plan * 0.8);
    mark(on_wifi && below && narrow, "link_slow");
    mark(on_wifi && below && !narrow && plan.is_some_and(|(mbps, plan)| is_old_port(mbps, plan)), "old_port");
    let (to_router, jitter) = (latency["avg_ms"].as_f64(), latency["jitter_ms"].as_f64());
    let reached: Vec<&Value> = list(&scan["internet"]["checks"]).iter().filter(|c| c["reachable"] == true).collect();
    let late = !reached.is_empty() && reached.iter().all(|c| c["latency_ms"].as_f64().is_some_and(|ms| ms > 250.0));
    mark(router && late && to_router.is_some_and(|ms| ms < 30.0), "far_slow");
    let slow_router = to_router.is_some_and(|ms| ms > 100.0) || jitter.is_some_and(|ms| ms > 30.0);
    mark(router && signal.is_some_and(|dbm| dbm > WEAK_WIFI) && slow_router, "router_slow");
    mark(router && list(&scan["devices"]).len() >= 15, "many_devices");
    mark(router && works_with_a_sim(&scan["router"]), "sim_router");
    let gave_address = text(&phone["link"]["dhcp_server"]).filter(|_| checked(phone) == "wifi" && router);
    mark(gave_address.is_some_and(|server| text(&scan["gateway"]) != Some(server)), "dhcp_other");
    let uptime = &upnp["uptime_seconds"];
    let uptime = uptime.as_u64().or_else(|| uptime.as_str()?.trim().parse().ok());
    let just_back = connected && uptime.is_some_and(|s| (1..600).contains(&s));
    mark(router && just_back && !told("restarted=yes"), "line_just_back");
    let busy = phone["busy_mbps"].as_f64().unwrap_or(0.0);
    mark(busy >= 3.0 || busy > 1.0 && mbps.is_some_and(|all| busy >= all / 2.0), "phone_busy");
    mark(phone["saver"] == true, "battery_saver");
    mark(phone["roaming"] == true, "roaming");
    mark(on_wifi && down && phone["other_mobile"] == "dead", "mobile_dead");
    mark(on_wifi && down && phone["other_mobile"] == "works", "mobile_works");
    mark(is_exam_time(&phone["clock"]) && scan["clock_drift"]["synchronized"] != false, "exam_hours");
    mark(on_wifi && told("router_history=home"), "known_home");
    mark(on_wifi && told("router_history=moved"), "router_moved");
    mark(on_wifi && told("router_history=reset"), "router_reset");
    mark(on_wifi && told("line_history=drops"), "drops_often");

    mark(on_wifi && told("router_more=no_sim"), "router_no_sim");
    mark(on_wifi && told("router_more=clash"), "lan_clash");
    mark(on_wifi && told("router_more=timer"), "wifi_schedule");
    mark(on_wifi && told("router_more=filter"), "wifi_filter");
    signs
}

/// The time of day when the whole country can be offline because of school exams, which are from
/// May to September. The dates change every year. `clock`: the phone's own time.
fn is_exam_time(clock: &Value) -> bool {
    let number = |key: &str| clock[key].as_i64();
    let (Some(month), Some(day), Some(hour), Some(minute)) =
        (number("month"), number("day"), number("hour"), number("minute"))
    else {
        return false;
    };
    clock["zone"] == "Asia/Baghdad"
        && (515..=920).contains(&(month * 100 + day))
        && (545..=830).contains(&(hour * 100 + minute))
}

/// Whether this router takes the internet from a SIM card: a model that data/routers.json knows
/// as one, or one with a login that only those have. It has no LOS light.
fn works_with_a_sim(router: &Value) -> bool {
    static MODELS: LazyLock<Vec<(String, String)>> = LazyLock::new(|| {
        let file: Value = serde_json::from_str(include_str!("data/routers.json")).unwrap_or_default();
        let its = |e: &Value| {
            let maker = text_or(&e["maker"], "").to_string();
            list(&e["models"]).iter().filter_map(text).map(|m| (maker.clone(), plain(m))).collect::<Vec<_>>()
        };
        list(&file["routers"]).iter().filter(|e| e["kind"] == "sim_router").flat_map(its).collect()
    });
    // "MF283+ V1.0" and "mf 283+" are the same.
    fn plain(model: &str) -> String {
        let model = model.to_uppercase();
        let end = model.rfind(" V").filter(|at| model[at + 2..].starts_with(|c: char| c.is_ascii_digit()));
        model[..end.unwrap_or(model.len())].replace([' ', '-', '_'], "")
    }
    let maker = text(&router["maker"]).or(text(&router["brand"]));
    let model = text(&router["model"]).map(plain);
    router["family"] == "tplink_mr"
        || maker.zip(model).is_some_and(|(maker, model)| MODELS.iter().any(|its| its.0 == maker && its.1 == model))
}

const WHO: [&str; 8] = ["phone", "router", "line", "company", "signal", "bundle", "mobile", "subscription"];
const SURE: [&str; 3] = ["certain", "probably", "unsure"];
/// Signs that something is wrong, and not only how things are. So is every `problem:`. A router
/// that answers nothing or says strange things about its line isn't one, as long as the internet works.
/// `goal_home`: the person wants the internet at home, and the phone isn't on its Wi-Fi. The last
/// ones are what the person says is wrong although the app found nothing.
const FAULTS: [&str; 9] = [
    "internet_down",
    "portal",
    "goal_home",
    "told_slow",
    "told_drops",
    "told_some",
    "told_this_phone",
    "told_one_place",
    "told_cant_join",
];
const PLACES: [&str; 5] = ["phone", "link", "router", "internet", "websites"];
const TELL: [&str; 2] = ["company", "mobile"];
/// The routers that a card can be about, as `brand:` and `family:`. A test compares the
/// families with those of router.rs.
pub const BRANDS: [&str; 5] = ["tenda", "tp-link", "mercusys", "huawei", "zte"];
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

/// Those findings that a verdict stands for: they say where the way stops, and it
/// says why.
const COVERED: [&str; 8] = [
    "gateway_not_found",
    "gateway_unreachable",
    "internet_unreachable",
    "phone_on_mobile_data",
    "phone_not_connected",
    "wifi_radio_software_off",
    "phone_mobile_data_off",
    "captive_portal",
];

/// The problems that a restart of the router can solve.
const RESTART_HELPS: [&str; 5] =
    ["internet_unreachable", "dns_not_resolving", "throughput_critically_low", "gateway_high_latency", "wifi_crowded"];

/// A text in both languages.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Both {
    en: String,
    ar: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CardText {
    title: Both,
    meaning: Both,
    steps: Vec<Step>,
}

/// One thing to do, with the drawing that goes with it, one of `PICTURES`. Cards of format 3
/// have none.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Step {
    en: String,
    ar: String,
    #[serde(default)]
    picture: Option<String>,
}

/// One verdict and the signs it needs: all of `all`, one of `any` unless that's
/// empty, and none of `none`.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Card {
    pub id: String,
    all: Vec<String>,
    any: Vec<String>,
    none: Vec<String>,
    /// The problem it goes with: the first of these that was found.
    finding: Vec<String>,
    who: Option<String>,
    sure: String,
    /// Where the way to the internet stops.
    place: Option<String>,
    severity: String,
    /// The signs that a person gets to see.
    show: Vec<String>,
    button: bool,
    /// Whether the app may restart the router for it.
    #[serde(default)]
    restart: bool,
    question: Option<String>,
    /// Whom the ready message is for.
    tell: Option<String>,
    /// None: the finding's own words.
    text: Option<CardText>,
}

/// All cards, in the order in which they're tried.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Library {
    format: u32,
    version: u32,
    pub cards: Vec<Card>,
}

/// The cards that are in the app.
pub const BUILT_IN: &str = include_str!("data/cards.json");
/// The newest format, and the oldest that's still read: its steps have no drawings.
const FORMAT: u32 = 4;
const OLDEST_FORMAT: u32 = 3;
/// The drawings for the steps, which data/drawings.svg holds for the phone's page.
pub const PICTURES: [&str; 25] = [
    "plug_out",
    "plug_in",
    "wait",
    "lights",
    "los_light",
    "fibre_wire",
    "cable_ends",
    "box_power",
    "wifi_button",
    "wifi_list",
    "switch",
    "airplane",
    "sim",
    "phone_restart",
    "open_place",
    "browser",
    "call",
    "closer",
    "adapter",
    "forget",
    "two_names",
    "two_phones",
    "place_router",
    "other_device",
    "pay",
];
/// A case has room for no more (`a7_sync::cases`), and a huge number would lock out every later library.
const HIGHEST_VERSION: u32 = 99_999;
const LARGEST_LIBRARY: usize = 256 * 1024;
const MOST_CARDS: usize = 200;
/// Letters in a title, a meaning and a step, and steps on a card.
const LONGEST: (usize, usize, usize) = (90, 320, 220);
const MOST_STEPS: usize = 6;
/// A library without these is a mistake: with it nearly every fault would have no card.
const NEEDED: [&str; 3] = ["ask_light", "router_frozen", "names"];

static LIBRARY: LazyLock<Shelf> =
    LazyLock::new(|| Shelf::new(Library::read(BUILT_IN).expect("a test reads the app's own cards")));

/// The library in use. Whoever works with it holds on to the one he began with, also if a
/// newer one comes in the meantime.
struct Shelf(RwLock<Arc<Library>>);

impl Shelf {
    fn new(library: Library) -> Shelf {
        Shelf(RwLock::new(Arc::new(library)))
    }

    fn now(&self) -> Arc<Library> {
        self.0.read().unwrap_or_else(PoisonError::into_inner).clone()
    }

    /// See `install`.
    fn put(&self, json: &[u8], instead: bool) -> Result<u32, String> {
        let newer = Library::read_bytes(json)?;
        let mut present = self.0.write().unwrap_or_else(PoisonError::into_inner);
        if instead {
            // The one in use is worth nothing any more. Only the app's own can still be better.
            let own = Library::read(BUILT_IN)?;
            *present = Arc::new(if newer.version > own.version { newer } else { own });
        } else if newer.version > present.version {
            *present = Arc::new(newer);
        }
        Ok(present.version)
    }
}

impl Library {
    fn read_bytes(json: &[u8]) -> Result<Library, String> {
        let json = std::str::from_utf8(json).map_err(|e| format!("this isn't a library: {e}"))?;
        Library::read(json)
    }

    /// Refuses the whole library if anything in it isn't understood: half of one
    /// could blame the wrong one.
    pub fn read(json: &str) -> Result<Library, String> {
        if json.len() > LARGEST_LIBRARY {
            return Err("the library is too large".into());
        }
        let mut library: Library = serde_json::from_str(json).map_err(|e| format!("this isn't a library: {e}"))?;
        if !(OLDEST_FORMAT..=FORMAT).contains(&library.format) {
            return Err(format!("the library has format {}, not {FORMAT}", library.format));
        }
        // A later app may have more drawings. Without one a step is still worth reading.
        for step in library.cards.iter_mut().filter_map(|card| card.text.as_mut()).flat_map(|text| &mut text.steps) {
            step.picture = step.picture.take().filter(|name| PICTURES.contains(&name.as_str()));
        }
        if !(1..=HIGHEST_VERSION).contains(&library.version) {
            return Err(format!("the library has the version {}", library.version));
        }
        if library.cards.is_empty() || library.cards.len() > MOST_CARDS {
            return Err(format!("the library has {} cards", library.cards.len()));
        }
        for (i, card) in library.cards.iter().enumerate() {
            let twice = library.cards[..i].iter().any(|c| c.id == card.id);
            let problem = if twice { Some("is there twice".into()) } else { card.problem() };
            if let Some(problem) = problem {
                return Err(format!("card {:?} {problem}", card.id));
            }
        }
        match NEEDED.iter().find(|id| library.cards.iter().all(|card| card.id != **id)) {
            Some(id) => Err(format!("the library has no card {id:?}")),
            None => Ok(library),
        }
    }

    /// The first card whose signs are all there, and none that it rules out.
    fn choose(&self, signs: &[String]) -> Option<&Card> {
        let holds = |sign: &String| signs.contains(sign);
        self.cards.iter().find(|card| {
            card.all.iter().all(holds)
                && (card.any.is_empty() || card.any.iter().any(holds))
                && !card.none.iter().any(holds)
                // Without words of its own it needs those of its problem.
                && (card.text.is_some() || card.finding.iter().any(|rule| was_found(signs, rule)))
        })
    }

    /// See the function `nearly`.
    fn nearly(&self, signs: &[String]) -> Vec<&Card> {
        let holds = |sign: &String| signs.contains(sign);
        let shown = self.choose(signs).map(|card| card.id.as_str());
        let mobile = signs.iter().any(|s| s == "goal_mobile");
        let enough = |sign: &&String| match sign.as_str() {
            "data_off" | "sim_absent" | "sim_locked" => mobile,
            other => ENOUGH.contains(&other),
        };
        let explained = signs.iter().find(enough);
        let fits = |card: &&Card| {
            let missing: Vec<&String> = card.all.iter().filter(|sign| !holds(sign)).collect();
            let group = !card.any.is_empty() && !card.any.iter().any(holds);
            let possible = |sign: &String| could_be_so(sign, signs);
            // "I don't know" is no answer that another card would be about.
            let nobody_knows =
                |question: &str| question == "others" && signs.iter().any(|s| s == "told_others_unknown");
            let answered = card.question.as_ref().is_some_and(|q| is_answered(q, signs) && !nobody_knows(q));
            card.text.is_some()
                && Some(card.id.as_str()) != shown
                && !answered
                && (explained.is_none() || card.all.iter().chain(&card.any).any(|sign| enough(&sign) && holds(sign)))
                && !card.none.iter().any(holds)
                && missing.len() + usize::from(group) <= 1
                && missing.into_iter().all(possible)
                && (!group || card.any.iter().any(possible))
        };
        self.cards.iter().filter(fits).collect()
    }
}

/// Whether A2 found this problem, as a real one or only as a note.
fn was_found(signs: &[String], rule: &str) -> bool {
    let kind = |sign: &'_ str| sign.strip_prefix("problem:").or(sign.strip_prefix("note:")) == Some(rule);
    signs.iter().any(|sign| kind(sign))
}

/// Signs that can't be there together: the first of each list with any of the others.
const OPPOSITES: [&[&str]; 22] = [
    // Only on a Wi-Fi is there a router to look at. So no card about a router while the phone
    // is off it, and none about mobile data while it's on it.
    &[
        "off_wifi",
        "on_wifi",
        "hotspot",
        "router_answers",
        "router_silent",
        "router_absent",
        "waited",
        "just_started",
        "wifi_weak",
        "wifi_strong",
        "link_up",
        "link_down",
        "wan_up",
        "wan_down",
        "on_5ghz",
        "on_24ghz",
        "router_slow",
        "many_devices",
        "sim_router",
        "dhcp_other",
        "line_just_back",
        "mobile_dead",
        "mobile_works",
        "known_home",
        "router_moved",
        "router_reset",
        "drops_often",
    ],
    &["on_wifi", "goal_home", "goal_mobile", "goal_open", "wifi_off", "on_mobile"],
    &["exam_hours", "mobile_works"],
    &["on_5ghz", "on_24ghz"],
    &["told_others_out", "told_only_mine"],
    &["told_ended", "told_paid"],
    // Of the fibre box no light can be seen, or there's none.
    &["told_dark", "link_up", "wan_up"],
    &["router_answers", "router_silent", "router_absent", "waited"],
    // A router that says anything isn't silent.
    &["router_silent", "just_started", "link_up", "link_down", "wan_up", "wan_down"],
    &["wan_up", "wan_down", "link_down"],
    &["link_up", "link_down"],
    // `signs` never gives both: without light nobody asks about the connection.
    &["wan_down", "link_down"],
    &["wifi_weak", "wifi_strong"],
    &["signal_none", "signal_weak", "signal_fine"],
    &["signal_weak", "signal_fine"],
    // Whoever is on mobile data hears a tower.
    &["note:phone_on_mobile_data", "signal_none"],
    &["sim_absent", "sim_locked", "signal_weak", "signal_fine"],
    // What the router at home says about its line, the hotspot of another phone doesn't.
    &["hotspot", "link_up", "link_down", "wan_up", "wan_down"],
    &["goal_home", "goal_mobile", "goal_open"],
    &["goal_mobile", "goal_open"],
    // No light comes through the fibre, so there's no connection to the company.
    &["told_red", "wan_up"],
    // Without an address there was no router to ask.
    &["problem:gateway_not_found", "router_answers", "router_silent", "router_absent", "waited", "just_started"],
];

/// Signs that explain by themselves why nothing gets through. While one of them is there,
/// what the app saw of a router or a mobile company proves nothing, so only cards that are
/// about such a sign can be true. The last three only count for mobile data: on a Wi-Fi
/// nobody needs a SIM card.
const ENOUGH: [&str; 8] = [
    "problem:phone_airplane_mode",
    "problem:phone_vpn_lock",
    "problem:phone_app_blocked",
    "problem:vpn_active",
    "hotspot",
    "data_off",
    "sim_absent",
    "sim_locked",
];

/// Signs that every check of a phone knows for certain. If one isn't there, it isn't so, and
/// no card may say otherwise.
const ALWAYS_KNOWN: [&str; 41] = [
    "on_wifi",
    "off_wifi",
    "goal_home",
    "goal_mobile",
    "goal_open",
    "wifi_off",
    "home_visible",
    "others_visible",
    "home_missing",
    "sky_empty",
    "internet_down",
    "portal",
    "android_happy",
    "data_off",
    "sim_absent",
    "sim_locked",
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
];

/// What only a look inside the router tells. Without one nothing speaks for it.
const ONLY_INSIDE: [&str; 10] = [
    "line_cable_out",
    "line_login_refused",
    "line_no_answer",
    "router_dns_bad",
    "company_dns_bad",
    "router_dhcp_off",
    "router_no_sim",
    "lan_clash",
    "wifi_schedule",
    "wifi_filter",
];

/// Whether a sign that isn't there could still be so, because the app just couldn't see it.
fn could_be_so(sign: &str, signs: &[String]) -> bool {
    let holds = |other: &str| signs.iter().any(|s| s == other);
    let against = |list: &&[&str]| match list.split_first() {
        Some((first, others)) if *first == sign => others.iter().any(|other| holds(other)),
        Some((first, others)) => others.contains(&sign) && holds(first),
        None => false,
    };
    // A home router that A1 recognised isn't a phone.
    let known_router = signs.iter().any(|s| s.starts_with("brand:") || s.starts_with("family:"));
    // Nobody said it, A2 didn't find it, or it's another router.
    !sign.starts_with("told_")
        && !ONLY_INSIDE.contains(&sign)
        && !sign.contains(':')
        && !ALWAYS_KNOWN.contains(&sign)
        && !OPPOSITES.iter().any(against)
        && !(sign == "hotspot" && known_router)
        // The app sees by itself when a router wakes up during a check. Without that and
        // without a restart, nothing speaks for it.
        && (sign != "just_started" || holds("told_restarted"))
}

/// Whether the person has answered this question already.
fn is_answered(question: &str, signs: &[String]) -> bool {
    let answers: &[&str] = match question {
        "goal" => &["goal_home", "goal_mobile"],
        "at_home" => &["told_at_home", "told_away"],
        "home_seen" => &["told_home_seen", "told_home_unseen"],
        "light" => &["told_red", "told_no_red", "told_no_light", "told_dark", "told_dish"],
        "trouble" => &["told_slow", "told_drops", "told_some", "told_this_phone", "told_one_place", "told_cant_join"],
        "join" => &["told_password", "told_no_ip", "told_join_other"],
        "others" => &["told_others_out", "told_only_mine", "told_others_unknown"],
        "paid" => &["told_ended", "told_paid", "told_paid_unknown"],
        _ => &[],
    };
    signs.iter().any(|sign| answers.contains(&sign.as_str()))
}

/// Whether a text of a card is safe to show: no link, no address, no phone number, and nothing
/// that hides or turns letters. So the worst that a wrong library can do is a wrong word.
///
/// A number goes on until the next letter, however it's divided. And a dot in the middle of a
/// word, with two letters of the Latin alphabet or a similar one behind it, is a web address.
/// Not with Arabic ones: there many people write no space after a full stop.
fn is_harmless(text: &str) -> bool {
    let hidden = |c: char| {
        matches!(c, '\u{AD}' | '\u{61C}' | '\u{180E}' | '\u{200B}'..='\u{200F}' | '\u{2028}'..='\u{202E}' |
                    '\u{2060}'..='\u{206F}' | '\u{FE00}'..='\u{FE0F}' | '\u{FEFF}' | '\u{FFF0}'..='\u{FFFF}' |
                    '\u{E0000}'..='\u{E0FFF}')
    };
    let small = text.to_lowercase();
    // '\u{640}' only makes an Arabic word longer, and the others stand on top of a letter.
    let is_letter = |c: char| c.is_alphabetic() && !matches!(c, '\u{640}' | '\u{64B}'..='\u{65F}' | '\u{670}');
    let mut digits = 0;
    let long_number = text.chars().any(|c| {
        digits = if is_letter(c) { 0 } else { digits + usize::from(c.is_numeric()) };
        digits >= 5
    });
    let letters: Vec<char> = text.chars().collect();
    let foreign = |c: char| {
        c.is_alphabetic()
            && !matches!(c, '\u{600}'..='\u{6FF}' | '\u{750}'..='\u{77F}' | '\u{8A0}'..='\u{8FF}' | '\u{FB50}'..='\u{FEFC}')
    };
    let web_address = letters.windows(4).any(|w| {
        w[0].is_alphanumeric()
            && ['.', '\u{2024}', '\u{3002}', '\u{FF0E}', '\u{FF61}'].contains(&w[1])
            && foreign(w[2])
            && foreign(w[3])
    });
    !["http", "www.", "://", "@", "<", ">"].iter().any(|word| small.contains(word))
        && !text.chars().any(|c| c.is_control() || hidden(c))
        && !long_number
        && !web_address
}

impl Card {
    /// What's wrong with it, if anything.
    fn problem(&self) -> Option<String> {
        let word = |w: &str| !w.is_empty() && w.bytes().all(|b| b.is_ascii_lowercase() || b == b'_');
        let known = |s: &str| match s.split_once(':') {
            None => SIGNS.contains(&s),
            Some(("problem" | "note", rule)) => PROBLEMS.contains(&rule),
            Some(("brand", brand)) => BRANDS.contains(&brand),
            Some(("family", family)) => FAMILIES.contains(&family),
            Some(_) => false,
        };
        let within = |value: &Option<String>, all: &[&str]| value.as_deref().is_none_or(|v| all.contains(&v));
        let unknown_sign = [&self.all, &self.any, &self.none].into_iter().flatten().find(|s| !known(s));
        let unknown_show = self.show.iter().find(|s| !SIGNS.contains(&s.as_str()));
        if let Some(sign) = unknown_sign.or(unknown_show) {
            return Some(format!("has the unknown sign {sign:?}"));
        }
        let words = within(&self.who, &WHO)
            && SURE.contains(&self.sure.as_str())
            && within(&self.place, &PLACES)
            && [CRITICAL, WARNING].contains(&self.severity.as_str())
            && within(&self.tell, &TELL)
            && self.question.as_deref().is_none_or(|q| !is_own_answer(q) && !allowed_answers(q).is_empty());
        // As long as a case has room for.
        let its_name = word(&self.id) && self.id.len() <= 40;
        if !words || !its_name || !self.finding.iter().all(|rule| PROBLEMS.contains(&rule.as_str())) {
            return Some("has an unknown word".into());
        }
        if self.all.is_empty() && self.any.is_empty() {
            return Some("needs no signs at all".into());
        }
        // Otherwise somebody would be blamed although nothing is wrong.
        let fault = |s: &String| FAULTS.contains(&s.as_str()) || s.starts_with("problem:");
        let needs_a_fault = self.all.iter().any(fault) || !self.any.is_empty() && self.any.iter().all(fault);
        if self.who.is_some() && !needs_a_fault {
            return Some("blames somebody without a sign of a fault".into());
        }
        // The certain blame of nobody, a button for no problem, or a restart for one that
        // it can't solve.
        let restarts = self.finding.iter().any(|rule| RESTART_HELPS.contains(&rule.as_str()));
        if self.who.is_none() && self.sure != "unsure"
            || self.button && self.finding.is_empty()
            || self.restart && !restarts
        {
            return Some("contradicts itself".into());
        }
        match &self.text {
            None if self.finding.is_empty() => return Some("has no words".into()),
            None => {}
            Some(text) => {
                let steps = text.steps.iter().map(|one| (&one.en, &one.ar));
                let texts = [&text.title, &text.meaning].map(|both| (&both.en, &both.ar)).into_iter().chain(steps);
                if texts.clone().any(|(en, ar)| en.trim().is_empty() || ar.trim().is_empty()) {
                    return Some("isn't in both languages".into());
                }
                if text.steps.len() > MOST_STEPS {
                    return Some(format!("has more than {MOST_STEPS} steps"));
                }
                let (title, meaning, step) = LONGEST;
                let most = [title, meaning].into_iter().chain(std::iter::repeat(step));
                for ((en, ar), most) in texts.zip(most) {
                    for words in [en, ar] {
                        if words.chars().count() > most {
                            return Some(format!("has a text with more than {most} letters"));
                        }
                        if !is_harmless(words) {
                            return Some("has a link, a long number or a hidden letter in a text".into());
                        }
                    }
                }
            }
        }
        None
    }
}

/// Who is at fault, how sure that is, and why. None if nothing stops the phone, and
/// always for the scan of a computer. `answers` is what the person said about this
/// scan, `usual` comes from `usual_wifi`.
pub fn diagnose(scan: &Value, answers: &Value, usual: &[String]) -> Option<Value> {
    let phone = phone(scan)?;
    let (findings, _) = evaluate(scan);
    let signs = all_signs(scan, phone, &findings, answers, usual);
    let library = LIBRARY.now();
    let card = library.choose(&signs)?;
    let holds = |sign: &str| signs.iter().any(|s| s == sign);
    let is_rule = |f: &Value, rule: &str| f["rule_id"] == rule;
    let own = |card: &Card| card.finding.iter().find_map(|rule| findings.iter().find(|f| is_rule(f, rule)));
    let finding = own(card).map(|f| &f["finding_id"]);
    // Not every problem of a card with a button has a screen in the settings.
    let button = card.button && own(card).is_some_and(|f| f["fix_classification"] != FIX_NONE);
    // Not a second time for the same check, and never the hotspot of another phone.
    let restart = card.restart
        && own(card).is_some_and(|f| RESTART_HELPS.iter().any(|rule| is_rule(f, rule)))
        && !["hotspot", "told_restarted"].iter().any(|sign| holds(sign));
    // An adapter counts as Wi-Fi above, but a person knows the difference.
    let true_words = |s: &str| s != "on_wifi" || checked(phone) == "wifi";
    let covers = findings.iter().filter(|f| {
        f["rule_id"].as_str().is_some_and(|r| COVERED.contains(&r)) || finding.is_some_and(|id| *id == f["finding_id"])
    });
    let known = |(question, answer): &(&String, &Value)| {
        !is_own_answer(question) && answer.as_str().is_some_and(|a| allowed_answers(question.as_str()).contains(&a))
    };
    let goal = match () {
        _ if holds("goal_home") => Some("home"),
        _ if holds("goal_mobile") => Some("mobile"),
        _ => None,
    };
    // Nobody said that it's slow if the app has measured it.
    let as_known = |s: &String| if s == "told_slow" && holds("below_plan") { "below_plan".into() } else { s.clone() };
    let shown: Vec<String> = card.show.iter().filter(|s| holds(s) && true_words(s)).map(as_known).collect();
    // A card can need the answers to two questions, one after the other.
    let question = card.question.as_deref().filter(|question| !is_answered(question, &signs));
    let asks_for_a_name = card.question.as_deref() == Some("at_home") && holds("home_missing");
    Some(json!({
        "library": library.version,
        "card": card.id,
        "who": card.who,
        "sure": card.sure,
        "place": card.place,
        "severity": card.severity,
        "signs": shown,
        "finding_id": finding,
        "button": button,
        "restart": restart,
        "question": question,
        "answered": answers.as_object().and_then(|a| a.iter().rfind(known)).map(|(question, _)| question),
        "wifi": usual.first().filter(|_| asks_for_a_name),
        "tell": card.tell,
        "covers": covers.map(|f| &f["finding_id"]).collect::<Vec<_>>(),
        "goal": goal,
        "text": card.text.as_ref().map(|text| text.to_json(library.format)),
    }))
}

impl CardText {
    /// A step of a card from before the drawings has no word about one: then A5 looks for one.
    fn to_json(&self, format: u32) -> Value {
        let both = |b: &Both| json!({"en": b.en, "ar": b.ar});
        let drawn = |s: &Step| json!({"en": s.en, "ar": s.ar, "picture": s.picture});
        let plain = |s: &Step| json!({"en": s.en, "ar": s.ar});
        let steps: Vec<Value> = if format == OLDEST_FORMAT {
            self.steps.iter().map(plain).collect()
        } else {
            self.steps.iter().map(drawn).collect()
        };
        json!({"title": both(&self.title), "meaning": both(&self.meaning), "steps": steps})
    }
}

/// The ids of the cards in use, for the tests.
pub fn cards() -> Vec<String> {
    LIBRARY.now().cards.iter().map(|c| c.id.clone()).collect()
}

// ---- Newer cards, and what a case and AI1 need of them ----

/// Checks a library and uses it from now on if its version is higher than the present
/// one. Returns the version in use. `instead`: the present one doesn't count, whatever its
/// version, because the spare key signed this one (A7 knows that).
pub fn install(json: &[u8], instead: bool) -> Result<u32, String> {
    LIBRARY.put(json, instead)
}

/// Only checks a library. Returns its version.
pub fn check(json: &[u8]) -> Result<u32, String> {
    Library::read_bytes(json).map(|library| library.version)
}

/// The version in use.
pub fn library_version() -> u32 {
    LIBRARY.now().version
}

/// All signs of a scan, with problem:, note:, brand: and family:, sorted, each once. What a
/// case holds is this without brand: and family:. Empty for the scan of a computer.
pub fn signs_of(scan: &Value, answers: &Value, usual: &[String]) -> Vec<String> {
    let Some(phone) = phone(scan) else { return vec![] };
    all_signs(scan, phone, &evaluate(scan).0, answers, usual)
}

fn all_signs(scan: &Value, phone: &Value, findings: &[Value], answers: &Value, usual: &[String]) -> Vec<String> {
    let mut all: Vec<String> = signs(scan, phone, answers, usual).into_iter().map(String::from).collect();
    for rule in PROBLEMS {
        let its: Vec<&Value> = findings.iter().filter(|f| f["rule_id"] == rule).collect();
        if !its.is_empty() {
            let kind = if its.iter().any(|f| f["severity"] != INFO) { "problem" } else { "note" };
            all.push(format!("{kind}:{rule}"));
        }
    }
    // `maker` also knows those that the app can't restart.
    let router = &scan["router"];
    let brand = text(&router["maker"]).or(text(&router["brand"])).map(str::to_lowercase);
    all.extend(brand.filter(|b| BRANDS.contains(&b.as_str())).map(|b| format!("brand:{b}")));
    all.extend(text(&router["family"]).filter(|f| FAMILIES.contains(f)).map(|f| format!("family:{f}")));
    all.sort();
    all.dedup();
    all
}

/// The card for these signs alone, as `diagnose` would pick it.
pub fn choose(signs: &[String]) -> Option<String> {
    LIBRARY.now().choose(signs).map(|card| card.id.clone())
}

/// The cards that nearly fit, for AI1: [{"id","title":{en,ar},"who"}]. A suggestion must not say
/// what can't be so. Therefore a card is only among them if
///   - it has words of its own, isn't the one that `choose` picks, and asks nothing that the
///     person has answered;
///   - none of its `none` is there;
///   - at most one thing is missing: one sign of `all`, or its group `any`;
///   - no sign explains everything by itself (`ENOUGH`), or the card is about that sign;
///   - what's missing could still be so (`could_be_so`): it isn't an answer that nobody gave, a
///     problem that A2 didn't find or another router, no sign that every check knows for certain
///     (`ALWAYS_KNOWN`), and nothing against it is there (`OPPOSITES`). Of a group, one such
///     sign is enough. A router that A1 recognised is no `hotspot`, and it only has
///     `just_started` if somebody restarted it.
pub fn nearly(signs: &[String]) -> Vec<Value> {
    let library = LIBRARY.now();
    let short = |card: &Card| {
        let text = card.text.as_ref()?;
        Some(json!({"id": card.id, "title": {"en": text.title.en, "ar": text.title.ar}, "who": card.who}))
    };
    library.nearly(signs).into_iter().filter_map(short).collect()
}

/// One card as a verdict's "text", for the helper's suggestion.
pub fn card_text(id: &str) -> Option<Value> {
    let library = LIBRARY.now();
    library.cards.iter().find(|card| card.id == id)?.text.as_ref().map(|text| text.to_json(library.format))
}

/// All the fixed words, for the server.
pub fn words() -> Value {
    let questions: Map<String, Value> =
        QUESTIONS.iter().map(|question| (question.to_string(), json!(allowed_answers(question)))).collect();
    json!({
        "format": FORMAT, "signs": SIGNS[..], "problems": PROBLEMS[..], "brands": BRANDS, "families": FAMILIES, "who": WHO,
        "sure": SURE, "places": PLACES, "questions": questions, "tell": TELL, "restart_helps": RESTART_HELPS,
        "pictures": PICTURES,
    })
}

/// Tries a library on situations whose card is known. `ok` only if every one got its card.
fn check_library(library: &Path, situations: &Path) -> Value {
    #[derive(Deserialize)]
    struct Situation {
        name: String,
        signs: Vec<String>,
        card: Option<String>,
    }
    #[derive(Deserialize)]
    struct File {
        situations: Vec<Situation>,
    }
    let read = |path: &Path, what: &str| std::fs::read(path).map_err(|e| format!("{what} can't be read: {e}"));
    let both = || {
        let library = Library::read_bytes(&read(library, "the library")?)?;
        let file: File = serde_json::from_slice(&read(situations, "the file of situations")?)
            .map_err(|e| format!("these aren't situations: {e}"))?;
        Ok::<_, String>((library, file.situations))
    };
    let (library, situations) = match both() {
        Ok(both) => both,
        Err(problem) => {
            return json!({"ok": false, "problem": problem, "version": null, "cards": 0, "situations": 0, "wrong": []});
        }
    };
    let try_one = |s: &Situation| {
        let got = library.choose(&s.signs).map(|card| &card.id);
        let wrong = json!({"name": s.name, "signs": s.signs, "expected": s.card, "got": got});
        (got != s.card.as_ref()).then_some(wrong)
    };
    let wrong: Vec<Value> = situations.iter().filter_map(try_one).collect();
    json!({
        "ok": wrong.is_empty(), "problem": null, "version": library.version, "cards": library.cards.len(),
        "situations": situations.len(), "wrong": wrong,
    })
}

// ---- The program: options and printing ----

/// Offline rule engine (Module A2): reads an A1 scan and flags known issues
#[derive(Parser)]
#[command(name = "a2_rules", version = VERSION)]
struct Args {
    /// A1's --json export. Without it, reads from another program's output
    #[arg(long, value_name = "PATH", conflicts_with = "cache")]
    input: Option<String>,
    /// Export findings as JSON: to a file if a path is given, otherwise to the screen
    #[arg(long, value_name = "PATH", num_args = 0..=1, default_missing_value = "-")]
    json: Option<String>,
    /// Judge the latest scan in the encrypted cache (A6) and save the findings there
    #[arg(long)]
    cache: bool,
    /// Cache database path
    #[arg(long, value_name = "PATH", default_value = DEFAULT_DB)]
    cache_db: PathBuf,
    /// Cache key file path
    #[arg(long, value_name = "PATH", default_value = DEFAULT_KEY)]
    cache_key: PathBuf,
    /// With --cache, judge this scan instead of the latest
    #[arg(long, value_name = "ID", requires = "cache")]
    cache_scan_id: Option<i64>,
    /// Print all the fixed words of a card library as JSON
    #[arg(long, exclusive = true)]
    words: bool,
    /// Try a card library on the situations of --situations
    #[arg(long, value_name = "PATH", requires = "situations")]
    check_library: Option<PathBuf>,
    /// Situations and the card that each has to get
    #[arg(long, value_name = "PATH", requires = "check_library")]
    situations: Option<PathBuf>,
}

fn load_input(path: Option<&str>) -> Result<Value, String> {
    let mut bytes = Vec::new();
    match path {
        None if std::io::stdin().is_terminal() => {
            // Waiting for input here would look like the program had frozen.
            return Err("No scan given. Use --cache to judge the latest saved scan, or --input scan.json.".into());
        }
        None | Some("-") => {
            std::io::stdin().read_to_end(&mut bytes).map_err(|e| format!("could not read the input: {e}"))?;
        }
        Some(path) => bytes = std::fs::read(path).map_err(|e| format!("could not read {path}: {e}"))?,
    }
    let bytes = bytes.strip_prefix(b"\xEF\xBB\xBF").unwrap_or(&bytes);
    serde_json::from_slice(bytes).map_err(|e| format!("Input was not valid JSON: {e}"))
}

fn load_cached(args: &Args) -> Result<(Cache, i64, Value), String> {
    let cache = Cache::open(&args.cache_db, &args.cache_key)?;
    let scan = match args.cache_scan_id {
        Some(id) => cache.scan(id)?.ok_or_else(|| format!("the cache has no scan with id {id}.")),
        None => cache.scans(1)?.pop().ok_or_else(|| "the cache has no scans yet -- run A1 with --cache first.".into()),
    }?;
    Ok((cache, scan.id, scan.discovery))
}

fn print_findings(findings: &[Value], errors: &[String]) {
    if !errors.is_empty() {
        println!("Rule engine errors:");
        for e in errors {
            println!("  ! {e}");
        }
        println!();
    }
    if findings.is_empty() {
        println!("No issues found.");
        return;
    }
    let show = |f: &Value, key: &str| f[key].as_str().unwrap_or("-").to_string();
    let mut counts = Vec::new();
    for severity in SEVERITIES {
        let group: Vec<&Value> = findings.iter().filter(|f| f["severity"] == severity).collect();
        for f in &group {
            println!(
                "[{:<8}] {:<10} {:<15} {}",
                severity.to_uppercase(),
                show(f, "category"),
                show(f, "target"),
                show(f, "summary")
            );
        }
        counts.push(format!("{} {severity}", group.len()));
    }
    println!("\n{} finding(s): {}", findings.len(), counts.join(", "));
}

fn run(args: &Args) -> Result<(), String> {
    let (mut cached, scan) = if args.cache {
        let (cache, id, scan) = load_cached(args).map_err(|e| format!("--cache: {e}"))?;
        (Some((cache, id)), scan)
    } else {
        (None, load_input(args.input.as_deref())?)
    };
    let (findings, errors) = evaluate(&scan);
    print_findings(&findings, &errors);

    // Try both outputs before reporting that either failed.
    let mut failed = Vec::new();
    if let Some((cache, id)) = &mut cached {
        match cache.write_findings(&findings, Some(*id)) {
            Ok(n) => println!("\nCached {n} finding(s) into A6, linked to scan id {id}"),
            Err(e) => failed.push(format!("--cache: failed to save the findings: {e}")),
        }
        if phone(&scan).is_some() {
            let written = cache.answers(*id).and_then(|answers| {
                let source = format!("a2_rules v{VERSION} (Rust)");
                cache.write_verdict(*id, &source, &json!(diagnose(&scan, &answers, &[])))
            });
            if let Err(e) = written {
                failed.push(format!("--cache: failed to save the verdict: {e}"));
            }
        }
    }
    if let Some(path) = &args.json {
        let text = to_ascii_json(&json!({"findings": findings, "errors": errors}));
        if path == "-" {
            println!("\n{text}");
        } else {
            match std::fs::write(path, text) {
                Ok(()) => println!("\nWrote JSON results to {path}"),
                Err(e) => failed.push(format!("--json: could not write {path}: {e}")),
            }
        }
    }
    if failed.is_empty() { Ok(()) } else { Err(failed.join("\n")) }
}

fn main() -> ExitCode {
    let args = Args::parse();
    if args.words {
        println!("{}", words());
        return ExitCode::SUCCESS;
    }
    if let (Some(library), Some(situations)) = (&args.check_library, &args.situations) {
        let result = check_library(library, situations);
        println!("{result}");
        return if result["ok"] == true { ExitCode::SUCCESS } else { ExitCode::FAILURE };
    }
    match run(&args) {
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

    fn built_in() -> Library {
        Library::read(BUILT_IN).unwrap()
    }

    /// The app's own library with a change.
    fn changed(change: &dyn Fn(&mut Value)) -> String {
        let mut library: Value = serde_json::from_str(BUILT_IN).unwrap();
        change(&mut library);
        library.to_string()
    }

    fn words_of(signs: &str) -> Vec<String> {
        signs.split_whitespace().map(String::from).collect()
    }

    fn rules_found(scan: Value) -> Vec<String> {
        evaluate(&scan).0.iter().map(|f| f["rule_id"].as_str().unwrap().to_string()).collect()
    }

    #[test]
    fn something_that_is_not_a_scan_is_reported() {
        for odd in [json!(null), json!([]), json!("x"), json!(5)] {
            let (findings, errors) = evaluate(&odd);
            assert!(findings.is_empty() && errors.len() == 1);
        }
        for key in LISTS.iter().chain(&OBJECTS) {
            assert_eq!(evaluate(&json!({*key: "text"})).1.len(), 1, "{key}");
            assert_eq!(evaluate(&json!({*key: null})).1.len(), 0, "{key}");
        }
    }

    #[test]
    fn numbers_at_the_edge() {
        let wifi = |signal: Value, noise: Value| json!({"wifi_connection": {"signal_dbm": signal, "noise_dbm": noise}});
        for (signal, noise) in [
            (json!(i64::MIN), json!(1)),
            (json!(i64::MAX), json!(-1)),
            (json!(u64::MAX), json!(1e308)),
            (json!(-1e308), json!(1e308)),
        ] {
            evaluate(&wifi(signal, noise));
        }
        let weak = "wifi_weak_signal".to_string();
        assert!(rules_found(wifi(json!(-80), json!(-94))).contains(&weak));
        assert!(!rules_found(wifi(json!(-80), json!(-95))).contains(&weak));
    }

    /// Names of websites are the same in capitals, also in the hosts file.
    #[test]
    fn a_redirect_in_capitals_is_a_redirect() {
        let hosts = |name: &str| json!({"hosts_file": [{"ip": "10.0.0.5", "hostnames": [name], "active": true}]});
        let hijack = "hosts_file_hijack".to_string();
        assert!(rules_found(hosts("example.com")).contains(&hijack));
        assert!(!rules_found(hosts("example.org")).contains(&hijack));
        assert!(rules_found(hosts("Example.COM")).contains(&hijack));
    }

    #[test]
    fn the_same_problem_keeps_its_number() {
        let scan = json!({"gateway": null, "clock_drift": {"synchronized": false}});
        let ids = || evaluate(&scan).0.iter().map(|f| f["finding_id"].clone()).collect::<Vec<_>>();
        assert_eq!(ids(), ids());
        assert_ne!(finding_id("a", "b:c"), finding_id("a", "b"));
        assert_eq!(finding_id("x", "\u{0}\u{202E}\u{634}").len(), 12);
    }

    /// Every sign in the code is in the list, and the other way round.
    #[test]
    fn the_signs_are_the_ones_in_the_list() {
        let source = include_str!("a2_rules.rs");
        let start = source.find("fn signs(").unwrap();
        // Windows may have the file with other line ends.
        let code = &source[start..start + source[start..].find("\n}").unwrap()];
        let marked: Vec<&str> =
            code.split("mark(").skip(1).filter_map(|part| part.split(");").next()?.split('"').nth_back(1)).collect();
        assert_eq!(marked, SIGNS);
    }

    /// Every rule in the code is in `PROBLEMS`, or is one that a phone can't have.
    #[test]
    fn the_problems_are_the_ones_in_the_source() {
        let only_on_a_computer = [
            "wifi_radio_hardware_off",
            "interface_disabled",
            "interface_not_connected",
            "interface_dns_missing",
            "firewall_blocking_connectivity",
            "rogue_dhcp_servers",
            "duplicate_ip",
            "multiple_default_routes",
            "hosts_file_hijack",
            "wifi_power_saving_enabled",
        ];
        let source = include_str!("a2_rules.rs");
        let rules = &source[source.find("fn wifi_radio_off(").unwrap()..source.find("const RULES").unwrap()];
        // These two take their name from somewhere else than the call.
        let mut found: Vec<&str> =
            ["wifi_radio_software_off", "wifi_radio_hardware_off", "interface_disabled", "interface_not_connected"]
                .into();
        let named = regex::Regex::new(r#"(?:phone_finding|\bfinding|\badd)\(\s*("([a-z_]+)"|\S+)"#).unwrap();
        let mut others = Vec::new();
        for call in named.captures_iter(rules) {
            match call.get(2) {
                Some(rule) => found.push(rule.as_str()),
                None => others.push(call[1].to_string()),
            }
        }
        // Whoever adds a rule in another way has to look here.
        assert_eq!(others, ["&format!(\"wifi_radio_{kind}_off\"),", "rule,", "rule,", "rule:", "rule,"]);
        assert!(rules.contains("\"interface_disabled\"") && rules.contains("\"interface_not_connected\""));
        found.sort();
        found.dedup();
        let mut known: Vec<&str> = PROBLEMS.into_iter().chain(only_on_a_computer).collect();
        known.sort();
        assert_eq!(found, known);
        assert!(PHONE_VISITS.iter().all(|rule| PROBLEMS.contains(rule)));
    }

    #[test]
    fn the_words_are_complete() {
        let words = words();
        assert_eq!(words["signs"].as_array().unwrap().len(), SIGNS.len());
        assert_eq!(words["questions"]["light"], json!(["red", "fine", "none", "dark", "dish"]));
        assert!(
            words["questions"].as_object().unwrap().values().all(|answers| !answers.as_array().unwrap().is_empty())
        );
        // Every question that a card asks is among them.
        assert!(built_in().cards.iter().filter_map(|c| c.question.as_deref()).all(|q| QUESTIONS.contains(&q)));
        assert_eq!((check(BUILT_IN.as_bytes()), library_version()), (Ok(7), 7));
        assert_eq!(words["pictures"], json!(PICTURES));
        assert!(check(b"{}").is_err() && check(&[0xFF]).is_err());
    }

    /// The file that the server and `--check-library` use.
    #[test]
    fn the_situations_have_known_signs_and_cards() {
        let file: Value = serde_json::from_str(include_str!("tests/phone/cases_signs.json")).unwrap();
        let situations = file["situations"].as_array().unwrap();
        assert!(situations.len() > 100);
        let cards = cards();
        let mut names = Vec::new();
        for situation in situations {
            let name = situation["name"].as_str().unwrap();
            assert!(!names.contains(&name), "{name} is there twice");
            names.push(name);
            let signs: Vec<&str> = situation["signs"].as_array().unwrap().iter().map(|s| s.as_str().unwrap()).collect();
            assert!(signs.is_sorted_by(|a, b| a < b), "{name}: sorted, and each once");
            for sign in signs {
                let known = match sign.split_once(':') {
                    None => SIGNS.contains(&sign),
                    Some(("problem" | "note", rule)) => PROBLEMS.contains(&rule),
                    Some(("brand", brand)) => BRANDS.contains(&brand),
                    Some((kind, family)) => kind == "family" && FAMILIES.contains(&family),
                };
                assert!(known, "{name}: {sign}");
            }
            let card = &situation["card"];
            assert!(card.is_null() || cards.iter().any(|id| card == id), "{name}: {card}");
        }
    }

    #[test]
    fn a_library_with_a_mistake_is_refused() {
        let good = include_str!("data/cards.json");
        assert_eq!(Library::read(good).unwrap().cards.len(), 87);
        let with = |change: &dyn Fn(&mut Value)| {
            let mut library: Value = serde_json::from_str(good).unwrap();
            change(&mut library);
            Library::read(&library.to_string())
        };
        assert!(with(&|_| {}).is_ok());
        let title = |l: &mut Value| l["cards"][4]["text"]["title"].as_object_mut().unwrap().clear();
        let long = |n: usize| json!("a".repeat(n));
        let step = |text: Value| json!({"en": text, "ar": "خطوة"});
        let gone = |id: &str| {
            let id = id.to_string();
            move |l: &mut Value| l["cards"].as_array_mut().unwrap().retain(|card| card["id"] != id)
        };
        let bad: [&dyn Fn(&mut Value); 60] = [
            &|l| l["format"] = json!(1),
            &|l| l["format"] = json!(2),
            &|l| l["format"] = json!(5),
            &|l| l["version"] = json!(0),
            &|l| l["version"] = json!(100_000),
            &|l| l["version"] = json!(-1),
            &|l| l["version"] = json!("7"),
            &gone("ask_light"),
            &gone("router_frozen"),
            &gone("names"),
            &|l| l["cards"][0]["id"] = long(41),
            &|l| l["cards"][0]["finding"] = json!(["phone_airplane_mood"]),
            &|l| l["cards"][5]["all"][0] = json!("problem:no_such_problem"),
            &|l| l["cards"][5]["any"] = json!(["note:"]),
            &|l| l["cards"][5]["any"] = json!(["brand:netgear"]),
            &|l| l["cards"][5]["any"] = json!(["brand:Tenda"]),
            &|l| l["cards"][5]["none"] = json!(["family:tplink_new"]),
            &|l| l["cards"][5]["none"] = json!(["wifi:MyHome"]),
            &|l| l["cards"][5]["show"][0] = json!("brand:tenda"),
            &|l| l["cards"][4]["text"]["title"]["en"] = long(91),
            &|l| l["cards"][4]["text"]["meaning"]["ar"] = long(321),
            &|l| l["cards"][4]["text"]["steps"] = json!([step(long(221))]),
            &|l| l["cards"][4]["text"]["steps"] = json!(vec![step(json!("Wait.")); 7]),
            &|l| l["cards"][4]["text"]["steps"] = json!([step(json!("Open HTTP pages"))]),
            &|l| l["cards"][4]["text"]["steps"] = json!([step(json!("Go to www.example"))]),
            &|l| l["cards"][4]["text"]["steps"] = json!([step(json!("tel://1"))]),
            &|l| l["cards"][4]["text"]["steps"] = json!([step(json!("Write to a@b"))]),
            &|l| l["cards"][4]["text"]["steps"] = json!([step(json!("<b>Wait"))]),
            &|l| l["cards"][4]["text"]["steps"] = json!([step(json!("Wait\nhere"))]),
            &|l| l["cards"][4]["text"]["steps"] = json!([step(json!("Wait\u{202E}here"))]),
            &|l| l["cards"][4]["text"]["steps"] = json!([step(json!("Wait\u{200B}here"))]),
            &|l| l["cards"][4]["text"]["steps"] = json!([step(json!("Call 07701"))]),
            &|l| l["cards"][4]["text"]["title"]["ar"] = json!("اتصل ٠٧٧٠١"),
            &|l| l["cards"][4]["text"]["steps"] = json!(["Wait."]),
            &|l| l["cards"][4]["link"] = json!("x"),
            &|l| l["more"] = json!(1),
            &|l| l["cards"] = json!([]),
            &|l| l["cards"][1]["id"] = json!("airplane"),
            &|l| l["cards"][1]["id"] = json!("Not a word"),
            &|l| l["cards"][5]["all"][0] = json!("goal_hoem"),
            &|l| l["cards"][5]["show"][0] = json!("problem:vpn_active"),
            &|l| l["cards"][5]["none"] = json!(["problem:"]),
            &|l| l["cards"][4]["all"] = json!([]),
            &|l| l["cards"][0]["who"] = json!("neighbour"),
            &|l| l["cards"][0]["who"] = json!(null),
            &|l| l["cards"][0]["sure"] = json!("perhaps"),
            &|l| l["cards"][0]["severity"] = json!("info"),
            &|l| l["cards"][6]["place"] = json!("moon"),
            &|l| l["cards"][4]["question"] = json!("age"),
            &|l| l["cards"][0]["tell"] = json!("police"),
            &|l| l["cards"][4]["text"]["title"]["ar"] = json!(" "),
            &title,
            &|l| l["cards"][4]["text"] = json!(null),
            &|l| l["cards"][4]["button"] = json!(true),
            &|l| l["cards"][4]["question"] = json!("restarted"),
            &|l| l["cards"][0]["restart"] = json!(true),
            &|l| l["cards"][0]["restart"] = json!("yes"),
            // Blames somebody, also while everything works. A note is no fault either, and with
            // `any` the fault could be missing.
            &|l| l["cards"][0]["all"] = json!(["on_wifi", "router_silent", "note:vpn_active"]),
            &|l| (l["cards"][0]["all"], l["cards"][0]["any"]) = (json!([]), json!(["internet_down", "wifi_weak"])),
            &|l| (l["cards"][0]["all"], l["cards"][0]["any"]) = (json!([]), json!(["on_wifi"])),
        ];
        for (i, change) in bad.iter().enumerate() {
            assert!(with(change).is_err(), "mistake {i} wasn't noticed");
        }
        // Just as much as is allowed.
        let good: [&dyn Fn(&mut Value); 8] = [
            &|l| (l["cards"][0]["all"], l["cards"][0]["any"]) = (json!([]), json!(["internet_down", "portal"])),
            &|l| (l["cards"][0]["all"], l["cards"][0]["any"]) = (json!(["portal"]), json!(["on_wifi"])),
            &|l| l["version"] = json!(99_999),
            &|l| l["cards"][4]["text"]["title"]["en"] = long(90),
            &|l| l["cards"][4]["text"]["meaning"]["ar"] = json!("ا".repeat(320)),
            &|l| l["cards"][4]["text"]["steps"] = json!(vec![step(long(220)); 6]),
            &|l| l["cards"][4]["text"]["steps"] = json!([step(json!("Call 0770, then 1234. It costs 5% & more"))]),
            &|l| l["cards"][5]["any"] = json!(["brand:tp-link", "family:tplink_c80", "note:wps_enabled"]),
        ];
        for (i, change) in good.iter().enumerate() {
            assert!(with(change).is_ok(), "{i}: {:?}", with(change).err());
        }
        let good = BUILT_IN;
        let many = |l: &mut Value| {
            let card = l["cards"][0].clone();
            l["cards"] = json!((0..201).map(|_| card.clone()).collect::<Vec<_>>());
        };
        assert!(with(&many).is_err());
        for junk in ["", "[]", "{}", "null", &good[..good.floor_char_boundary(good.len() / 2)], &" ".repeat(300_000)] {
            assert!(Library::read(junk).is_err());
        }
    }

    /// No text of a card can lead anybody to a web page or a phone number.
    #[test]
    fn what_a_card_may_say() {
        for bad in [
            "Call 0770 123 4567",
            "+964-770-123-4567",
            "(0770) 12.34",
            "0770/12",
            "0770, 12",
            "0770\u{A0}12",
            "0770\u{2013}12",
            "0770_12",
            "7\n7\n0\n1\n2",
            "اتصل ٠٧٧٠ ١٢٣ ٤٥٦٧",
            "+٩٦٤-٧٧٠-١٢٣-٤٥٦٧",
            "٠٧٧ـ٠١",
            "۰۷۷۰ ۱۲",
            "0770 ١٢",
            "zajil-pay.com/renew",
            "ZAJIL-PAY.COM",
            "t.me/zajilhelp",
            "افتح zajil.iq الآن",
            "زاجل.com",
            "pay1.io",
            "zajil．com",
            "zajil.сом",
            "192.168.1.1",
        ] {
            assert!(!is_harmless(bad), "{bad}");
        }
        for good in [
            "Wait 30 seconds. Then look at the light.",
            "Wait 2-3 minutes, then 10 more.",
            "Channel 1, 6 or 11 at 2.4GHz (not 5GHz).",
            "It costs 5% & more.",
            "e.g. the light, a.m. or p.m...",
            "Version 0.4.0",
            "انتظر 30 ثانية.ثم انظر إلى الضوء.",
            "انتظر ٣٠ ثانية، ثم ١٠ دقائق.",
            "افتح DNS.ثم اختر تلقائي",
        ] {
            assert!(is_harmless(good), "{good}");
        }
    }

    /// Nobody outside the home is blamed for certain because of what a program saw.
    #[test]
    fn the_cards_claim_no_more_than_they_know() {
        let source = include_str!("a2_rules.rs");
        for card in &built_in().cards {
            let seen_by_a_person = card.all.iter().chain(&card.any).any(|s| s.starts_with("told_"));
            if card.who.as_deref().is_some_and(|w| ["line", "company"].contains(&w)) && card.sure == "certain" {
                assert!(seen_by_a_person, "{}", card.id);
            }
            if let (Some(text), "certain") = (&card.text, card.sure.as_str()) {
                assert!(!text.title.en.contains("probably") && !text.title.ar.contains("الأغلب"), "{}", card.id);
            }
            if let (Some(text), "probably") = (&card.text, card.sure.as_str()) {
                let hedged = text.title.en.contains("probably") && text.title.ar.contains("الأغلب");
                // These titles only say what was seen.
                assert!(
                    hedged
                        || ["no_sim", "mobile_no_signal", "mobile_weak", "used_before_in_sight"]
                            .contains(&card.id.as_str()),
                    "{}",
                    card.id
                );
            }
            // Not sure: nobody is said to be broken.
            if let (Some(text), "unsure") = (&card.text, card.sure.as_str()) {
                for word in ["is broken", "is frozen", "is off", "probably"] {
                    let title = &text.title.en;
                    assert!(!title.contains(word) || title.starts_with("Perhaps"), "{}: {title}", card.id);
                }
            }
            let problems =
                [&card.all, &card.any, &card.none].into_iter().flatten().filter_map(|s| s.strip_prefix("problem:"));
            for rule in problems.chain(card.finding.iter().map(String::as_str)) {
                assert!(source.contains(&format!("\"{rule}\"")) || rule == "wifi_radio_software_off", "{rule}");
            }
            for sign in &card.show {
                assert!(!sign.starts_with("goal_"), "{}: {sign} has no words", card.id);
            }
        }
    }

    /// Only where the router answers and its restart can change something.
    #[test]
    fn which_cards_restart_the_router() {
        let library = built_in();
        let restarts: Vec<&str> = library.cards.iter().filter(|c| c.restart).map(|c| c.id.as_str()).collect();
        assert_eq!(
            restarts,
            [
                "sim_router_down",
                "line_no_answer",
                "only_mine",
                "company_up",
                "dish_down",
                "company_light",
                "line_or_company",
                "ask_light",
                "router_names",
                "company_names",
                "names",
                "crowded",
                "router_tired",
                "line_slow"
            ]
        );
        for card in library.cards.iter().filter(|c| c.restart) {
            assert!(card.show.iter().any(|s| s == "told_restarted"), "{}", card.id);
            assert!(card.all.iter().any(|s| s == "router_answers" || s == "on_wifi"), "{}", card.id);
        }
        assert_eq!(allowed_answers(RESTARTED), ["yes"]);
    }

    /// Fixed words, and nothing else of what the router said.
    #[test]
    fn what_the_router_says_inside() {
        let up = json!({"line": "up", "kind": "pppoe", "address": "private", "dns": ["10.0.0.1"], "lan_dhcp": true});
        assert_eq!(seen_inside(&up, false, None), [("router_line", "up")]);
        assert_eq!(seen_inside(&up, true, Some(true)), [("router_line", "up"), ("router_names", "router_bad")]);
        assert_eq!(seen_inside(&up, true, Some(false)), [("router_line", "up")], "it doesn't say whose they are");
        let mut from_company = up.clone();
        from_company["dns_by_hand"] = json!(false);
        let bad = [("router_line", "up"), ("router_names", "company_bad")];
        assert_eq!(seen_inside(&from_company, true, Some(false)), bad);
        assert_eq!(seen_inside(&up, true, None), [("router_line", "up")], "its servers weren't asked");
        let by_hand = json!({"line": "up", "kind": "dhcp", "address": "private", "dns_by_hand": true});
        let bad = [("router_line", "up_private"), ("router_names", "router_bad")];
        assert_eq!(seen_inside(&by_hand, true, Some(false)), bad);
        for (why, line) in [
            (json!("cable_out"), "cable_out"),
            (json!("login_refused"), "login_refused"),
            (json!("no_answer"), "no_answer"),
            (json!("no_address"), "no_answer"),
            (json!("x"), "down"),
            (json!(null), "down"),
        ] {
            let look = json!({"line": "down", "why": why, "lan_dhcp": false});
            assert_eq!(seen_inside(&look, true, Some(false)), [("router_line", line), ("router_dhcp", "off")]);
        }
        for odd in [json!(null), json!([]), json!({"line": 7, "why": "cable_out"}), json!({"line": "x"})] {
            assert_eq!(seen_inside(&odd, true, Some(false)), []);
        }
        for question in [LINE_INSIDE, NAMES_INSIDE, DHCP_INSIDE] {
            assert!(is_own_answer(question) && !allowed_answers(question).is_empty());
        }
    }

    /// Its own pages weigh more than UPnP, and only on its Wi-Fi.
    #[test]
    fn the_signs_from_inside() {
        let mut scan = json!({
            "gateway": "192.168.1.1", "phone": {"checked": "wifi"}, "internet": {"reachable": false},
            "gateway_latency": {"target": "192.168.1.1", "sent": 4, "received": 4, "loss_percent": 0.0},
            "upnp_gateway": {"control_url": "http://192.168.1.1/c", "connection_status": "Connected",
                             "external_ip": "5.62.1.1", "link_status": "Up"},
        });
        let of = |scan: &Value, answers: Value| {
            let mut signs = signs_of(scan, &answers, &[]);
            signs.retain(|s| ["line_", "link_", "wan_", "router_d", "company_"].iter().any(|a| s.starts_with(a)));
            signs
        };
        let line = |line: &str| json!({"router_line": line});
        assert_eq!(of(&scan, json!({})), ["link_up", "wan_up"]);
        assert_eq!(of(&scan, line("up_private")), ["link_up"]);
        assert_eq!(of(&scan, line("down")), ["wan_down"]);
        assert_eq!(of(&scan, line("cable_out")), ["line_cable_out", "link_down"]);
        assert_eq!(of(&scan, line("login_refused")), ["line_login_refused", "link_up", "wan_down"]);
        assert_eq!(of(&scan, line("no_answer")), ["line_no_answer", "wan_down"]);
        // Its own page in the place of every website says it too, unless it was asked itself.
        let mut shows = scan.clone();
        shows["captive_portal"] = json!({"portal_detected": false, "router_page": true});
        assert!(of(&shows, json!({})).contains(&"wan_down".to_string()));
        assert!(!of(&shows, line("cable_out")).contains(&"wan_down".to_string()));
        let card = |answers: Value| diagnose(&scan, &answers, &[]).unwrap();
        for (said, id, who) in [
            ("cable_out", "line_cable_out", "line"),
            ("login_refused", "line_refused", "company"),
            ("up", "company_up", "company"),
        ] {
            let verdict = card(line(said));
            assert_eq!((&verdict["card"], &verdict["who"]), (&json!(id), &json!(who)));
            assert_eq!(verdict["answered"], Value::Null, "nobody answered a question");
        }
        assert_eq!(card(line("no_answer"))["card"], "line_no_answer");
        assert_eq!(card(line("no_answer"))["who"], Value::Null);
        assert_eq!(card(json!({"router_line": "no_answer", "light": "red"}))["card"], "fibre_cut");
        assert_eq!(card(json!({"router_line": "no_answer", "light": "fine"}))["card"], "company_light");
        scan["phone"]["checked"] = json!("mobile");
        let old = json!({"router_line": "cable_out", "router_names": "router_bad"});
        assert_eq!(of(&scan, old), ["link_up", "wan_up"]);
    }

    #[test]
    fn a_computer_gets_no_verdict() {
        let mut scan = json!({
            "gateway": "192.168.1.1", "internet": {"reachable": false},
            "gateway_latency": {"target": "192.168.1.1", "sent": 4, "received": 0, "loss_percent": 100.0},
        });
        assert_eq!(evaluate(&scan).0.len(), 3, "it has problems");
        for answers in [json!({}), json!({"goal": "home", "light": "red"}), json!(null)] {
            assert_eq!(diagnose(&scan, &answers, &["MyHome".into()]), None);
        }
        scan["phone"] = json!({"checked": "wifi"});
        assert_eq!(diagnose(&scan, &json!({}), &[]).unwrap()["card"], "router_starting");
        for odd in [json!(null), json!([]), json!("x"), json!({"phone": []}), json!({"phone": {}, "upnp_gateway": 7})] {
            diagnose(&odd, &odd, &[]);
        }
    }

    #[test]
    fn names_of_one_home() {
        for (a, b) in [
            ("MyHome", "MyHome_5G"),
            ("MyHome", "myhome-5GHz"),
            ("MyHome_2.4G", "MyHome 5G"),
            ("MyHome", "MyHome_EXT"),
            ("MyHome-5G", "MyHome_5G_EXT"),
            ("MyHome Plus", "MyHome"),
            ("بيت أم علي", "بيت أم علي 5G"),
            ("5G", " 5g "),
        ] {
            assert_eq!(family(a), family(b));
        }
        for (a, b) in [("MyHome", "MyHome2"), ("Cont", "Context"), ("Sur", "Surplus"), ("5G", "Plus"), ("", "_5G")] {
            assert_ne!(family(a), family(b), "{a} {b}");
        }
    }

    /// Where a fault is, for A7. None of it ever leaves the phone.
    #[test]
    fn the_place_of_a_fault() {
        let scan = |phone: Value, ssid: Value| json!({"phone": phone, "wifi_connection": {"ssid": ssid}, "gateway": "192.168.1.1", "router": {"id": null}});
        let wifi = scan(json!({"checked": "wifi"}), json!("MyHome_5G"));
        assert_eq!(place(&wifi, &json!({}), &[]).as_deref(), Some("myhome"));
        let mut nameless = scan(json!({"checked": "wifi"}), json!(null));
        assert_eq!(place(&nameless, &json!({}), &[]).as_deref(), Some("192.168.1.1"));
        nameless["router"]["id"] = json!("0123456789abcdef");
        assert_eq!(place(&nameless, &json!({}), &[]).as_deref(), Some("0123456789abcdef"));
        let off = scan(json!({"checked": "mobile", "mobile": {"sim": "ready"}}), json!(null));
        assert_eq!(place(&off, &json!({"goal": "mobile"}), &[]).as_deref(), Some("mobile"));
        assert_eq!(place(&off, &json!({"goal": "home"}), &["MyHome EXT".into()]).as_deref(), Some("myhome"));
        assert_eq!(place(&off, &json!({"goal": "home"}), &[]).as_deref(), Some("home"));
        assert_eq!(place(&off, &json!({}), &[]), None);
        assert_eq!(place(&json!({"gateway": "192.168.1.1"}), &json!({}), &[]), None, "a computer");
    }

    #[test]
    fn a_newer_library_takes_over_and_no_other() {
        let shelf = Shelf::new(built_in());
        let version = |n: u32| changed(&|l| l["version"] = json!(n)).into_bytes();
        let before = shelf.now();
        assert_eq!(shelf.put(&version(7), false), Ok(7));
        assert_eq!(shelf.put(&version(6), false), Ok(7), "an older one changes nothing");
        assert_eq!(shelf.put(&version(8), false), Ok(8));
        assert_eq!(shelf.put(&version(7), false), Ok(8));
        assert_eq!((before.version, shelf.now().version), (7, 8), "whoever began with the old one keeps it");
        for junk in [&b"{}"[..], b"", &[0xFF, 0xFE], &version(9)[..5000], &vec![b' '; LARGEST_LIBRARY + 1]] {
            assert!(shelf.put(junk, false).is_err() && shelf.put(junk, true).is_err());
        }
        assert!(shelf.put(changed(&|l| l["cards"][0]["all"] = json!(["new_sign"])).as_bytes(), false).is_err());
        assert_eq!(shelf.now().version, 8);
        // The spare key signed it: any number, but the app's own can't get older.
        assert_eq!(shelf.put(&version(99_999), false), Ok(99_999));
        assert_eq!(shelf.put(&version(7), true), Ok(7));
        assert_eq!(shelf.put(&version(99_999), false), Ok(99_999));
        assert_eq!(shelf.put(&version(5), true), Ok(7));
    }

    /// Every step has its drawing, and every drawing is in the page's file.
    #[test]
    fn a_step_has_a_drawing() {
        let file = include_str!("data/drawings.svg");
        let all: Vec<&str> =
            file.split("<symbol id=\"do-").skip(1).filter_map(|rest| rest.split_once('"')).map(|(id, _)| id).collect();
        assert_eq!(all, PICTURES);
        assert!(!file.contains("<text") && !file.contains("style") && !file.contains("script"));
        for card in &built_in().cards {
            for step in card.text.iter().flat_map(|text| &text.steps) {
                assert!(step.picture.is_some(), "{}: {}", card.id, step.en);
            }
        }
    }

    /// Cards of format 3 have no drawings, and a later app may have some that this one doesn't.
    #[test]
    fn older_and_newer_drawings() {
        let wire = |library: &str| {
            let library = Library::read(library).unwrap();
            let card = library.cards.iter().find(|card| card.id == "wire_loose").unwrap();
            card.text.as_ref().unwrap().to_json(library.format)["steps"].clone()
        };
        assert_eq!(wire(BUILT_IN)[0]["picture"], "cable_ends");
        let old = changed(&|l| {
            l["format"] = json!(3);
            for card in l["cards"].as_array_mut().unwrap().iter_mut().filter(|card| card["text"].is_object()) {
                for step in card["text"]["steps"].as_array_mut().unwrap() {
                    step.as_object_mut().unwrap().remove("picture");
                }
            }
        });
        assert!(wire(&old)[0].get("picture").is_none(), "then A5 looks for one");
        let new = changed(&|l| {
            for card in l["cards"].as_array_mut().unwrap().iter_mut().filter(|card| card["text"].is_object()) {
                for step in card["text"]["steps"].as_array_mut().unwrap() {
                    step["picture"] = json!("hologram");
                }
            }
        });
        assert_eq!(wire(&new)[0]["picture"], Value::Null);
        assert!(Library::read(&changed(&|l| l["cards"][6]["text"]["steps"][0]["picture"] = json!(5))).is_err());
    }

    /// The owner can teach "this problem on this router".
    #[test]
    fn a_card_for_one_router() {
        let library = changed(&|l| {
            let mut card = l["cards"].as_array().unwrap().iter().find(|c| c["id"] == "ask_light").unwrap().clone();
            card["id"] = json!("huawei_light");
            card["all"] = json!(["router_answers", "internet_down", "brand:huawei"]);
            l["cards"].as_array_mut().unwrap().insert(0, card);
        });
        let library = Library::read(&library).unwrap();
        let base = "router_answers internet_down on_wifi problem:internet_unreachable";
        let card = |more: &str| library.choose(&words_of(&format!("{base} {more}"))).unwrap().id.clone();
        assert_eq!(card("brand:huawei"), "huawei_light");
        assert_eq!(card("brand:zte"), "ask_light");
        assert_eq!(card(""), "ask_light");
        // No suggestion of a card for another router either.
        assert!(library.nearly(&words_of(base)).iter().all(|card| card.id != "huawei_light"));

        let mut scan = json!({"phone": {"checked": "wifi"}, "gateway": "192.168.1.1"});
        for (router, signs) in [
            (json!({"brand": "TP-Link", "family": "tplink_gdpr"}), vec!["brand:tp-link", "family:tplink_gdpr"]),
            (json!({"brand": null, "maker": "Huawei"}), vec!["brand:huawei"]),
            (json!({"brand": null, "maker": "D-Link", "family": "MyHome"}), vec![]),
            (json!(null), vec![]),
        ] {
            scan["router"] = router;
            let all = signs_of(&scan, &json!({}), &[]);
            assert!(all.is_sorted_by(|a, b| a < b));
            let its: Vec<&String> =
                all.iter().filter(|s| s.starts_with("brand:") || s.starts_with("family:")).collect();
            assert_eq!(its, signs);
        }
        assert!(signs_of(&json!({"router": {"brand": "Tenda"}}), &json!({}), &[]).is_empty(), "a computer");
    }

    #[test]
    fn what_nearly_fits() {
        let near = |signs: &str| {
            nearly(&words_of(signs)).iter().map(|c| c["id"].as_str().unwrap().to_string()).collect::<Vec<_>>()
        };
        let line = "on_wifi router_answers internet_down problem:internet_unreachable wifi_strong";
        assert_eq!(near(line), ["hotspot", "link_down", "company_up"], "ask_light is shown already");
        assert_eq!(near(&format!("{line} brand:huawei")), ["link_down", "company_up"]);
        assert_eq!(near(&format!("{line} link_up")), ["company_up"]);
        assert_eq!(near(&format!("{line} link_up told_restarted")), ["just_started", "company_up"]);
        assert!(!near(&format!("{line} wan_down")).contains(&"link_down".to_string()));
        assert_eq!(near(&format!("{line} wan_up link_up")), ["ask_light"], "here company_up is shown");
        for told in ["told_red", "told_no_red", "told_no_light"] {
            assert!(!near(&format!("{line} {told} wan_down")).contains(&"ask_light".to_string()), "{told}");
        }
        // Mobile data, and the other way round.
        let mobile = near("off_wifi goal_mobile internet_down problem:internet_unreachable");
        assert_eq!(mobile, ["mobile_no_signal", "mobile_weak"]);
        assert_eq!(
            near("off_wifi goal_mobile internet_down problem:internet_unreachable note:phone_on_mobile_data"),
            ["mobile_weak"]
        );
        assert!(near("off_wifi goal_mobile internet_down signal_fine problem:internet_unreachable").is_empty());
        assert!(
            near("off_wifi goal_mobile internet_down signal_fine data_off problem:phone_mobile_data_off").is_empty()
        );
        // Something else explains it already, or speaks against it.
        for phone in ["phone_vpn_lock", "phone_app_blocked", "vpn_active", "phone_airplane_mode"] {
            assert!(near(&format!("{line} problem:{phone}")).is_empty(), "{phone}");
        }
        assert!(near(&format!("{line} hotspot")).is_empty());
        assert!(!near(&format!("{line} told_red")).contains(&"company_up".to_string()));
        assert!(near(&format!("{line} data_off")).contains(&"company_up".to_string()), "that's only about mobile data");
        assert!(!near("on_wifi internet_down problem:gateway_not_found").contains(&"ask_light".to_string()));
        // A group that only a person could fill, or that the app would have seen.
        assert!(!near("off_wifi goal_home told_at_home").contains(&"router_off".to_string()));
        assert!(near("").is_empty() && near("nonsense problem: told_").is_empty());

        // For every situation: no opposites, no other's answer, nothing without words.
        let file: Value = serde_json::from_str(include_str!("tests/phone/cases_signs.json")).unwrap();
        let library = built_in();
        for situation in file["situations"].as_array().unwrap() {
            let signs: Vec<String> = serde_json::from_value(situation["signs"].clone()).unwrap();
            for one in nearly(&signs) {
                let card = library.cards.iter().find(|card| one["id"] == *card.id).unwrap();
                let name = format!("{} for {}", card.id, situation["name"]);
                assert!(situation["card"] != one["id"] && one["title"]["ar"].is_string(), "{name}");
                assert_eq!(card_text(&card.id).unwrap()["title"], one["title"], "{name}");
                assert!(!(signs.contains(&"on_wifi".into()) && card.id.starts_with("mobile")), "{name}");
                assert!(!(signs.contains(&"off_wifi".into()) && card.place.as_deref() == Some("internet")), "{name}");
                for sign in card.all.iter().filter(|sign| !signs.contains(sign)) {
                    assert!(!sign.contains(':') && !sign.starts_with("told_") && sign != "internet_down", "{name}");
                }
            }
        }
        assert_eq!((card_text("airplane"), card_text("no_such_card")), (None, None));
    }

    #[test]
    fn words_of_the_nearly_rules_exist() {
        let known = |sign: &&str| {
            SIGNS.contains(sign)
                || sign.strip_prefix("problem:").or(sign.strip_prefix("note:")).is_some_and(|p| PROBLEMS.contains(&p))
        };
        assert!(ENOUGH.iter().all(known));
        for list in OPPOSITES {
            assert!(list.len() > 1 && list.iter().all(known), "{list:?}");
            assert!(!list[1..].contains(&list[0]), "{list:?}");
        }
        assert!(ALWAYS_KNOWN.iter().all(known));
        for question in QUESTIONS {
            let all: Vec<String> = SIGNS.map(String::from).into();
            assert!(is_answered(question, &all), "{question}");
            assert!(!is_answered(question, &words_of("on_wifi off_wifi goal_open")));
        }
    }

    /// `--check-library`, as the server uses it.
    #[test]
    fn a_library_is_tried_on_situations() {
        // This file is part of the phone's library twice, so its tests run side by side.
        let copy = module_path!().replace("::", "-");
        let folder = std::env::temp_dir().join(format!("a2_library_{}_{copy}", std::process::id()));
        std::fs::create_dir_all(&folder).unwrap();
        let (cards, situations) = (folder.join("cards.json"), folder.join("situations.json"));
        std::fs::write(&cards, BUILT_IN).unwrap();
        std::fs::write(&situations, include_str!("tests/phone/cases_signs.json")).unwrap();
        let good = check_library(&cards, &situations);
        assert_eq!((&good["ok"], &good["problem"], &good["wrong"]), (&json!(true), &json!(null), &json!([])), "{good}");
        assert_eq!((&good["version"], &good["cards"]), (&json!(7), &json!(87)));

        let line = ["router_answers", "internet_down"];
        let two = json!({"situations": [
            {"name": "a", "signs": line, "card": null}, {"name": "b", "signs": line, "card": "ask_light"},
            {"name": "c", "signs": ["on_wifi"], "card": "company_up"}]});
        std::fs::write(&situations, two.to_string()).unwrap();
        let bad = check_library(&cards, &situations);
        assert_eq!((&bad["ok"], &bad["problem"], &bad["situations"]), (&json!(false), &json!(null), &json!(3)));
        assert_eq!(
            bad["wrong"],
            json!([{"name": "a", "signs": line, "expected": null, "got": "ask_light"},
                   {"name": "c", "signs": ["on_wifi"], "expected": "company_up", "got": null}])
        );
        std::fs::write(&cards, "{}").unwrap();
        for (cards, situations) in [(&cards, &situations), (&folder, &situations), (&situations, &cards)] {
            let broken = check_library(cards, situations);
            assert!(broken["ok"] == false && broken["problem"].is_string() && broken["wrong"] == json!([]), "{broken}");
        }
        std::fs::remove_dir_all(&folder).unwrap();
    }

    #[test]
    fn the_wifi_of_every_day() {
        let scan = |name: &str| {
            json!({"gateway": "192.168.1.1", "wifi_connection": {"ssid": name}, "captive_portal": {"portal_detected": false},
                   "phone": {"checked": "wifi", "vpn": false, "metered": false, "wifi": {"open": false}}})
        };
        let with = |name: &str, path: &str, value: Value| {
            let mut scan = scan(name);
            *scan.pointer_mut(path).unwrap() = value;
            scan
        };
        let scans = [
            with("Hotel", "/captive_portal/portal_detected", json!(true)),
            with("Park", "/phone/wifi/open", json!(true)),
            with("Tunnel", "/phone/vpn", json!(true)),
            with("Hotspot", "/phone/metered", json!(true)),
            with("Stuck", "/gateway", json!(null)),
            with("Nameless", "/wifi_connection/ssid", json!(null)),
            with("Mobile", "/phone/checked", json!("mobile")),
            json!({"gateway": "192.168.1.1", "wifi_connection": {"ssid": "Computer"}}),
            scan("Office"),
            scan("Friend"),
            scan("Home"),
            scan("Home"),
        ];
        assert_eq!(usual_wifi(&scans), ["Home", "Office", "Friend"]);
        assert!(usual_wifi(&[]).is_empty() && usual_wifi(&[json!(null), json!({"phone": 5})]).is_empty());
    }
}
