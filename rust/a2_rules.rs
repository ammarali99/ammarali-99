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
//! VERSION: 0.15.0
//!
//! CHANGELOG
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
use std::sync::LazyLock;

pub const VERSION: &str = "0.15.0";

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

/// Under 1 Mbps is broken on any plan. Anything above might be what the
/// customer pays for, which this app can't know.
fn throughput_low(scan: &Value) -> Findings {
    let throughput = &scan["throughput"];
    let mbps = &throughput["mbps"];
    if mbps.as_f64().is_none_or(|m| m >= 1.0) {
        return vec![];
    }
    vec![finding(
        "throughput_critically_low",
        "wan",
        WARNING,
        "throughput",
        format!(
            "Download speed measured at only {mbps} Mbps -- your internet connection is barely working right now, \
             regardless of what speed you're paying for."
        ),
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
    let causes: [(&str, &[&str]); 8] = [
        ("phone_vpn_lock", NO_ANSWER),
        ("phone_app_blocked", NO_ANSWER),
        ("phone_fixed_address", &["phone_vpn_lock", "phone_app_blocked"]),
        ("phone_fixed_address", NO_ANSWER),
        ("vpn_active", &["internet_unreachable"]),
        ("captive_portal", &["internet_unreachable"]),
        ("gateway_not_found", &["internet_unreachable", "dns_not_configured"]),
        ("gateway_unreachable", &["internet_unreachable"]),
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
            "wps_enabled" => f["severity"] = json!(INFO),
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
const RULES: [fn(&Value) -> Findings; 35] = [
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

/// Every sign that a card can ask for, besides `problem:` and a rule: that problem
/// was found and is more than a note.
pub const SIGNS: [&str; 39] = [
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
    "android_happy",
];

/// Every problem (`rule_id`) that a phone can have. The others are about things that no
/// app can see there.
pub const PROBLEMS: [&str; 32] = [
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

/// The questions that a card can ask.
const QUESTIONS: [&str; 4] = ["goal", "at_home", "home_seen", "light"];

/// What a person can answer to a question of the app. Empty for a question that
/// doesn't exist.
pub fn allowed_answers(question: &str) -> &'static [&'static str] {
    match question {
        "goal" => &["home", "mobile"],
        "at_home" => &["yes", "no", "other"],
        "home_seen" => &["yes", "no"],
        "light" => &["red", "fine", "none"],
        RESTARTED => &["yes"],
        _ => &[],
    }
}

/// Not a question for a person: the app writes it down when it has restarted the router.
pub const RESTARTED: &str = "restarted";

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

/// A network's name without what a router or an extender puts behind it for its
/// second network.
fn family(ssid: &str) -> String {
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
    let link_down = upnp["link_status"] == "Down" && !connected && !real;
    mark(link_down, "link_down");
    mark(upnp["link_status"] == "Up", "link_up");
    // Behind another router or a fibre box with an address of its own, "Connected" only
    // means the wire to that. Some companies give out private addresses too, but then
    // one look at the light tells more than a wrong guess.
    let outside = address.and_then(|ip| ip.parse::<IpAddr>().ok()).is_some_and(|ip| match ip {
        IpAddr::V4(ip) => !ip.is_private() && !ip.is_link_local() && !ip.is_loopback(),
        IpAddr::V6(ip) => !ip.is_unique_local() && !ip.is_unicast_link_local() && !ip.is_loopback(),
    });
    mark(connected && real && outside, "wan_up");
    mark(!link_down && (status.is_some() && !connected || address.is_some() && !real), "wan_down");
    mark(phone["validated"] == true && down, "android_happy");
    signs
}

const WHO: [&str; 7] = ["phone", "router", "line", "company", "signal", "bundle", "mobile"];
const SURE: [&str; 3] = ["certain", "probably", "unsure"];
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
const RESTART_HELPS: [&str; 2] = ["internet_unreachable", "dns_not_resolving"];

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
    steps: Vec<Both>,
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

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Library {
    format: u32,
    version: u32,
    pub cards: Vec<Card>,
}

/// The cards that are in the app.
pub const BUILT_IN: &str = include_str!("data/cards.json");
const FORMAT: u32 = 2;

static LIBRARY: LazyLock<Library> =
    LazyLock::new(|| Library::read(BUILT_IN).expect("a test reads the app's own cards"));

impl Library {
    /// Refuses the whole library if anything in it isn't understood: half of one
    /// could blame the wrong one.
    pub fn read(json: &str) -> Result<Library, String> {
        if json.len() > 256 * 1024 {
            return Err("the library is too large".into());
        }
        let library: Library = serde_json::from_str(json).map_err(|e| format!("this isn't a library: {e}"))?;
        if library.format != FORMAT {
            return Err(format!("the library has format {}, not {FORMAT}", library.format));
        }
        if library.cards.is_empty() || library.cards.len() > 200 {
            return Err(format!("the library has {} cards", library.cards.len()));
        }
        for (i, card) in library.cards.iter().enumerate() {
            let twice = library.cards[..i].iter().any(|c| c.id == card.id);
            let problem = if twice { Some("is there twice".into()) } else { card.problem() };
            if let Some(problem) = problem {
                return Err(format!("card {:?} {problem}", card.id));
            }
        }
        Ok(library)
    }
}

impl Card {
    /// What's wrong with it, if anything.
    fn problem(&self) -> Option<String> {
        let word = |w: &str| !w.is_empty() && w.bytes().all(|b| b.is_ascii_lowercase() || b == b'_');
        let known = |s: &str| SIGNS.contains(&s) || s.strip_prefix("problem:").is_some_and(word);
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
            && self.question.as_deref().is_none_or(|q| q != RESTARTED && !allowed_answers(q).is_empty());
        if !words || !word(&self.id) || !self.finding.iter().all(|rule| word(rule)) {
            return Some("has an unknown word".into());
        }
        if self.all.is_empty() && self.any.is_empty() {
            return Some("needs no signs at all".into());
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
                let empty = |b: &Both| b.en.trim().is_empty() || b.ar.trim().is_empty();
                if [&text.title, &text.meaning].into_iter().chain(&text.steps).any(empty) {
                    return Some("isn't in both languages".into());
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
    let signs = signs(scan, phone, answers, usual);
    let is_rule = |f: &Value, rule: &str| f["rule_id"] == rule;
    let holds = |sign: &String| match sign.strip_prefix("problem:") {
        Some(rule) => findings.iter().any(|f| is_rule(f, rule) && f["severity"] != INFO),
        None => signs.contains(&sign.as_str()),
    };
    let own = |card: &Card| card.finding.iter().find_map(|rule| findings.iter().find(|f| is_rule(f, rule)));
    let card = LIBRARY.cards.iter().find(|card| {
        card.all.iter().all(holds)
            && (card.any.is_empty() || card.any.iter().any(holds))
            && !card.none.iter().any(holds)
            && (card.text.is_some() || own(card).is_some())
    })?;
    let finding = own(card).map(|f| &f["finding_id"]);
    // Not every problem of a card with a button has a screen in the settings.
    let button = card.button && own(card).is_some_and(|f| f["fix_classification"] != FIX_NONE);
    // Not a second time for the same check, and never the hotspot of another phone.
    let restart = card.restart
        && own(card).is_some_and(|f| RESTART_HELPS.iter().any(|rule| is_rule(f, rule)))
        && !["hotspot", "told_restarted"].iter().any(|sign| signs.contains(sign));
    // An adapter counts as Wi-Fi above, but a person knows the difference.
    let true_words = |s: &str| s != "on_wifi" || checked(phone) == "wifi";
    let covers = findings.iter().filter(|f| {
        f["rule_id"].as_str().is_some_and(|r| COVERED.contains(&r)) || finding.is_some_and(|id| *id == f["finding_id"])
    });
    let both = |b: &Both| json!({"en": b.en, "ar": b.ar});
    let known = |(question, answer): &(&String, &Value)| {
        *question != RESTARTED && answer.as_str().is_some_and(|a| allowed_answers(question.as_str()).contains(&a))
    };
    let goal = match () {
        _ if signs.contains(&"goal_home") => Some("home"),
        _ if signs.contains(&"goal_mobile") => Some("mobile"),
        _ => None,
    };
    let asks_for_a_name = card.question.as_deref() == Some("at_home") && signs.contains(&"home_missing");
    Some(json!({
        "library": LIBRARY.version,
        "card": card.id,
        "who": card.who,
        "sure": card.sure,
        "place": card.place,
        "severity": card.severity,
        "signs": card.show.iter().filter(|s| holds(s) && true_words(s)).collect::<Vec<_>>(),
        "finding_id": finding,
        "button": button,
        "restart": restart,
        "question": card.question,
        "answered": answers.as_object().and_then(|a| a.iter().rfind(known)).map(|(question, _)| question),
        "wifi": usual.first().filter(|_| asks_for_a_name),
        "tell": card.tell,
        "covers": covers.map(|f| &f["finding_id"]).collect::<Vec<_>>(),
        "goal": goal,
        "text": card.text.as_ref().map(|t| json!({
            "title": both(&t.title), "meaning": both(&t.meaning), "steps": t.steps.iter().map(both).collect::<Vec<_>>(),
        })),
    }))
}

/// The ids of the app's own cards, for the tests.
pub fn cards() -> impl Iterator<Item = &'static str> {
    LIBRARY.cards.iter().map(|c| c.id.as_str())
}

// ---- Newer cards, and what AI1 needs of them. Not built yet: owner A, step34-plan.md 5 ----

/// Checks a library and uses it from now on if its version is higher than the present
/// one. Returns the version in use.
pub fn install(_json: &[u8]) -> Result<u32, String> {
    Err("newer cards can't be used yet".into())
}

/// Only checks a library. Returns its version.
pub fn check(json: &[u8]) -> Result<u32, String> {
    let json = std::str::from_utf8(json).map_err(|e| format!("this isn't a library: {e}"))?;
    Library::read(json).map(|library| library.version)
}

/// The version in use.
pub fn library_version() -> u32 {
    LIBRARY.version
}

/// All signs of a scan, with problem:, note:, brand: and family:, sorted, each once. What a
/// case holds is this without brand: and family:.
pub fn signs_of(_scan: &Value, _answers: &Value, _usual: &[String]) -> Vec<String> {
    vec![]
}

/// The card for these signs alone, as `diagnose` would pick it.
pub fn choose(_signs: &[String]) -> Option<String> {
    None
}

/// The cards that nearly fit, for AI1: [{"id","title":{en,ar},"who"}].
pub fn nearly(_signs: &[String]) -> Vec<Value> {
    vec![]
}

/// One card as a verdict's "text", for the helper's suggestion.
pub fn card_text(_id: &str) -> Option<Value> {
    None
}

/// All the fixed words, for the server.
fn words() -> Value {
    let questions: Map<String, Value> =
        QUESTIONS.iter().map(|question| (question.to_string(), json!(allowed_answers(question)))).collect();
    json!({
        "format": FORMAT, "signs": SIGNS[..], "problems": PROBLEMS[..], "brands": BRANDS, "families": FAMILIES, "who": WHO,
        "sure": SURE, "places": PLACES, "questions": questions, "tell": TELL, "restart_helps": RESTART_HELPS,
    })
}

/// Tries a library on situations whose card is known. Returns whether every one got its card.
fn check_library(_library: &Path, _situations: &Path) -> Value {
    json!({"ok": false, "problem": "not built yet", "version": null, "cards": 0, "situations": 0, "wrong": []})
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
        assert_eq!(words["questions"]["light"], json!(["red", "fine", "none"]));
        assert!(
            words["questions"].as_object().unwrap().values().all(|answers| !answers.as_array().unwrap().is_empty())
        );
        // Every question that a card asks is among them.
        assert!(LIBRARY.cards.iter().filter_map(|c| c.question.as_deref()).all(|q| QUESTIONS.contains(&q)));
        assert_eq!(check(BUILT_IN.as_bytes()), Ok(library_version()));
        assert!(check(b"{}").is_err() && check(&[0xFF]).is_err());
    }

    /// The file that the server and `--check-library` use.
    #[test]
    fn the_situations_have_known_signs_and_cards() {
        let file: Value = serde_json::from_str(include_str!("tests/phone/cases_signs.json")).unwrap();
        let situations = file["situations"].as_array().unwrap();
        assert!(situations.len() >= 5);
        let mut names = Vec::new();
        for situation in situations {
            let name = situation["name"].as_str().unwrap();
            assert!(!names.contains(&name), "{name} is there twice");
            names.push(name);
            let signs: Vec<&str> = situation["signs"].as_array().unwrap().iter().map(|s| s.as_str().unwrap()).collect();
            assert!(signs.is_sorted_by(|a, b| a < b), "{name}: sorted, and each once");
            for sign in signs {
                let problem = sign.strip_prefix("problem:").or(sign.strip_prefix("note:"));
                assert!(problem.map_or(SIGNS.contains(&sign), |p| PROBLEMS.contains(&p)), "{name}: {sign}");
            }
            let card = &situation["card"];
            assert!(card.is_null() || cards().any(|id| card == id), "{name}: {card}");
        }
    }

    #[test]
    fn a_library_with_a_mistake_is_refused() {
        let good = include_str!("data/cards.json");
        assert_eq!(Library::read(good).unwrap().cards.len(), 39);
        let with = |change: &dyn Fn(&mut Value)| {
            let mut library: Value = serde_json::from_str(good).unwrap();
            change(&mut library);
            Library::read(&library.to_string())
        };
        assert!(with(&|_| {}).is_ok());
        let title = |l: &mut Value| l["cards"][4]["text"]["title"].as_object_mut().unwrap().clear();
        let bad: [&dyn Fn(&mut Value); 23] = [
            &|l| l["format"] = json!(1),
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
        ];
        for (i, change) in bad.iter().enumerate() {
            assert!(with(change).is_err(), "mistake {i} wasn't noticed");
        }
        let many = |l: &mut Value| {
            let card = l["cards"][0].clone();
            l["cards"] = json!((0..201).map(|_| card.clone()).collect::<Vec<_>>());
        };
        assert!(with(&many).is_err());
        for junk in ["", "[]", "{}", "null", &good[..good.floor_char_boundary(good.len() / 2)], &" ".repeat(300_000)] {
            assert!(Library::read(junk).is_err());
        }
    }

    /// Nobody outside the home is blamed for certain because of what a program saw.
    #[test]
    fn the_cards_claim_no_more_than_they_know() {
        let source = include_str!("a2_rules.rs");
        for card in &LIBRARY.cards {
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
        let restarts: Vec<&str> = LIBRARY.cards.iter().filter(|c| c.restart).map(|c| c.id.as_str()).collect();
        assert_eq!(restarts, ["company_up", "company_light", "line_or_company", "ask_light", "names"]);
        for card in LIBRARY.cards.iter().filter(|c| c.restart) {
            assert!(card.show.iter().any(|s| s == "told_restarted"), "{}", card.id);
            assert!(card.all.iter().any(|s| s == "router_answers" || s == "on_wifi"), "{}", card.id);
        }
        assert_eq!(allowed_answers(RESTARTED), ["yes"]);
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
