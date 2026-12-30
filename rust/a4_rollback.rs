//! Module A4: compares this computer's network settings with a saved scan and
//! puts back what changed.
//!
//! A Rust port of `a4_snapshot_rollback_v0.4.0.py`. The baseline is any A1
//! scan in the A6 cache, so nothing has to be saved by hand beforehand. A1 is
//! used for reading the live settings, so both sides are read the same way.
//!
//! What it covers: adapter on/off, MTU, DNS servers, DHCP or fixed address,
//! Wi-Fi radio, added hosts-file lines, the system proxy, and Wi-Fi power
//! saving on Linux. Everything else A1 finds is an observation, not a setting.
//! This computer only: router settings need the Credential Manager first.
//!
//! VERSION: 0.8.0
//!
//! CHANGELOG
//! 0.8.0 -- Knows Android, where an app may not change any of these settings: it
//!          says so and touches nothing. No change on a computer.
//! 0.7.0 -- What the earlier scan couldn't read is no longer taken for "nothing
//!          there" and deleted. Every change is checked before it's made: a saved
//!          one could have been written by another program. The hosts file is
//!          copied before it's changed.
//! 0.6.0 -- What the Fix Engine (A3) needs: `current` reads one setting,
//!          `change` sets one and checks it, and every change can be reversed
//!          (put a hosts line back, switch a firewall rule or a Mac's proxy
//!          back on). DNS servers that came from the router are recognised as
//!          such. New --renew-address.
//! 0.5.0 -- First Rust version. After changing something it reads the setting
//!          again and reports failure if it didn't change. A changed fixed
//!          address is now noticed too. See rust/README.md for the rest.

// Other engines load this file too, and none of them uses all of it.
#![allow(dead_code)]

#[path = "a1_discovery.rs"]
pub mod a1_discovery;
use a1_discovery::a6_cache;

use a1_discovery::{local, probes, util::Os};
use a6_cache::{Cache, DEFAULT_DB, DEFAULT_KEY, Scan};
use clap::{CommandFactory, Parser};
use diff::{Difference, Live};
use serde_json::{Value, json};
use std::path::PathBuf;
use std::process::ExitCode;
use std::time::Duration;

pub const VERSION: &str = "0.8.0";

const NOT_ON_A_PHONE: &str = "a phone doesn't let an app change this";

/// The outcome of one change: what was done, or why it failed.
pub type Outcome = Result<String, String>;

pub struct Comparison {
    pub differences: Vec<Difference>,
    /// Settings that couldn't be read just now, so weren't compared.
    pub not_compared: Vec<String>,
    pub scan: Scan,
}

pub fn baseline(cache: &Cache, scan_id: Option<i64>) -> Result<Scan, String> {
    match scan_id {
        Some(id) => cache.scan(id)?.ok_or_else(|| format!("No scan with id {id} in the cache.")),
        None => cache.scans(1)?.pop().ok_or_else(|| "The cache has no scans yet -- run A1 with --cache first.".into()),
    }
}

/// Compares the live settings with a scan, without changing anything.
pub fn compare(os: Os, scan: Scan) -> Comparison {
    let live = Live::read(os);
    let (differences, not_compared) = diff::differences(os, &scan.discovery, &live);
    Comparison { differences, not_compared, scan }
}

/// Puts back every difference that can be. With `dry_run`, only marks them.
/// Either way the event is recorded in the cache.
pub fn rollback(os: Os, cache: &Cache, scan: Scan, dry_run: bool) -> Comparison {
    let mut result = compare(os, scan);
    for d in &mut result.differences {
        d.action = Some(match (d.revertible, dry_run) {
            (false, _) => "skipped-not-revertible",
            (true, true) => "skipped-dry-run",
            (true, false) => match settings::revert(os, d) {
                Ok(message) => {
                    d.message = Some(message);
                    "reverted"
                }
                Err(message) => {
                    d.message = Some(message);
                    "failed"
                }
            },
        });
    }
    if result.differences.iter().any(|d| d.message.is_some()) {
        check_applied(os, &result.scan.discovery, &mut result.differences);
    }
    let id = result.scan.id;
    let reason = format!("rollback against scan {id}{}", if dry_run { " (dry run)" } else { "" });
    let state = json!({"differences": result.differences, "dry_run": dry_run});
    if let Err(e) = cache.write_snapshot("rollback", "rollback_event", &state, Some(&reason), Some(id)) {
        eprintln!("! this rollback couldn't be recorded in the cache: {e}");
    }
    result
}

/// Reads the settings again: what a tool says about its own success isn't
/// proof. Some changes take a few seconds, so look more than once.
fn check_applied(os: Os, baseline: &Value, tried: &mut [Difference]) {
    for wait in [0, 1, 2, 4] {
        std::thread::sleep(Duration::from_secs(wait));
        let live = Live::read(os);
        let (still, _) = diff::differences(os, baseline, &live);
        let mut pending = false;
        for d in tried.iter_mut().filter(|d| d.message.is_some()) {
            if !live.can_read(d.category) {
                continue; // Can't check, so keep what the tool said.
            }
            let applied = !still.iter().any(|s| s.category == d.category && s.target == d.target);
            if applied {
                d.action = Some("reverted");
            } else if d.action == Some("reverted") || d.action == Some("unconfirmed") {
                d.action = Some("unconfirmed");
                pending = true;
            }
        }
        if !pending {
            return;
        }
    }
    for d in tried.iter_mut().filter(|d| d.action == Some("unconfirmed")) {
        d.action = Some("failed");
        let ran = d.message.take().unwrap_or_default();
        d.message = Some(format!("{ran}, but the setting still isn't back to what it was"));
    }
}

/// Reads one setting now, in the form `d.baseline` has. `d` says which one.
pub fn current(os: Os, d: &Difference) -> Result<Value, String> {
    use a1_discovery::{firewall, interfaces, system, wifi};
    let or_errors = |value: Option<Value>, errors: Vec<String>| {
        value.filter(|v| !v.is_null()).ok_or_else(|| match errors.join("; ") {
            e if e.is_empty() => format!("could not read {} of {}", d.category.replace('_', " "), d.target),
            e => e,
        })
    };
    match d.category {
        "interface_admin_state" | "interface_mtu" => {
            let (list, errors) = interfaces::interface_status(os);
            let adapter = list.iter().find(|i| i.name == d.target);
            let value = if d.category == "interface_mtu" {
                adapter.and_then(|i| i.mtu).map(|m| json!(m))
            } else {
                adapter.map(|i| json!(i.admin_enabled))
            };
            or_errors(value, errors)
        }
        "interface_dns" => settings::manual_dns(os, &d.target, d.connection_name.as_deref()).map(|s| json!(s)),
        "interface_ip_mode" => {
            let (config, errors) = local::interface_network_config(os);
            let address = or_errors(config.get(&d.target).map(diff::address), errors)?;
            if os == Os::MacOs && address["mode"] == "static" && address["gateway"].is_null() {
                return Err("macOS can't set an address without a router again, so it was left alone".into());
            }
            Ok(address)
        }
        "wifi_radio" => {
            let (state, errors) = wifi::radio_state(os);
            or_errors(Some(state["software"].clone()), errors)
        }
        "wifi_power_management" => {
            let (state, errors) = wifi::power_save();
            or_errors(state.map(|s| json!(s)), errors)
        }
        "system_proxy_config" => {
            let (proxy, errors) = system::proxy_config(os);
            // An empty answer with a reason means it couldn't be read.
            or_errors(proxy.as_object().is_some_and(|p| !p.is_empty()).then_some(proxy), errors)
        }
        "hosts_file_entries" => {
            let (entries, errors) = system::hosts_file(os);
            if entries.is_empty() && !std::path::Path::new(&system::hosts_path(os)).exists() {
                return Err(errors.join("; "));
            }
            let entry = if d.current.is_null() { &d.baseline } else { &d.current };
            let present = json!(entries).as_array().into_iter().flatten().any(|e| e["line_raw"] == entry["line_raw"]);
            Ok(if present { entry.clone() } else { Value::Null })
        }
        "firewall_rule" => {
            let (rules, errors) = firewall::blocking_rules(os);
            if rules.is_empty() && !errors.is_empty() {
                return Err(format!("could not read the firewall rules: {}", errors.join("; ")));
            }
            let rule = &d.baseline["rule"];
            Ok(json!({"rule": rule, "enabled": rules.iter().any(|r| json!(r) == *rule)}))
        }
        other => Err(format!("There is no way to read {other}.")),
    }
}

/// Whether two values of a setting mean the same.
pub fn same(os: Os, category: &str, a: &Value, b: &Value) -> bool {
    match category {
        "system_proxy_config" => diff::same_proxy(os, a, b),
        // An address given by DHCP changes on its own.
        "interface_ip_mode" if a["mode"] == "dhcp" => b["mode"] == "dhcp",
        _ => a == b,
    }
}

/// Sets one setting to `d.baseline`, then reads it again until it shows. Some
/// changes take a few seconds.
pub fn change(os: Os, d: &Difference) -> Outcome {
    if d.category.starts_with("interface_") {
        let (list, errors) = a1_discovery::interfaces::interface_status(os);
        if !list.iter().any(|i| i.name == d.target) {
            return Err(format!("this computer has no network adapter called {} now. {}", d.target, errors.join("; ")));
        }
    }
    let ran = settings::revert(os, d)?;
    let mut problem = String::new();
    for wait in [0, 1, 2, 4] {
        std::thread::sleep(Duration::from_secs(wait));
        match current(os, d) {
            Ok(now) if same(os, d.category, &now, &d.baseline) => return Ok(ran),
            Ok(_) => problem = "but the setting didn't change".into(),
            Err(e) => problem = format!("but the setting can't be read to check it: {e}"),
        }
    }
    Err(format!("{ran}, {problem}"))
}

pub struct Verdict {
    pub message: String,
    /// Present only if a rollback was done.
    pub rollback: Option<Comparison>,
}

/// Rolls back if the internet can't be reached. Decided by a real connection,
/// not by pinging the router: many routers ignore ping while working fine.
pub fn verify_and_rollback(os: Os, cache: &Cache, scan_id: Option<i64>) -> Result<Verdict, String> {
    let scan = baseline(cache, scan_id)?;
    let (ip, _) = local::local_ip_and_subnet(os);
    let gateway = local::default_gateway(os, ip);
    let loss = probes::gateway_latency(os, gateway.as_deref())["loss_percent"].clone();
    if probes::internet_reachability()["reachable"] == true {
        let loss = if loss.is_null() { "unknown".into() } else { format!("{loss}%") };
        let message = format!("Still reachable (internet OK, gateway ping loss {loss}) -- no rollback needed.");
        return Ok(Verdict { message, rollback: None });
    }
    let result = rollback(os, cache, scan, false);
    let count = |action| result.differences.iter().filter(|d| d.action == Some(action)).count();
    let (reverted, failed) = (count("reverted"), count("failed"));
    let mut message =
        format!("Internet unreachable -- rolled back against scan {}: {reverted} reverted", result.scan.id);
    if failed > 0 {
        message += &format!(", {failed} FAILED");
    }
    if reverted + failed == 0 {
        message += " (nothing revertible was different)";
    }
    Ok(Verdict { message, rollback: Some(result) })
}

/// Finds which settings differ between a saved scan and the computer now.
pub mod diff {
    use super::NOT_ON_A_PHONE;
    use super::a1_discovery::util::{Errors, Os};
    use super::a1_discovery::{interfaces, local, system, wifi};
    use serde::Serialize;
    use serde_json::{Value, json};

    /// One setting that isn't what it was. Stored in A6 in this shape.
    #[derive(Serialize, Debug, Clone)]
    pub struct Difference {
        pub category: &'static str,
        pub target: String,
        pub baseline: Value,
        pub current: Value,
        pub revertible: bool,
        /// Why it can't be put back.
        pub note: Option<String>,
        /// The name macOS and Linux tools use for the adapter's settings.
        #[serde(skip_serializing_if = "Option::is_none")]
        pub connection_name: Option<String>,
        #[serde(skip_serializing_if = "Option::is_none")]
        pub action: Option<&'static str>,
        #[serde(skip_serializing_if = "Option::is_none")]
        pub message: Option<String>,
    }

    impl Difference {
        /// `baseline` is the value to set, `current` the one it has now.
        pub fn new(category: &'static str, target: &str, baseline: Value, current: Value) -> Difference {
            Difference {
                category,
                target: target.into(),
                baseline,
                current,
                revertible: true,
                note: None,
                connection_name: None,
                action: None,
                message: None,
            }
        }

        /// The change that undoes this one.
        pub fn reversed(&self) -> Difference {
            let mut d = Difference::new(self.category, &self.target, self.current.clone(), self.baseline.clone());
            d.connection_name = self.connection_name.clone();
            d
        }

        /// Reads back one that was stored in A6. Nothing if it isn't a change this
        /// app could have made: another program may have written it.
        pub fn from_json(v: &Value) -> Option<Difference> {
            const CATEGORIES: [&str; 9] = [
                "interface_admin_state",
                "interface_mtu",
                "interface_dns",
                "interface_ip_mode",
                "wifi_radio",
                "hosts_file_entries",
                "system_proxy_config",
                "wifi_power_management",
                "firewall_rule",
            ];
            let category = CATEGORIES.into_iter().find(|c| v["category"] == *c)?;
            let mut d = Difference::new(category, v["target"].as_str()?, v["baseline"].clone(), v["current"].clone());
            d.connection_name = v["connection_name"].as_str().map(str::to_string);
            d.check().ok().map(|()| d)
        }

        /// Whether this can be done, and undone: both values are ones this setting
        /// can have.
        pub fn check(&self) -> Result<(), String> {
            self.reversed().check_new().and_then(|()| self.check_new())
        }

        /// Whether the new value is one this setting can have. The texts end up in
        /// commands and in the hosts file, so they mustn't hold anything else.
        pub fn check_new(&self) -> Result<(), String> {
            let fine = |v: &Value| match self.category {
                "interface_admin_state" => v.is_boolean(),
                "interface_mtu" => v.as_u64().is_some_and(|mtu| (576..=9000).contains(&mtu)),
                "interface_dns" => v.as_array().is_some_and(|list| list.iter().all(is_address)),
                "interface_ip_mode" => match v["mode"].as_str() {
                    Some("dhcp") => true,
                    Some("static") => {
                        let has_router = v["gateway"].is_null() || is_address(&v["gateway"]);
                        has_router && is_address(&v["ip_address"]) && is_address(&v["subnet_mask"])
                    }
                    _ => false,
                },
                "wifi_radio" | "wifi_power_management" => v == "on" || v == "off",
                "hosts_file_entries" => v.is_null() || v["line_raw"].as_str().is_some_and(is_hosts_line),
                "system_proxy_config" => {
                    v.as_object().is_some_and(|o| o.values().all(|v| v.as_str().is_none_or(is_one_line)))
                }
                "firewall_rule" => {
                    let name = v["rule"]["name"].as_str().unwrap_or("").trim();
                    // "all" would be every rule there is.
                    v["enabled"].is_boolean()
                        && !name.is_empty()
                        && is_one_line(name)
                        && !name.eq_ignore_ascii_case("all")
                }
                _ => false,
            };
            let connection = self.connection_name.as_deref().is_none_or(|c| is_one_line(c) && !c.starts_with('-'));
            let same_rule = self.category != "firewall_rule" || self.baseline["rule"] == self.current["rule"];
            if fine(&self.baseline) && is_one_line(&self.target) && connection && same_rule {
                Ok(())
            } else {
                Err(format!(
                    "The {} of {} was left alone, because {} isn't a value the app can set.",
                    self.category.replace('_', " "),
                    self.target,
                    self.baseline
                ))
            }
        }

        fn not_revertible(mut self, why: impl Into<String>) -> Difference {
            self.revertible = false;
            self.note = Some(why.into());
            self
        }
    }

    fn is_one_line(text: &str) -> bool {
        !text.chars().any(char::is_control)
    }

    fn is_address(v: &Value) -> bool {
        v.as_str().is_some_and(|a| a.parse::<std::net::IpAddr>().is_ok())
    }

    /// One line, "address name [name...]", possibly switched off with a "#".
    fn is_hosts_line(line: &str) -> bool {
        let mut words = line.trim().trim_start_matches('#').split_whitespace();
        let address = words.next().and_then(|ip| ip.split('%').next()).is_some_and(|ip| is_address(&json!(ip)));
        address && words.next().is_some_and(|name| !name.starts_with('#')) && is_one_line(&line.replace('\t', " "))
    }

    /// The settings A4 can compare, as A1 reads them right now.
    pub struct Live {
        interfaces: Value,
        network: Value,
        radio: Value,
        hosts: Value,
        proxy: Value,
        power_save: Value,
        /// (section, why it couldn't be read)
        unreadable: Vec<(&'static str, String)>,
    }

    impl Live {
        pub fn read(os: Os) -> Live {
            let mut unreadable = Vec::new();
            let mut section = |name, (value, errors): (Value, Errors)| {
                // Messages next to real data are only remarks.
                if is_empty(&value) && !errors.is_empty() {
                    unreadable.push((name, errors.join("; ")));
                }
                value
            };
            let as_json = |(list, errors)| (json!(list), errors);
            let hosts = system::hosts_file(os);
            Live {
                interfaces: section("network adapters", {
                    let (list, errors) = interfaces::interface_status(os);
                    (json!(list), errors)
                }),
                network: section("adapter addresses and DNS", local::interface_network_config(os)),
                radio: section("Wi-Fi radio", wifi::radio_state(os)),
                hosts: section("hosts file", (json!(hosts.0), hosts.1)),
                proxy: section("system proxy", system::proxy_config(os)),
                power_save: if os == Os::Linux {
                    section("Wi-Fi power saving", as_json(wifi::power_save()))
                } else {
                    Value::Null
                },
                unreadable,
            }
        }

        fn problem(&self, section: &str) -> Option<&str> {
            self.unreadable.iter().find(|(name, _)| *name == section).map(|(_, why)| why.as_str())
        }

        /// Whether settings of this category could be read.
        pub fn can_read(&self, category: &str) -> bool {
            let section = match category {
                "interface_admin_state" | "interface_mtu" => "network adapters",
                "interface_dns" | "interface_ip_mode" => "adapter addresses and DNS",
                "wifi_radio" => "Wi-Fi radio",
                "hosts_file_entries" => "hosts file",
                "system_proxy_config" => "system proxy",
                _ => "Wi-Fi power saving",
            };
            self.problem(section).is_none()
        }
    }

    fn is_empty(v: &Value) -> bool {
        match v {
            Value::Null => true,
            Value::Array(a) => a.is_empty(),
            Value::Object(o) => o.values().all(Value::is_null),
            _ => false,
        }
    }

    /// Whether the saved scan couldn't read this. Then "nothing" isn't what it
    /// was, and going back to it would delete what the customer has.
    fn was_unread(baseline: &Value, key: &str) -> bool {
        let none = json!({});
        let complained = !is_empty(&baseline[format!("{key}_errors")]);
        baseline[key].is_null() || baseline[key] == none || (is_empty(&baseline[key]) && complained)
    }

    fn items(v: &Value) -> &[Value] {
        v.as_array().map_or(&[], Vec::as_slice)
    }

    fn sorted_text(v: &Value) -> Vec<&str> {
        let mut list: Vec<&str> = items(v).iter().filter_map(Value::as_str).collect();
        list.sort_unstable();
        list
    }

    /// Returns the differences, and what couldn't be compared because it can't be
    /// read now. The latter must be shown: silence would look like "no change".
    pub fn differences(os: Os, baseline: &Value, live: &Live) -> (Vec<Difference>, Vec<String>) {
        let mut out = Vec::new();
        adapters(baseline, live, &mut out);
        addresses(os, baseline, live, &mut out);
        let on_off = |v: &Value| matches!(v.as_str(), Some("on" | "off"));

        let (was, now) = (&baseline["wifi_radio_state"]["software"], &live.radio["software"]);
        if on_off(was) && on_off(now) && was != now {
            out.push(Difference::new("wifi_radio", "wifi", was.clone(), now.clone()));
        }
        hosts(baseline, live, &mut out);
        proxy(os, baseline, live, &mut out);

        let (was, now) = (&baseline["wifi_power_save"], &live.power_save);
        if on_off(was) && on_off(now) && was != now {
            out.push(Difference::new("wifi_power_management", "wifi", was.clone(), now.clone()));
        }

        let mut not_compared: Vec<String> = [
            ("network adapters", "interfaces"),
            ("adapter addresses and DNS", "interface_network_config"),
            ("Wi-Fi radio", "wifi_radio_state"),
            ("hosts file", "hosts_file"),
            ("system proxy", "system_proxy_config"),
            ("Wi-Fi power saving", "wifi_power_save"),
        ]
        .into_iter()
        .filter(|(_, key)| !is_empty(&baseline[*key]))
        .filter_map(|(section, _)| Some(format!("{section}: {}", live.problem(section)?)))
        .collect();
        for (section, key, now) in
            [("hosts file", "hosts_file", &live.hosts), ("system proxy", "system_proxy_config", &live.proxy)]
        {
            if was_unread(baseline, key) && !is_empty(now) {
                not_compared.push(format!("{section}: the earlier scan couldn't read it"));
            }
        }
        (out, not_compared)
    }

    fn adapters(baseline: &Value, live: &Live, out: &mut Vec<Difference>) {
        if live.problem("network adapters").is_some() {
            return;
        }
        for was in items(&baseline["interfaces"]) {
            let Some(name) = was["name"].as_str() else { continue };
            let Some(now) = items(&live.interfaces).iter().find(|i| i["name"] == name) else {
                out.push(
                    Difference::new("interface_missing", name, was.clone(), Value::Null).not_revertible(format!(
                        "{name} was in the baseline scan but isn't found on this machine now."
                    )),
                );
                continue;
            };
            for (category, key) in [("interface_admin_state", "admin_enabled"), ("interface_mtu", "mtu")] {
                if !was[key].is_null() && !now[key].is_null() && was[key] != now[key] {
                    out.push(Difference::new(category, name, was[key].clone(), now[key].clone()));
                }
            }
        }
    }

    /// How an adapter gets its address, from A1's description of the adapter.
    pub fn address(config: &Value) -> Value {
        json!({
            "mode": config["ip_assignment_mode"], "ip_address": config["ip_address"],
            "subnet_mask": config["subnet_mask"], "gateway": config["gateway"],
        })
    }

    fn addresses(os: Os, baseline: &Value, live: &Live, out: &mut Vec<Difference>) {
        for (name, was) in baseline["interface_network_config"].as_object().into_iter().flatten() {
            // Not listed now usually means switched off, which is reported above.
            let Some(now) = live.network.get(name) else { continue };
            let connection = now["connection_name"].as_str().map(str::to_string);
            let no_connection = (os == Os::Linux && connection.is_none())
                .then_some("no nmcli connection name for this interface -- can't revert");
            let mut add = |mut d: Difference, problem: Option<&str>| {
                d.connection_name = connection.clone();
                out.push(match problem {
                    Some(why) => d.not_revertible(why),
                    None => d,
                });
            };

            if sorted_text(&was["dns_servers"]) != sorted_text(&now["dns_servers"]) {
                let servers = |v: &Value| json!(items(&v["dns_servers"]));
                add(Difference::new("interface_dns", name, servers(was), servers(now)), no_connection);
            }

            let (was, now) = (address(was), address(now));
            // An address given by DHCP changes on its own; a fixed one doesn't.
            let changed = match was["mode"].as_str() {
                Some("dhcp") => now["mode"] != "dhcp",
                Some("static") => was != now,
                _ => false,
            };
            if changed {
                let complete = ["ip_address", "subnet_mask", "gateway"].iter().all(|k| was[*k].is_string());
                let incomplete = (was["mode"] == "static" && !complete)
                    .then_some("baseline static config is incomplete -- can't revert to it");
                add(Difference::new("interface_ip_mode", name, was, now), incomplete.or(no_connection));
            }
        }
    }

    /// Only lines added since the baseline. Lines that were removed aren't put
    /// back: removing one is more likely a repair than a fault.
    fn hosts(baseline: &Value, live: &Live, out: &mut Vec<Difference>) {
        if was_unread(baseline, "hosts_file") {
            return;
        }
        let key = |e: &Value| (e["ip"].clone(), sorted_text(&e["hostnames"]).join(" "));
        let active = |list| items(list).iter().filter(|e| e["active"] == true);
        let known: Vec<_> = active(&baseline["hosts_file"]).map(key).collect();
        // The same line can have been read differently by an older version.
        let same_line = |e: &Value| {
            active(&baseline["hosts_file"]).any(|b| b["line_raw"].is_string() && b["line_raw"] == e["line_raw"])
        };
        for entry in active(&live.hosts).filter(|e| !known.contains(&key(e)) && !same_line(e)) {
            let names: Vec<&str> = items(&entry["hostnames"]).iter().filter_map(Value::as_str).collect();
            out.push(Difference::new("hosts_file_entries", &names.join(", "), Value::Null, entry.clone()));
        }
    }

    pub fn same_proxy(os: Os, was: &Value, now: &Value) -> bool {
        match os {
            Os::Windows => ["proxy_enabled", "proxy_server"].iter().all(|k| was[*k] == now[*k]),
            Os::Linux => ["http_proxy", "https_proxy"].iter().all(|k| was[*k] == now[*k]),
            // macOS leaves settings out when they're off.
            Os::MacOs => ["HTTP", "HTTPS"].iter().all(|kind| {
                let field = |v: &Value, f| v[format!("{kind}{f}")].clone();
                let on = |v| field(v, "Enable") == "1";
                on(was) == on(now) && (!on(was) || ["Proxy", "Port"].iter().all(|f| field(was, f) == field(now, f)))
            }),
            Os::Android => was == now,
        }
    }

    fn proxy(os: Os, baseline: &Value, live: &Live, out: &mut Vec<Difference>) {
        let was = &baseline["system_proxy_config"];
        let now = &live.proxy;
        if !was.is_object() || was_unread(baseline, "system_proxy_config") || live.problem("system proxy").is_some() {
            return;
        }
        if same_proxy(os, was, now) {
            return;
        }
        let d = Difference::new("system_proxy_config", "system_proxy", was.clone(), now.clone());
        out.push(match os {
            Os::Linux => d.not_revertible(
                "Linux has no clean way to revert http_proxy/https_proxy -- those are environment variables of \
             already-running processes, which can't be changed from outside them. Reported for visibility, not \
             auto-reverted.",
            ),
            Os::MacOs if ["HTTPEnable", "HTTPSEnable"].iter().any(|k| was[*k] == "1") => d.not_revertible(
                "A proxy was on in the baseline scan. This app can turn a Mac's proxy off, but not set one up again.",
            ),
            Os::Android => d.not_revertible(NOT_ON_A_PHONE),
            Os::Windows | Os::MacOs => d,
        });
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        fn live() -> Live {
            Live {
                interfaces: json!([{"name": "Wi-Fi", "admin_enabled": true, "connected": true, "mtu": 1500}]),
                network: json!({"Wi-Fi": {
                "dns_servers": ["8.8.8.8", "1.1.1.1"], "ip_assignment_mode": "static", "ip_address": "192.168.1.9",
                "subnet_mask": "255.255.255.0", "gateway": "192.168.1.1", "connection_name": "Shop"}}),
                radio: json!({"hardware": "on", "software": "on"}),
                hosts: json!([{"ip": "127.0.0.1", "hostnames": ["b", "a"], "active": true, "line_raw": "127.0.0.1 b a"}]),
                proxy: json!({"proxy_enabled": false, "proxy_server": null}),
                power_save: Value::Null,
                unreadable: vec![],
            }
        }

        fn baseline() -> Value {
            let l = live();
            json!({
                "interfaces": l.interfaces, "interface_network_config": l.network, "wifi_radio_state": l.radio,
                "hosts_file": l.hosts, "system_proxy_config": l.proxy, "wifi_power_save": null,
            })
        }

        fn found(os: Os, scan: &Value, live: &Live) -> Vec<(&'static str, bool)> {
            differences(os, scan, live).0.iter().map(|d| (d.category, d.revertible)).collect()
        }

        #[test]
        fn same_settings_in_another_order_are_not_a_change() {
            let mut scan = baseline();
            scan["interface_network_config"]["Wi-Fi"]["dns_servers"] = json!(["1.1.1.1", "8.8.8.8"]);
            scan["hosts_file"][0]["hostnames"] = json!(["a", "b"]);
            assert_eq!(found(Os::Windows, &scan, &live()), []);
        }

        #[test]
        fn a_hosts_line_an_older_version_read_differently_is_not_new() {
            let mut now = live();
            now.hosts[0]["hostnames"] = json!(["b"]);
            assert_eq!(found(Os::Windows, &baseline(), &now), []);
        }

        #[test]
        fn fixed_address_changes_count_but_dhcp_ones_do_not() {
            let mut scan = baseline();
            scan["interface_network_config"]["Wi-Fi"]["ip_address"] = json!("192.168.1.5");
            assert_eq!(found(Os::Windows, &scan, &live()), [("interface_ip_mode", true)]);
            scan["interface_network_config"]["Wi-Fi"]["gateway"] = Value::Null;
            assert_eq!(found(Os::Windows, &scan, &live()), [("interface_ip_mode", false)]);

            scan["interface_network_config"]["Wi-Fi"]["ip_assignment_mode"] = json!("dhcp");
            let mut now = live();
            now.network["Wi-Fi"]["ip_assignment_mode"] = json!("dhcp");
            assert_eq!(found(Os::Windows, &scan, &now), []);
        }

        #[test]
        fn unreadable_settings_are_reported_not_guessed() {
            let mut now = live();
            now.interfaces = json!([]);
            now.unreadable = vec![("network adapters", "netsh failed".into())];
            let (found, not_compared) = differences(Os::Windows, &baseline(), &now);
            assert!(found.is_empty(), "adapters must not be called missing: {found:?}");
            assert_eq!(not_compared, ["network adapters: netsh failed"]);
            assert!(!now.can_read("interface_mtu") && now.can_read("interface_dns"));
        }

        /// If the earlier check couldn't read a setting, "nothing there" isn't what
        /// it was, and going back to it would delete what the customer has.
        #[test]
        fn what_the_earlier_check_could_not_read_is_not_taken_away() {
            let mut scan = baseline();
            for unread in [json!([]), Value::Null] {
                scan["hosts_file"] = unread;
                scan["hosts_file_errors"] = json!(["permission denied reading hosts"]);
                assert_eq!(found(Os::Windows, &scan, &live()), [], "it would remove every line of the hosts file");
            }
        }

        #[test]
        fn a_proxy_the_earlier_check_could_not_read_is_kept() {
            let mut scan = baseline();
            scan["system_proxy_config"] = json!({});
            scan["system_proxy_config_errors"] = json!(["could not open the registry"]);
            let mut now = live();
            now.proxy = json!({"proxy_enabled": true, "proxy_server": "10.0.0.9:8080"});
            assert_eq!(found(Os::Windows, &scan, &now), [], "it would delete the proxy's address");
        }

        #[test]
        fn odd_scans_do_not_stop_a_comparison() {
            let odd =
                [json!(null), json!(-1), json!("x"), json!([]), json!({}), json!([null, 5, {}]), json!({"Wi-Fi": 3})];
            for key in
                ["interfaces", "interface_network_config", "wifi_radio_state", "hosts_file", "system_proxy_config"]
            {
                for value in &odd {
                    let mut scan = baseline();
                    scan[key] = value.clone();
                    for os in [Os::Windows, Os::Linux, Os::MacOs] {
                        for d in differences(os, &scan, &live()).0 {
                            let stored = serde_json::to_value(&d).unwrap();
                            let read = Difference::from_json(&stored);
                            assert!(read.is_none_or(|r| r.target == d.target && r.baseline == d.baseline));
                        }
                    }
                }
            }
            for v in
                [json!(null), json!({}), json!({"category": "interface_mtu"}), json!({"category": "x", "target": "y"})]
            {
                assert!(Difference::from_json(&v).is_none());
            }
        }

        /// The key is next to the database, so another program could write a
        /// "repair" there and wait for somebody to undo it.
        #[test]
        fn a_forged_change_is_not_accepted() {
            let hosts = |line: &str| json!({"line_raw": line});
            let rule = |name: &str| json!({"rule": {"name": name}, "enabled": true});
            let fixed = |ip: &str| json!({"mode": "static", "ip_address": ip, "subnet_mask": "255.255.255.0", "gateway": "10.0.0.1"});
            let read = |category: &str, target: &str, value: &Value| {
                Difference::from_json(
                    &json!({"category": category, "target": target, "baseline": value, "current": value}),
                )
            };
            let cases = [
                ("interface_admin_state", json!(true), vec![json!(1), json!("on"), Value::Null]),
                ("interface_mtu", json!(1500), vec![json!(575), json!(9001), json!("1500"), json!(-1)]),
                ("interface_dns", json!(["1.1.1.1", "::1"]), vec![json!(["1.1.1.1 x"]), json!("1.1.1.1"), json!([5])]),
                ("interface_dns", json!([]), vec![Value::Null]),
                ("interface_ip_mode", fixed("10.0.0.5"), vec![fixed("dhcp"), json!({"mode": "x"}), Value::Null]),
                ("wifi_radio", json!("on"), vec![json!(true), json!("maybe")]),
                (
                    "hosts_file_entries",
                    hosts("\t10.0.0.5\ta.example b # why"),
                    vec![
                        hosts("1.2.3.4 a\n5.6.7.8 bank.example"),
                        hosts("1.2.3.4 a\u{0}"),
                        hosts("1.2.3.4"),
                        hosts("name 1.2.3.4"),
                        json!("1.2.3.4 a"),
                    ],
                ),
                (
                    "system_proxy_config",
                    json!({"proxy_enabled": true, "proxy_server": "a:1"}),
                    vec![json!({"proxy_server": "a\r\nb"}), json!("a:1")],
                ),
                ("firewall_rule", rule("Block DNS"), vec![rule("all"), rule(" ALL"), rule(""), rule("a\nb")]),
            ];
            for (category, good, bad) in &cases {
                assert!(read(category, "Wi-Fi", good).is_some(), "{category} {good}");
                assert!(read(category, "Wi-Fi\n", good).is_none(), "{category}");
                for value in bad {
                    assert!(read(category, "Wi-Fi", value).is_none(), "{category} {value}");
                }
            }
            // A value that is there now, but can't be set, may be left behind.
            let jumbo = Difference::new("interface_mtu", "Wi-Fi", json!(1500), json!(9014));
            assert!(jumbo.check_new().is_ok() && jumbo.check().is_err());
            let mut d = Difference::new("interface_dns", "Wi-Fi", json!([]), json!([]));
            d.connection_name = Some("--help".into());
            assert!(d.check().is_err());
        }

        #[test]
        fn what_the_earlier_check_could_not_read_is_mentioned() {
            let mut scan = baseline();
            scan["hosts_file"] = json!([]);
            assert_eq!(found(Os::Windows, &scan, &live()), [("hosts_file_entries", true)], "read, and it was empty");
            scan["hosts_file_errors"] = json!(["permission denied"]);
            let (found, not_compared) = differences(Os::Windows, &scan, &live());
            assert!(found.is_empty() && not_compared[0].starts_with("hosts file: "), "{not_compared:?}");
        }

        #[test]
        fn mac_proxy_that_is_off_equals_one_never_set() {
            let mut scan = baseline();
            scan["system_proxy_config"] = json!({"ExceptionsList": "x"});
            let mut now = live();
            now.proxy = json!({"HTTPEnable": "0", "HTTPSEnable": "0"});
            assert_eq!(found(Os::MacOs, &scan, &now), []);
            now.proxy = json!({"HTTPEnable": "1", "HTTPProxy": "10.0.0.1", "HTTPPort": "80"});
            assert_eq!(found(Os::MacOs, &scan, &now), [("system_proxy_config", true)]);
        }
    }
}

/// Puts one setting back. Each change is a short list of system commands, or
/// a file or Windows API call where there's no command for it.
///
/// All of these need Administrator or root.
pub mod settings {
    use super::a1_discovery::util::{Os, run};
    use super::a1_discovery::{local, system, wifi};
    use super::diff::Difference;
    use super::{NOT_ON_A_PHONE, Outcome};
    use serde_json::Value;
    use std::io::Write;

    type Command = Vec<String>;

    macro_rules! command {
    ($($part:expr),+ $(,)?) => { vec![$($part.to_string()),+] };
}
    pub(crate) use command;

    fn needs_admin(os: Os) -> &'static str {
        match os {
            Os::Windows => "this needs an elevated (Administrator) Command Prompt, if it isn't one already",
            Os::Linux | Os::MacOs => "this needs root, if it isn't running as root already",
            Os::Android => NOT_ON_A_PHONE,
        }
    }

    /// Runs the commands in order and stops at the first that fails.
    pub(crate) fn run_all(os: Os, commands: &[Command]) -> Outcome {
        let mut shown = Vec::new();
        for command in commands {
            let argv: Vec<&str> = command.iter().map(String::as_str).collect();
            let quoted = |a: &&str| if a.is_empty() || a.contains(' ') { format!("\"{a}\"") } else { a.to_string() };
            let label = argv.iter().map(quoted).collect::<Vec<_>>().join(" ");
            let out = run(&argv, 30.0).map_err(|e| e.describe(&label))?;
            if !out.ok {
                return Err(format!("{label} failed: {} -- {}", out.message(), needs_admin(os)));
            }
            shown.push(label);
        }
        Ok(format!("Ran: {}", shown.join(" && ")))
    }

    /// Puts one difference back to its baseline value.
    pub fn revert(os: Os, d: &Difference) -> Outcome {
        if os == Os::Android {
            return Err(NOT_ON_A_PHONE.into());
        }
        d.check_new()?;
        let was_on = d.baseline == "on" || d.baseline == true;
        let name = &d.target;
        let commands = match d.category {
            "interface_admin_state" => admin_state(os, name, was_on)?,
            "interface_mtu" => mtu(os, name, &d.baseline)?,
            "interface_dns" => {
                let servers: Vec<&str> =
                    d.baseline.as_array().into_iter().flatten().filter_map(Value::as_str).collect();
                dns(os, name, d.connection_name.as_deref(), &servers)?
            }
            "interface_ip_mode" => address(os, name, d.connection_name.as_deref(), &d.baseline)?,
            "wifi_radio" => return wifi_radio(os, was_on),
            "hosts_file_entries" if d.baseline.is_null() => {
                return remove_hosts_line(&system::hosts_path(os), &d.current);
            }
            "hosts_file_entries" => return add_hosts_line(&system::hosts_path(os), &d.baseline),
            "system_proxy_config" => return proxy(os, d.connection_name.as_deref(), &d.baseline),
            "firewall_rule" => super::actions::rule_commands(os, &d.baseline["rule"], d.baseline["enabled"] == true)?,
            "wifi_power_management" => {
                let mut errors = vec![];
                let iface = wifi::iw_interface(&mut errors).ok_or_else(|| errors.join("; "))?;
                vec![command!["iw", "dev", iface, "set", "power_save", if was_on { "on" } else { "off" }]]
            }
            other => return Err(format!("There is no way to put back {other}.")),
        };
        run_all(os, &commands)
    }

    /// macOS settings belong to a named service ("Wi-Fi"), not a device ("en0").
    fn mac_service(device: &str, known: Option<&str>) -> Result<String, String> {
        let find = || local::macos_hardware_ports().into_iter().find(|(d, _)| d == device).map(|(_, service)| service);
        known.map(str::to_string).or_else(find).ok_or_else(|| format!("macOS lists no network service for {device}"))
    }

    fn admin_state(os: Os, name: &str, on: bool) -> Result<Vec<Command>, String> {
        Ok(vec![match os {
            Os::Windows => {
                command![
                    "netsh",
                    "interface",
                    "set",
                    "interface",
                    name,
                    if on { "admin=enable" } else { "admin=disable" }
                ]
            }
            Os::Linux => command!["ip", "link", "set", name, if on { "up" } else { "down" }],
            Os::MacOs => {
                let service = mac_service(name, None)?;
                command!["networksetup", "-setnetworkserviceenabled", service, if on { "on" } else { "off" }]
            }
            Os::Android => return Err(NOT_ON_A_PHONE.into()),
        }])
    }

    fn mtu(os: Os, name: &str, mtu: &Value) -> Result<Vec<Command>, String> {
        let value = format!("mtu={mtu}");
        Ok(vec![match os {
            Os::Windows => {
                command!["netsh", "interface", "ipv4", "set", "subinterface", name, value, "store=persistent"]
            }
            Os::Linux => command!["ip", "link", "set", name, "mtu", mtu],
            Os::MacOs => command!["networksetup", "-setMTU", mac_service(name, None)?, mtu],
            Os::Android => return Err(NOT_ON_A_PHONE.into()),
        }])
    }

    /// No servers means "use the ones DHCP gives", not "no DNS".
    fn dns(os: Os, name: &str, connection: Option<&str>, servers: &[&str]) -> Result<Vec<Command>, String> {
        Ok(match os {
            Os::Windows => {
                let Some((first, rest)) = servers.split_first() else {
                    return Ok(vec![command!["netsh", "interface", "ip", "set", "dns", name, "dhcp"]]);
                };
                // Without validate=no, Windows refuses a server that doesn't answer
                // just now, and the old setting must come back even then.
                let mut commands =
                    vec![command!["netsh", "interface", "ip", "set", "dns", name, "static", first, "validate=no"]];
                for (i, server) in rest.iter().enumerate() {
                    let index = format!("index={}", i + 2);
                    commands.push(command![
                        "netsh",
                        "interface",
                        "ip",
                        "add",
                        "dns",
                        name,
                        server,
                        index,
                        "validate=no"
                    ]);
                }
                commands
            }
            Os::Linux => {
                let connection = connection.ok_or_else(|| format!("no nmcli connection name known for {name}"))?;
                let ignore_dhcp = if servers.is_empty() { "no" } else { "yes" };
                vec![
                    command![
                        "nmcli",
                        "con",
                        "mod",
                        connection,
                        "ipv4.dns",
                        servers.join(" "),
                        "ipv4.ignore-auto-dns",
                        ignore_dhcp
                    ],
                    command!["nmcli", "con", "up", connection],
                ]
            }
            Os::MacOs => {
                let mut command = command!["networksetup", "-setdnsservers", mac_service(name, connection)?];
                command.extend(if servers.is_empty() { &["empty"] } else { servers }.iter().map(|s| s.to_string()));
                vec![command]
            }
            Os::Android => return Err(NOT_ON_A_PHONE.into()),
        })
    }

    /// The DNS servers set by hand on one adapter. Empty means they come from the
    /// router, which `dns` also takes an empty list to mean.
    pub fn manual_dns(os: Os, name: &str, connection: Option<&str>) -> Result<Vec<String>, String> {
        let split = |text: &str| {
            let parts = text.split([',', ' ', '\n']).map(str::trim);
            // IPv4 only, like everything else here that handles DNS.
            parts.filter(|p| p.parse::<std::net::Ipv4Addr>().is_ok()).map(str::to_string).collect()
        };
        let ask = |argv: &[&str]| match run(argv, 10.0) {
            Ok(out) if out.ok => Ok(out.stdout),
            Ok(out) => Err(format!("{} failed: {}", argv.join(" "), out.message())),
            Err(e) => Err(e.describe(&argv.join(" "))),
        };
        match os {
            #[cfg(windows)]
            Os::Windows => super::windows::manual_dns(name).map(|text| split(&text)),
            #[cfg(not(windows))]
            Os::Windows => Err("the Windows registry can only be read on Windows".into()),
            Os::Linux => {
                let connection = connection.ok_or_else(|| format!("no nmcli connection name known for {name}"))?;
                ask(&["nmcli", "-g", "ipv4.dns", "con", "show", connection]).map(|text| split(&text))
            }
            Os::MacOs => ask(&["networksetup", "-getdnsservers", &mac_service(name, connection)?]).map(|t| split(&t)),
            Os::Android => Err(NOT_ON_A_PHONE.into()),
        }
    }

    /// Back to DHCP, or to the fixed address in the baseline.
    fn address(os: Os, name: &str, connection: Option<&str>, baseline: &Value) -> Result<Vec<Command>, String> {
        let field = |key: &str| baseline[key].as_str().ok_or_else(|| format!("the baseline has no {key} for {name}"));
        let fixed = match field("mode")? {
            "dhcp" => None,
            _ => Some((field("ip_address")?, field("subnet_mask")?, baseline["gateway"].as_str())),
        };
        Ok(match (os, fixed) {
            (Os::Windows, None) => vec![command!["netsh", "interface", "ip", "set", "address", name, "dhcp"]],
            (Os::Windows, Some((ip, mask, gateway))) => {
                let mut command = command!["netsh", "interface", "ip", "set", "address", name, "static", ip, mask];
                command.extend(gateway.map(str::to_string)); // An adapter can do without a router.
                vec![command]
            }
            (Os::Linux, _) => {
                let connection = connection.ok_or_else(|| format!("no nmcli connection name known for {name}"))?;
                // Clearing the old fixed address matters: NetworkManager would
                // otherwise keep it next to the one from DHCP.
                let (method, addresses, gateway) = match fixed {
                    None => ("auto", String::new(), ""),
                    Some((ip, mask, gateway)) => {
                        ("manual", format!("{ip}/{}", prefix_length(mask)?), gateway.unwrap_or(""))
                    }
                };
                vec![
                    command![
                        "nmcli",
                        "con",
                        "mod",
                        connection,
                        "ipv4.method",
                        method,
                        "ipv4.addresses",
                        addresses,
                        "ipv4.gateway",
                        gateway
                    ],
                    command!["nmcli", "con", "up", connection],
                ]
            }
            (Os::MacOs, None) => vec![command!["networksetup", "-setdhcp", mac_service(name, connection)?]],
            (Os::MacOs, Some((ip, mask, gateway))) => {
                let gateway = gateway.ok_or_else(|| format!("macOS needs a router address for {name}"))?;
                vec![command!["networksetup", "-setmanual", mac_service(name, connection)?, ip, mask, gateway]]
            }
            (Os::Android, _) => return Err(NOT_ON_A_PHONE.into()),
        })
    }

    /// "255.255.255.0" -> 24
    fn prefix_length(mask: &str) -> Result<u32, String> {
        let bits =
            mask.parse::<std::net::Ipv4Addr>().map(u32::from).map_err(|_| format!("{mask} isn't a subnet mask"))?;
        if bits.leading_ones() == bits.count_ones() {
            Ok(bits.count_ones())
        } else {
            Err(format!("{mask} isn't valid"))
        }
    }

    fn wifi_radio(os: Os, on: bool) -> Outcome {
        match os {
            Os::Linux => run_all(os, &[command!["rfkill", if on { "unblock" } else { "block" }, "wifi"]]),
            #[cfg(windows)]
            Os::Windows => super::windows::set_wifi_radio(on),
            #[cfg(not(windows))]
            Os::Windows => Err("the Windows Wi-Fi radio can only be set on Windows".into()),
            Os::MacOs => Err("macOS has no separate software switch for the Wi-Fi radio".into()),
            Os::Android => Err(NOT_ON_A_PHONE.into()),
        }
    }

    /// Changes the hosts file, after a copy of it is safely on the disk: a power cut
    /// in the middle must not lose it. Written in place, so it keeps its owner and
    /// permissions.
    fn write_hosts(path: &str, before: &[u8], after: &[u8]) -> Result<(), String> {
        let store = |path: &str, bytes: &[u8]| {
            let write = || -> std::io::Result<()> {
                let mut file = std::fs::File::create(path)?;
                file.write_all(bytes)?;
                file.sync_all()
            };
            write().map_err(|e| format!("could not write {path}: {e} -- this needs admin"))
        };
        store(&format!("{path}.network-app-backup"), before)?;
        store(path, after)
    }

    /// Removes one line, matched exactly as A1 read it, and leaves every other
    /// byte of the file as it was.
    fn remove_hosts_line(path: &str, entry: &Value) -> Outcome {
        let target = entry["line_raw"].as_str().ok_or("this hosts entry has no line to look for")?;
        let bytes = std::fs::read(path).map_err(|e| format!("could not read {path}: {e}"))?;
        let is_target = |line: &&[u8]| {
            let line = line.strip_suffix(b"\n").unwrap_or(line);
            String::from_utf8_lossy(line.strip_suffix(b"\r").unwrap_or(line)) == target
        };
        let lines: Vec<&[u8]> = bytes.split_inclusive(|b| *b == b'\n').collect();
        let kept: Vec<&[u8]> = lines.iter().copied().filter(|l| !is_target(l)).collect();
        if kept.len() == lines.len() {
            return Ok("The line was already gone from the hosts file".into());
        }
        write_hosts(path, &bytes, &kept.concat())?;
        Ok(format!("Removed \"{target}\" from the hosts file"))
    }

    /// Adds a line at the end. The hosts file's order only matters for names that
    /// are listed twice.
    fn add_hosts_line(path: &str, entry: &Value) -> Outcome {
        let line = entry["line_raw"].as_str().ok_or("this hosts entry has no line to put back")?;
        let before = std::fs::read(path).map_err(|e| format!("could not read {path}: {e}"))?;
        let mut bytes = before.clone();
        let present = |l: &[u8]| String::from_utf8_lossy(l.strip_suffix(b"\r").unwrap_or(l)) == line;
        if bytes.split(|b| *b == b'\n').any(present) {
            return Ok("The line was already in the hosts file".into());
        }
        let end: &[u8] = if bytes.windows(2).any(|w| w == b"\r\n") { b"\r\n" } else { b"\n" };
        if !bytes.is_empty() && !bytes.ends_with(b"\n") {
            bytes.extend(end);
        }
        bytes.extend(line.as_bytes());
        bytes.extend(end);
        write_hosts(path, &before, &bytes)?;
        Ok(format!("Put \"{line}\" back in the hosts file"))
    }

    /// `service` limits it to one macOS network service.
    fn proxy(os: Os, service: Option<&str>, baseline: &Value) -> Outcome {
        match os {
            #[cfg(windows)]
            Os::Windows => {
                super::windows::set_proxy(baseline["proxy_enabled"] == true, baseline["proxy_server"].as_str())
            }
            #[cfg(not(windows))]
            Os::Windows => Err(format!("the Windows proxy ({baseline}) can only be set on Windows")),
            Os::Linux => Err("a Linux proxy can't be changed for programs that are already running".into()),
            Os::Android => Err(NOT_ON_A_PHONE.into()),
            Os::MacOs if service.is_some() => {
                // macOS remembers the address of a proxy that's off.
                let service = service.unwrap_or_default();
                let commands = [("-setwebproxystate", "HTTPEnable"), ("-setsecurewebproxystate", "HTTPSEnable")].map(
                    |(flag, key)| {
                        command!["networksetup", flag, service, if baseline[key] == "1" { "on" } else { "off" }]
                    },
                );
                run_all(os, &commands)
            }
            Os::MacOs => {
                // There's no system-wide switch on macOS, only one per service.
                let listing = run(&["networksetup", "-listallnetworkservices"], 10.0)
                    .map_err(|e| e.describe("networksetup -listallnetworkservices"))?;
                // The first line explains the "*" that marks disabled services.
                let services = listing.stdout.lines().skip(1).map(|l| l.trim_start_matches('*').trim());
                let commands: Vec<Command> = services
                    .filter(|s| !s.is_empty())
                    .flat_map(|s| {
                        ["-setwebproxystate", "-setsecurewebproxystate"]
                            .map(|flag| command!["networksetup", flag, s, "off"])
                    })
                    .collect();
                if commands.is_empty() {
                    return Err("macOS listed no network services to turn the proxy off for".into());
                }
                run_all(os, &commands)
            }
        }
    }

    #[cfg(test)]
    mod tests {
        use super::*;
        use serde_json::json;

        #[test]
        fn a_fixed_address_without_a_router_can_be_put_back() {
            let fixed = json!({"mode": "static", "ip_address": "10.0.0.5", "subnet_mask": "255.255.255.0"});
            let windows = address(Os::Windows, "LAN", None, &fixed).unwrap();
            assert_eq!(windows[0][5..], ["LAN", "static", "10.0.0.5", "255.255.255.0"]);
            let linux = address(Os::Linux, "eth0", Some("Shop"), &fixed).unwrap();
            assert_eq!(linux[0][4..], ["ipv4.method", "manual", "ipv4.addresses", "10.0.0.5/24", "ipv4.gateway", ""]);
            assert!(address(Os::MacOs, "en0", Some("Wi-Fi"), &fixed).is_err());
        }

        #[test]
        fn masks() {
            assert_eq!(prefix_length("255.255.252.0"), Ok(22));
            assert_eq!(prefix_length("0.0.0.0"), Ok(0));
            assert!(prefix_length("255.0.255.0").is_err());
            assert!(prefix_length("x").is_err());
        }

        #[test]
        fn hosts_line_removal_keeps_every_other_byte() {
            let path = std::env::temp_dir().join(format!("a4-hosts-{}", std::process::id()));
            let path = path.to_str().unwrap();
            let before = b"# caf\xe9\r\n127.0.0.1 localhost\r\n1.2.3.4  bad.example\r\n\n1.2.3.4 bad.example\n::1 x";
            std::fs::write(path, before).unwrap();
            let entry = json!({"line_raw": "1.2.3.4  bad.example"});
            remove_hosts_line(path, &entry).unwrap();
            let after = std::fs::read(path).unwrap();
            assert_eq!(after, b"# caf\xe9\r\n127.0.0.1 localhost\r\n\n1.2.3.4 bad.example\n::1 x");
            assert!(remove_hosts_line(path, &entry).unwrap().contains("already gone"));
            add_hosts_line(path, &entry).unwrap();
            assert!(add_hosts_line(path, &entry).unwrap().contains("already in"));
            let restored = std::fs::read(path).unwrap();
            assert_eq!(
                restored,
                b"# caf\xe9\r\n127.0.0.1 localhost\r\n\n1.2.3.4 bad.example\n::1 x\r\n1.2.3.4  bad.example\r\n"
            );
            // The copy is from just before, and without one nothing is changed.
            let backup = format!("{path}.network-app-backup");
            assert_eq!(std::fs::read(&backup).unwrap(), after);
            std::fs::remove_file(&backup).unwrap();
            std::fs::create_dir(&backup).unwrap();
            assert!(remove_hosts_line(path, &entry).is_err());
            assert_eq!(std::fs::read(path).unwrap(), restored);
            std::fs::remove_dir(&backup).unwrap();
            std::fs::remove_file(path).unwrap();
        }
    }
}

/// One-off repairs that aren't a rollback. Each is recorded in the cache,
/// whether it worked or not.
pub mod actions {
    use super::a1_discovery::util::{CmdError, Os, run, run_quiet};
    use super::a6_cache::{Cache, FindingFilter};
    use super::diff::Difference;
    use super::settings::{command, run_all};
    use super::{NOT_ON_A_PHONE, Outcome, change, current};
    use serde_json::{Value, json};

    fn record(cache: &Cache, target: &str, action: &str, reason: &str, outcome: Outcome) -> Outcome {
        let (ok, message) = match &outcome {
            Ok(m) => (true, m),
            Err(m) => (false, m),
        };
        let state = json!({"action": action, "ok": ok, "message": message});
        if let Err(e) = cache.write_snapshot(target, "one_shot_action", &state, Some(reason), None) {
            eprintln!("! this action couldn't be recorded in the cache: {e}");
        }
        outcome
    }

    /// Clears the names this computer has looked up and remembered.
    pub fn flush_dns_cache(os: Os, cache: &Cache) -> Outcome {
        let outcome = match os {
            Os::Windows => run_all(os, &[command!["ipconfig", "/flushdns"]]),
            Os::Linux => {
                // The same tool, under its new name and its old one.
                if matches!(run(&["resolvectl", "--version"], 10.0), Err(CmdError::NotFound)) {
                    run_all(os, &[command!["systemd-resolve", "--flush-caches"]])
                        .map_err(|e| format!("{e} (this app only knows systemd's DNS cache)"))
                } else {
                    run_all(os, &[command!["resolvectl", "flush-caches"]])
                }
            }
            // macOS keeps two caches.
            Os::MacOs => {
                run_all(os, &[command!["dscacheutil", "-flushcache"], command!["killall", "-HUP", "mDNSResponder"]])
            }
            Os::Android => Err(NOT_ON_A_PHONE.into()),
        };
        record(cache, "dns_cache", "flush_dns_cache", "DNS cache flush requested", outcome)
    }

    /// Sets the clock from the internet now.
    pub fn sync_clock(os: Os, cache: &Cache) -> Outcome {
        let outcome = match os {
            Os::Windows => run_all(os, &[command!["w32tm", "/resync"]]).map_err(|e| {
                // 0x80070426: the service is stopped, in any display language.
                if e.contains("0x80070426") {
                    format!("{e}. The Windows Time service isn't running; start it first with: net start w32time")
                } else {
                    e
                }
            }),
            Os::Linux => {
                let mut commands = vec![command!["timedatectl", "set-ntp", "true"]];
                // Where chrony keeps the time, tell it not to correct slowly.
                if run_quiet(&["chronyc", "tracking"], 10.0).is_some() {
                    commands.push(command!["chronyc", "makestep"]);
                }
                run_all(os, &commands)
            }
            Os::MacOs => run_all(os, &[command!["sntp", "-sS", "time.apple.com"]]),
            Os::Android => Err(NOT_ON_A_PHONE.into()),
        };
        record(cache, "system_clock", "sync_system_clock", "System clock sync requested", outcome)
    }

    /// Switches off the firewall rule that an A2 finding blamed. Never guesses:
    /// only a rule A2 linked to a real symptom, and only if it's still blocking.
    /// The rule isn't deleted, so it can be switched back on.
    pub fn fix_firewall_finding(os: Os, cache: &Cache, finding_id: &str) -> Outcome {
        let filter = FindingFilter { finding_id: Some(finding_id), ..Default::default() };
        let findings = cache.findings(&filter)?;
        let finding = findings.first().ok_or_else(|| format!("No finding with id {finding_id} in the cache."))?;
        let rule = &finding["evidence"]["firewall_rule"];
        let target = rule["name"].as_str().unwrap_or("firewall");
        record(cache, target, "fix_firewall_rule", &format!("fix for finding {finding_id}"), disable_rule(os, rule))
    }

    /// The change that switches off a rule A1 found.
    pub fn rule_off(rule: &Value) -> Difference {
        let name = rule["name"].as_str().unwrap_or("firewall");
        let state = |enabled: bool| json!({"rule": rule, "enabled": enabled});
        Difference::new("firewall_rule", name, state(false), state(true))
    }

    fn disable_rule(os: Os, rule: &Value) -> Outcome {
        let off = rule_off(rule);
        rule_commands(os, rule, false)?;
        if current(os, &off)?["enabled"] == false {
            return Ok("That rule isn't blocking anything any more, so nothing was changed.".into());
        }
        let done = change(os, &off)?;
        let undo = done.trim_start_matches("Ran: ").replace("enable=no", "enable=yes");
        Ok(format!("{done} (switched off, not deleted). To switch it back on: {undo}"))
    }

    /// Asks the router for an address again. The old one is kept if the router
    /// doesn't answer.
    pub fn renew_address(os: Os, cache: &Cache, adapter: &str) -> Outcome {
        let outcome = match os {
            Os::Windows => run_all(os, &[command!["ipconfig", "/renew", adapter]]),
            Os::Linux => run_all(os, &[command!["nmcli", "device", "connect", adapter]]),
            Os::MacOs => run_all(os, &[command!["ipconfig", "set", adapter, "DHCP"]]),
            Os::Android => Err(NOT_ON_A_PHONE.into()),
        };
        record(cache, adapter, "renew_address", "New address requested", outcome)
    }

    /// Switches a rule off or on. Never deletes one.
    pub fn rule_commands(os: Os, rule: &Value, enable: bool) -> Result<Vec<Vec<String>>, String> {
        if os != Os::Windows {
            return Err("Firewall rules can only be switched off on Windows so far. Linux and macOS have no way to \
                    switch one rule off, only to delete it."
                .into());
        }
        let name = rule["name"].as_str().filter(|n| !n.is_empty() && *n != "unnamed rule");
        let name = name.ok_or("This finding doesn't name a firewall rule to switch off.")?;
        if name.trim().eq_ignore_ascii_case("all") {
            return Err(
                "A rule called \"all\" can't be switched off by itself: Windows would take it for every rule.".into()
            );
        }
        if name.starts_with("Windows Firewall profile default") {
            return Err(
                "This is the Windows Firewall's own default setting, not a rule, so there's no rule to switch \
                    off. Change it in Windows Defender Firewall, under Properties, Outbound connections."
                    .into(),
            );
        }
        let mut command = command!["netsh", "advfirewall", "firewall", "set", "rule", format!("name={name}")];
        // netsh changes every rule with this name, so narrow it to the one found.
        if let Some(direction @ ("in" | "out")) = rule["direction"].as_str() {
            command.push(format!("dir={direction}"));
        }
        if let Some(protocol @ ("tcp" | "udp")) = rule["protocol"].as_str() {
            command.push(format!("protocol={protocol}"));
        }
        command.extend(command!["new", if enable { "enable=yes" } else { "enable=no" }]);
        Ok(vec![command])
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        #[test]
        fn firewall_command_names_one_rule() {
            let rule = json!({"name": "Block DNS", "direction": "out", "protocol": "udp"});
            assert_eq!(
                rule_commands(Os::Windows, &rule, false).unwrap()[0][5..],
                ["name=Block DNS", "dir=out", "protocol=udp", "new", "enable=no"]
            );
            for name in ["Windows Firewall profile default (Outbound connections: Block)", "unnamed rule", "", "ALL"] {
                assert!(rule_commands(Os::Windows, &json!({"name": name}), false).is_err());
            }
            assert!(rule_commands(Os::Windows, &Value::Null, false).is_err());
        }
    }
}

/// The two settings Windows has no command for.
#[cfg(windows)]
pub mod windows {
    use super::Outcome;
    use std::ptr::{null, null_mut};
    use windows_sys::Win32::Foundation::HANDLE;
    use windows_sys::Win32::NetworkManagement::WiFi::*;
    use windows_sys::Win32::Networking::WinInet::{
        INTERNET_OPTION_REFRESH, INTERNET_OPTION_SETTINGS_CHANGED, InternetSetOptionW,
    };
    use winreg::enums::{HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE, KEY_SET_VALUE};

    /// The DNS servers typed in for an adapter, as Windows stores them: empty if
    /// they come from DHCP. netsh says it too, but in the display language.
    pub fn manual_dns(adapter: &str) -> Result<String, String> {
        let read = || -> std::io::Result<Option<String>> {
            let machine = winreg::RegKey::predef(HKEY_LOCAL_MACHINE);
            let names = machine
                .open_subkey(r"SYSTEM\CurrentControlSet\Control\Network\{4D36E972-E325-11CE-BFC1-08002BE10318}")?;
            for id in names.enum_keys().flatten() {
                let Ok(connection) = names.open_subkey(format!(r"{id}\Connection")) else { continue };
                if connection.get_value::<String, _>("Name").is_ok_and(|n| n == adapter) {
                    let path = format!(r"SYSTEM\CurrentControlSet\Services\Tcpip\Parameters\Interfaces\{id}");
                    let servers = machine.open_subkey(path)?.get_value::<String, _>("NameServer");
                    return match servers {
                        Err(e) if e.kind() != std::io::ErrorKind::NotFound => Err(e),
                        other => Ok(Some(other.unwrap_or_default())),
                    };
                }
            }
            Ok(None)
        };
        read()
            .map_err(|e| format!("could not read the DNS settings of {adapter}: {e}"))?
            .ok_or_else(|| format!("Windows lists no network adapter called {adapter}"))
    }

    /// Turns the proxy on or off, and tells running programs to notice.
    pub fn set_proxy(on: bool, server: Option<&str>) -> Outcome {
        let path = r"Software\Microsoft\Windows\CurrentVersion\Internet Settings";
        let write = || -> std::io::Result<()> {
            let key = winreg::RegKey::predef(HKEY_CURRENT_USER).open_subkey_with_flags(path, KEY_SET_VALUE)?;
            key.set_value("ProxyEnable", &u32::from(on))?;
            match server {
                Some(server) => key.set_value("ProxyServer", &server),
                None => match key.delete_value("ProxyServer") {
                    Err(e) if e.kind() != std::io::ErrorKind::NotFound => Err(e),
                    _ => Ok(()),
                },
            }
        };
        write().map_err(|e| format!("could not write the proxy settings: {e}"))?;
        for option in [INTERNET_OPTION_SETTINGS_CHANGED, INTERNET_OPTION_REFRESH] {
            // SAFETY: these two options take no handle and no data.
            unsafe { InternetSetOptionW(null(), option, null(), 0) };
        }
        Ok(format!("Set the Windows proxy to {} (server: {})", if on { "on" } else { "off" }, server.unwrap_or("none")))
    }

    /// Turns the Wi-Fi radio's software switch on or off, as the Windows network
    /// menu does, on every Wi-Fi adapter.
    pub fn set_wifi_radio(on: bool) -> Outcome {
        let check = |call: &str, code: u32| match code {
            0 => Ok(()),
            5 => Err(format!("{call} was refused -- this needs an elevated (Administrator) Command Prompt")),
            code => Err(format!("{call} failed with Windows error code {code}")),
        };
        // SAFETY: every pointer passed in is to a live local, or was returned by
        // the previous successful call and is freed exactly once, after its last
        // use. Array lengths come from the API's own counts, capped to the array.
        unsafe {
            let mut handle: HANDLE = null_mut();
            let mut version = 0;
            check("WlanOpenHandle", WlanOpenHandle(2, null(), &mut version, &mut handle))?;
            let result = (|| {
                let mut adapters: *mut WLAN_INTERFACE_INFO_LIST = null_mut();
                check("WlanEnumInterfaces", WlanEnumInterfaces(handle, null(), &mut adapters))?;
                let count = (*adapters).dwNumberOfItems as usize;
                let first = (&raw const (*adapters).InterfaceInfo).cast::<WLAN_INTERFACE_INFO>();
                let guids: Vec<_> = (0..count).map(|i| (*first.add(i)).InterfaceGuid).collect();
                WlanFreeMemory(adapters.cast());
                if guids.is_empty() {
                    return Err("this computer has no Wi-Fi adapter Windows can control".to_string());
                }
                for guid in &guids {
                    let mut size = 0;
                    let mut data = null_mut();
                    let opcode = wlan_intf_opcode_radio_state;
                    let query = WlanQueryInterface(handle, guid, opcode, null(), &mut size, &mut data, null_mut());
                    check("WlanQueryInterface", query)?;
                    let state = *data.cast::<WLAN_RADIO_STATE>();
                    WlanFreeMemory(data);
                    // An adapter can have several radios (one per band).
                    for radio in state.PhyRadioState.iter().take(state.dwNumberOfPhys as usize) {
                        let wanted = WLAN_PHY_RADIO_STATE {
                            dwPhyIndex: radio.dwPhyIndex,
                            dot11SoftwareRadioState: if on { dot11_radio_state_on } else { dot11_radio_state_off },
                            dot11HardwareRadioState: radio.dot11HardwareRadioState,
                        };
                        let size = size_of::<WLAN_PHY_RADIO_STATE>() as u32;
                        let set = WlanSetInterface(handle, guid, opcode, size, (&raw const wanted).cast(), null());
                        check("WlanSetInterface", set)?;
                    }
                }
                Ok(format!("Turned the Wi-Fi radio {}", if on { "on" } else { "off" }))
            })();
            WlanCloseHandle(handle, null());
            result
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_address_from_the_router_is_the_same_setting_when_it_changes() {
        let mode = |mode: &str, ip: &str| json!({"mode": mode, "ip_address": ip});
        let same = |a: &Value, b: &Value| same(Os::Windows, "interface_ip_mode", a, b);
        assert!(same(&mode("dhcp", "10.0.0.5"), &mode("dhcp", "10.0.0.6")));
        assert!(!same(&mode("static", "10.0.0.5"), &mode("static", "10.0.0.6")));
        assert!(!same(&mode("dhcp", "10.0.0.5"), &mode("static", "10.0.0.5")));
    }

    /// Nothing is run for an adapter that isn't there, or for a value that isn't one.
    #[test]
    fn a_change_that_makes_no_sense_is_refused() {
        let d = Difference::new("interface_mtu", "no such adapter", json!(1500), json!(1400));
        assert!(change(Os::current(), &d).unwrap_err().contains("no network adapter called"));
        let d = Difference::new("hosts_file_entries", "x", json!({"line_raw": "1.2.3.4 a\n5.6.7.8 b"}), Value::Null);
        assert!(change(Os::current(), &d).unwrap_err().contains("left alone"));
    }
}

// ---- The program: options and printing ----

/// Offline snapshot/rollback manager (Module A4): compares this computer's settings with a saved scan and puts back
/// what changed
#[derive(Parser)]
#[command(name = "a4_rollback", version = VERSION)]
struct Args {
    /// Show what changed since the saved scan, without changing anything
    #[arg(long)]
    diff: bool,
    /// Put back everything that changed since the saved scan
    #[arg(long)]
    rollback: bool,
    /// With --rollback, show what would be put back without changing anything
    #[arg(long, requires = "rollback")]
    dry_run: bool,
    /// Compare with this scan instead of the latest
    #[arg(long, value_name = "ID")]
    scan_id: Option<i64>,
    /// Check the internet connection, and roll back if it's down
    #[arg(long)]
    verify_and_rollback: bool,
    /// Switch off the Windows Firewall rule this A2 finding blamed
    #[arg(long, value_name = "FINDING_ID")]
    fix_firewall_finding: Option<String>,
    /// Clear the DNS cache
    #[arg(long)]
    flush_dns_cache: bool,
    /// Set the clock from the internet now
    #[arg(long)]
    sync_clock: bool,
    /// Ask the router for a new address for this adapter
    #[arg(long, value_name = "ADAPTER")]
    renew_address: Option<String>,
    /// List past rollbacks
    #[arg(long)]
    list_events: bool,
    /// Cache database path
    #[arg(long, value_name = "PATH", default_value = DEFAULT_DB)]
    cache_db: PathBuf,
    /// Cache key file path
    #[arg(long, value_name = "PATH", default_value = DEFAULT_KEY)]
    cache_key: PathBuf,
}

fn print_differences(differences: &[Difference], not_compared: &[String]) {
    for problem in not_compared {
        println!("  ! not compared, because it can't be read now -- {problem}");
    }
    if differences.is_empty() {
        println!("No differences from the baseline scan.");
    }
    for d in differences {
        let tag = d.action.map(|a| format!(" [{a}]")).unwrap_or_default();
        println!("  {:<20} {:<14} baseline={} current={}{tag}", d.category, d.target, d.baseline, d.current);
        if let Some(note) = &d.note {
            println!("    ! {note}");
        }
        if let Some(message) = d.message.as_ref().filter(|_| d.action == Some("failed")) {
            println!("    ! {message}");
        }
    }
    let switched_on =
        |d: &Difference| d.category == "interface_admin_state" && d.action == Some("reverted") && d.baseline == true;
    if differences.iter().any(switched_on) {
        println!(
            "  An adapter was switched back on. Its other settings couldn't be read while it was off, so run --diff \
             again in a minute."
        );
    }
}

/// Returns whether everything asked for worked.
fn run(args: &Args) -> Result<bool, String> {
    let os = Os::current();
    let one_off =
        args.flush_dns_cache || args.sync_clock || args.renew_address.is_some() || args.fix_firewall_finding.is_some();
    if !(args.diff || args.rollback || args.verify_and_rollback || args.list_events || one_off) {
        let _ = Args::command().print_help();
        return Ok(true);
    }
    let cache = Cache::open(&args.cache_db, &args.cache_key)?;
    let mut ok = true;
    if args.diff {
        let result = compare(os, baseline(&cache, args.scan_id)?);
        println!("Diff against scan id {} (scanned_at={}):", result.scan.id, result.scan.scanned_at);
        print_differences(&result.differences, &result.not_compared);
    }
    if args.rollback {
        let result = rollback(os, &cache, baseline(&cache, args.scan_id)?, args.dry_run);
        println!("{} against scan id {}:", if args.dry_run { "Dry run" } else { "Rollback" }, result.scan.id);
        print_differences(&result.differences, &result.not_compared);
        ok &= result.differences.iter().all(|d| d.action != Some("failed"));
    }
    if args.verify_and_rollback {
        let verdict = verify_and_rollback(os, &cache, args.scan_id)?;
        println!("{}", verdict.message);
        if let Some(result) = verdict.rollback {
            print_differences(&result.differences, &result.not_compared);
            ok &= result.differences.iter().all(|d| d.action != Some("failed"));
        }
    }
    let mut report = |outcome: Outcome| match outcome {
        Ok(message) => println!("{message}"),
        Err(message) => {
            println!("! {message}");
            ok = false;
        }
    };
    if let Some(id) = &args.fix_firewall_finding {
        report(actions::fix_firewall_finding(os, &cache, id));
    }
    if args.flush_dns_cache {
        report(actions::flush_dns_cache(os, &cache));
    }
    if args.sync_clock {
        report(actions::sync_clock(os, &cache));
    }
    if let Some(adapter) = &args.renew_address {
        report(actions::renew_address(os, &cache, adapter));
    }
    if args.list_events {
        let events = cache.snapshots(None, Some("rollback_event"), 50)?;
        if events.is_empty() {
            println!("No rollback events yet.");
        }
        for e in events {
            let differences = e.state["differences"].as_array().map_or(&[][..], Vec::as_slice);
            let count = |action| differences.iter().filter(|d| d["action"] == action).count();
            println!(
                "[{}] {}  scan={}  {} difference(s), {} reverted, {} failed{}",
                e.id,
                e.created_at,
                e.source_scan_id.map_or("-".into(), |id| id.to_string()),
                differences.len(),
                count("reverted"),
                count("failed"),
                if e.state["dry_run"] == true { " (dry run)" } else { "" }
            );
        }
    }
    Ok(ok)
}

fn main() -> ExitCode {
    match run(&Args::parse()) {
        Ok(true) => ExitCode::SUCCESS,
        Ok(false) => ExitCode::FAILURE,
        Err(e) => {
            eprintln!("Error: {e}");
            ExitCode::FAILURE
        }
    }
}
