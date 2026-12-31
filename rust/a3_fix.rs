//! Module A3: the Fix Engine.
//!
//! Takes the problems A2 found and repairs the ones this computer can repair
//! itself. A2 puts each problem in one of three classes, and A3 keeps to them:
//!
//!   auto-fix     harmless, so it's done without asking
//!   guided-fix   A3 asks first, or shows the steps if only a person can do it
//!   not-fixable  A3 says so and changes nothing
//!
//! What happens on every fix, in this order:
//!   1. Circuit breaker: a fix that keeps being repeated is stopped.
//!   2. The problem is checked again now. If it's gone, nothing is changed.
//!   3. The settings as they are now are saved in A6. If that fails, stop.
//!   4. A4 makes the change and reads it back.
//!   5. If the connection got worse, everything is put back by itself.
//!   6. The problem is checked again. If the fix didn't help, it's put back.
//!
//! Every fix can be undone later. This computer only: router settings need the
//! Credential Manager first.
//!
//! On a phone, Android lets no app change a setting. There A3 opens the settings
//! screen where the person can do it, waits for them to come back, and checks
//! again. Nothing is changed by A3 itself, so there's nothing to undo.
//!
//! VERSION: 0.6.0
//!
//! CHANGELOG
//! 0.6.0 -- In the making: restarting the router from a phone. `offers` says what may
//!          be done about a problem now. Nothing restarts anything yet.
//! 0.5.0 -- One more settings screen on a phone: mobile data.
//! 0.4.1 -- Two more settings screens on a phone: the VPN that must be on, and what
//!          this app may use.
//! 0.4.0 -- For Android: "take me there" (a visit to a settings screen), the result
//!          "not-yet", and one repair: asking Android to test the network again.
//! 0.3.0 -- "Go back to an earlier check" works through A3, so it has the same way
//!          back as a fix. Saved changes are checked before they are undone. A DNS
//!          change that was cut off halfway can be undone. The circuit breaker
//!          copes with a clock that was wrong. Each fix notes its scan.
//! 0.2.0 -- For the app window: a question carries the whole step, progress and
//!          results say what they are about, and missing rights have a result of
//!          their own ("needs-admin").
//! 0.1.1 -- Clearer results: a step that didn't help is no longer marked "fixed"
//!          when the next one did, and a long error stays on one line.
//! 0.1.0 -- First version.

// Other parts of the app load this file too, and none of them uses all of it.
#![allow(dead_code)]

#[path = "a4_rollback.rs"]
pub mod a4_rollback;
// A2 loads A6 for its own program; A3 only uses its rules.
#[allow(clippy::duplicate_mod)]
#[path = "a2_rules.rs"]
pub mod a2_rules;

use a2_rules::{FIX_AUTO, FIX_NONE, INFO, SEVERITIES};
use a4_rollback::a1_discovery::a6_cache::{Cache, DEFAULT_DB, DEFAULT_KEY, FindingFilter, Fix, now_utc};
use a4_rollback::a1_discovery::router::{self, Login, Trouble};
use a4_rollback::a1_discovery::util::Os;
use a4_rollback::diff::Difference;
use a4_rollback::{Outcome, actions, same};
use clap::{CommandFactory, Parser};
use serde_json::{Value, json};
use std::io::{IsTerminal, Write};
use std::path::PathBuf;
use std::process::ExitCode;

pub const VERSION: &str = "0.6.0";

/// The same fix for the same problem is stopped after this many tries...
const MAX_TRIES: usize = 3;
/// ...within this time.
const WINDOW_HOURS: i64 = 24;
/// How long to look for a good result after a visit to the settings.
const VISIT_CHECK: std::time::Duration = std::time::Duration::from_secs(18);

// ---- What A3 needs from the computer ----

/// How far this computer gets. A fix that lowers this is undone.
#[derive(Clone, Copy, PartialEq, PartialOrd, Debug)]
pub enum Connection {
    Nothing,
    Router,
    Internet,
}

/// Whether a problem A2 reported is there right now.
#[derive(Debug, Clone)]
pub enum Check {
    Gone,
    /// The findings A2 gives now, with fresh evidence.
    Still(Vec<Value>),
    /// Why it can't be told. Never treated as "gone".
    Unknown(String),
}

/// Repairs that change no setting, so there's nothing to undo.
#[derive(Clone, Debug, PartialEq)]
pub enum OneOff {
    FlushDns,
    SyncClock,
    RenewAddress(String),
    /// Android tests the network again, so it stops avoiding one that works.
    Retest,
}

/// A place in a phone's settings.
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Screen {
    WifiPanel,
    WifiList,
    Airplane,
    Vpn,
    PrivateDns,
    Date,
    DataUsage,
    Mobile,
    /// What Android allows this app.
    App,
}

impl Screen {
    /// As the app's Android part knows it.
    pub fn name(self) -> &'static str {
        match self {
            Screen::WifiPanel => "wifi_panel",
            Screen::WifiList => "wifi",
            Screen::Airplane => "airplane",
            Screen::Vpn => "vpn",
            Screen::PrivateDns => "network",
            Screen::Date => "date",
            Screen::DataUsage => "data_usage",
            Screen::Mobile => "mobile",
            Screen::App => "app",
        }
    }

    /// The action's name in A6.
    fn action(self) -> &'static str {
        match self {
            Screen::WifiPanel => "visit_wifi_panel",
            Screen::WifiList => "visit_wifi",
            Screen::Airplane => "visit_airplane",
            Screen::Vpn => "visit_vpn",
            Screen::PrivateDns => "visit_network",
            Screen::Date => "visit_date",
            Screen::DataUsage => "visit_data_usage",
            Screen::Mobile => "visit_mobile",
            Screen::App => "visit_app",
        }
    }
}

/// Where a router that was told to restart is.
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum RouterState {
    /// The phone is on no Wi-Fi.
    Away,
    /// It's on another network, or behind a VPN.
    Elsewhere,
    /// On its Wi-Fi, but the router doesn't answer.
    Silent,
    /// It answers, and it's the same one.
    Back,
}

/// Everything A3 reads from or does to the computer. Separate from the engine,
/// so that the tests can use a pretend computer that breaks on purpose.
pub trait Computer {
    fn os(&self) -> Os;
    fn check(&self, finding: &Value) -> Check;
    fn connection(&self) -> Connection;
    /// `local_ip`, `gateway`, `interfaces` and `interface_network_config`, as in an A1 scan.
    fn network(&self) -> Value;
    /// Those of the servers that answer a real question.
    fn working_dns(&self, servers: &[String]) -> Vec<String>;
    fn current(&self, d: &Difference) -> Result<Value, String>;
    fn change(&self, d: &Difference) -> Outcome;
    fn one_off(&self, cache: &Cache, action: &OneOff) -> Outcome;
    fn is_admin(&self) -> bool;
    fn wait(&self, seconds: u64);
    /// Opens a settings screen and returns when the person is back in the app.
    fn visit(&self, _: Screen) -> Outcome {
        Err("there are no such screens here".into())
    }
    /// One login and one restart, see `router::restart`. `router` is `scan["router"]`,
    /// and `network` the number of the network it has to be on, `scan["phone"]["network"]`.
    fn restart_router(
        &self,
        _router: &Value,
        _network: &Value,
        _login: &Login,
        _signed_in: &dyn Fn() -> bool,
    ) -> Result<(), Trouble> {
        Err(Trouble::NotUnderstood)
    }
    /// One look at whether that router is there.
    fn router_state(&self, _router: &Value, _network: &Value) -> RouterState {
        RouterState::Away
    }
}

/// The real one: A1 reads, A2 judges, A4 changes.
pub mod this_computer {
    use super::a4_rollback::a1_discovery::{firewall, interfaces, local, probes, system, wifi};
    use super::a4_rollback::{change, current};
    use super::*;

    pub struct ThisComputer(pub Os);

    /// The parts of an A1 scan each A2 rule reads. A rule that isn't here can
    /// only be checked with a whole new scan.
    fn parts(rule: &str) -> &'static [&'static str] {
        match rule {
            "wifi_radio_software_off" | "wifi_radio_hardware_off" => &["radio", "internet"],
            "interface_disabled" | "interface_not_connected" => &["interfaces", "internet"],
            "interface_dns_missing" => &["interfaces", "network"],
            "gateway_not_found" => &["gateway"],
            "gateway_unreachable" | "gateway_packet_loss" => &["gateway", "latency"],
            "internet_unreachable" => &["gateway", "latency", "internet"],
            "dns_not_configured" => &["dns"],
            "dns_not_resolving" => &["internet", "dns", "resolving"],
            "firewall_blocking_connectivity" => &["gateway", "latency", "internet", "dns", "resolving", "firewall"],
            "hosts_file_hijack" => &["hosts"],
            "proxy_configured" => &["proxy", "internet"],
            "captive_portal" => &["proxy", "portal"],
            "pmtu_blackhole" => &["pmtu"],
            "wifi_power_saving_enabled" => &["gateway", "latency", "power_save"],
            "clock_not_synced" => &["clock"],
            _ => &[],
        }
    }

    /// Reads only those parts. Fails rather than leave one out: a rule with a
    /// part missing finds nothing, which would look like "fixed".
    fn small_scan(os: Os, parts: &[&str]) -> Result<Value, String> {
        let mut scan = json!({});
        let problem = |what: &str, errors: Vec<String>| match errors.join("; ") {
            e if e.is_empty() => format!("{what} can't be read"),
            e => format!("{what} can't be read: {e}"),
        };
        for part in parts {
            match *part {
                "interfaces" => {
                    let (list, errors) = interfaces::interface_status(os);
                    if list.is_empty() {
                        return Err(problem("the network adapters", errors));
                    }
                    scan["interfaces"] = json!(list);
                }
                "network" => {
                    let (config, errors) = local::interface_network_config(os);
                    if config.as_object().is_none_or(|c| c.is_empty()) {
                        return Err(problem("the adapter settings", errors));
                    }
                    scan["interface_network_config"] = config;
                }
                "radio" => {
                    let (radio, errors) = wifi::radio_state(os);
                    if radio["software"].is_null() && radio["hardware"].is_null() {
                        return Err(problem("the Wi-Fi switch", errors));
                    }
                    scan["wifi_radio_state"] = radio;
                }
                "gateway" => {
                    let (ip, _) = local::local_ip_and_subnet(os);
                    scan["local_ip"] = json!(ip);
                    scan["gateway"] = json!(local::default_gateway(os, ip));
                }
                "latency" => scan["gateway_latency"] = probes::gateway_latency(os, scan["gateway"].as_str()),
                "internet" => scan["internet"] = probes::internet_reachability(),
                "dns" => scan["dns_servers"] = json!(local::dns_servers(os).0),
                "resolving" => {
                    let servers = strings(&scan["dns_servers"]);
                    if !servers.is_empty() {
                        scan["dns_resolution"] = probes::dns_resolution(&servers);
                    }
                }
                "firewall" => {
                    let (rules, errors) = firewall::blocking_rules(os);
                    if rules.is_empty() && !errors.is_empty() {
                        return Err(problem("the firewall rules", errors));
                    }
                    scan["firewall_rules"] = json!(rules);
                }
                "hosts" => {
                    let (entries, errors) = system::hosts_file(os);
                    if entries.is_empty() && std::fs::read(system::hosts_path(os)).is_err() {
                        return Err(problem("the hosts file", errors));
                    }
                    scan["hosts_file"] = json!(entries);
                }
                "proxy" => {
                    let (proxy, errors) = system::proxy_config(os);
                    if proxy.as_object().is_none_or(|p| p.is_empty()) {
                        return Err(problem("the proxy settings", errors));
                    }
                    scan["system_proxy_config"] = proxy;
                }
                "portal" => scan["captive_portal"] = probes::captive_portal(&scan["system_proxy_config"]),
                "pmtu" => scan["pmtu_check"] = probes::pmtu_blackhole(os),
                "power_save" => scan["wifi_power_save"] = json!(wifi::power_save().0),
                "clock" => scan["clock_drift"] = system::clock_sync(os).0,
                other => return Err(format!("nothing reads {other}")),
            }
        }
        Ok(scan)
    }

    /// Cases where A2 finds nothing because it couldn't tell, not because the
    /// problem is gone.
    pub fn undecided(rule: &str, scan: &Value) -> Option<&'static str> {
        let small_packets_pass = || {
            let sizes = scan["pmtu_check"]["sizes_tested"].as_array().into_iter().flatten();
            sizes.into_iter().any(|s| s["success"] == true)
        };
        match rule {
            "dns_not_resolving" if scan["internet"]["reachable"] != true => {
                Some("the internet can't be reached at all right now")
            }
            "dns_not_resolving" if scan["dns_resolution"]["any_working"].is_null() => {
                Some("no DNS server is set right now")
            }
            "gateway_unreachable" | "gateway_packet_loss" if scan["gateway"].is_null() => {
                Some("no router can be found right now")
            }
            "captive_portal" if scan["captive_portal"]["error"].is_string() => {
                Some("the test page for login screens didn't answer")
            }
            // With a lower MTU the large test packets are refused right here,
            // which A1 can't rate. That's the point of lowering it.
            "pmtu_blackhole" if !small_packets_pass() => Some("the test packets didn't get through"),
            "clock_not_synced" if scan["clock_drift"]["synchronized"].is_null() => {
                Some("this computer doesn't say whether its clock is right")
            }
            "wifi_power_saving_enabled" if scan["wifi_power_save"].is_null() => {
                Some("the Wi-Fi power saving setting can't be read")
            }
            _ => None,
        }
    }

    impl Computer for ThisComputer {
        fn os(&self) -> Os {
            self.0
        }

        fn check(&self, finding: &Value) -> Check {
            let rule = text(finding, "rule_id");
            let parts = parts(rule);
            if parts.is_empty() {
                return Check::Unknown("only a new scan can check this one".into());
            }
            let scan = match small_scan(self.0, parts) {
                Ok(scan) => scan,
                Err(e) => return Check::Unknown(e),
            };
            let (findings, errors) = a2_rules::evaluate(&scan);
            let id = &finding["finding_id"];
            let still: Vec<Value> = findings.into_iter().filter(|f| f["finding_id"] == *id).collect();
            if !still.is_empty() {
                Check::Still(still)
            } else if let Some(why) = undecided(rule, &scan) {
                Check::Unknown(why.into())
            } else if !errors.is_empty() {
                Check::Unknown(errors.join("; "))
            } else {
                Check::Gone
            }
        }

        fn connection(&self) -> Connection {
            // A real connection, not a ping: many routers ignore ping.
            if probes::internet_reachability()["reachable"] == true {
                return Connection::Internet;
            }
            let (ip, _) = local::local_ip_and_subnet(self.0);
            let gateway = local::default_gateway(self.0, ip);
            let answers = probes::gateway_latency(self.0, gateway.as_deref())["received"].as_u64();
            if answers > Some(0) { Connection::Router } else { Connection::Nothing }
        }

        fn network(&self) -> Value {
            let (ip, _) = local::local_ip_and_subnet(self.0);
            json!({
                "local_ip": ip,
                "gateway": local::default_gateway(self.0, ip),
                "interfaces": interfaces::interface_status(self.0).0,
                "interface_network_config": local::interface_network_config(self.0).0,
            })
        }

        fn working_dns(&self, servers: &[String]) -> Vec<String> {
            let tested = probes::dns_resolution(servers);
            let tested = tested["servers_tested"].as_array().into_iter().flatten();
            tested.filter(|t| t["working"] == true).filter_map(|t| t["server"].as_str().map(str::to_string)).collect()
        }

        fn current(&self, d: &Difference) -> Result<Value, String> {
            current(self.0, d)
        }

        fn change(&self, d: &Difference) -> Outcome {
            change(self.0, d)
        }

        fn one_off(&self, cache: &Cache, action: &OneOff) -> Outcome {
            match action {
                OneOff::FlushDns => actions::flush_dns_cache(self.0, cache),
                OneOff::SyncClock => actions::sync_clock(self.0, cache),
                OneOff::RenewAddress(adapter) => actions::renew_address(self.0, cache, adapter),
                OneOff::Retest => Err("only Android can do this".into()),
            }
        }

        #[cfg(windows)]
        fn is_admin(&self) -> bool {
            // SAFETY: takes nothing and only answers yes or no.
            unsafe { windows_sys::Win32::UI::Shell::IsUserAnAdmin() != 0 }
        }

        #[cfg(not(windows))]
        fn is_admin(&self) -> bool {
            a4_rollback::a1_discovery::util::run_quiet(&["id", "-u"], 5.0).is_some_and(|id| id.trim() == "0")
        }

        fn wait(&self, seconds: u64) {
            std::thread::sleep(std::time::Duration::from_secs(seconds));
        }
    }
}

fn text<'a>(v: &'a Value, key: &str) -> &'a str {
    v[key].as_str().unwrap_or("")
}

fn strings(v: &Value) -> Vec<String> {
    v.as_array().into_iter().flatten().filter_map(|s| s.as_str().map(str::to_string)).collect()
}

/// Why the last restart of this router didn't happen, if it didn't. `key` is
/// `router::key()`. Every restart notes that in its details as `router.key`, and how it
/// ended as `reason`.
pub fn last_trouble(cache: &Cache, key: &str) -> Result<Option<Trouble>, String> {
    let restarts = cache.fixes(None, 200)?.into_iter().filter(|f| f.action == RESTART_ROUTER);
    let mut its = restarts.filter(|f| router::is_same(text(&f.details["router"], "key"), key));
    Ok(its.next().and_then(|f| Trouble::from_name(text(&f.details, "reason"))))
}

// ---- Which fix goes with which problem ----

/// One thing A3 can do about a problem.
#[derive(Clone, Debug)]
pub struct Step {
    /// A short name, stored with the fix. The circuit breaker counts by it.
    pub action: &'static str,
    /// What will be done, in plain words.
    pub what: String,
    pub work: Work,
}

#[derive(Clone, Debug)]
pub enum Work {
    /// Each one's `baseline` is the new value, `current` the one to go back to.
    Settings(Vec<Difference>),
    OneOff(OneOff),
    /// The person does it, in this settings screen.
    Visit(Screen),
}

impl Step {
    fn one_off(action: &'static str, what: &str, work: OneOff) -> Step {
        Step { action, what: what.into(), work: Work::OneOff(work) }
    }

    /// Only what A2 calls auto-fix may run without a yes, and even then never a
    /// change of settings.
    fn needs_yes(&self, finding: &Value) -> bool {
        !matches!(self.work, Work::OneOff(_)) || finding["fix_classification"] != FIX_AUTO
    }

    pub fn changes(&self) -> &[Difference] {
        match &self.work {
            Work::Settings(changes) => changes,
            Work::OneOff(_) | Work::Visit(_) => &[],
        }
    }
}

/// What A3 offers for a problem, as a button.
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Button {
    /// A3 does it.
    Repair,
    /// A3 shows the person where to do it.
    Visit(Screen),
    /// A3 restarts the router. Only on a phone.
    Restart,
}

/// The action's name in A6.
pub const RESTART_ROUTER: &str = "restart_router";
/// How long a restart takes everybody off the internet, as the person is told.
const RESTART_SECONDS: u32 = 180;

/// One thing that A3 may do about a problem now.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Offer {
    /// A fixed word: "repair" on a computer, on a phone the action's name in A6.
    pub action: &'static str,
    pub button: Button,
    /// Whether it needs the router's password, typed or saved.
    pub needs_password: bool,
    /// For about how long nobody at home has internet.
    pub offline_s: u32,
}

/// What may be done about a problem, best first: the safe list. The page draws its
/// button from it, and whatever else chooses one day may only choose from it. `verdict`
/// is that of the report, or null. `blocked` is why the router may not be restarted now.
pub fn offers(os: Os, rule: &str, verdict: &Value, scan: &Value, blocked: Option<&str>) -> Vec<Offer> {
    // The verdict can know that the settings won't help.
    let own = button(os, rule).filter(|_| verdict["button"] != false).map(|button| Offer {
        action: phone_step(rule).filter(|_| os == Os::Android).map_or("repair", |step| step.action),
        button,
        needs_password: false,
        offline_s: 0,
    });
    let allowed = os == Os::Android && verdict["restart"] == true && scan["router"]["supported"] == true;
    let restart =
        Offer { action: RESTART_ROUTER, button: Button::Restart, needs_password: true, offline_s: RESTART_SECONDS };
    own.into_iter().chain((allowed && blocked.is_none()).then_some(restart)).collect()
}

/// What a problem's own repair is. None means there are only steps for a person.
/// Never `Restart`: for that `offers` has to know the router and the verdict.
pub fn button(os: Os, rule: &str) -> Option<Button> {
    if os != Os::Android {
        return REPAIRS.contains(&rule).then_some(Button::Repair);
    }
    let screen = match rule {
        "phone_android_unsure" => return Some(Button::Repair),
        "phone_airplane_mode" => Screen::Airplane,
        "wifi_radio_software_off" => Screen::WifiPanel,
        "phone_not_connected" | "phone_on_mobile_data" | "phone_fixed_address" => Screen::WifiList,
        "gateway_not_found" | "dns_not_configured" | "proxy_configured" | "captive_portal" => Screen::WifiList,
        "vpn_active" | "phone_vpn_lock" => Screen::Vpn,
        "phone_app_blocked" => Screen::App,
        "phone_private_dns_broken" => Screen::PrivateDns,
        "clock_not_synced" => Screen::Date,
        "phone_data_saver" => Screen::DataUsage,
        "phone_mobile_data_off" => Screen::Mobile,
        _ => return None,
    };
    Some(Button::Visit(screen))
}

/// The one step there is for a problem on a phone.
fn phone_step(rule: &str) -> Option<Step> {
    Some(match button(Os::Android, rule)? {
        Button::Repair => Step::one_off("retest", "Let Android test this network again", OneOff::Retest),
        Button::Visit(screen) => {
            let what = format!("Open the phone's settings ({})", screen.name().replace('_', " "));
            Step { action: screen.action(), what, work: Work::Visit(screen) }
        }
        Button::Restart => return None,
    })
}

/// The adapter carrying this computer's connection, and its settings.
fn active_adapter(network: &Value) -> Option<(&str, &Value)> {
    let configs = network["interface_network_config"].as_object()?;
    let ip = network["local_ip"].as_str()?;
    configs.iter().find(|(_, c)| c["ip_address"] == ip).map(|(name, c)| (name.as_str(), c))
}

/// What A3 can do about a problem, best first. `findings` are A2's fresh ones.
/// An error is the reason why only a person can do it.
pub fn plan(pc: &dyn Computer, findings: &[Value]) -> Result<Vec<Step>, String> {
    let Some(finding) = findings.first() else { return Ok(vec![]) };
    if pc.os() == Os::Android {
        return Ok(phone_step(text(finding, "rule_id")).into_iter().collect());
    }
    let target = text(finding, "target");
    let evidence = &finding["evidence"];
    // A change to `wanted`, unless it's already so.
    let setting = |mut d: Difference| -> Result<Vec<Difference>, String> {
        d.current = pc.current(&d)?;
        Ok(if same(pc.os(), d.category, &d.current, &d.baseline) { vec![] } else { vec![d] })
    };
    let step = |action, what: String, changes: Vec<Difference>| {
        let work = Work::Settings(changes);
        Ok(vec![Step { action, what, work }].into_iter().filter(|s| !s.changes().is_empty()).collect())
    };
    let new = |category, target: &str, wanted: Value| Difference::new(category, target, wanted, Value::Null);

    match text(finding, "rule_id") {
        "dns_not_resolving" => {
            let flush = Step::one_off("flush_dns_cache", "Clear the remembered website addresses", OneOff::FlushDns);
            let network = pc.network();
            let mut steps = vec![flush];
            if let Some((adapter, _)) = active_adapter(&network) {
                let failed = &evidence["dns_resolution"]["servers_tested"];
                let failed: Vec<&Value> = failed.as_array().into_iter().flatten().map(|s| &s["server"]).collect();
                steps.extend(switch_dns(pc, &network, adapter, &failed).unwrap_or_default());
            }
            Ok(steps)
        }
        "dns_not_configured" => {
            let network = pc.network();
            let (adapter, _) = active_adapter(&network).ok_or("No connected network adapter was found.")?;
            switch_dns(pc, &network, adapter, &[])
        }
        "interface_dns_missing" => switch_dns(pc, &pc.network(), target, &[]),
        "clock_not_synced" => {
            Ok(vec![Step::one_off("sync_clock", "Set this computer's clock from the internet", OneOff::SyncClock)])
        }
        "gateway_not_found" => {
            let network = pc.network();
            let adapter = needs_address(&network).ok_or("No connected adapter gets its address from a router.")?;
            let what = format!("Ask the router for a new address for '{adapter}'");
            Ok(vec![Step::one_off("renew_address", &what, OneOff::RenewAddress(adapter.into()))])
        }
        "wifi_radio_software_off" => {
            step("wifi_on", "Turn Wi-Fi on".into(), setting(new("wifi_radio", "wifi", json!("on")))?)
        }
        "interface_disabled" => {
            let on = setting(new("interface_admin_state", target, json!(true)))?;
            step("enable_adapter", format!("Turn on the network adapter '{target}'"), on)
        }
        "hosts_file_hijack" => {
            let entries: Vec<&Value> = findings.iter().map(|f| &f["evidence"]["hosts_file_entry"]).collect();
            let mut changes = vec![];
            for entry in &entries {
                let remove = Difference::new("hosts_file_entries", target, Value::Null, (*entry).clone());
                changes.extend(setting(remove)?);
            }
            let lines = entries.iter().map(|e| format!("\"{}\"", text(e, "line_raw"))).collect::<Vec<_>>().join(", ");
            step("remove_hosts_line", format!("Remove {lines} from this computer's hosts file"), changes)
        }
        "firewall_blocking_connectivity" => {
            let mut changes = vec![];
            for f in findings {
                let rule = &f["evidence"]["firewall_rule"];
                actions::rule_commands(pc.os(), rule, false)?;
                changes.extend(setting(actions::rule_off(rule))?);
            }
            step("firewall_rule_off", format!("Switch off (not delete) the firewall rule '{target}'"), changes)
        }
        "proxy_configured" => {
            let mut d = new("system_proxy_config", "system_proxy", Value::Null);
            match pc.os() {
                Os::Linux => {
                    return Err("On Linux the proxy is set in each program's environment, which no other program can \
                                change."
                        .into());
                }
                Os::Windows => {
                    d.baseline = pc.current(&d)?;
                    d.baseline["proxy_enabled"] = json!(false);
                }
                Os::MacOs => {
                    let network = pc.network();
                    let service = active_adapter(&network).and_then(|(_, c)| c["connection_name"].as_str());
                    d.connection_name = Some(service.ok_or("No connected network service was found.")?.into());
                    d.baseline = pc.current(&d)?;
                    d.baseline["HTTPEnable"] = json!("0");
                    d.baseline["HTTPSEnable"] = json!("0");
                }
                Os::Android => return Ok(vec![]), // Answered above.
            }
            step("proxy_off", "Turn off the proxy (its address stays saved)".into(), setting(d)?)
        }
        "pmtu_blackhole" => {
            let network = pc.network();
            let (adapter, _) = active_adapter(&network).ok_or("No connected network adapter was found.")?;
            let sizes = evidence["pmtu_check"]["sizes_tested"].as_array().into_iter().flatten();
            let passed = sizes.filter(|s| s["success"] == true).filter_map(|s| s["size"].as_u64()).max();
            // 28 bytes of headers go around the test data.
            let mtu = passed.ok_or("None of the test packets got through, so there's no size to choose.")? + 28;
            let mut changes = setting(new("interface_mtu", adapter, json!(mtu)))?;
            changes.retain(|d| d.current.as_u64() > Some(mtu));
            step("lower_mtu", format!("Send smaller packets on '{adapter}' (MTU {mtu})"), changes)
        }
        "wifi_power_saving_enabled" => {
            let off = setting(new("wifi_power_management", "wifi", json!("off")))?;
            step("wifi_power_saving_off", "Turn off Wi-Fi power saving".into(), off)
        }
        _ => Ok(vec![]),
    }
}

/// Servers to use instead: the router itself, then Cloudflare and Google. Only
/// ones that answered just now, because switching to a dead one helps nobody.
fn switch_dns(pc: &dyn Computer, network: &Value, adapter: &str, failed: &[&Value]) -> Result<Vec<Step>, String> {
    let candidates = [network["gateway"].as_str(), Some("1.1.1.1"), Some("8.8.8.8")];
    let candidates: Vec<String> =
        candidates.into_iter().flatten().filter(|c| !failed.contains(&&json!(c))).map(str::to_string).collect();
    let mut servers = pc.working_dns(&candidates);
    servers.truncate(2);
    if servers.is_empty() {
        return Err("No other DNS server answers either, so switching wouldn't help. The router or the internet \
                    provider is probably blocking them."
            .into());
    }
    let mut d = Difference::new("interface_dns", adapter, json!(servers), Value::Null);
    let config = &network["interface_network_config"][adapter];
    d.connection_name = config["connection_name"].as_str().map(str::to_string);
    d.current = pc.current(&d)?;
    if d.current == d.baseline {
        return Ok(vec![]);
    }
    let what = format!("Use other DNS servers on '{adapter}': {}", servers.join(", "));
    Ok(vec![Step { action: "switch_dns", what, work: Work::Settings(vec![d]) }])
}

/// An adapter that is on and plugged in, and should have got an address.
fn needs_address(network: &Value) -> Option<&str> {
    let real = |i: &&Value| {
        let name = text(i, "name").to_lowercase();
        let virtual_one = ["vethernet", "virtualbox", "vmware", "loopback"].iter().any(|v| name.contains(v));
        i["admin_enabled"] == true && i["connected"] == true && i["type"] != "other" && !virtual_one
    };
    let by_hand = |i: &&Value| network["interface_network_config"][text(i, "name")]["ip_assignment_mode"] == "static";
    let adapters = network["interfaces"].as_array().into_iter().flatten();
    adapters.filter(real).find(|i| !by_hand(i)).and_then(|i| i["name"].as_str())
}

/// Problems with a repair of their own in `plan`. For the others there are only
/// steps for a person.
pub const REPAIRS: [&str; 12] = [
    "dns_not_resolving",
    "dns_not_configured",
    "interface_dns_missing",
    "clock_not_synced",
    "gateway_not_found",
    "wifi_radio_software_off",
    "interface_disabled",
    "hosts_file_hijack",
    "firewall_blocking_connectivity",
    "proxy_configured",
    "pmtu_blackhole",
    "wifi_power_saving_enabled",
];

/// Steps for a person, for what A3 can't do or what didn't help.
pub fn guide(rule: &str) -> &'static [&'static str] {
    match rule {
        "wifi_radio_software_off" => &[
            "Turn off Airplane mode.",
            "Press the Wi-Fi key on the keyboard (often Fn with a key that shows an antenna).",
        ],
        "wifi_radio_hardware_off" => {
            &["Look for a small Wi-Fi switch on the side or front of the computer, and turn it on."]
        }
        "interface_disabled" => &["Open the system's network settings and turn the adapter on."],
        "interface_not_connected" => &[
            "If it's a cable: push both ends in until they click, and try another cable or another port on the router.",
            "If it's Wi-Fi: choose your network from the list and connect.",
        ],
        "gateway_not_found" | "gateway_unreachable" => &[
            "Check that the router has power and its lights are on.",
            "Check the cable, or that you're connected to your own Wi-Fi.",
            "Unplug the router for 30 seconds, plug it in, and wait 2 minutes.",
        ],
        "gateway_packet_loss" => &[
            "On Wi-Fi: move closer to the router, away from microwaves and thick walls.",
            "On a cable: try another cable or another port on the router.",
        ],
        "internet_unreachable" => &[
            "Look at the router or fibre box: a red light, or a dark PON/Internet light, means the line is down.",
            "Unplug the router for 30 seconds, plug it in, and wait 2 minutes.",
            "If it's still down, call your internet provider and say the router works but has no internet.",
        ],
        "dns_not_resolving" | "dns_not_configured" | "interface_dns_missing" => &[
            "Restart the router and wait 2 minutes.",
            "If it's still broken, tell your internet provider that DNS isn't working.",
        ],
        "ip_pool_near_exhaustion" => &[
            "Disconnect devices that aren't used.",
            "In the router's page, make the DHCP range larger or the lease time shorter.",
        ],
        "telnet_open" => {
            &["In that device's own settings page, turn Telnet off. Use SSH or HTTPS instead if it has them."]
        }
        "wifi_channel_recommendation" => &["In the router's Wi-Fi settings, set the channel to the one suggested."],
        "firewall_blocking_connectivity" => &["Open the firewall's settings and look for the rule named above."],
        "rogue_dhcp_servers" => &[
            "Look for a second router or access point that was added to the network.",
            "Unplug it, or turn off DHCP in its settings page. Only the main router should have it on.",
        ],
        "duplicate_ip" => &["Restart both devices. If one has a fixed address, set it to automatic (DHCP)."],
        "hosts_file_hijack" => &["Scan the computer for viruses, because something changed its hosts file."],
        "proxy_configured" => &["Turn the proxy off in the system's network settings, unless your work needs it."],
        "captive_portal" => &["Open a web browser, go to http://neverssl.com and sign in on the page that appears."],
        "pmtu_blackhole" => &["In the router's internet (WAN) settings, set the MTU to 1452 or 1400."],
        "wifi_power_saving_enabled" => &["Turn Wi-Fi power saving off in the system's power settings."],
        "clock_not_synced" => &["Open the date and time settings and turn on setting the time automatically."],
        _ => &[],
    }
}

// ---- The engine ----

#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Status {
    Fixed,
    /// The problem had gone by itself, so nothing was changed.
    AlreadyGone,
    /// A3 can do something, but only after a yes.
    NeedsYes,
    /// Only a person can do it.
    Manual,
    NotFixable,
    /// The circuit breaker stopped it.
    Stopped,
    /// Done and in place, but there's no way to check that it helped.
    Unconfirmed,
    /// It worked but didn't solve the problem, so it was put back.
    NoHelp,
    /// The connection got worse, so it was put back.
    RolledBack,
    Failed,
    /// Something went wrong and a setting could not be put back.
    UndoFailed,
    /// Only an administrator may do it, so nothing was changed.
    NeedsAdmin,
    /// The person was in the settings, but the problem is still there.
    NotYet,
}

impl Status {
    /// As stored in A6.
    pub fn name(self) -> &'static str {
        match self {
            Status::Fixed => "fixed",
            Status::AlreadyGone => "already-gone",
            Status::NeedsYes => "needs-yes",
            Status::Manual => "manual",
            Status::NotFixable => "not-fixable",
            Status::Stopped => "stopped",
            Status::Unconfirmed => "unconfirmed",
            Status::NoHelp => "no-help",
            Status::RolledBack => "rolled-back",
            Status::Failed => "failed",
            Status::UndoFailed => "undo-failed",
            Status::NeedsAdmin => "needs-admin",
            Status::NotYet => "not-yet",
        }
    }

    fn is_bad(self) -> bool {
        use Status::*;
        matches!(self, NeedsAdmin | Stopped | NoHelp | RolledBack | Failed | UndoFailed)
    }
}

/// Written before a change starts. Still there afterwards if A3 was cut off.
pub const STARTED: &str = "started";
const UNDONE: &str = "undone";
pub const RESET: &str = "reset";
/// The action name of going back to an earlier check.
const RESTORE: &str = "restore";
/// Fixes whose changes may still be in place.
const IN_PLACE: [&str; 4] = ["fixed", "unconfirmed", "undo-failed", STARTED];

/// What the engine is doing right now.
pub enum Progress<'a> {
    Checking,
    Doing(&'a Step),
    /// Whether a visit to the settings solved it.
    CheckingAgain,
    /// For the connection to come back (true) or come up (false).
    Waiting(bool),
    /// Something the person should know about.
    Note(&'a str),
}

impl std::fmt::Display for Progress<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        match self {
            Progress::Checking => f.write_str("Checking whether the problem is still there..."),
            Progress::CheckingAgain => f.write_str("Checking whether it's solved..."),
            Progress::Doing(step) => write!(f, "{}...", step.what),
            Progress::Waiting(true) => f.write_str("Waiting for the connection to come back..."),
            Progress::Waiting(false) => f.write_str("Waiting for the connection to come up..."),
            Progress::Note(text) => write!(f, "! {text}"),
        }
    }
}

pub struct Report {
    pub status: Status,
    pub message: String,
    /// For the person to do.
    pub steps: &'static [&'static str],
}

pub struct Engine<'a> {
    pub pc: &'a dyn Computer,
    pub cache: &'a Cache,
    /// Asks whether a step may be done. Always "no" when there's nobody to ask.
    pub ask: &'a dyn Fn(&Step) -> bool,
    pub say: &'a dyn Fn(Progress),
}

impl Engine<'_> {
    /// Tries to solve one of A2's findings.
    pub fn fix(&self, finding: &Value) -> Result<Report, String> {
        let steps_for_person = guide(text(finding, "rule_id"));
        let report = |status, message: String, steps| Ok(Report { status, message, steps });
        if finding["fix_classification"] == FIX_NONE {
            let message = "This can't be fixed from this computer, so nothing was changed.";
            return report(Status::NotFixable, message.into(), steps_for_person);
        }
        (self.say)(Progress::Checking);
        let findings = match self.pc.check(finding) {
            Check::Gone => {
                return report(
                    Status::AlreadyGone,
                    "This problem isn't there any more, so nothing was changed.".into(),
                    &[],
                );
            }
            Check::Unknown(why) => {
                let message = format!("Nothing was changed, because the problem can't be confirmed: {why}.");
                return report(Status::Manual, message, steps_for_person);
            }
            Check::Still(findings) => findings,
        };
        let plan = match plan(self.pc, &findings) {
            Ok(plan) if plan.is_empty() => {
                return report(
                    Status::Manual,
                    "This one needs a person. Nothing was changed.".into(),
                    steps_for_person,
                );
            }
            Ok(plan) => plan,
            Err(why) => return report(Status::Manual, why, steps_for_person),
        };

        let mut messages = Vec::new();
        let mut last = Status::Manual;
        for step in &plan {
            if let Work::Visit(screen) = step.work {
                let (status, message) = match (self.ask)(step) {
                    true => self.visit(finding, step, screen)?,
                    false => (Status::NeedsYes, format!("{}: only with your yes.", step.what)),
                };
                return report(status, message, &[]);
            }
            if let Some(why) = self.stopped(finding, step.action)? {
                messages.push(format!("{}: {why}", step.what));
                last = Status::Stopped;
                continue;
            }
            // The Windows proxy belongs to the user, not to the computer.
            let own_setting = self.pc.os() == Os::Windows && step.action == "proxy_off";
            if !own_setting && !self.pc.is_admin() {
                let how = if self.pc.os() == Os::Windows { "Run it as Administrator" } else { "Run it with sudo" };
                messages.push(format!("{} needs more rights. {how} and try again. Nothing was changed.", step.what));
                return report(Status::NeedsAdmin, messages.join("\n"), &[]);
            }
            if step.needs_yes(finding) && !(self.ask)(step) {
                messages.push(format!("{}: only with your yes.", step.what));
                return report(Status::NeedsYes, messages.join("\n"), &[]);
            }
            let (status, message) = self.run(finding, step)?;
            messages.push(message);
            last = status;
            // A repair that failed without touching a setting doesn't stand in
            // the way of the next one.
            if status != Status::NoHelp && !(status == Status::Failed && step.changes().is_empty()) {
                break;
            }
        }
        report(last, messages.join("\n"), if last.is_bad() { steps_for_person } else { &[] })
    }

    /// Sends the person to a settings screen, and looks whether that helped once
    /// they are back. Saved like a repair, but never counted as one: it changes
    /// nothing by itself, and trying again is up to the person.
    fn visit(&self, finding: &Value, step: &Step, screen: Screen) -> Result<(Status, String), String> {
        let mut details = json!({
            "problem": finding["summary"], "target": finding["target"], "what": step.what, "changes": [],
            "scan_id": self.latest_scan()?,
        });
        let id = self.cache.start_fix(
            text(finding, "finding_id"),
            text(finding, "rule_id"),
            step.action,
            STARTED,
            &details,
        )?;
        (self.say)(Progress::Doing(step));
        let went = self.pc.visit(screen);
        let (status, message) = match &went {
            Err(e) => (Status::Failed, format!("{}: this didn't work: {e}.", step.what)),
            Ok(_) => {
                (self.say)(Progress::CheckingAgain);
                match self.solved_by_now(finding) {
                    Check::Gone => (Status::Fixed, "Done, and the problem is gone.".into()),
                    Check::Still(_) => (Status::NotYet, "The problem is still there.".into()),
                    Check::Unknown(why) => (Status::NotYet, format!("It can't be told whether it's solved: {why}.")),
                }
            }
        };
        details["ran"] = json!(went.unwrap_or_else(|e| e));
        details["message"] = json!(message);
        self.cache.finish_fix(id, status.name(), &details)?;
        Ok((status, message))
    }

    /// Restarts the router, after a yes. The text is why it didn't work, as `Trouble`
    /// or this engine names it. Not built yet: it does nothing, so it saves nothing.
    pub fn restart_router(&self, _finding: &Value, _scan: &Value, _login: &Login) -> Result<(Status, String), String> {
        Ok((Status::Failed, Trouble::NotUnderstood.name().into()))
    }

    /// Joining a network takes some seconds, so this looks more than once.
    fn solved_by_now(&self, finding: &Value) -> Check {
        let start = std::time::Instant::now();
        let mut check = self.pc.check(finding);
        for wait in [1, 2, 3, 3, 3, 3, 3] {
            if matches!(check, Check::Gone) || start.elapsed() > VISIT_CHECK {
                break;
            }
            self.pc.wait(wait);
            check = self.pc.check(finding);
        }
        check
    }

    /// The circuit breaker: why this fix may not run again, if so.
    fn stopped(&self, finding: &Value, action: &str) -> Result<Option<String>, String> {
        let id = text(finding, "finding_id");
        let past = self.cache.fixes(Some(id), 200)?;
        let since_reset = past.iter().take_while(|f| f.status != RESET).filter(|f| f.action == action);
        let start = chrono::Utc::now() - chrono::Duration::hours(WINDOW_HOURS);
        let (start, now) = (start.format("%Y-%m-%dT%H:%M:%S").to_string(), now_utc());
        // A time in the future comes from a clock that was wrong, then or now, so
        // it says nothing about today. Setting the clock ends at such a time.
        let recent = |at: &String| *at > start && *at <= now;
        let again = format!("To allow it again: --try-again {id}");
        let mut tries = 0;
        for f in since_reset {
            if f.status == Status::RolledBack.name() {
                return Ok(Some(format!("stopped, because last time it made the connection worse. {again}")));
            }
            // One that a person undid isn't a loop.
            let counts = recent(&f.started_at) && f.finished_at.as_ref().is_none_or(recent);
            tries += usize::from(f.status != UNDONE && counts);
        }
        Ok((tries >= MAX_TRIES).then(|| {
            format!(
                "stopped, because it was already done {tries} times in {WINDOW_HOURS} hours and the problem keeps \
                 coming back. Something else is causing it. {again}"
            )
        }))
    }

    /// The check a fix belongs to. Times can't tell: the clock may be set meanwhile.
    fn latest_scan(&self) -> Result<Option<i64>, String> {
        Ok(self.cache.scan_times(1)?.pop().map(|(id, _)| id))
    }

    /// Lets a stopped fix run again.
    pub fn try_again(&self, finding_id: &str) -> Result<(), String> {
        let id = self.cache.start_fix(finding_id, "-", RESET, RESET, &json!({}))?;
        self.cache.finish_fix(id, RESET, &json!({}))
    }

    /// Does one step, and puts it back if it does harm or no good.
    fn run(&self, finding: &Value, step: &Step) -> Result<(Status, String), String> {
        let pc = self.pc;
        // Nothing is changed that couldn't be undone later.
        for d in step.changes() {
            d.check()?;
        }
        let mut details = json!({
            "problem": finding["summary"], "target": finding["target"], "what": step.what, "changes": step.changes(),
            "scan_id": self.latest_scan()?,
        });
        // Neither of these can touch the connection.
        let harmless = matches!(step.work, Work::OneOff(OneOff::FlushDns | OneOff::SyncClock | OneOff::Retest));
        let before = if harmless { Connection::Nothing } else { pc.connection() };
        let id = self
            .cache
            .start_fix(text(finding, "finding_id"), text(finding, "rule_id"), step.action, STARTED, &details)
            .map_err(|e| format!("Nothing was changed, because the way back couldn't be saved first: {e}"))?;
        (self.say)(Progress::Doing(step));

        let done = match &step.work {
            Work::OneOff(action) => pc.one_off(self.cache, action),
            Work::Visit(_) => Err("a visit isn't a repair".into()),
            Work::Settings(changes) => {
                changes.iter().map(|d| pc.change(d)).collect::<Result<Vec<_>, _>>().map(|ran| ran.join("; "))
            }
        };
        let what = &step.what;
        let undo = |status, message: String| match self.put_back(step.changes()) {
            Ok(()) if step.changes().is_empty() => (status, message),
            Ok(()) => (status, format!("{message} Everything was put back as it was.")),
            Err(e) => {
                (Status::UndoFailed, format!("{message} PUTTING IT BACK FAILED: {e}. Try again with: --undo {id}"))
            }
        };
        let (status, message) = match &done {
            Err(e) => {
                // Some tools repeat the same line several times.
                let mut lines: Vec<&str> = e.lines().map(str::trim).filter(|l| !l.is_empty()).collect();
                lines.dedup();
                undo(Status::Failed, format!("{what}: this didn't work: {}.", lines.join("; ")))
            }
            Ok(_) => {
                let after = if harmless { before } else { self.settle(before) };
                if after < before {
                    undo(Status::RolledBack, format!("{what}: this made the connection worse."))
                } else {
                    match self.recheck(finding, harmless && step.action != "sync_clock") {
                        Check::Still(_) => undo(Status::NoHelp, format!("{what}: done, but it didn't help.")),
                        Check::Gone => {
                            let mut message = format!("{what}: done, and the problem is gone.");
                            if !harmless && after != Connection::Internet {
                                message += " The internet still can't be reached, so there's another problem too. Run a \
                                            new scan.";
                            }
                            (Status::Fixed, message)
                        }
                        Check::Unknown(why) => {
                            (Status::Unconfirmed, format!("{what}: done, but it can't be checked: {why}."))
                        }
                    }
                }
            }
        };
        let in_place = IN_PLACE.contains(&status.name()) && !step.changes().is_empty();
        let message = if in_place && status != Status::UndoFailed {
            format!("{message} To undo it: --undo {id}")
        } else {
            message
        };
        details["ran"] = json!(done.unwrap_or_else(|e| e));
        details["message"] = json!(message);
        if let Err(e) = self.cache.finish_fix(id, status.name(), &details) {
            (self.say)(Progress::Note(&format!("The result couldn't be saved: {e}")));
        }
        Ok((status, message))
    }

    /// The connection after a change. A new link needs some seconds, so it isn't
    /// called worse, or still down, too early.
    fn settle(&self, before: Connection) -> Connection {
        let mut now = Connection::Nothing;
        for wait in [0, 3, 5, 8] {
            self.pc.wait(wait);
            now = self.pc.connection();
            if now == Connection::Internet {
                break;
            }
            if wait == 0 {
                (self.say)(Progress::Waiting(before == Connection::Internet));
            }
        }
        now
    }

    fn recheck(&self, finding: &Value, at_once: bool) -> Check {
        let mut check = self.pc.check(finding);
        for wait in if at_once { &[][..] } else { &[2, 4, 8][..] } {
            if matches!(check, Check::Gone) {
                break;
            }
            self.pc.wait(*wait);
            check = self.pc.check(finding);
        }
        check
    }

    /// Reverses changes, last one first. Tries all of them even if one fails.
    fn put_back(&self, changes: &[Difference]) -> Result<(), String> {
        let mut failed = Vec::new();
        for d in changes.iter().rev().map(Difference::reversed) {
            let as_before = self.pc.current(&d).is_ok_and(|now| same(self.pc.os(), d.category, &now, &d.baseline));
            if as_before {
                continue;
            }
            if let Err(e) = self.pc.change(&d) {
                failed.push(format!("{} of {}: {e}", d.category.replace('_', " "), d.target));
            }
        }
        if failed.is_empty() { Ok(()) } else { Err(failed.join("; ")) }
    }

    /// Undoes an earlier fix, or without an id the latest one that can be.
    pub fn undo(&self, id: Option<i64>) -> Result<String, String> {
        self.undo_if(id, &|_| true).map(|_| "Undone: the earlier setting is back.".into())
    }

    /// The same, but shows first which values would be set, and asks. Returns
    /// whether it was undone.
    pub fn undo_if(&self, id: Option<i64>, sure: &dyn Fn(&[Difference]) -> bool) -> Result<bool, String> {
        let past = self.cache.fixes(None, u32::MAX)?;
        let fix = match id {
            Some(id) => past.iter().find(|f| f.id == id).ok_or_else(|| format!("There is no fix number {id}."))?,
            None => past.iter().find(|f| can_undo(f)).ok_or("There is no fix to undo.")?,
        };
        if !can_undo(fix) {
            return Err(format!(
                "Fix {} left no changed settings behind ({}), so there's nothing to undo.",
                fix.id, fix.status
            ));
        }
        let changes = changes_of(fix);
        // If someone has changed the setting again since, that newer choice wins.
        for d in &changes {
            let now = self.pc.current(d)?;
            let is = |v: &Value| same(self.pc.os(), d.category, &now, v);
            // Windows takes DNS servers one by one, so a change that was cut off
            // leaves the first of them.
            let cut_off = d.category == "interface_dns" && [STARTED, "undo-failed"].contains(&fix.status.as_str());
            let part_of = |v: &Value| {
                let (now, all) = (strings(&now), strings(v));
                cut_off && !now.is_empty() && all.starts_with(&now)
            };
            if ![&d.baseline, &d.current].into_iter().any(|v| is(v) || part_of(v)) {
                return Err(format!(
                    "The {} of {} was changed again after this fix, so it was left alone.",
                    d.category.replace('_', " "),
                    d.target
                ));
            }
        }
        let back: Vec<Difference> = changes.iter().rev().map(Difference::reversed).collect();
        if !sure(&back) {
            return Ok(false);
        }
        let result = self.put_back(&changes);
        let status = if result.is_ok() { UNDONE } else { Status::UndoFailed.name() };
        self.cache.finish_fix(fix.id, status, &fix.details)?;
        result.map_err(|e| format!("Fix {} couldn't be undone: {e}", fix.id))?;
        Ok(true)
    }

    /// Puts back the settings that differ from an earlier check, as A4 found them,
    /// with the safeguards of a fix: the way back is saved first, a worse
    /// connection is noticed, and it can be undone. Marks how each one ended.
    pub fn restore(&self, scan_id: i64, differences: &mut [Difference]) -> Result<Status, String> {
        let pc = self.pc;
        let own_setting = |d: &Difference| pc.os() == Os::Windows && d.category == "system_proxy_config";
        if !pc.is_admin() && differences.iter().any(|d| d.revertible && !own_setting(d)) {
            return Ok(Status::NeedsAdmin);
        }
        let end = |d: &mut Difference, outcome: Outcome| {
            d.action = Some(if outcome.is_ok() { "reverted" } else { "failed" });
            d.message = Some(outcome.unwrap_or_else(|e| e));
        };
        let mut wanted = Vec::new();
        for d in differences.iter_mut() {
            d.action = Some("skipped-not-revertible");
            if !d.revertible {
                continue;
            }
            // As it is now, read the way undo reads it.
            match pc.current(d).and_then(|now| {
                d.current = now;
                d.check()
            }) {
                Err(e) => end(d, Err(e)),
                Ok(()) if same(pc.os(), d.category, &d.current, &d.baseline) => end(d, Ok("already so".into())),
                Ok(()) => wanted.push(d),
            }
        }
        if wanted.is_empty() {
            let failed = differences.iter().any(|d| d.action == Some("failed"));
            return Ok(if failed { Status::Failed } else { Status::AlreadyGone });
        }

        let before = pc.connection();
        let mut details = json!({
            "what": format!("Put {} setting(s) back as they were in check {scan_id}", wanted.len()),
            "changes": wanted, "scan_id": self.latest_scan()?,
        });
        let id = self
            .cache
            .start_fix(&format!("{RESTORE}-{scan_id}"), RESTORE, RESTORE, STARTED, &details)
            .map_err(|e| format!("Nothing was changed, because the way back couldn't be saved first: {e}"))?;
        let (mut done, mut messages, mut undo_failed) = (Vec::new(), Vec::new(), false);
        for d in &mut wanted {
            let outcome = pc.change(d);
            messages.push(outcome.clone().unwrap_or_else(|e| e));
            // One that failed may have been done in part.
            if outcome.is_ok() || self.put_back(std::slice::from_ref(d)).is_err() {
                undo_failed |= outcome.is_err();
                done.push(d.clone());
            }
            end(d, outcome);
        }
        let mut status = match (done.is_empty(), undo_failed) {
            (true, _) => Status::Failed,
            (_, true) => Status::UndoFailed,
            _ => Status::Fixed,
        };
        if !done.is_empty() && self.settle(before) < before {
            let back = self.put_back(&done);
            status = if back.is_ok() { Status::RolledBack } else { Status::UndoFailed };
            let why = format!("this made the connection worse. {}", back.err().unwrap_or("Put back.".into()));
            wanted.iter_mut().filter(|d| d.action == Some("reverted")).for_each(|d| end(d, Err(why.clone())));
            messages.push(why);
        }
        details["failed"] = json!(wanted.iter().filter(|d| d.action == Some("failed")).count());
        details["changes"] = json!(done);
        details["message"] = json!(messages.join("\n"));
        if let Err(e) = self.cache.finish_fix(id, status.name(), &details) {
            (self.say)(Progress::Note(&format!("The result couldn't be saved: {e}")));
        }
        Ok(status)
    }
}

/// Whether an earlier fix left settings behind that can be put back.
pub fn can_undo(fix: &Fix) -> bool {
    IN_PLACE.contains(&fix.status.as_str()) && !changes_of(fix).is_empty()
}

/// The numbers of the fixes that can be undone, newest first.
pub fn undoable(cache: &Cache) -> Result<Vec<i64>, String> {
    Ok(cache.fixes(None, u32::MAX)?.iter().filter(|f| can_undo(f)).map(|f| f.id).collect())
}

/// Whether the last change of settings was cut off, by a crash or a power cut,
/// and there was no new check since.
pub fn was_cut_off(cache: &Cache) -> Result<bool, String> {
    let newest = cache.scan_times(1)?.first().map(|(id, _)| *id);
    let past = cache.fixes(None, u32::MAX)?;
    let last = past.iter().find(|f| f.details["changes"].as_array().is_some_and(|c| !c.is_empty()));
    let checked_since = |f: &Fix| f.details["scan_id"].as_i64().is_some_and(|scan| newest.is_some_and(|n| n > scan));
    Ok(last.is_some_and(|f| f.status == STARTED && can_undo(f) && !checked_since(f)))
}

/// Closes the visits to the settings that Android cut off by ending the app, and
/// returns whether the last thing done was one. How it went, nobody knows.
pub fn close_visits(cache: &Cache) -> Result<bool, String> {
    let past = cache.fixes(None, u32::MAX)?;
    let cut_off = |f: &&Fix| f.status == STARTED && f.action.starts_with("visit_");
    for f in past.iter().filter(cut_off) {
        cache.finish_fix(f.id, Status::Unconfirmed.name(), &f.details)?;
    }
    Ok(past.first().is_some_and(|f| cut_off(&f)))
}

/// What a fix changed. Nothing if any of it isn't what that fix does: another
/// program may have written it.
fn changes_of(fix: &Fix) -> Vec<Difference> {
    let category = match fix.action.as_str() {
        "switch_dns" => "interface_dns",
        "wifi_on" => "wifi_radio",
        "enable_adapter" => "interface_admin_state",
        "remove_hosts_line" => "hosts_file_entries",
        "firewall_rule_off" => "firewall_rule",
        "proxy_off" => "system_proxy_config",
        "lower_mtu" => "interface_mtu",
        "wifi_power_saving_off" => "wifi_power_management",
        _ => "",
    };
    let read = |v: &Value| {
        let d = Difference::from_json(v)?;
        // A4 finds no differences in firewall rules.
        let fits = if fix.action == RESTORE { d.category != "firewall_rule" } else { d.category == category };
        fits.then_some(d)
    };
    let changes: Option<Vec<_>> = fix.details["changes"].as_array().into_iter().flatten().map(read).collect();
    changes.unwrap_or_default()
}

/// What has to work first comes first: no use testing DNS with Wi-Fi off.
const ORDER: [&str; 7] = [
    "wifi_radio_software_off",
    "interface_disabled",
    "firewall_blocking_connectivity",
    "gateway_not_found",
    "proxy_configured",
    "hosts_file_hijack",
    "pmtu_blackhole",
];

/// The latest scan's findings, each once, most urgent first.
fn findings(cache: &Cache) -> Result<Vec<Value>, String> {
    let latest = cache.scan_times(1)?.pop();
    let (scan, _) = latest.ok_or("There is no saved scan yet. Run A1 and then A2 with --cache first.")?;
    findings_of(cache, scan)
}

/// One scan's findings, each once, most urgent first.
pub fn findings_of(cache: &Cache, scan_id: i64) -> Result<Vec<Value>, String> {
    let mut found = cache.findings(&FindingFilter { scan_id: Some(scan_id), ..Default::default() })?;
    found.reverse(); // Oldest first, which is A2's order.
    let mut seen = std::collections::HashSet::new();
    found.retain(|f| seen.insert(text(f, "finding_id").to_string()));
    found.sort_by_key(|f| SEVERITIES.iter().position(|s| f["severity"] == *s));
    Ok(found)
}

// ---- The program: options and printing ----

/// Offline Fix Engine (Module A3): repairs the problems A2 found, asks before changing settings, and can undo it
#[derive(Parser)]
#[command(name = "a3_fix", version = VERSION)]
struct Args {
    /// List the latest scan's problems and what can be done about each. Changes nothing
    #[arg(long)]
    list: bool,
    /// Fix one problem: its number in --list, or its id
    #[arg(long, value_name = "PROBLEM")]
    fix: Option<String>,
    /// Go through all problems, asking before each change
    #[arg(long)]
    fix_all: bool,
    /// Do only the harmless fixes that need no question
    #[arg(long, conflicts_with = "fix_all")]
    auto: bool,
    /// Answer yes to every question
    #[arg(long)]
    yes: bool,
    /// Undo a fix: its number in --history, or the latest
    #[arg(long, value_name = "FIX", num_args = 0..=1, default_missing_value = "0")]
    undo: Option<i64>,
    /// List what was done before
    #[arg(long)]
    history: bool,
    /// Allow a fix again that was stopped for repeating
    #[arg(long, value_name = "PROBLEM")]
    try_again: Option<String>,
    /// Cache database path
    #[arg(long, value_name = "PATH", default_value = DEFAULT_DB)]
    cache_db: PathBuf,
    /// Cache key file path
    #[arg(long, value_name = "PATH", default_value = DEFAULT_KEY)]
    cache_key: PathBuf,
}

/// By number in the list, or by id. An older scan's id works too.
fn pick(cache: &Cache, which: &str) -> Result<Value, String> {
    let list = findings(cache)?;
    if let Some(f) = list.iter().find(|f| f["finding_id"] == which) {
        return Ok(f.clone());
    }
    if let Some(f) = which.parse::<usize>().ok().and_then(|n| list.get(n.checked_sub(1)?)) {
        return Ok(f.clone());
    }
    let filter = FindingFilter { finding_id: Some(which), ..Default::default() };
    cache.findings(&filter)?.into_iter().next().ok_or_else(|| format!("There is no problem {which}. See --list."))
}

fn ask_person(question: &str) -> bool {
    if !std::io::stdin().is_terminal() {
        return false; // Nobody there to answer.
    }
    print!("  {question} [y/N] ");
    let _ = std::io::stdout().flush();
    let mut answer = String::new();
    let _ = std::io::stdin().read_line(&mut answer);
    matches!(answer.trim().to_lowercase().as_str(), "y" | "yes")
}

fn print_steps(steps: &[&str]) {
    if !steps.is_empty() {
        println!("  What you can do:");
        for (i, step) in steps.iter().enumerate() {
            println!("    {}. {step}", i + 1);
        }
    }
}

/// Only one A3 at a time: a double click must not run a fix twice.
pub fn lock(db: &std::path::Path) -> Result<std::fs::File, String> {
    let path = db.with_extension("lock");
    let fail = |e: &dyn std::fmt::Display| format!("could not use {}: {e}", path.display());
    // Never emptied: if the name leads to another file, that one stays as it is.
    let options = std::fs::OpenOptions::new().write(true).create(true).truncate(false).open(&path);
    let file = options.map_err(|e| fail(&e))?;
    match file.try_lock() {
        Ok(()) => Ok(file),
        Err(std::fs::TryLockError::WouldBlock) => Err("Another fix is running. Wait until it has finished.".into()),
        Err(std::fs::TryLockError::Error(e)) => Err(fail(&e)),
    }
}

/// Returns whether nothing went wrong.
fn run(args: &Args) -> Result<bool, String> {
    let fixing = args.fix.is_some() || args.fix_all || args.auto;
    if !(fixing || args.list || args.history || args.undo.is_some() || args.try_again.is_some()) {
        let _ = Args::command().print_help();
        return Ok(true);
    }
    let cache = Cache::open(&args.cache_db, &args.cache_key)?;
    let _lock = if fixing || args.undo.is_some() { Some(lock(&args.cache_db)?) } else { None };
    let pc = this_computer::ThisComputer(Os::current());
    let ask = |step: &Step| !args.auto && (args.yes || ask_person(&format!("{}?", step.what)));
    let engine = Engine { pc: &pc, cache: &cache, ask: &ask, say: &|line| println!("  {line}") };

    let cut_off = cache.fixes(None, 50)?.into_iter().find(|f| f.status == STARTED);
    if let Some(f) = cut_off.filter(|_| args.undo.is_none()) {
        println!("! Fix {} was cut off before it finished. To put things back: --undo {}\n", f.id, f.id);
    }
    let mut ok = true;
    if let Some(which) = &args.try_again {
        let finding = pick(&cache, which)?;
        engine.try_again(text(&finding, "finding_id"))?;
        println!("Allowed again: {}", text(&finding, "summary"));
    }
    if args.list {
        list(&cache)?;
    }
    if let Some(which) = &args.fix {
        ok &= fix_one(&engine, &pick(&cache, which)?)?;
    }
    if args.fix_all || args.auto {
        ok &= fix_many(&engine, args.auto)?;
    }
    if let Some(id) = args.undo {
        println!("{}", engine.undo((id != 0).then_some(id))?);
    }
    if args.history {
        history(&cache)?;
    }
    Ok(ok)
}

fn fix_one(engine: &Engine, finding: &Value) -> Result<bool, String> {
    println!("[{}] {}", text(finding, "severity").to_uppercase(), text(finding, "summary"));
    let report = engine.fix(finding)?;
    // One line for each step that was tried. The status is about the last.
    let (tried, last) = report.message.rsplit_once('\n').unwrap_or(("", &report.message));
    for line in tried.lines() {
        println!("  {line}");
    }
    println!("  [{}] {last}", report.status.name());
    print_steps(report.steps);
    println!();
    Ok(!report.status.is_bad())
}

fn fix_many(engine: &Engine, only_auto: bool) -> Result<bool, String> {
    let mut list = findings(engine.cache)?;
    // Info means the connection works anyway, so it's left to --fix.
    list.retain(|f| if only_auto { f["fix_classification"] == FIX_AUTO } else { f["severity"] != INFO });
    list.sort_by_key(|f| ORDER.iter().position(|r| f["rule_id"] == *r).unwrap_or(ORDER.len()));
    if list.is_empty() {
        println!("Nothing to fix{}.", if only_auto { " without asking" } else { "" });
    }
    let mut ok = true;
    for finding in &list {
        ok &= fix_one(engine, finding)?;
    }
    Ok(ok)
}

fn list(cache: &Cache) -> Result<(), String> {
    let list = findings(cache)?;
    if list.is_empty() {
        println!("The latest scan has no saved problems. If A2 hasn't judged it yet, run A2 with --cache.");
    }
    for (i, f) in list.iter().enumerate() {
        println!(
            "{:>2}. [{}] [{}] {}  (id {})",
            i + 1,
            text(f, "severity").to_uppercase(),
            text(f, "fix_classification"),
            text(f, "summary"),
            text(f, "finding_id")
        );
    }
    Ok(())
}

fn history(cache: &Cache) -> Result<(), String> {
    let fixes = cache.fixes(None, 50)?;
    if fixes.is_empty() {
        println!("Nothing has been fixed yet.");
    }
    for f in fixes {
        let status = if f.status == STARTED { "cut off" } else { &f.status };
        let what = if f.status == RESET { "Allowed again" } else { text(&f.details, "what") };
        println!(
            "[{}] {}  {status:<12} {what}",
            f.id,
            f.started_at.get(..16).unwrap_or(&f.started_at).replace('T', " ")
        );
    }
    Ok(())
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

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::{Cell, RefCell};
    use std::collections::HashMap;

    /// A pretend Windows computer whose settings are a list in memory.
    struct Fake {
        settings: RefCell<HashMap<(String, String), Value>>,
        /// The problem is there while this says so.
        broken: Box<dyn Fn(&Fake) -> bool>,
        connection: Box<dyn Fn(&Fake) -> Connection>,
        refuse: Cell<bool>,
        admin: bool,
        log: RefCell<Vec<String>>,
        evidence: Value,
    }

    fn key(d: &Difference) -> (String, String) {
        (d.category.to_string(), d.target.clone())
    }

    impl Fake {
        fn new(settings: &[(&str, &str, Value)], evidence: Value) -> Fake {
            let settings = settings.iter().map(|(c, t, v)| ((c.to_string(), t.to_string()), v.clone())).collect();
            Fake {
                settings: RefCell::new(settings),
                broken: Box::new(|_| false),
                connection: Box::new(|_| Connection::Internet),
                refuse: Cell::new(false),
                admin: true,
                log: RefCell::new(vec![]),
                evidence,
            }
        }
        fn get(&self, category: &str, target: &str) -> Value {
            self.settings.borrow()[&(category.to_string(), target.to_string())].clone()
        }
    }

    impl Computer for Fake {
        fn os(&self) -> Os {
            Os::Windows
        }
        fn check(&self, finding: &Value) -> Check {
            let mut f = finding.clone();
            f["evidence"] = self.evidence.clone();
            if (self.broken)(self) { Check::Still(vec![f]) } else { Check::Gone }
        }
        fn connection(&self) -> Connection {
            (self.connection)(self)
        }
        fn network(&self) -> Value {
            json!({
                "local_ip": "192.168.1.5", "gateway": "192.168.1.1",
                "interfaces": [
                    {"name": "vEthernet (WSL)", "type": "ethernet", "admin_enabled": true, "connected": true},
                    {"name": "Wi-Fi", "type": "wifi", "admin_enabled": true, "connected": true}],
                "interface_network_config": {"Wi-Fi": {"ip_address": "192.168.1.5", "ip_assignment_mode": "dhcp"}},
            })
        }
        fn working_dns(&self, servers: &[String]) -> Vec<String> {
            servers.iter().filter(|s| *s != "192.168.1.1").cloned().collect()
        }
        fn current(&self, d: &Difference) -> Result<Value, String> {
            self.settings.borrow().get(&key(d)).cloned().ok_or("no such setting".into())
        }
        fn change(&self, d: &Difference) -> Outcome {
            if self.refuse.get() {
                return Err("access denied".into());
            }
            self.log.borrow_mut().push(format!("{}={}", d.category, d.baseline));
            self.settings.borrow_mut().insert(key(d), d.baseline.clone());
            Ok("done".into())
        }
        fn one_off(&self, _: &Cache, action: &OneOff) -> Outcome {
            self.log.borrow_mut().push(format!("{action:?}"));
            Ok("done".into())
        }
        fn is_admin(&self) -> bool {
            self.admin
        }
        fn wait(&self, _: u64) {}
    }

    fn finding(rule: &str, target: &str, class: &str) -> Value {
        json!({"finding_id": format!("{rule}-id"), "rule_id": rule, "target": target, "summary": "s",
               "severity": "critical", "fix_classification": class, "evidence": {}})
    }

    /// Runs `test` with a fresh cache and removes it afterwards.
    fn with_cache(name: &str, test: impl FnOnce(&Cache)) {
        let dir = std::env::temp_dir().join(format!("a3-{}-{name}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let cache = Cache::open(&dir.join("c.db"), &dir.join("c.key")).unwrap();
        test(&cache);
        drop(cache);
        std::fs::remove_dir_all(dir).unwrap();
    }

    fn engine<'a>(pc: &'a Fake, cache: &'a Cache, yes: bool) -> Engine<'a> {
        Engine { pc, cache, ask: if yes { &|_| true } else { &|_| false }, say: &|_| {} }
    }

    const ADAPTER: (&'static str, &str) = ("interface_admin_state", "Wi-Fi");

    fn adapter_off() -> Fake {
        let mut pc = Fake::new(&[(ADAPTER.0, ADAPTER.1, json!(false))], json!({}));
        pc.broken = Box::new(|pc| pc.get(ADAPTER.0, ADAPTER.1) == false);
        pc
    }

    fn statuses(cache: &Cache) -> Vec<String> {
        cache.fixes(None, 50).unwrap().into_iter().map(|f| f.status).collect()
    }

    #[test]
    fn fixes_once_then_undoes() {
        with_cache("once", |cache| {
            let pc = adapter_off();
            let f = finding("interface_disabled", "Wi-Fi", "guided-fix");
            let e = engine(&pc, cache, true);
            assert_eq!(e.fix(&f).unwrap().status, Status::Fixed);
            assert_eq!(e.fix(&f).unwrap().status, Status::AlreadyGone, "a second time changes nothing");
            assert_eq!(pc.log.borrow().len(), 1);
            e.undo(None).unwrap();
            assert_eq!(pc.get(ADAPTER.0, ADAPTER.1), false);
            assert_eq!(statuses(cache), ["undone"]);
            assert!(e.undo(None).is_err() && e.undo(Some(1)).is_err());
        });
    }

    #[test]
    fn a_visit_opens_the_screen_and_looks_again() {
        /// A pretend phone. The person solves it before the check with this number.
        struct Phone {
            solved_at: Cell<usize>,
            checks: Cell<usize>,
            opened: RefCell<Vec<&'static str>>,
            refuses: bool,
        }
        impl Computer for Phone {
            fn os(&self) -> Os {
                Os::Android
            }
            fn check(&self, finding: &Value) -> Check {
                self.checks.set(self.checks.get() + 1);
                if self.checks.get() < self.solved_at.get() { Check::Still(vec![finding.clone()]) } else { Check::Gone }
            }
            fn connection(&self) -> Connection {
                Connection::Nothing
            }
            fn network(&self) -> Value {
                panic!("a phone has no settings to read")
            }
            fn working_dns(&self, _: &[String]) -> Vec<String> {
                vec![]
            }
            fn current(&self, _: &Difference) -> Result<Value, String> {
                Err("not on a phone".into())
            }
            fn change(&self, _: &Difference) -> Outcome {
                panic!("nothing may be changed on a phone")
            }
            fn one_off(&self, _: &Cache, action: &OneOff) -> Outcome {
                assert_eq!(*action, OneOff::Retest);
                Ok("ok".into())
            }
            fn is_admin(&self) -> bool {
                true
            }
            fn wait(&self, _: u64) {}
            fn visit(&self, screen: Screen) -> Outcome {
                self.opened.borrow_mut().push(screen.name());
                if self.refuses { Err("no such screen".into()) } else { Ok("back".into()) }
            }
        }
        let phone = |solved_at, refuses| Phone {
            solved_at: Cell::new(solved_at),
            checks: Cell::new(0),
            opened: RefCell::new(vec![]),
            refuses,
        };
        with_cache("visit", |cache| {
            let off = finding("wifi_radio_software_off", "wifi", "guided-fix");
            let fix = |pc: &Phone, f: &Value, yes: bool| {
                pc.checks.set(0);
                Engine { pc, cache, ask: &|_| yes, say: &|_| {} }.fix(f).unwrap().status
            };
            let pc = phone(1, false);
            assert_eq!(fix(&pc, &off, true), Status::AlreadyGone);
            let pc = phone(4, false);
            assert_eq!(fix(&pc, &off, false), Status::NeedsYes);
            assert!(pc.opened.borrow().is_empty() && statuses(cache).is_empty());
            assert_eq!(fix(&pc, &off, true), Status::Fixed);
            assert_eq!(*pc.opened.borrow(), ["wifi_panel"]);
            let pc = phone(99, false);
            for _ in 0..MAX_TRIES + 2 {
                assert_eq!(fix(&pc, &off, true), Status::NotYet, "never stopped for repeating");
            }
            assert_eq!(fix(&phone(99, true), &off, true), Status::Failed);
            // Even if A2 were to call it auto-fix, nobody is sent away unasked.
            let auto = finding("phone_airplane_mode", "phone", "auto-fix");
            assert_eq!(fix(&pc, &auto, false), Status::NeedsYes);
            let unsure = finding("phone_android_unsure", "phone", "auto-fix");
            assert_eq!(fix(&phone(2, false), &unsure, false), Status::Fixed, "harmless, so unasked");
            assert_eq!(fix(&pc, &finding("telnet_open", "192.168.1.1", "not-fixable"), true), Status::NotFixable);
            assert!(undoable(cache).unwrap().is_empty());

            // Android ends the app while the person is in the settings.
            assert!(!close_visits(cache).unwrap());
            cache.start_fix("x", "phone_airplane_mode", "visit_airplane", STARTED, &json!({"changes": []})).unwrap();
            assert!(!was_cut_off(cache).unwrap(), "not a repair that was interrupted");
            assert!(close_visits(cache).unwrap() && !close_visits(cache).unwrap());
            assert_eq!(statuses(cache)[0], "unconfirmed");
        });
    }

    #[test]
    fn asks_first_and_respects_no() {
        with_cache("no", |cache| {
            let pc = adapter_off();
            let f = finding("interface_disabled", "Wi-Fi", "guided-fix");
            assert_eq!(engine(&pc, cache, false).fix(&f).unwrap().status, Status::NeedsYes);
            // Even if A2 were to call it auto-fix, a setting is never changed unasked.
            let f = finding("interface_disabled", "Wi-Fi", "auto-fix");
            assert_eq!(engine(&pc, cache, false).fix(&f).unwrap().status, Status::NeedsYes);
            let f = finding("interface_disabled", "Wi-Fi", "not-fixable");
            assert_eq!(engine(&pc, cache, true).fix(&f).unwrap().status, Status::NotFixable);
            assert!(pc.log.borrow().is_empty() && statuses(cache).is_empty());
        });
    }

    #[test]
    fn puts_back_what_cuts_the_connection_and_stops() {
        with_cache("worse", |cache| {
            let mut pc = adapter_off();
            pc.connection = Box::new(|pc| match pc.get(ADAPTER.0, ADAPTER.1) == true {
                true => Connection::Router,
                false => Connection::Internet,
            });
            let f = finding("interface_disabled", "Wi-Fi", "guided-fix");
            let e = engine(&pc, cache, true);
            assert_eq!(e.fix(&f).unwrap().status, Status::RolledBack);
            assert_eq!(pc.get(ADAPTER.0, ADAPTER.1), false, "it must be back as it was");
            assert_eq!(e.fix(&f).unwrap().status, Status::Stopped, "not a second time");
            assert_eq!(pc.log.borrow().len(), 2);
            e.try_again("interface_disabled-id").unwrap();
            assert_eq!(e.fix(&f).unwrap().status, Status::RolledBack);
        });
    }

    #[test]
    fn a_fix_that_keeps_repeating_is_stopped() {
        with_cache("loop", |cache| {
            let pc = adapter_off();
            let f = finding("interface_disabled", "Wi-Fi", "guided-fix");
            let e = engine(&pc, cache, true);
            for _ in 0..MAX_TRIES {
                assert_eq!(e.fix(&f).unwrap().status, Status::Fixed);
                pc.settings.borrow_mut().insert((ADAPTER.0.into(), ADAPTER.1.into()), json!(false));
            }
            let report = e.fix(&f).unwrap();
            assert_eq!(report.status, Status::Stopped);
            assert!(report.message.contains("--try-again interface_disabled-id") && !report.steps.is_empty());
            e.try_again("interface_disabled-id").unwrap();
            assert_eq!(e.fix(&f).unwrap().status, Status::Fixed);
        });
    }

    #[test]
    fn dns_clears_the_cache_unasked_then_asks_to_switch() {
        with_cache("dns", |cache| {
            let evidence = json!({"dns_resolution": {"servers_tested": [{"server": "1.1.1.1"}]}});
            let mut pc = Fake::new(&[("interface_dns", "Wi-Fi", json!([]))], evidence);
            pc.broken = Box::new(|pc| pc.get("interface_dns", "Wi-Fi") == json!([]));
            let f = finding("dns_not_resolving", "dns", "auto-fix");
            assert_eq!(engine(&pc, cache, false).fix(&f).unwrap().status, Status::NeedsYes);
            assert_eq!(*pc.log.borrow(), ["FlushDns"]);
            assert_eq!(engine(&pc, cache, true).fix(&f).unwrap().status, Status::Fixed);
            // Neither the server that failed nor the router, which doesn't answer.
            assert_eq!(pc.get("interface_dns", "Wi-Fi"), json!(["8.8.8.8"]));
            engine(&pc, cache, true).undo(None).unwrap();
            assert_eq!(pc.get("interface_dns", "Wi-Fi"), json!([]), "back to the router's servers");
        });
    }

    #[test]
    fn a_change_that_does_not_help_is_put_back() {
        with_cache("nohelp", |cache| {
            let mut pc = Fake::new(&[("interface_dns", "Wi-Fi", json!(["9.9.9.9"]))], json!({}));
            pc.broken = Box::new(|_| true);
            let report = engine(&pc, cache, true).fix(&finding("dns_not_configured", "network", "guided-fix")).unwrap();
            assert_eq!(report.status, Status::NoHelp);
            assert_eq!(pc.get("interface_dns", "Wi-Fi"), json!(["9.9.9.9"]));
        });
    }

    #[test]
    fn failures_and_missing_rights_change_nothing() {
        with_cache("fail", |cache| {
            let mut pc = adapter_off();
            let f = finding("interface_disabled", "Wi-Fi", "guided-fix");
            pc.admin = false;
            assert_eq!(engine(&pc, cache, true).fix(&f).unwrap().status, Status::NeedsAdmin);
            assert!(statuses(cache).is_empty(), "missing rights don't count as a try");
            pc.admin = true;
            pc.refuse.set(true);
            assert_eq!(engine(&pc, cache, true).fix(&f).unwrap().status, Status::Failed);
            assert_eq!(statuses(cache), ["failed"]);
        });
    }

    #[test]
    fn undo_after_being_cut_off_and_after_a_newer_change() {
        with_cache("cut", |cache| {
            let pc = adapter_off();
            let d = Difference::new(ADAPTER.0, ADAPTER.1, json!(true), json!(false));
            pc.change(&d).unwrap();
            cache.start_fix("x", "interface_disabled", "enable_adapter", STARTED, &json!({"changes": [d]})).unwrap();
            engine(&pc, cache, true).undo(None).unwrap();
            assert_eq!(pc.get(ADAPTER.0, ADAPTER.1), false);

            let d = Difference::new("interface_mtu", "Wi-Fi", json!(1400), json!(1500));
            let id = cache.start_fix("y", "pmtu_blackhole", "lower_mtu", "fixed", &json!({"changes": [d]})).unwrap();
            pc.settings.borrow_mut().insert(key(&d), json!(1300));
            assert!(engine(&pc, cache, true).undo(Some(id)).unwrap_err().contains("changed again"));
            assert_eq!(pc.get("interface_mtu", "Wi-Fi"), 1300);
        });
    }

    #[test]
    fn plans() {
        let sizes = json!([{"size": 1400, "success": true}, {"size": 1450, "success": true},
                           {"size": 1472, "success": false}]);
        let evidence = json!({"pmtu_check": {"sizes_tested": sizes}});
        let with = |rule: &str, evidence: Value| {
            let mut f = finding(rule, "Wi-Fi", "guided-fix");
            f["evidence"] = evidence;
            f
        };
        let pc = Fake::new(&[("interface_mtu", "Wi-Fi", json!(1500))], json!({}));
        let steps = plan(&pc, &[with("pmtu_blackhole", evidence.clone())]).unwrap();
        assert_eq!(steps[0].changes()[0].baseline, 1478);
        let pc = Fake::new(&[("interface_mtu", "Wi-Fi", json!(1400))], json!({}));
        assert!(plan(&pc, &[with("pmtu_blackhole", evidence)]).unwrap().is_empty(), "never raises the MTU");
        let steps = plan(&pc, &[with("gateway_not_found", json!({}))]).unwrap();
        assert!(matches!(&steps[0].work, Work::OneOff(OneOff::RenewAddress(a)) if a == "Wi-Fi"));
        let default_rule = json!({"firewall_rule": {"name": "Windows Firewall profile default (Outbound)"}});
        assert!(plan(&pc, &[with("firewall_blocking_connectivity", default_rule)]).is_err());
        assert!(plan(&pc, &[with("captive_portal", json!({}))]).unwrap().is_empty());
    }

    #[test]
    fn a_problem_that_cannot_be_checked_is_not_called_fixed() {
        use this_computer::undecided;
        let offline = json!({"internet": {"reachable": false}, "dns_resolution": {"any_working": false}});
        assert!(undecided("dns_not_resolving", &offline).is_some());
        let fine = json!({"internet": {"reachable": true}, "dns_resolution": {"any_working": true}});
        assert!(undecided("dns_not_resolving", &fine).is_none());
        assert!(undecided("clock_not_synced", &json!({"clock_drift": {"synchronized": null}})).is_some());
        assert!(undecided("pmtu_blackhole", &json!({"pmtu_check": {"sizes_tested": []}})).is_some());
    }

    #[test]
    fn repairs_are_the_rules_plan_knows() {
        let source = include_str!("a3_fix.rs");
        let plan = &source[source.find("pub fn plan(").unwrap()..source.find("/// Servers to use instead").unwrap()];
        for rule in REPAIRS {
            assert!(plan.contains(&format!("\"{rule}\" =>")), "{rule}");
        }
        assert_eq!(plan.matches("\n        \"").count(), REPAIRS.len());
    }

    /// A2 says which problems a person solves in the settings, and A3 has the screens.
    #[test]
    fn every_visit_has_a_screen() {
        for rule in a2_rules::PHONE_VISITS {
            assert!(matches!(button(Os::Android, rule), Some(Button::Visit(_))), "{rule}");
        }
        for rule in ["internet_unreachable", "telnet_open", "wps_enabled", "interface_disabled", "hosts_file_hijack"] {
            assert_eq!(button(Os::Android, rule), None, "{rule}");
        }
        assert_eq!(button(Os::Android, "phone_android_unsure"), Some(Button::Repair));
        assert_eq!(button(Os::Windows, "clock_not_synced"), Some(Button::Repair));
        assert_eq!(button(Os::Windows, "captive_portal"), None);
    }

    /// A restart is offered only on a phone, for a router that the app can restart, and
    /// after what the problem has of its own.
    #[test]
    fn a_restart_is_offered_only_when_all_agrees() {
        let (yes, no) = (json!({"button": false, "restart": true}), json!({"button": false, "restart": false}));
        let scan = |supported: Value| json!({"router": {"supported": supported}});
        let names = |os, rule, verdict: &Value, scan: &Value, blocked| {
            offers(os, rule, verdict, scan, blocked).iter().map(|o| o.action).collect::<Vec<_>>()
        };
        let down = "internet_unreachable";
        let known = scan(json!(true));
        assert_eq!(names(Os::Android, down, &yes, &known, None), [RESTART_ROUTER]);
        let offer = offers(Os::Android, down, &yes, &known, None)[0];
        assert!(offer.button == Button::Restart && offer.needs_password && offer.offline_s == 180);
        for (os, verdict, scan, blocked) in [
            (Os::Windows, &yes, &known, None),
            (Os::Android, &no, &known, None),
            (Os::Android, &Value::Null, &known, None),
            (Os::Android, &yes, &scan(json!(false)), None),
            (Os::Android, &yes, &json!({"router": null}), None),
            (Os::Android, &yes, &json!({}), None),
            (Os::Android, &yes, &known, Some("twice")),
        ] {
            assert!(offers(os, down, verdict, scan, blocked).is_empty(), "{os:?} {verdict} {scan} {blocked:?}");
        }
        let own = json!({"button": true, "restart": true});
        let rule = "phone_private_dns_broken";
        assert_eq!(names(Os::Android, rule, &own, &known, None), ["visit_network", RESTART_ROUTER]);
        // Everything else is as `button` says.
        for rule in a2_rules::PHONE_VISITS {
            let offer = offers(Os::Android, rule, &Value::Null, &known, None);
            assert_eq!(offer.iter().map(|o| Some(o.button)).collect::<Vec<_>>(), [button(Os::Android, rule)]);
            assert!(!offer[0].needs_password && offer[0].action == phone_step(rule).unwrap().action);
        }
        assert_eq!(names(Os::Windows, "clock_not_synced", &Value::Null, &known, None), ["repair"]);
    }

    #[test]
    fn the_last_trouble_is_that_of_the_same_router() {
        with_cache("trouble", |cache| {
            let (here, there) = ("192.168.1.1|tenda_ac|AC10|-", "192.168.0.1|tenda_ac|AC10|-");
            assert_eq!(last_trouble(cache, here), Ok(None));
            for (key, reason) in [(here, "wrong_password"), (there, "busy")] {
                let details = json!({"router": {"key": key}});
                let id = cache.start_fix("f", "internet_unreachable", RESTART_ROUTER, STARTED, &details).unwrap();
                cache.finish_fix(id, "failed", &json!({"router": {"key": key}, "reason": reason})).unwrap();
            }
            assert_eq!(last_trouble(cache, here), Ok(Some(Trouble::WrongPassword)));
            // One that worked, or is still running, is no trouble.
            cache
                .start_fix("f", "internet_unreachable", RESTART_ROUTER, STARTED, &json!({"router": {"key": here}}))
                .unwrap();
            assert_eq!(last_trouble(cache, here), Ok(None));
            assert_eq!(last_trouble(cache, there), Ok(Some(Trouble::Busy)));
        });
    }

    /// Every guided problem either gets a fix or tells the person what to do.
    #[test]
    fn every_guided_rule_has_steps() {
        let source = include_str!("a2_rules.rs");
        for rule in [
            "interface_not_connected",
            "telnet_open",
            "rogue_dhcp_servers",
            "captive_portal",
            "duplicate_ip",
            "ip_pool_near_exhaustion",
            "wifi_channel_recommendation",
            "internet_unreachable",
        ] {
            assert!(source.contains(&format!("\"{rule}\"")), "{rule} isn't one of A2's rules");
            assert!(!guide(rule).is_empty(), "{rule} has no steps");
        }
        for rule in ORDER {
            assert!(source.contains(&format!("\"{rule}\"")) || rule.starts_with("wifi_radio_"), "{rule}");
        }
    }

    /// Changes the stored times of all fixes, as a wrong clock would have.
    fn set_times(name: &str, started: &str, finished: &str) {
        let db = std::env::temp_dir().join(format!("a3-{}-{name}/c.db", std::process::id()));
        let sql = "UPDATE fixes SET started_at = strftime('%Y-%m-%dT%H:%M:%S', ?1, (id * 7) || ' days'),
                                    finished_at = strftime('%Y-%m-%dT%H:%M:%S', ?2, (id * 7) || ' days')";
        super::a4_rollback::a1_discovery::a6_cache::connect(&db).unwrap().execute(sql, [started, finished]).unwrap();
    }

    /// Repairs from weeks apart, while the clock was some years ahead.
    #[test]
    fn a_clock_that_was_ahead_does_not_stop_repairs_for_years() {
        with_cache("ahead", |cache| {
            for _ in 0..MAX_TRIES {
                let id = cache.start_fix("interface_disabled-id", "x", "enable_adapter", "fixed", &json!({})).unwrap();
                cache.finish_fix(id, "fixed", &json!({})).unwrap();
            }
            set_times("ahead", "2031-01-01", "2031-01-01");
            let pc = adapter_off();
            let report = engine(&pc, cache, true).fix(&finding("interface_disabled", "Wi-Fi", "guided-fix")).unwrap();
            assert_eq!(report.status, Status::Fixed, "{}", report.message);
        });
    }

    /// With an empty battery on the board, the clock starts at the same wrong
    /// date every morning. Setting it is this repair's whole job.
    #[test]
    fn the_clock_is_set_every_morning() {
        with_cache("battery", |cache| {
            for _ in 0..MAX_TRIES {
                let id = cache.start_fix("clock_not_synced-id", "x", "sync_clock", "fixed", &json!({})).unwrap();
                cache.finish_fix(id, "fixed", &json!({})).unwrap();
            }
            // Started at the wrong date, finished at the right one, a week apart.
            set_times("battery", "2031-01-01", "2036-01-01");
            let db = std::env::temp_dir().join(format!("a3-{}-battery/c.db", std::process::id()));
            let now = chrono::Utc::now().format("%Y-%m-%dT%H:%M:%S").to_string();
            super::a4_rollback::a1_discovery::a6_cache::connect(&db)
                .unwrap()
                .execute("UPDATE fixes SET started_at = ?1", [now])
                .unwrap();
            let mut pc = Fake::new(&[], json!({}));
            pc.broken = Box::new(|pc| pc.log.borrow().is_empty());
            let report =
                engine(&pc, cache, false).fix(&finding("clock_not_synced", "system_clock", "auto-fix")).unwrap();
            assert_eq!(report.status, Status::Fixed, "{}", report.message);
        });
    }

    /// Cut off at any moment, the way back is there.
    #[test]
    fn cut_off_at_any_moment() {
        for changed in [false, true] {
            with_cache(&format!("moment{changed}"), |cache| {
                let pc = adapter_off();
                let f = finding("interface_disabled", "Wi-Fi", "guided-fix");
                let mut dies = adapter_off();
                dies.connection = Box::new(move |pc| {
                    // The second time is after the change.
                    let now_on = pc.get(ADAPTER.0, ADAPTER.1) == true;
                    assert!(now_on != changed, "the power goes");
                    Connection::Internet
                });
                let crash =
                    std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| engine(&dies, cache, true).fix(&f)));
                assert!(crash.is_err());
                let past = cache.fixes(None, 9).unwrap();
                assert_eq!(past.len(), usize::from(changed), "nothing is recorded before the change starts");
                if changed {
                    assert_eq!(past[0].status, STARTED);
                    pc.settings.borrow_mut().insert((ADAPTER.0.into(), ADAPTER.1.into()), json!(true));
                    let e = engine(&pc, cache, true);
                    e.undo(Some(past[0].id)).unwrap();
                    assert_eq!(pc.get(ADAPTER.0, ADAPTER.1), false);
                    assert!(e.undo(Some(past[0].id)).is_err(), "only once");
                    assert_eq!(e.fix(&f).unwrap().status, Status::Fixed);
                }
            });
        }
    }

    /// An undo that fails can be tried again, and a failure to save changes nothing.
    #[test]
    fn a_failed_undo_can_be_repeated() {
        with_cache("undo", |cache| {
            let pc = adapter_off();
            let e = engine(&pc, cache, true);
            e.fix(&finding("interface_disabled", "Wi-Fi", "guided-fix")).unwrap();
            pc.refuse.set(true);
            assert!(e.undo(None).unwrap_err().contains("couldn't be undone"));
            assert_eq!(statuses(cache), ["undo-failed"]);
            pc.refuse.set(false);
            e.undo(None).unwrap();
            assert_eq!((pc.get(ADAPTER.0, ADAPTER.1), statuses(cache)), (json!(false), vec!["undone".to_string()]));
            let db = std::env::temp_dir().join(format!("a3-{}-undo/c.db", std::process::id()));
            super::a4_rollback::a1_discovery::a6_cache::connect(&db)
                .unwrap()
                .execute_batch("DROP TABLE fixes")
                .unwrap();
            let before = pc.log.borrow().len();
            assert!(e.fix(&finding("interface_disabled", "Wi-Fi", "guided-fix")).is_err());
            assert_eq!(pc.log.borrow().len(), before, "without a way back nothing is changed");
        });
    }

    fn dns_change(baseline: Value, current: Value) -> Value {
        json!({"changes": [Difference::new("interface_dns", "Wi-Fi", baseline, current)]})
    }

    /// Windows needs a command for each server. Cut off after the first, the
    /// setting is neither the old nor the new one.
    #[test]
    fn a_dns_change_cut_off_halfway_can_be_undone() {
        with_cache("half", |cache| {
            let pc = Fake::new(&[("interface_dns", "Wi-Fi", json!(["1.1.1.1"]))], json!({}));
            let e = engine(&pc, cache, true);
            let details = dns_change(json!(["1.1.1.1", "8.8.8.8"]), json!([]));
            let done = cache.start_fix("x", "x", "switch_dns", "fixed", &details).unwrap();
            assert!(e.undo(Some(done)).unwrap_err().contains("changed again"), "it was finished, so somebody else did");
            for status in [STARTED, "undo-failed"] {
                pc.settings.borrow_mut().insert(("interface_dns".into(), "Wi-Fi".into()), json!(["1.1.1.1"]));
                let id = cache.start_fix("x", "x", "switch_dns", status, &details).unwrap();
                e.undo(Some(id)).unwrap();
                assert_eq!(pc.get("interface_dns", "Wi-Fi"), json!([]));
            }
            pc.settings.borrow_mut().insert(("interface_dns".into(), "Wi-Fi".into()), json!(["9.9.9.9"]));
            let id = cache.start_fix("x", "x", "switch_dns", STARTED, &details).unwrap();
            assert!(e.undo(Some(id)).is_err());
        });
    }

    #[test]
    fn a_forged_repair_cannot_be_undone() {
        with_cache("forged", |cache| {
            let on = Difference::new(ADAPTER.0, ADAPTER.1, json!(true), json!(false));
            let good = dns_change(json!(["1.1.1.1"]), json!([]));
            for (action, details) in [
                ("switch_dns", json!({"changes": [on]})),
                ("enable_adapter", good.clone()),
                ("sync_clock", good.clone()),
                ("switch_dns", dns_change(json!(["1.1.1.1"]), json!(["6.6.6.6 & x"]))),
                ("switch_dns", json!({"changes": [good["changes"][0], {"category": "x"}]})),
            ] {
                cache.start_fix("x", "x", action, "fixed", &details).unwrap();
            }
            assert_eq!(undoable(cache).unwrap(), [0i64; 0]);
            let good = cache.start_fix("x", "x", "switch_dns", "fixed", &good).unwrap();
            assert_eq!(undoable(cache).unwrap(), [good]);
        });
    }

    #[test]
    fn undo_can_ask_first() {
        with_cache("sure", |cache| {
            let pc = adapter_off();
            let e = engine(&pc, cache, true);
            e.fix(&finding("interface_disabled", "Wi-Fi", "guided-fix")).unwrap();
            let asked = Cell::new(false);
            let no = |back: &[Difference]| {
                asked.set(back[0].baseline == false && back[0].target == "Wi-Fi");
                false
            };
            assert!(!e.undo_if(None, &no).unwrap() && asked.get(), "it's shown the value that would be set");
            assert_eq!((pc.get(ADAPTER.0, ADAPTER.1), statuses(cache)), (json!(true), vec!["fixed".to_string()]));
        });
    }

    fn two_differences() -> Vec<Difference> {
        vec![
            Difference::new(ADAPTER.0, ADAPTER.1, json!(true), Value::Null),
            Difference::new("interface_mtu", "Wi-Fi", json!(1500), Value::Null),
        ]
    }

    #[test]
    fn going_back_to_an_earlier_check_can_be_undone() {
        with_cache("restore", |cache| {
            let scan = cache.write_scan(&json!({}), None).unwrap();
            let mut pc = adapter_off();
            pc.settings.borrow_mut().insert(("interface_mtu".into(), "Wi-Fi".into()), json!(1400));
            let mut list = two_differences();
            list.push(Difference::new("interface_dns", "gone", json!([]), Value::Null));
            assert_eq!(engine(&pc, cache, true).restore(scan, &mut list).unwrap(), Status::Fixed);
            assert_eq!(list.iter().map(|d| d.action.unwrap()).collect::<Vec<_>>(), ["reverted", "reverted", "failed"]);
            let row = cache.fixes(None, 1).unwrap().pop().unwrap();
            assert_eq!((row.action.as_str(), &row.details["scan_id"]), ("restore", &json!(scan)));
            engine(&pc, cache, true).undo(None).unwrap();
            assert_eq!((pc.get(ADAPTER.0, ADAPTER.1), pc.get("interface_mtu", "Wi-Fi")), (json!(false), json!(1400)));

            // It cuts the connection, so everything is put back.
            pc.connection = Box::new(|pc| match pc.get("interface_mtu", "Wi-Fi") == 1500 {
                true => Connection::Nothing,
                false => Connection::Internet,
            });
            let mut list = two_differences();
            assert_eq!(engine(&pc, cache, true).restore(scan, &mut list).unwrap(), Status::RolledBack);
            assert_eq!((pc.get(ADAPTER.0, ADAPTER.1), pc.get("interface_mtu", "Wi-Fi")), (json!(false), json!(1400)));
            assert!(list.iter().all(|d| d.action == Some("failed")));

            pc.refuse.set(true);
            assert_eq!(engine(&pc, cache, true).restore(scan, &mut two_differences()).unwrap(), Status::Failed);
            pc.admin = false;
            assert_eq!(engine(&pc, cache, true).restore(scan, &mut two_differences()).unwrap(), Status::NeedsAdmin);
            assert_eq!(statuses(cache), ["failed", "rolled-back", "undone"]);
        });
    }

    #[test]
    fn going_back_that_was_cut_off_can_be_undone() {
        with_cache("restore-cut", |cache| {
            let mut dies = adapter_off();
            dies.settings.borrow_mut().insert(("interface_mtu".into(), "Wi-Fi".into()), json!(1400));
            dies.connection = Box::new(|pc| {
                assert!(pc.get("interface_mtu", "Wi-Fi") == 1400, "the power goes");
                Connection::Internet
            });
            let restore = || engine(&dies, cache, true).restore(1, &mut two_differences());
            assert!(std::panic::catch_unwind(std::panic::AssertUnwindSafe(restore)).is_err());
            assert!(was_cut_off(cache).unwrap());
            engine(&dies, cache, true).undo(None).unwrap();
            assert_eq!(dies.get("interface_mtu", "Wi-Fi"), 1400);
            assert!(!was_cut_off(cache).unwrap());
        });
    }

    #[test]
    fn the_lock_leaves_what_it_finds() {
        let db = std::env::temp_dir().join(format!("a3-lock-{}.db", std::process::id()));
        std::fs::write(db.with_extension("lock"), "keep me").unwrap();
        let held = lock(&db).unwrap();
        assert!(lock(&db).is_err());
        drop(held);
        assert_eq!(std::fs::read(db.with_extension("lock")).unwrap(), b"keep me");
        std::fs::remove_file(db.with_extension("lock")).unwrap();
    }
}
