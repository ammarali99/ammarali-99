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
//! Every fix can be undone later. On a computer no router setting is changed.
//!
//! On a phone, four things go beyond this device, each after a yes and with the router's
//! password. They have a way of their own (`Engine::in_router`), because the connection can be
//! gone while they happen: a look at how the router's line is, which changes nothing, a restart
//! and a reconnect of the line, which change no setting, and another DNS server in the router.
//! Only the last one changes a setting. What was there is saved in A6 first, and it's put back
//! by itself if it doesn't help, or later when the person wants that (`put_back_in_router`).
//!
//! On a phone, Android lets no app change a setting. There A3 opens the settings
//! screen where the person can do it, waits for them to come back, and checks
//! again. Nothing is changed by A3 itself, so there's nothing to undo.
//!
//! VERSION: 0.9.0
//!
//! CHANGELOG
//! 0.11.0 -- On a phone: a wrong fixed address is repaired by the app's own taps in the settings.
//! 0.10.0 -- On a phone: WPS off, the DHCP server on and a quieter channel, also by themselves where the person was
//!          told. Reads the router's settings for a backup.
//! 0.9.0 -- Can give the router's 2.4 GHz Wi-Fi a quieter channel, only if the phone's own one is
//!          crowded and its Wi-Fi suffers. The earlier one comes back unless it's clearly better then.
//! 0.8.0 -- Three more things in the router, on a phone: looking how its line is, ending and
//!          starting the line, and another DNS server, with the way back. All four share the
//!          limit for sign-ins and are noted in A6 before they're sent. After the app was
//!          closed a sent one is watched, never sent again.
//! 0.7.0 -- For the auto fix run on a phone: it can wait for the line (`watch_line`) or for a
//!          router that is starting (`watch_router`), and `stop` ends every wait and every
//!          check at once. A sign-in or a restart that is on its way is still finished, and
//!          between the two it stops. A repair that a person starts never stops this way.
//! 0.6.1 -- Every sign-in to the router is noted in A6 before it's sent, and each one
//!          that didn't get in counts towards the limit of 3 a day, whatever the router
//!          answered. No password over a Wi-Fi that isn't known to have one itself,
//!          where Android could tell. A VPN after a restart has an end of its own.
//! 0.6.0 -- Restarts the router from a phone, once, and watches it come back. The
//!          limits for that are looked up in A6 first, and every step is noted there,
//!          so a restart is never sent twice, also if Android ends the app in the
//!          middle. `offers` says what may be done about a problem now.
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
use a4_rollback::a1_discovery::router::{self, Again, ChangeEnd, Channel, Dns, Login, Switch, Trouble, Turn};
use a4_rollback::a1_discovery::util::Os;
use a4_rollback::diff::Difference;
use a4_rollback::{Outcome, actions, same};
use clap::{CommandFactory, Parser};
use serde_json::{Value, json};
use std::cell::{Cell, RefCell};
use std::io::{IsTerminal, Write};
use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::mpsc::RecvTimeoutError;
use std::time::{Duration, Instant, SystemTime};

pub const VERSION: &str = "0.11.0";

/// The same fix for the same problem is stopped after this many tries...
const MAX_TRIES: usize = 3;
/// ...within this time.
const WINDOW_HOURS: i64 = 24;
/// How long to look for a good result after a visit to the settings.
const VISIT_CHECK: Duration = Duration::from_secs(18);

// ---- Watching a router that restarts ----

/// The tests have less time.
const fn seconds(real: u64) -> Duration {
    Duration::from_millis(real * if cfg!(test) { 20 } else { 1000 })
}
/// How often to look whether it's gone, and for how long at most.
const GONE_EVERY: Duration = seconds(2);
const GONE_LIMIT: Duration = seconds(60);
/// The same for its return, counted from the moment the restart was sent. One real
/// router was away for 78 seconds.
const BACK_EVERY: Duration = seconds(3);
const BACK_LIMIT: Duration = seconds(4 * 60);
/// And for the internet, counted from its return.
const INTERNET_EVERY: Duration = seconds(10);
const INTERNET_LIMIT: Duration = seconds(2 * 60);
/// How long the auto fix run waits for a line that may come back, and for a router that is starting.
pub const LINE_LIMIT: Duration = INTERNET_LIMIT;
pub const ROUTER_LIMIT: Duration = BACK_LIMIT;
/// How soon a wait ends that nobody wants any more.
const STOP_EVERY: Duration = Duration::from_millis(200);
/// What an app that was opened again still looks at, however late it is.
const LAST_LOOK: Duration = seconds(30);
/// After this long on another network the person is asked to join theirs again.
const JOIN_AFTER: Duration = seconds(60);
/// If nobody looked for this long, the router may have come and gone unseen: Android
/// lets an app sleep that isn't on the screen.
const UNSEEN: Duration = Duration::from_secs(if cfg!(test) { 5 } else { 20 });
/// A restart that was cut off longer ago than this isn't watched any more.
const TOO_OLD: Duration = Duration::from_secs(10 * 60);
/// How long after its restart a router that is seen again was still "just restarted".
const LATE: Duration = Duration::from_secs(30 * 60);
/// How long a line gets to come back after a reconnect. A login at the company takes a while.
const LINE_AGAIN: Duration = seconds(90);
/// The servers that a router hands out instead of ones that don't answer.
pub const PUBLIC_DNS: [std::net::Ipv4Addr; 2] =
    [std::net::Ipv4Addr::new(1, 1, 1, 1), std::net::Ipv4Addr::new(8, 8, 8, 8)];
/// A Wi-Fi that changes its channel is gone for some seconds, and then the phone joins it again.
const CHANNEL_SETTLES: Duration = seconds(8);
const CHANNEL_LIMIT: Duration = seconds(90);
/// How long one router keeps the channel that the app gave it, or a worse one is left alone.
const CHANNEL_REST: Duration = Duration::from_secs(7 * 24 * 3600);
/// How long to look whether a slow connection is faster after a restart. Each look costs 2 MB.
const SLOW_LIMIT: Duration = seconds(30);
/// So often in 24 hours the app restarts one router.
const MAX_RESTARTS: usize = 2;
/// So often in 24 hours it signs in without getting in. Some routers lock after 5.
const MAX_MISSED: usize = 3;
/// How long it leaves a router alone that said that it's locked.
const LOCKED_HOURS: i64 = 2;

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
    /// The address of the phone's Wi-Fi. Where the person has allowed it, the app does the taps there itself.
    Address,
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
            Screen::Address => "address",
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
            Screen::WifiList | Screen::Address => "visit_wifi",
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
    /// It's on another network.
    Elsewhere,
    /// Behind a VPN, so nothing can be said about the router.
    Vpn,
    /// On its Wi-Fi, but the router doesn't answer.
    Silent,
    /// It answers, and it's the same one.
    Back,
}

/// The router that is restarted, and where it is.
#[derive(Clone, Debug, PartialEq)]
pub struct Known {
    pub gateway: String,
    /// `scan["router"]` without its evidence, and with a field `key`: `router::key()`.
    pub router: Value,
    /// The number of the network it has to be on, `scan["phone"]["network"]`. Null if it
    /// doesn't matter: a phone that joins again gets a new number.
    pub network: Value,
}

/// What is done in the router after one sign-in.
pub enum Job<'a> {
    Look,
    /// Reads the settings, for the backup.
    Snapshot,
    Reconnect,
    Dns(router::Dns<'a>),
    Channel(router::Channel<'a>),
    Switch(router::Turn<'a>),
}

impl Job<'_> {
    /// Where the details of the fix keep what it changes.
    fn key(&self) -> &'static str {
        match self {
            Job::Channel(_) => "channel",
            Job::Switch(Turn::Use(switch) | Turn::Back { switch, .. }) => switch_key(*switch),
            _ => "dns",
        }
    }
}

fn switch_key(switch: Switch) -> &'static str {
    match switch {
        Switch::Wps => "wps",
        Switch::Dhcp => "dhcp",
    }
}

/// What became of it.
#[derive(Clone, Debug, PartialEq)]
pub enum Did {
    /// How the line is, as `router::look_inside` says it.
    Told(Value),
    Line(Again),
    Dns(ChangeEnd),
    Channel(ChangeEnd),
    Switch(ChangeEnd),
}

/// How good the phone's Wi-Fi is right now.
#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct Quality {
    pub channel: Option<u8>,
    /// Of some pings to the router, in percent.
    pub loss: Option<f64>,
    pub jitter_ms: Option<f64>,
    /// None if nobody asked for it.
    pub mbps: Option<f64>,
}

impl Quality {
    /// Slow or dropping, with the numbers of A2's rule `wifi_crowded`. None if the router doesn't
    /// answer to a ping at all: then nobody knows.
    pub fn suffers(&self) -> Option<bool> {
        self.loss.filter(|loss| *loss < 100.0)?;
        Some(self.drops() || self.stumbles() || self.crawls())
    }
    fn drops(&self) -> bool {
        self.loss.is_some_and(|loss| loss >= 10.0)
    }
    fn stumbles(&self) -> bool {
        self.jitter_ms.is_some_and(|jitter| jitter > 30.0)
    }
    fn crawls(&self) -> bool {
        self.mbps.is_some_and(|mbps| mbps < 5.0)
    }

    /// Whether what was bad before is at least a third better now, and nothing is worse. A little
    /// more or less is only chance.
    fn is_better_than(&self, before: &Quality) -> bool {
        let pair = |one: fn(&Quality) -> Option<f64>| one(self).zip(one(before));
        let (loss, jitter, speed) = (pair(|q| q.loss), pair(|q| q.jitter_ms), pair(|q| q.mbps));
        let less = |both: Option<(f64, f64)>| both.is_some_and(|(now, then)| now <= then * 2.0 / 3.0);
        let helped = before.drops() && less(loss)
            || before.stumbles() && less(jitter)
            || before.crawls() && less(speed.map(|(now, then)| (then, now)));
        helped && loss.is_some() && !self.is_worse_than(before)
    }

    /// Whether something is clearly worse now. What nobody knows isn't.
    fn is_worse_than(&self, before: &Quality) -> bool {
        let pair = |one: fn(&Quality) -> Option<f64>| one(self).zip(one(before));
        pair(|q| q.loss).is_some_and(|(now, then)| now > then + 5.0)
            || pair(|q| q.jitter_ms).is_some_and(|(now, then)| now > then + (then / 3.0).max(10.0))
            || pair(|q| q.mbps).is_some_and(|(now, then)| now < then * 2.0 / 3.0)
    }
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
    /// One login and one restart, see `router::restart`. `signs_in` is called right before
    /// the password is sent. If it says no, nothing is sent, and the result is `Stopped`.
    fn restart_router(
        &self,
        _: &Known,
        _: &Login,
        _signs_in: &dyn Fn() -> bool,
        _signed_in: &dyn Fn() -> bool,
    ) -> Result<(), Trouble> {
        Err(Trouble::NotUnderstood)
    }
    /// The same for the other jobs in the router. `signed_in` gets what has to be saved
    /// before anything is changed, or null.
    fn in_router(
        &self,
        _: &Known,
        _: &Login,
        _: &Job,
        _signs_in: &dyn Fn() -> bool,
        _signed_in: &dyn Fn(&Value) -> bool,
    ) -> Result<Did, Trouble> {
        Err(Trouble::NotUnderstood)
    }
    /// One look at whether that router is there.
    fn router_state(&self, _: &Known) -> RouterState {
        RouterState::Away
    }
    /// How good the Wi-Fi is. `speed`: also load something from the internet.
    fn quality(&self, _speed: bool) -> Option<Quality> {
        None
    }
    /// The channel of the Wi-Fi where the phone is now.
    fn channel(&self) -> Option<u8> {
        None
    }
    /// The number of the network where this is now, as `Known` has it.
    fn network_number(&self) -> Value {
        Value::Null
    }
    /// Whether the screen has to stay on, so that Android doesn't let the app sleep.
    fn awake(&self, _on: bool) {}
    /// A clock that only goes forward but may stand still in a phone's sleep, and one
    /// that a person can set.
    fn now(&self) -> (Instant, SystemTime) {
        (Instant::now(), SystemTime::now())
    }
    fn nap(&self, time: Duration) {
        std::thread::sleep(time);
    }
    /// The same computer for another thread, so that nobody has to wait for a look at it that
    /// isn't wanted any more.
    fn another(&self) -> Option<Box<dyn Computer + Send>> {
        None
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

/// Why the last thing that the app wanted to do in this router didn't happen, if it didn't.
/// `key` is `router::key()`. Each of them notes that in its details as `router.key`, and how
/// it ended as `reason`.
pub fn last_trouble(cache: &Cache, key: &str) -> Result<Option<Trouble>, String> {
    let restarts = cache.fixes(None, 200)?.into_iter().filter(is_in_router);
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
    /// A3 does something else in the router. Only on a phone, and never as the first button.
    Router,
}

/// The actions' names in A6.
pub const RESTART_ROUTER: &str = "restart_router";
/// Only looks, so it's no repair and no offer. The auto fix run does it first.
pub const LOOK_ROUTER: &str = "look_router";
pub const RECONNECT_LINE: &str = "reconnect_line";
pub const ROUTER_DNS: &str = "router_dns";
/// Puts the router's earlier DNS back.
pub const ROUTER_DNS_BACK: &str = "router_dns_back";
/// Another channel for the router's 2.4 GHz Wi-Fi, and the earlier one again.
pub const WIFI_CHANNEL: &str = "wifi_channel";
pub const WIFI_CHANNEL_BACK: &str = "wifi_channel_back";
/// Switches the router's WPS off, and on again.
pub const WPS_OFF: &str = "wps_off";
pub const WPS_OFF_BACK: &str = "wps_off_back";
/// Lets the router give out addresses, and not any more.
pub const ROUTER_DHCP: &str = "router_dhcp";
pub const ROUTER_DHCP_BACK: &str = "router_dhcp_back";
/// Where A6 keeps the routers' settings, and when signing in for them failed: `[{"key", "misses": [{"at", "reason"}]}]`.
pub const BACKUPS: &str = "backups";
/// All that signs in to the router.
pub const IN_ROUTER: [&str; 11] = [
    RESTART_ROUTER,
    LOOK_ROUTER,
    RECONNECT_LINE,
    ROUTER_DNS,
    ROUTER_DNS_BACK,
    WIFI_CHANNEL,
    WIFI_CHANNEL_BACK,
    WPS_OFF,
    WPS_OFF_BACK,
    ROUTER_DHCP,
    ROUTER_DHCP_BACK,
];
/// The repairs of small things, about which nobody notices more than some seconds without Wi-Fi.
/// These may also be done by themselves, see `small_is_due`.
pub const SMALL: [&str; 2] = [WIFI_CHANNEL, WPS_OFF];

/// A setting of the router that the app can change, and how it goes back.
struct Setting {
    action: &'static str,
    back: &'static str,
    /// Where the details of the fix keep the old value and ours.
    key: &'static str,
    /// The step that puts it back, for A6.
    what: &'static str,
    /// How that can end: it's back, somebody else changed it, nobody knows.
    ends: [&'static str; 3],
}

const SETTINGS: [Setting; 4] = [
    Setting {
        action: ROUTER_DNS,
        back: ROUTER_DNS_BACK,
        key: "dns",
        what: "Put the earlier DNS servers back in the router",
        ends: [DNS_BACK, DNS_OTHER, DNS_UNKNOWN],
    },
    Setting {
        action: WIFI_CHANNEL,
        back: WIFI_CHANNEL_BACK,
        key: "channel",
        what: "Put the earlier Wi-Fi channel back in the router",
        ends: [CHANNEL_BACK, CHANNEL_OTHER, CHANNEL_UNKNOWN],
    },
    Setting {
        action: WPS_OFF,
        back: WPS_OFF_BACK,
        key: "wps",
        what: "Switch WPS on again in the router",
        ends: [SWITCH_BACK, SWITCH_OTHER, SWITCH_UNKNOWN],
    },
    Setting {
        action: ROUTER_DHCP,
        back: ROUTER_DHCP_BACK,
        key: "dhcp",
        what: "Switch the router's address server off again",
        ends: [SWITCH_BACK, SWITCH_OTHER, SWITCH_UNKNOWN],
    },
];

/// The switch that an action turns.
fn switch_of(action: &str) -> Option<Switch> {
    match action {
        WPS_OFF | WPS_OFF_BACK => Some(Switch::Wps),
        ROUTER_DHCP | ROUTER_DHCP_BACK => Some(Switch::Dhcp),
        _ => None,
    }
}

/// The action that puts back what this one changed in the router.
pub fn way_back(action: &str) -> Option<&'static str> {
    SETTINGS.iter().find(|setting| setting.action == action).map(|setting| setting.back)
}

fn is_in_router(fix: &Fix) -> bool {
    IN_ROUTER.contains(&fix.action.as_str())
}

/// How long a restart takes everybody off the internet, as the person is told.
const RESTART_SECONDS: u32 = 180;
/// And a reconnect.
const LINE_SECONDS: u32 = 60;
/// And another channel: only the Wi-Fi itself is gone.
const CHANNEL_SECONDS: u32 = 30;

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
    let allowed = can_restart(os, verdict, scan);
    let restart =
        Offer { action: RESTART_ROUTER, button: Button::Restart, needs_password: true, offline_s: RESTART_SECONDS };
    let others = [
        (RECONNECT_LINE, LINE_SECONDS, can_reconnect(rule, scan) && blocked.is_none()),
        (ROUTER_DNS, RESTART_SECONDS, can_set_dns(rule, scan) && blocked.is_none()),
        (WIFI_CHANNEL, CHANNEL_SECONDS, can_set_channel(rule, scan) && blocked.is_none()),
    ];
    let others = others.into_iter().filter(|(.., can)| allowed && *can).map(|(action, offline_s, _)| Offer {
        action,
        button: Button::Router,
        needs_password: true,
        offline_s,
    });
    // These don't depend on a fault, and a router that was restarted twice can take them too.
    let may = may_enter(os, scan) && [None, Some("twice")].contains(&blocked);
    let quiet = rule == "wifi_channel_recommendation" && channels(scan).is_some();
    let small = [
        (WIFI_CHANNEL, CHANNEL_SECONDS, quiet && router::can_set_channel(&scan["router"])),
        (WPS_OFF, CHANNEL_SECONDS, rule == "wps_enabled" && router::can_turn(&scan["router"], Switch::Wps)),
        (ROUTER_DHCP, CHANNEL_SECONDS, can_give_addresses(verdict, scan)),
    ];
    let small = small.into_iter().filter(|(.., can)| may && *can).map(|(action, offline_s, _)| Offer {
        action,
        button: Button::Router,
        needs_password: true,
        offline_s,
    });
    own.into_iter().chain((allowed && blocked.is_none()).then_some(restart)).chain(others).chain(small).collect()
}

/// Whether the router should give out addresses: it doesn't, and nobody else did for this phone,
/// whose address was typed in. Two that give them out would break the network.
fn can_give_addresses(verdict: &Value, scan: &Value) -> bool {
    verdict["card"] == "dhcp_off"
        && scan["phone"]["link"]["fixed_address"] == true
        && router::can_turn(&scan["router"], Switch::Dhcp)
}

/// Whether ending and starting the line can help. Not if plain addresses are reached: then
/// it's up.
fn can_reconnect(rule: &str, scan: &Value) -> bool {
    rule == "internet_unreachable" && router::can_reconnect(&scan["router"])
}

/// Whether another DNS in the router can help: the internet is reached and only names fail,
/// and the phone asks the router which DNS to use.
fn can_set_dns(rule: &str, scan: &Value) -> bool {
    rule == "dns_not_resolving"
        && scan["internet"]["reachable"] == true
        && scan["phone"]["link"]["fixed_address"] != true
        && router::can_set_dns(&scan["router"])
}

/// Whether another channel can help: the phone's own one is crowded, and its Wi-Fi suffers. Never
/// a try for anything else. `had_channel` says whether it's too soon.
fn can_set_channel(rule: &str, scan: &Value) -> bool {
    rule == "wifi_crowded" && channels(scan).is_some() && router::can_set_channel(&scan["router"])
}

/// The channel that the phone is on, and the quieter one of 1, 6 and 11.
fn channels(scan: &Value) -> Option<(u8, u8)> {
    let wifi = &scan["wifi_connection"];
    let number = |value: &Value| value.as_u64().and_then(|n| u8::try_from(n).ok());
    let best = number(&scan["channel_recommendation"]["2.4ghz"]["recommended_channel"])?;
    let ours = number(&wifi["channel"]).filter(|n| wifi["band"] == "2.4 GHz" && (1..=14).contains(n))?;
    (router::CHANNELS.contains(&best) && best != ours).then_some((ours, best))
}

/// Whether the app has changed the channel of this check's router in the last 7 days.
pub fn had_channel(cache: &Cache, scan: &Value) -> Result<bool, String> {
    let now = SystemTime::now();
    let nothing_happened =
        |f: &Fix| [Trouble::Refused, Trouble::Stopped].iter().any(|t| f.details["reason"] == t.name());
    Ok(cache.fixes(None, 200)?.iter().any(|f| {
        f.action == WIFI_CHANNEL
            && age(text(&f.details, "sent_at"), now).is_some_and(|age| age < CHANNEL_REST)
            && !nothing_happened(f)
            && is_about(f, scan)
    }))
}

/// Whether one of the `SMALL` repairs may be done by itself now: not if it was tried on this check's
/// router in the last 7 days, and never again once the person has put it back.
pub fn small_is_due(cache: &Cache, scan: &Value, action: &str) -> Result<bool, String> {
    let now = SystemTime::now();
    let tried = |f: &Fix| age(&f.started_at, now).is_none_or(|age| age < CHANNEL_REST);
    let same = |f: &&Fix| f.action == action && is_about(f, scan);
    Ok(SMALL.contains(&action) && !cache.fixes(None, 200)?.iter().filter(same).any(|f| f.status == UNDONE || tried(f)))
}

/// A2's cards for which a restart helps nothing, but what stands in the router can say why.
const LOOK_FOR: [&str; 2] = ["device_cant_join", "drops_any"];

/// Whether the app may sign in to this router to look how its line is. `blocked` as in `offers`.
pub fn can_look(os: Os, verdict: &Value, scan: &Value, blocked: Option<&str>) -> bool {
    (verdict["restart"] == true || LOOK_FOR.iter().any(|card| verdict["card"] == *card)) && may_look(os, scan, blocked)
}

/// The same for any problem: the router is the person's own, known, and hasn't refused lately.
pub fn may_look(os: Os, scan: &Value, blocked: Option<&str>) -> bool {
    may_enter(os, scan) && [None, Some("twice")].contains(&blocked) && router::can_look(&scan["router"])
}

/// Whether the app may restart this router for this problem: on the person's own Wi-Fi,
/// that has a password, and a router that it knows. Says nothing about the limits.
pub fn can_restart(os: Os, verdict: &Value, scan: &Value) -> bool {
    verdict["restart"] == true && may_enter(os, scan)
}

/// Whether a password may be sent to this router from here.
fn may_enter(os: Os, scan: &Value) -> bool {
    let phone = &scan["phone"];
    os == Os::Android
        && scan["router"]["supported"] == true
        && phone["checked"] == "wifi"
        && wifi_has_password(phone) != Some(false)
        && ![&phone["vpn"], &phone["metered"]].iter().any(|v| **v == true)
}

/// Whether the Wi-Fi has a password. Without one anybody near could read the router's.
/// `phone` is what Android says: `scan["phone"]`, or fresh facts. None: before version 12
/// Android tells nobody, so the person is told. Later ones do tell, and there only a clear
/// answer counts.
pub fn wifi_has_password(phone: &Value) -> Option<bool> {
    match phone["wifi"]["open"].as_bool() {
        Some(open) => Some(!open),
        None if phone["api"].as_i64().is_some_and(|api| api < 31) => None,
        None => Some(false),
    }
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
        "phone_not_connected" | "phone_on_mobile_data" => Screen::WifiList,
        "phone_fixed_address" => Screen::Address,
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
        Button::Restart | Button::Router => return None,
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
    /// A look at the router's line, which changes nothing.
    Looked,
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
            Status::Looked => "looked",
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
    /// A router restarts: what is going on, for how many seconds since it was sent (0
    /// before that), and whether the person has to join their Wi-Fi again.
    Restart {
        step: RestartStep,
        since: u64,
        join: bool,
    },
    /// Something the person should know about.
    Note(&'a str),
}

/// How far the restart of a router is.
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum RestartStep {
    SigningIn,
    Restarting,
    Back,
    /// No restart: its Wi-Fi goes to another channel.
    Moving,
}

impl RestartStep {
    pub const ALL: [RestartStep; 4] =
        [RestartStep::SigningIn, RestartStep::Restarting, RestartStep::Back, RestartStep::Moving];

    /// For the page.
    pub fn name(self) -> &'static str {
        match self {
            RestartStep::SigningIn => "signing_in",
            RestartStep::Restarting => "restarting",
            RestartStep::Back => "back",
            RestartStep::Moving => "moving",
        }
    }
}

/// How a restart can end that was sent, in the words that A6 keeps and A5 explains. One
/// that wasn't sent ends with a word of `Trouble`, or with `CUT_OFF` too.
pub const RESTART_ENDS: [&str; 9] =
    [SOLVED, WORKS, NO_INTERNET, STILL_SLOW, NOT_BACK, OTHER_NETWORK, VPN_ON, STILL_ON, CUT_OFF];
/// The same for the other things in the router, besides those.
pub const ROUTER_ENDS: [&str; 17] = [
    LOOKED,
    LINE_BACK,
    LINE_STILL_DOWN,
    DNS_BACK,
    DNS_LEFT,
    DNS_UNKNOWN,
    DNS_OTHER,
    CHANNEL_BETTER,
    CHANNEL_BACK,
    CHANNEL_LEFT,
    CHANNEL_UNKNOWN,
    CHANNEL_OTHER,
    CHANNEL_QUIETER,
    SWITCHED,
    SWITCH_BACK,
    SWITCH_UNKNOWN,
    SWITCH_OTHER,
];
pub const LOOKED: &str = "looked";
/// The line was ended and started, and the internet is back.
pub const LINE_BACK: &str = "line_back";
pub const LINE_STILL_DOWN: &str = "line_still_down";
/// The new DNS didn't help, and the earlier one is back in the router.
pub const DNS_BACK: &str = "dns_back";
/// It didn't help, or nobody knows, and the new one is still in the router.
pub const DNS_LEFT: &str = "dns_left";
/// The router didn't say what it has now.
pub const DNS_UNKNOWN: &str = "dns_unknown";
/// Somebody changed it again since, so it was left alone.
pub const DNS_OTHER: &str = "dns_other";
/// The Wi-Fi is better on the other channel.
pub const CHANNEL_BETTER: &str = "channel_better";
/// It isn't, and the earlier channel is back.
pub const CHANNEL_BACK: &str = "channel_back";
/// It isn't, or nobody knows, and the router still has the other channel.
pub const CHANNEL_LEFT: &str = "channel_left";
/// The router didn't say which one it has now.
pub const CHANNEL_UNKNOWN: &str = "channel_unknown";
pub const CHANNEL_OTHER: &str = "channel_other";
/// The Wi-Fi was fine, and is on a quieter channel now.
pub const CHANNEL_QUIETER: &str = "channel_quieter";
/// The switch in the router is where the app wanted it.
pub const SWITCHED: &str = "switched";
/// It's as it was before the app.
pub const SWITCH_BACK: &str = "switch_back";
/// The router didn't say how it is now.
pub const SWITCH_UNKNOWN: &str = "switch_unknown";
pub const SWITCH_OTHER: &str = "switch_other";
pub const SOLVED: &str = "solved";
/// It works again, but nobody knows whether the router was restarted at all.
pub const WORKS: &str = "works";
pub const NO_INTERNET: &str = "no_internet";
/// The same for a problem that was never "no internet".
pub const STILL_SLOW: &str = "still_slow";
/// Those problems.
const SLOW: [&str; 3] = ["throughput_critically_low", "gateway_high_latency", "wifi_crowded"];
pub const NOT_BACK: &str = "not_back";
pub const OTHER_NETWORK: &str = "other_network";
pub const VPN_ON: &str = "vpn_on";
pub const STILL_ON: &str = "still_on";
pub const CUT_OFF: &str = "cut_off";
/// Why the button is missing, as `blocked` says it.
pub const BLOCKED: [&str; 4] = ["twice", "tries", "locked", NOT_BACK];

impl std::fmt::Display for Progress<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        match self {
            Progress::Checking => f.write_str("Checking whether the problem is still there..."),
            Progress::CheckingAgain => f.write_str("Checking whether it's solved..."),
            Progress::Doing(step) => write!(f, "{}...", step.what),
            Progress::Waiting(true) => f.write_str("Waiting for the connection to come back..."),
            Progress::Waiting(false) => f.write_str("Waiting for the connection to come up..."),
            Progress::Restart { step, .. } => write!(f, "The router: {}...", step.name().replace('_', " ")),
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
    /// Whether the person doesn't want to wait any longer. Only the auto fix run has that.
    pub stop: &'a dyn Fn() -> bool,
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

    /// Restarts the router, after a yes and with its password. Returns how it ended, and
    /// the word for it (`RESTART_ENDS` or `Trouble`). `accepted` is called once the router
    /// took the password, whatever comes then.
    ///
    /// One login, one restart, never a second try. If A6 can't note that one of them is
    /// about to be sent, it isn't sent.
    pub fn restart_router(
        &self,
        finding: &Value,
        scan: &Value,
        login: &Login,
        accepted: &dyn Fn(),
    ) -> Result<(Status, &'static str), String> {
        if let Some(end) = self.not_now(finding) {
            return Ok(end);
        }
        let known = known(scan);
        let _awake = Awake::new(self.pc);
        let mut try_it = self.sign_in(RESTART_ROUTER, "Restart the router", finding, known, login, None, accepted)?;
        match try_it.did {
            Err(reason) => Ok((Status::Failed, reason)),
            Ok(_) => Ok(self.watch_from_now(&mut try_it, finding)),
        }
    }

    /// Looks how the router's line is, after a yes. What it says stands in the result, and
    /// A6 keeps it. Changes nothing.
    pub fn look_router(
        &self,
        finding: &Value,
        scan: &Value,
        login: &Login,
        accepted: &dyn Fn(),
    ) -> Result<Result<Value, &'static str>, String> {
        let _awake = Awake::new(self.pc);
        let job = Some(Job::Look);
        let mut try_it =
            self.sign_in(LOOK_ROUTER, "Look how the router's line is", finding, known(scan), login, job, accepted)?;
        let told = match try_it.did {
            Ok(Did::Told(ref told)) => told.clone(),
            Err(reason) => return Ok(Err(reason)),
            Ok(_) => return Ok(Err(Trouble::NotUnderstood.name())),
        };
        // What it said isn't saved here: A2 keeps its words for it.
        self.end_restart(try_it.id, &mut try_it.details, Status::Looked, LOOKED);
        Ok(Ok(told))
    }

    /// Reads the router's settings for the backup, with the password that the person saved for it. It changes
    /// nothing, so A6 keeps no fix of it. One sign-in, never a second try.
    pub fn back_up_router(&self, scan: &Value, login: &Login) -> Result<Value, Trouble> {
        let on = |_: &Value| !(self.stop)();
        match self.pc.in_router(&known(scan), login, &Job::Snapshot, &|| !(self.stop)(), &on)? {
            Did::Told(told) => Ok(told),
            _ => Err(Trouble::NotUnderstood),
        }
    }

    /// Ends the router's line and starts it again, after a yes. Changes no setting.
    pub fn reconnect_line(
        &self,
        finding: &Value,
        scan: &Value,
        login: &Login,
        accepted: &dyn Fn(),
    ) -> Result<(Status, &'static str), String> {
        if let Some(end) = self.not_now(finding) {
            return Ok(end);
        }
        let _awake = Awake::new(self.pc);
        let job = Some(Job::Reconnect);
        let what = "End the router's line and start it again";
        let mut try_it = self.sign_in(RECONNECT_LINE, what, finding, known(scan), login, job, accepted)?;
        match try_it.did {
            Err(reason) => Ok((Status::Failed, reason)),
            // Starting the line failed, so the router restarts.
            Ok(Did::Line(Again::Restart)) => {
                try_it.details["restarted"] = json!(true);
                Ok(self.watch_from_now(&mut try_it, finding))
            }
            Ok(_) => {
                let (status, reason) = self.line_again(finding, &try_it.known);
                self.end_restart(try_it.id, &mut try_it.details, status, reason);
                Ok((status, reason))
            }
        }
    }

    /// Lets the router hand out DNS servers that answer, after a yes, and puts the earlier
    /// ones back if that didn't help. What was there is noted in A6 before anything is sent.
    pub fn router_dns(
        &self,
        finding: &Value,
        scan: &Value,
        login: &Login,
        accepted: &dyn Fn(),
    ) -> Result<(Status, &'static str), String> {
        if let Some(end) = self.not_now(finding) {
            return Ok(end);
        }
        // No use without one that answers from here. That one comes first.
        let all = PUBLIC_DNS.map(|ip| ip.to_string());
        let working = self.unless_stopped(move |pc| pc.working_dns(&all)).unwrap_or_default();
        let [one, two] = PUBLIC_DNS;
        let servers = match (working.contains(&one.to_string()), working.contains(&two.to_string())) {
            (true, _) => [one, two],
            (false, true) => [two, one],
            _ => return Ok((Status::Failed, Trouble::NotPossible.name())),
        };
        let _awake = Awake::new(self.pc);
        let job = Some(Job::Dns(Dns::Use(servers)));
        let what = "Change the DNS servers in the router";
        let mut try_it = self.sign_in(ROUTER_DNS, what, finding, known(scan), login, job, accepted)?;
        let end = match &try_it.did {
            Err(reason) => return Ok((Status::Failed, reason)),
            Ok(Did::Dns(ChangeEnd::Done { restarts })) => *restarts,
            Ok(Did::Dns(ChangeEnd::Back)) => {
                self.end_restart(try_it.id, &mut try_it.details, Status::RolledBack, DNS_BACK);
                return Ok((Status::RolledBack, DNS_BACK));
            }
            Ok(_) => {
                self.end_restart(try_it.id, &mut try_it.details, Status::UndoFailed, DNS_UNKNOWN);
                return Ok((Status::UndoFailed, DNS_UNKNOWN));
            }
        };
        let (status, reason) = if end {
            try_it.details["restarted"] = json!(true);
            try_it.details["phase"] = json!("waiting");
            let _ = self.cache.note_fix(try_it.id, &try_it.details);
            let start = self.pc.now().0;
            self.watch_restart(try_it.id, finding, &try_it.known, &mut try_it.details, start, Duration::ZERO, false)
        } else {
            try_it.details["restarted"] = json!(false);
            let _ = self.cache.note_fix(try_it.id, &try_it.details);
            // A phone asks for the DNS only when it joins, and only a person can do that.
            self.rejoined(finding, &try_it.known)
        };
        // Not back, or on another network: nobody can tell, and nobody can sign in.
        let unhelpful = matches!(reason, NO_INTERNET | STILL_ON);
        if !unhelpful || (self.stop)() {
            self.end_restart(try_it.id, &mut try_it.details, status, reason);
            return Ok((status, reason));
        }
        // Noted first as "still in the router", so that there's a way back whatever comes.
        self.end_restart(try_it.id, &mut try_it.details, Status::Unconfirmed, DNS_LEFT);
        let (back, reason) =
            self.back_to(try_it.id, finding, &try_it.details, &known_now(&try_it.known, self.pc), login, &|| {})?;
        Ok(match back {
            Status::Fixed => (Status::NoHelp, DNS_BACK),
            _ if reason == DNS_OTHER => (Status::NoHelp, DNS_OTHER),
            _ => (Status::Unconfirmed, DNS_LEFT),
        })
    }

    /// Moves the router's 2.4 GHz Wi-Fi to the quieter channel of 1, 6 and 11, after a yes. Keeps it
    /// only if the Wi-Fi is clearly better there. What was there is noted in A6 before
    /// anything is sent.
    pub fn wifi_channel(
        &self,
        finding: &Value,
        scan: &Value,
        login: &Login,
        accepted: &dyn Fn(),
    ) -> Result<(Status, &'static str), String> {
        let Some((from, to)) = channels(scan).filter(|_| !had_channel(self.cache, scan).unwrap_or(true)) else {
            return Ok((Status::Failed, Trouble::NotPossible.name()));
        };
        let _awake = Awake::new(self.pc);
        (self.say)(Progress::Checking);
        // To load something costs megabytes, so only if the speed is what was wrong.
        let before = self.quality(scan["throughput"]["mbps"].as_f64().is_some_and(|mbps| mbps < 5.0));
        let before = match before {
            _ if (self.stop)() => return Ok((Status::Failed, CUT_OFF)),
            Some(now) if now.channel.is_none_or(|channel| channel == from) => now,
            _ => return Ok((Status::Failed, Trouble::Stopped.name())),
        };
        // Nothing is wrong then, and it only moves before something is.
        let calm = is_calm(finding);
        match before.suffers() {
            _ if calm => {}
            None => return Ok((Status::Failed, Trouble::Stopped.name())),
            Some(false) => return Ok((Status::AlreadyGone, SOLVED)),
            Some(true) => {}
        }
        let job = Some(Job::Channel(Channel::Use { from, to }));
        let what = "Change the channel of the router's Wi-Fi";
        let mut try_it = self.sign_in(WIFI_CHANNEL, what, finding, known(scan), login, job, accepted)?;
        let strange = match &try_it.did {
            Err(reason) => return Ok((Status::Failed, reason)),
            Ok(Did::Channel(ChangeEnd::Back)) => {
                self.end_restart(try_it.id, &mut try_it.details, Status::RolledBack, CHANNEL_BACK);
                return Ok((Status::RolledBack, CHANNEL_BACK));
            }
            Ok(did) => !matches!(did, Did::Channel(ChangeEnd::Done { .. })),
        };
        let end = match self.wifi_returns(&try_it.known, Some(to)) {
            Err(why) => Some((Status::Unconfirmed, why)),
            Ok(_) if strange => None,
            // On another channel, or in its other band: nobody can tell whether ours is better.
            Ok(Some(channel)) if channel != to => None,
            Ok(_) => {
                (self.say)(Progress::CheckingAgain);
                let now = self.quality(before.mbps.is_some());
                let better = now.is_some_and(|now| now.is_better_than(&before));
                let fine = calm && now.is_some_and(|now| !now.is_worse_than(&before));
                let good = if better { Some(CHANNEL_BETTER) } else { fine.then_some(CHANNEL_QUIETER) };
                good.map(|reason| (Status::Fixed, reason))
            }
        };
        let end = end.or((self.stop)().then_some((Status::Unconfirmed, CUT_OFF)));
        if let Some((status, reason)) = end {
            self.end_restart(try_it.id, &mut try_it.details, status, reason);
            return Ok((status, reason));
        }
        // Noted first as "still in the router", so that there's a way back whatever comes.
        self.end_restart(try_it.id, &mut try_it.details, Status::Unconfirmed, CHANNEL_LEFT);
        let now = known_now(&try_it.known, self.pc);
        let (back, reason) = self.back_to(try_it.id, finding, &try_it.details, &now, login, &|| {})?;
        if back == Status::Fixed {
            // What comes next needs the Wi-Fi again.
            let _ = self.wifi_returns(&now, None);
        }
        Ok(match back {
            Status::Fixed => (Status::NoHelp, CHANNEL_BACK),
            _ if reason == CHANNEL_OTHER => (Status::NoHelp, CHANNEL_OTHER),
            _ => (Status::Unconfirmed, CHANNEL_LEFT),
        })
    }

    /// Turns a switch in the router, after a yes: `WPS_OFF` or `ROUTER_DHCP`. How it was is noted in
    /// A6 before anything is sent.
    pub fn router_switch(
        &self,
        action: &'static str,
        finding: &Value,
        scan: &Value,
        login: &Login,
        accepted: &dyn Fn(),
    ) -> Result<(Status, &'static str), String> {
        let switch = switch_of(action).ok_or("There is no such switch.")?;
        let what = match switch {
            Switch::Wps => "Switch off WPS in the router",
            Switch::Dhcp => "Let the router give out addresses",
        };
        let _awake = Awake::new(self.pc);
        let job = Some(Job::Switch(Turn::Use(switch)));
        let mut try_it = self.sign_in(action, what, finding, known(scan), login, job, accepted)?;
        let (status, reason) = match &try_it.did {
            Err(reason) => return Ok((Status::Failed, reason)),
            // Whether the other device joins now, only the person can see.
            Ok(Did::Switch(ChangeEnd::Done { .. })) if switch == Switch::Dhcp => (Status::Unconfirmed, SWITCHED),
            Ok(Did::Switch(ChangeEnd::Done { .. })) => (Status::Fixed, SWITCHED),
            Ok(Did::Switch(ChangeEnd::Back)) => (Status::RolledBack, SWITCH_BACK),
            Ok(_) => (Status::UndoFailed, SWITCH_UNKNOWN),
        };
        self.end_restart(try_it.id, &mut try_it.details, status, reason);
        // Some routers start their Wi-Fi anew after that, and what comes next needs it.
        let _ = self.wifi_returns(&try_it.known, None);
        Ok((status, reason))
    }

    fn quality(&self, speed: bool) -> Option<Quality> {
        self.unless_stopped(move |pc| pc.quality(speed)).flatten()
    }

    /// Waits until the phone is back on the Wi-Fi that is changing its channel, and returns the
    /// channel where it is then. The error says why nothing can be said about it.
    fn wifi_returns(&self, known: &Known, wanted: Option<u8>) -> Result<Option<u8>, &'static str> {
        let pc = self.pc;
        let start = pc.now().0;
        let passed = || pc.now().0.saturating_duration_since(start);
        // It gets a new number when it joins again.
        let anywhere = Known { network: Value::Null, ..known.clone() };
        let (mut hits, mut shown) = (0, None);
        let mut show = |join: bool| {
            if shown != Some(join) {
                shown = Some(join);
                (self.say)(Progress::Restart { step: RestartStep::Moving, since: passed().as_secs(), join });
            }
        };
        show(false);
        // Right after the change it's often still there for a moment.
        self.nap(CHANNEL_SETTLES);
        loop {
            let state = self.state_of(&anywhere);
            hits = if state == RouterState::Back { hits + 1 } else { 0 };
            let late = passed() >= CHANNEL_LIMIT;
            if (self.stop)() {
                return Err(CUT_OFF);
            }
            if hits >= 2 {
                let channel = self.unless_stopped(|pc| pc.channel()).flatten();
                if late || wanted.is_none() || channel.is_none() || channel == wanted {
                    return Ok(channel);
                }
            }
            if hits == 0 && late {
                return Err(unseen(state).unwrap_or(NOT_BACK));
            }
            show(unseen(state).is_some() && passed() >= JOIN_AFTER);
            self.nap(BACK_EVERY);
        }
    }

    /// Puts back what a fix changed in the router. Returns how that went: `Fixed` if it's back.
    pub fn put_back_in_router(
        &self,
        id: i64,
        scan: &Value,
        login: &Login,
        accepted: &dyn Fn(),
    ) -> Result<(Status, &'static str), String> {
        let past = self.cache.fixes(None, u32::MAX)?;
        let fix = past.iter().find(|f| f.id == id && is_left(f)).ok_or("There is nothing in a router to put back.")?;
        if !is_about(fix, scan) {
            return Ok((Status::Failed, Trouble::NotUnderstood.name()));
        }
        let _awake = Awake::new(self.pc);
        self.back_to(id, &its_finding(fix), &fix.details, &known(scan), login, accepted)
    }

    /// Signs in and writes what `details` kept. The fix `id` counts as undone then.
    fn back_to(
        &self,
        id: i64,
        finding: &Value,
        details: &Value,
        known: &Known,
        login: &Login,
        accepted: &dyn Fn(),
    ) -> Result<(Status, &'static str), String> {
        let its = SETTINGS.iter().find(|setting| details[setting.key]["old"].is_object());
        let its = its.ok_or("Nobody knows what was there before.")?;
        let (old, ours) = (details[its.key]["old"].clone(), details[its.key]["ours"].clone());
        let job = Some(match switch_of(its.action) {
            Some(switch) => Job::Switch(Turn::Back { switch, old: &old, ours: &ours }),
            None if its.action == WIFI_CHANNEL => Job::Channel(Channel::Back { old: &old, ours: &ours }),
            None => Job::Dns(Dns::Back { old: &old, ours: &ours }),
        });
        let mut try_it = self.sign_in(its.back, its.what, finding, known.clone(), login, job, accepted)?;
        let [is_back, other, unknown] = its.ends;
        let (status, reason) = match try_it.did {
            Err(reason) => return Ok((Status::Failed, reason)),
            Ok(Did::Dns(end) | Did::Channel(end) | Did::Switch(end)) => match end {
                ChangeEnd::Done { .. } => (Status::Fixed, is_back),
                ChangeEnd::Other => (Status::Failed, other),
                _ => (Status::Failed, unknown),
            },
            Ok(_) => (Status::Failed, unknown),
        };
        self.end_restart(try_it.id, &mut try_it.details, status, reason);
        if reason != unknown {
            let mut details = details.clone();
            details["reason"] = json!(reason);
            self.cache.finish_fix(id, UNDONE, &details)?;
        }
        Ok((status, reason))
    }

    /// Whether there's nothing to do about this problem any more, or nobody can tell.
    fn not_now(&self, finding: &Value) -> Option<(Status, &'static str)> {
        (self.say)(Progress::Checking);
        match self.look_at(finding) {
            _ if (self.stop)() => Some((Status::Failed, CUT_OFF)),
            Check::Gone => Some((Status::AlreadyGone, SOLVED)),
            Check::Unknown(_) => Some((Status::Failed, Trouble::Stopped.name())),
            Check::Still(_) => None,
        }
    }

    /// The one sign-in, and what is done after it. `job` is None for a restart. Everything is
    /// noted in A6 right before it's sent, and isn't sent if that fails. If it came to
    /// nothing, the fix is closed already, and `did` is the word for it.
    #[allow(clippy::too_many_arguments)]
    fn sign_in(
        &self,
        action: &'static str,
        what: &str,
        finding: &Value,
        known: Known,
        login: &Login,
        job: Option<Job>,
        accepted: &dyn Fn(),
    ) -> Result<Try, String> {
        let details = RefCell::new(json!({
            "problem": finding["summary"], "target": finding["target"], "what": what, "changes": [],
            "scan_id": self.latest_scan()?, "phase": SIGNING_IN,
            "router": known.router, "gateway": known.gateway, "network": known.network,
        }));
        let unsaved = |e: String| format!("Nothing was changed, because the start couldn't be saved first: {e}");
        let id = self
            .cache
            .start_fix(text(finding, "finding_id"), text(finding, "rule_id"), action, STARTED, &details.borrow())
            .map_err(unsaved)?;
        (self.say)(Progress::Restart { step: RestartStep::SigningIn, since: 0, join: false });

        let (let_in, not_noted) = (Cell::new(false), RefCell::new(None));
        let note = |changes: &[(&str, Value)]| {
            let mut details = details.borrow_mut();
            changes.iter().for_each(|(key, value)| details[*key] = value.clone());
            self.cache.note_fix(id, &details).map_err(|e| *not_noted.borrow_mut() = Some(e)).is_ok()
        };
        // Noted first: if nothing comes back, or the app ends, it was a try all the same.
        let signs_in = || !(self.stop)() && note(&[("login_at", json!(now_utc()))]);
        let only_looks = matches!(job, Some(Job::Look));
        let key = job.as_ref().map_or("dns", Job::key);
        let signed_in = |kept: &Value| {
            let_in.set(true);
            if (self.stop)() {
                note(&[("let_in", json!(true))]);
                return false;
            }
            if only_looks {
                return note(&[("let_in", json!(true))]);
            }
            let sends = [("let_in", json!(true)), ("phase", json!("sending")), ("sent_at", json!(now_utc()))];
            let keeps = (!kept.is_null()).then(|| (key, kept.clone()));
            note(&sends.into_iter().chain(keeps).collect::<Vec<_>>())
        };
        let did = match &job {
            None => self
                .pc
                .restart_router(&known, login, &signs_in, &|| signed_in(&Value::Null))
                .map(|()| Did::Line(Again::Restart)),
            Some(job) => self.pc.in_router(&known, login, job, &signs_in, &signed_in),
        };
        let start = self.pc.now().0;
        // Before `signed_in` these jobs already look at the line, and those come only from inside.
        let inside = [Trouble::NotPossible, Trouble::Refused, Trouble::LineOff];
        let was_in = job.is_some() && did.as_ref().is_err_and(|trouble| inside.contains(trouble));
        if let_in.get() || was_in {
            details.borrow_mut()["let_in"] = json!(true);
            accepted();
        }
        let mut details = details.into_inner();
        let did = match did {
            Ok(did) => {
                if !only_looks {
                    details["phase"] = json!("waiting");
                    // That it was sent is noted already. This only says that it left.
                    let _ = self.cache.note_fix(id, &details);
                }
                Ok(did)
            }
            Err(trouble) => {
                // The phone's network didn't change: the person had enough.
                let reason = if trouble == Trouble::Stopped && (self.stop)() { CUT_OFF } else { trouble.name() };
                self.end_restart(id, &mut details, Status::Failed, reason);
                if let Some(e) = not_noted.into_inner() {
                    return Err(unsaved(e));
                }
                Err(reason)
            }
        };
        Ok(Try { id, details, known, start, did })
    }

    /// Watches a router that was told to restart just now.
    fn watch_from_now(&self, its: &mut Try, finding: &Value) -> (Status, &'static str) {
        let (known, start) = (its.known.clone(), its.start);
        let (status, reason) =
            self.watch_restart(its.id, finding, &known, &mut its.details, start, Duration::ZERO, false);
        self.end_restart(its.id, &mut its.details, status, reason);
        (status, reason)
    }

    /// Waits for the line after a reconnect.
    fn line_again(&self, finding: &Value, known: &Known) -> (Status, &'static str) {
        (self.say)(Progress::Restart { step: RestartStep::Back, since: 0, join: false });
        let check = self.watch_line(finding, LINE_AGAIN);
        self.how_it_is(check, known, (Status::Fixed, LINE_BACK), (Status::NoHelp, LINE_STILL_DOWN))
    }

    /// Waits for the phone to join its Wi-Fi anew, which makes it take the new DNS.
    fn rejoined(&self, finding: &Value, known: &Known) -> (Status, &'static str) {
        (self.say)(Progress::Restart { step: RestartStep::Restarting, since: 0, join: true });
        let check = self.watch_line(finding, INTERNET_LIMIT);
        self.how_it_is(check, known, (Status::Fixed, SOLVED), (Status::NoHelp, STILL_ON))
    }

    fn how_it_is(
        &self,
        check: Check,
        known: &Known,
        good: (Status, &'static str),
        bad: (Status, &'static str),
    ) -> (Status, &'static str) {
        let anywhere = Known { network: Value::Null, ..known.clone() };
        match (unseen(self.state_of(&anywhere)), check) {
            _ if (self.stop)() => (Status::Unconfirmed, CUT_OFF),
            (Some(why), _) => (Status::Unconfirmed, why),
            (None, Check::Gone) => good,
            _ => bad,
        }
    }

    /// Goes on watching something that was sent to the router before the app was closed. Never
    /// sends anything again.
    pub fn resume_restart(&self, fix: &Fix) -> (Status, &'static str) {
        let finding = its_finding(fix);
        let mut details = fix.details.clone();
        let known = Known {
            gateway: text(&details, "gateway").into(),
            router: details["router"].clone(),
            network: details["network"].clone(),
        };
        let since = age(text(&details, "sent_at"), self.pc.now().1).unwrap_or_default();
        let _awake = Awake::new(self.pc);
        let start = self.pc.now().0;
        let (mut status, mut reason) = if fix.action == RECONNECT_LINE && details["restarted"] != true {
            self.line_again(&finding, &known)
        } else if fix.action == WIFI_CHANNEL {
            self.channel_again(&known, is_calm(&finding))
        } else if switch_of(&fix.action).is_some() {
            // It was sent, and only the router knows what came of it.
            (Status::Unconfirmed, self.wifi_returns(&known, None).err().unwrap_or(CUT_OFF))
        } else {
            self.watch_restart(fix.id, &finding, &known, &mut details, start, since, true)
        };
        // Without a password it can't be put back now.
        if fix.action == ROUTER_DNS && matches!(reason, NO_INTERNET | STILL_ON) {
            (status, reason) = (Status::Unconfirmed, DNS_LEFT);
        }
        self.end_restart(fix.id, &mut details, status, reason);
        (status, reason)
    }

    /// After a change of the channel that the end of the app cut off. How it was before, nobody
    /// knows any more, so only a Wi-Fi that's good now counts as better.
    fn channel_again(&self, known: &Known, calm: bool) -> (Status, &'static str) {
        if let Err(why) = self.wifi_returns(known, None) {
            return (Status::Unconfirmed, why);
        }
        match self.quality(true).and_then(|now| now.suffers()) {
            _ if (self.stop)() => (Status::Unconfirmed, CUT_OFF),
            Some(false) => (Status::Fixed, if calm { CHANNEL_QUIETER } else { CHANNEL_BETTER }),
            _ => (Status::Unconfirmed, CHANNEL_LEFT),
        }
    }

    fn end_restart(&self, id: i64, details: &mut Value, status: Status, reason: &str) {
        details["reason"] = json!(reason);
        if let Err(e) = self.cache.finish_fix(id, status.name(), details) {
            (self.say)(Progress::Note(&format!("The result couldn't be saved: {e}")));
        }
    }

    /// Waits for a line that may come back by itself. Changes nothing. Gone: the problem is over.
    pub fn watch_line(&self, finding: &Value, limit: Duration) -> Check {
        let _awake = Awake::new(self.pc);
        let end = self.pc.now().0 + limit;
        loop {
            let check = self.look_at(finding);
            if matches!(check, Check::Gone) || self.pc.now().0 >= end || (self.stop)() {
                return check;
            }
            self.nap(INTERNET_EVERY);
        }
    }

    /// Waits for a router that is starting. Changes nothing. Whether it answers now, or the problem
    /// is over: only the routers that the app can restart can be asked directly.
    pub fn watch_router(&self, finding: &Value, scan: &Value, limit: Duration) -> bool {
        let _awake = Awake::new(self.pc);
        let anywhere = Known { network: Value::Null, ..known(scan) };
        let end = self.pc.now().0 + limit;
        let mut hits = 0;
        loop {
            hits = if self.state_of(&anywhere) == RouterState::Back { hits + 1 } else { 0 };
            if hits >= 2 || hits == 0 && matches!(self.look_at(finding), Check::Gone) {
                return true;
            }
            if self.pc.now().0 >= end || (self.stop)() {
                return false;
            }
            self.nap(BACK_EVERY);
        }
    }

    /// Why nothing can be said about this check's router from where the phone is now, if so:
    /// `OTHER_NETWORK` or `VPN_ON`.
    pub fn is_away(&self, scan: &Value) -> Option<&'static str> {
        unseen(self.state_of(&Known { network: Value::Null, ..known(scan) }))
    }

    /// Does `part` on a thread of its own if it can, and doesn't wait for it after a `stop`.
    fn unless_stopped<T: Send + 'static>(&self, part: impl FnOnce(&dyn Computer) -> T + Send + 'static) -> Option<T> {
        let Some(pc) = self.pc.another() else { return Some(part(self.pc)) };
        let (send, receive) = std::sync::mpsc::channel();
        std::thread::spawn(move || send.send(part(&*pc)));
        loop {
            match receive.recv_timeout(STOP_EVERY) {
                Ok(result) => return Some(result),
                Err(RecvTimeoutError::Timeout) if (self.stop)() => return None,
                Err(RecvTimeoutError::Timeout) => {}
                Err(RecvTimeoutError::Disconnected) => panic!("a look at the network crashed"),
            }
        }
    }

    fn look_at(&self, finding: &Value) -> Check {
        let its = finding.clone();
        self.unless_stopped(move |pc| pc.check(&its)).unwrap_or_else(|| Check::Unknown("it was stopped".into()))
    }

    fn state_of(&self, known: &Known) -> RouterState {
        let its = known.clone();
        self.unless_stopped(move |pc| pc.router_state(&its)).unwrap_or(RouterState::Silent)
    }

    /// In short parts, so that a `stop` ends it.
    fn nap(&self, time: Duration) {
        let mut left = time;
        while !left.is_zero() && !(self.stop)() {
            let part = left.min(STOP_EVERY);
            self.pc.nap(part);
            left -= part;
        }
    }

    /// Waits until the router is gone, is back, and lets the internet through. `before`
    /// is how long ago it was sent at `start`, and `resumed` says that nobody looked in
    /// that time.
    #[allow(clippy::too_many_arguments)]
    fn watch_restart(
        &self,
        id: i64,
        finding: &Value,
        known: &Known,
        details: &mut Value,
        start: Instant,
        before: Duration,
        resumed: bool,
    ) -> (Status, &'static str) {
        let pc = self.pc;
        let passed = || before + pc.now().0.saturating_duration_since(start);
        // On its way back the phone gets a new number for the same Wi-Fi.
        let anywhere = Known { network: Value::Null, ..known.clone() };
        let mut watch =
            Watch { away_since: None, looked: pc.now(), unseen: resumed, until: Duration::ZERO, shown: None };
        let look = |watch: &mut Watch, step: RestartStep, known: &Known| {
            let state = self.state_of(known);
            let now = pc.now();
            let by_clock = now.1.duration_since(watch.looked.1).unwrap_or_default();
            if now.0.saturating_duration_since(watch.looked.0).max(by_clock) > UNSEEN {
                // The phone slept. Its Wi-Fi needs a moment too.
                (watch.unseen, watch.until) = (true, passed() + LAST_LOOK);
            }
            watch.looked = now;
            let elsewhere = matches!(state, RouterState::Away | RouterState::Elsewhere);
            watch.away_since = elsewhere.then(|| watch.away_since.unwrap_or(now.0));
            let join = watch.away_since.is_some_and(|since| now.0.saturating_duration_since(since) >= JOIN_AFTER);
            if watch.shown != Some((step, join)) {
                watch.shown = Some((step, join));
                (self.say)(Progress::Restart { step, since: passed().as_secs(), join });
            }
            state
        };

        // ---- Gone ----
        let mut gone = details["gone"] == true;
        let mut misses = 0;
        while !gone {
            misses = if look(&mut watch, RestartStep::Restarting, known) == RouterState::Back { 0 } else { misses + 1 };
            if (self.stop)() {
                return (Status::Unconfirmed, CUT_OFF);
            }
            gone = misses >= 2;
            if !gone && passed() >= GONE_LIMIT {
                if watch.unseen {
                    break; // It may be back already.
                }
                return (Status::Failed, STILL_ON);
            }
            if !gone {
                self.nap(GONE_EVERY);
            }
        }
        if gone && details["gone"] != true {
            details["gone"] = json!(true);
            let _ = self.cache.note_fix(id, details);
        }

        // ---- Back ----
        let end = BACK_LIMIT.max(before + LAST_LOOK);
        let mut hits = 0;
        loop {
            let state = look(&mut watch, RestartStep::Restarting, &anywhere);
            hits = if state == RouterState::Back { hits + 1 } else { 0 };
            if (self.stop)() {
                return (Status::Unconfirmed, CUT_OFF);
            }
            if hits >= 2 {
                break;
            }
            if state != RouterState::Back && passed() >= end.max(watch.until) {
                return (Status::Unconfirmed, unseen(state).unwrap_or(NOT_BACK));
            }
            self.nap(BACK_EVERY);
        }

        // ---- And the internet ----
        let slow = SLOW.contains(&text(finding, "rule_id"));
        let end = passed() + if slow { SLOW_LIMIT } else { INTERNET_LIMIT };
        loop {
            let mut state = look(&mut watch, RestartStep::Back, &anywhere);
            let gone_now = state == RouterState::Back && matches!(self.look_at(finding), Check::Gone);
            watch.looked = pc.now(); // A check may take long.
            if gone_now {
                // It must have been the internet of this router, not of another network.
                state = look(&mut watch, RestartStep::Back, &anywhere);
                if state == RouterState::Back {
                    // "waiting" is noted only after the restart left.
                    let sent = gone || details["phase"] == "waiting";
                    return (Status::Fixed, if sent { SOLVED } else { WORKS });
                }
            }
            if (self.stop)() {
                return (Status::Unconfirmed, CUT_OFF);
            }
            gone |= state == RouterState::Silent;
            if passed() >= end.max(watch.until) {
                return match unseen(state) {
                    Some(why) => (Status::Unconfirmed, why),
                    // Nobody saw it go, so nobody knows whether it did.
                    None if !gone => (Status::Unconfirmed, CUT_OFF),
                    None => (Status::NoHelp, if slow { STILL_SLOW } else { NO_INTERNET }),
                };
            }
            self.nap(INTERNET_EVERY);
        }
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
        // What is in the router needs its password: `put_back_in_router`.
        if !can_undo(fix) || is_left(fix) {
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
    is_left(fix) || IN_PLACE.contains(&fix.status.as_str()) && !changes_of(fix).is_empty()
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

const SIGNING_IN: &str = "signing_in";

/// One sign-in, and what came of it.
struct Try {
    id: i64,
    details: Value,
    known: Known,
    /// When the router had been told.
    start: Instant,
    did: Result<Did, &'static str>,
}

/// The same router, on the network where the phone is now: it got a new number after the
/// restart.
fn known_now(known: &Known, pc: &dyn Computer) -> Known {
    Known { network: pc.network_number(), ..known.clone() }
}

/// Whether the app's setting may still be in the router, and what was there before is known.
fn is_left(fix: &Fix) -> bool {
    let its = SETTINGS.iter().find(|setting| setting.action == fix.action);
    IN_PLACE.contains(&fix.status.as_str()) && its.is_some_and(|its| fix.details[its.key]["old"].is_object())
}

/// Why nothing can be said about the router from there, if so.
fn unseen(state: RouterState) -> Option<&'static str> {
    match state {
        RouterState::Away | RouterState::Elsewhere => Some(OTHER_NETWORK),
        RouterState::Vpn => Some(VPN_ON),
        RouterState::Silent | RouterState::Back => None,
    }
}

/// What the watching has seen so far.
struct Watch {
    /// Since when the phone is on another network, or on none.
    away_since: Option<Instant>,
    /// When it last looked.
    looked: (Instant, SystemTime),
    /// Whether it may have missed that the router was gone.
    unseen: bool,
    /// After the phone slept nothing is given up before this time, counted as `since`.
    until: Duration,
    /// The last step that was told.
    shown: Option<(RestartStep, bool)>,
}

/// Keeps the screen on for as long as it lives.
struct Awake<'a>(&'a dyn Computer);

impl Awake<'_> {
    fn new(pc: &dyn Computer) -> Awake<'_> {
        pc.awake(true);
        Awake(pc)
    }
}

impl Drop for Awake<'_> {
    fn drop(&mut self) {
        self.0.awake(false);
    }
}

/// The router of a check, as a restart needs it.
fn known(scan: &Value) -> Known {
    let gateway = text(scan, "gateway").to_string();
    let mut router = scan["router"].clone();
    if let Some(router) = router.as_object_mut() {
        router.remove("evidence");
        router.insert("key".into(), json!(router::key(&gateway, &scan["router"])));
    }
    Known { gateway, router, network: scan["phone"]["network"].clone() }
}

/// The problem that a saved repair was about, as far as it's needed to check it again.
fn its_finding(fix: &Fix) -> Value {
    json!({"finding_id": fix.finding_id, "rule_id": fix.rule_id, "target": fix.details["target"],
           "summary": fix.details["problem"], "evidence": {}})
}

/// How long ago that was. None if it's in the future, or no time at all.
fn age(at: &str, now: SystemTime) -> Option<Duration> {
    let at = chrono::DateTime::parse_from_rfc3339(at).ok()?;
    chrono::DateTime::<chrono::Utc>::from(now).signed_duration_since(at).to_std().ok()
}

/// Whether that restart was of the router that this check saw. One of the two may know
/// less about it, and that must not make it another one.
fn is_about(restart: &Fix, scan: &Value) -> bool {
    let (here, key) = (router::key(text(scan, "gateway"), &scan["router"]), text(&restart.details["router"], "key"));
    let (a, b): (Vec<&str>, Vec<&str>) = (here.split('|').collect(), key.split('|').collect());
    let either = |i: usize| a[i] == b[i] || a[i] == "-" || b[i] == "-";
    a.len() == 4 && b.len() == 4 && a[..2] == b[..2] && either(2) && either(3)
}

/// Whether the channel is only to be a quieter one, and nothing is wrong with the Wi-Fi yet.
fn is_calm(finding: &Value) -> bool {
    finding["rule_id"] == "wifi_channel_recommendation"
}

/// Whether the setting that this fix left in a router can be put back now: the check `scan` was
/// about that router.
pub fn can_put_back(fix: &Fix, scan: &Value) -> bool {
    is_left(fix) && scan["phone"]["checked"] == "wifi" && is_about(fix, scan)
}

/// Whether the router was told to restart by it, or may have been: some restart for another DNS,
/// and the app can be closed before it has noted that.
pub fn has_restarted(fix: &Fix) -> bool {
    let its = &fix.details;
    let cut_off = its["reason"].is_null() || its["reason"] == CUT_OFF;
    let may_have = fix.action == ROUTER_DNS && its["sent_at"].is_string() && its["restarted"].is_null() && cut_off;
    fix.action == RESTART_ROUTER
        || is_in_router(fix)
            && (its["restarted"] == true || its["gone"] == true && fix.action == ROUTER_DNS || may_have)
}

/// Whether this check is the first one that sees a router again that the app has just
/// restarted, and that wasn't back yet when the app stopped waiting for it.
pub fn came_back_late(cache: &Cache, scan_id: i64, scan: &Value) -> Result<bool, String> {
    let past = cache.fixes(None, 200)?;
    let Some(last) = past.iter().find(|f| has_restarted(f) && is_about(f, scan)) else { return Ok(false) };
    let missed = last.details["gone"] == true
        && [NOT_BACK, OTHER_NETWORK, VPN_ON, CUT_OFF].iter().any(|r| last.details["reason"] == *r);
    let young = age(text(&last.details, "sent_at"), SystemTime::now()).is_some_and(|age| age < LATE);
    if !missed || !young {
        return Ok(false);
    }
    let since = last.details["scan_id"].as_i64().unwrap_or(scan_id)..scan_id;
    let mut between = cache.scans(20)?.into_iter().filter(|s| since.contains(&s.id) && since.start != s.id);
    Ok(!between.any(|s| is_about(last, &s.discovery)))
}

/// Why this check's router may not be restarted now: one of `BLOCKED`. There's no way
/// around it: a router that is asked too often locks its page for everybody.
pub fn blocked(cache: &Cache, scan: &Value) -> Result<Option<&'static str>, String> {
    if !scan["router"].is_object() {
        return Ok(None);
    }
    let past = cache.fixes(None, 200)?;
    let its: Vec<&Fix> = past.iter().filter(|f| is_in_router(f) && is_about(f, scan)).collect();
    let now = SystemTime::now();
    // A time in the future comes from a clock that was wrong, then or now.
    let within = |f: &&&Fix, hours: i64| {
        let limit = Duration::from_secs(hours as u64 * 3600);
        age(&f.started_at, now).is_some_and(|age| age < limit)
    };
    let ended = |f: &Fix, reason: &str| f.details["reason"] == reason;
    let sent = |f: &&&Fix| {
        let nothing_happened = [Trouble::Refused, Trouble::Stopped].iter().any(|t| ended(f, t.name()));
        has_restarted(f) && f.details["sent_at"].is_string() && !nothing_happened
    };
    // Whatever the router said to it, or nothing: it may count each one, and lock.
    let missed = |f: &&&Fix| {
        let tried = f.details["login_at"].is_string() && f.details["let_in"] != true;
        // `Stopped` after the login comes only once we were in.
        ended(f, Trouble::WrongPassword.name()) || tried && !ended(f, Trouble::Stopped.name())
    };
    if its.iter().filter(|f| within(f, WINDOW_HOURS)).filter(sent).count() >= MAX_RESTARTS {
        return Ok(Some("twice"));
    }
    let missed_now = its.iter().filter(|f| within(f, WINDOW_HOURS)).filter(missed).count();
    if missed_now >= MAX_MISSED {
        return Ok(Some("tries"));
    }
    if its.iter().filter(|f| within(f, LOCKED_HOURS)).any(|f| ended(f, Trouble::Locked.name())) {
        return Ok(Some("locked"));
    }
    // The backup signs in too, and notes it there.
    let backups = cache.kept(BACKUPS)?.unwrap_or_default();
    let here = router::key(text(scan, "gateway"), &scan["router"]);
    let is_its = |one: &&Value| router::is_surely(text(one, "key"), &here);
    let misses = backups.as_array().into_iter().flatten().find(is_its).map(|one| &one["misses"]);
    let misses: Vec<&Value> = misses.and_then(Value::as_array).into_iter().flatten().collect();
    let count = |trouble: Trouble, hours: i64| {
        let limit = Duration::from_secs(hours as u64 * 3600);
        let is = |m: &&&Value| m["reason"] == trouble.name() && age(text(m, "at"), now).is_some_and(|age| age < limit);
        misses.iter().filter(is).count()
    };
    if count(Trouble::WrongPassword, WINDOW_HOURS) + missed_now >= MAX_MISSED {
        return Ok(Some("tries"));
    }
    if count(Trouble::Locked, LOCKED_HOURS) > 0 {
        return Ok(Some("locked"));
    }
    // Until a check has seen it again.
    let latest = cache.scan_times(1)?.pop().map(|(id, _)| id);
    let missing = its.first().is_some_and(|f| ended(f, NOT_BACK) && f.details["scan_id"].as_i64() == latest);
    Ok(missing.then_some(NOT_BACK))
}

/// What became of a restart that was going on when the app was closed.
pub enum CutOff {
    /// The router was never told to restart.
    BeforeSending,
    /// It was, a moment ago: `resume_restart` goes on with it.
    Watchable(Box<Fix>),
    /// It was, but too long ago to say anything about it.
    TooLate,
}

/// Looks for a restart that the end of the app cut off, and closes it unless it can
/// still be watched.
pub fn cut_off_restart(cache: &Cache) -> Result<Option<CutOff>, String> {
    let past = cache.fixes(None, 200)?;
    let mut found = None;
    for f in past.into_iter().filter(|f| f.status == STARTED && is_in_router(f)) {
        let mut details = f.details.clone();
        let sent = details["phase"] != SIGNING_IN;
        let young = age(text(&details, "sent_at"), SystemTime::now()).is_some_and(|age| age < TOO_OLD);
        // Newest first, and only one can be going on.
        if sent && young && found.is_none() && !SETTINGS.iter().any(|setting| setting.back == f.action) {
            found = Some(CutOff::Watchable(Box::new(f)));
            continue;
        }
        details["reason"] = json!(CUT_OFF);
        let status = if sent { Status::Unconfirmed } else { Status::Failed };
        cache.finish_fix(f.id, status.name(), &details)?;
        found = found.or(Some(if sent { CutOff::TooLate } else { CutOff::BeforeSending }));
    }
    Ok(found)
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
    let engine = Engine { pc: &pc, cache: &cache, ask: &ask, say: &|line| println!("  {line}"), stop: &|| false };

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
        Engine { pc, cache, ask: if yes { &|_| true } else { &|_| false }, say: &|_| {}, stop: &|| false }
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
                Engine { pc, cache, ask: &|_| yes, say: &|_| {}, stop: &|| false }.fix(f).unwrap().status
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
        let phone = |changes: Value| {
            let mut phone =
                json!({"api": 36, "checked": "wifi", "vpn": false, "metered": false, "wifi": {"open": false}});
            phone.as_object_mut().unwrap().extend(changes.as_object().unwrap().clone());
            phone
        };
        let scan = |supported: Value| json!({"router": {"supported": supported}, "phone": phone(json!({}))});
        let names = |os, rule, verdict: &Value, scan: &Value, blocked| {
            offers(os, rule, verdict, scan, blocked).iter().map(|o| o.action).collect::<Vec<_>>()
        };
        let down = "internet_unreachable";
        let known = scan(json!(true));
        let with = |changes: Value| json!({"router": {"supported": true}, "phone": phone(changes)});
        // Before version 12 Android doesn't tell whether the Wi-Fi has a password.
        for fine in [&known, &with(json!({"api": 30, "wifi": {"open": null}}))] {
            assert_eq!(names(Os::Android, down, &yes, fine, None), [RESTART_ROUTER]);
        }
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
            (Os::Android, &yes, &with(json!({"checked": "mobile"})), None),
            (Os::Android, &yes, &with(json!({"checked": null})), None),
            (Os::Android, &yes, &with(json!({"vpn": true})), None),
            (Os::Android, &yes, &with(json!({"metered": true})), None),
            (Os::Android, &yes, &with(json!({"wifi": {"open": true}})), None),
            (Os::Android, &yes, &with(json!({"api": 30, "wifi": {"open": true}})), None),
            // A phone that could tell, and doesn't.
            (Os::Android, &yes, &with(json!({"api": 31, "wifi": {"open": null}})), None),
            (Os::Android, &yes, &with(json!({"wifi": null})), None),
            (Os::Android, &yes, &with(json!({"api": null, "wifi": {"open": null}})), None),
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

    // ---- Restarting the router ----

    /// A pretend phone and router. Its clock runs only while it's looked at.
    struct Restarting<'a> {
        cache: &'a Cache,
        start: (Instant, SystemTime),
        passed: Cell<Duration>,
        /// So many "seconds" after the restart was sent the router is there, or not.
        states: Box<dyn Fn(u64) -> RouterState + 'a>,
        /// From then on the problem is gone.
        solved_at: u64,
        check: Option<&'static str>,
        trouble: Option<Trouble>,
        /// Whether the password was right although there's trouble.
        let_in: bool,
        /// The clock jumps by this much, once, at that "second".
        sleeps: Cell<Option<(u64, Duration)>>,
        /// What was done, in order.
        log: RefCell<Vec<String>>,
        sent_at: Cell<Option<Duration>>,
        /// What A6 held at the moment the restart left.
        noted: RefCell<Value>,
        dies: Option<&'static str>,
        /// What comes of the other jobs in the router, one after the other.
        does: RefCell<Vec<Result<Did, Trouble>>>,
        /// The DNS servers that answer.
        dns: &'static [&'static str],
        number: Cell<&'static str>,
        /// How good the Wi-Fi is, one time after the other, and its channel.
        quality: RefCell<Vec<Quality>>,
        on_channel: Cell<u8>,
    }

    const SECRET: &str = "Zq7!geheim";

    impl<'a> Restarting<'a> {
        fn new(cache: &'a Cache, states: impl Fn(u64) -> RouterState + 'a) -> Restarting<'a> {
            Restarting {
                cache,
                start: (Instant::now(), SystemTime::now()),
                passed: Cell::new(Duration::ZERO),
                states: Box::new(states),
                solved_at: 100,
                check: None,
                trouble: None,
                let_in: true,
                sleeps: Cell::new(None),
                log: RefCell::new(vec![]),
                sent_at: Cell::new(None),
                noted: RefCell::new(Value::Null),
                dies: None,
                does: RefCell::new(vec![]),
                dns: &["1.1.1.1", "8.8.8.8"],
                number: Cell::new("7"),
                quality: RefCell::new(vec![]),
                on_channel: Cell::new(4),
            }
        }
        fn second(&self) -> u64 {
            let since = self.passed.get().saturating_sub(self.sent_at.get().unwrap_or_default());
            (since.as_millis() / seconds(1).as_millis()) as u64
        }
        fn count(&self, what: &str) -> usize {
            self.log.borrow().iter().filter(|line| *line == what).count()
        }
        /// Android ends the app at this point.
        fn die(&self, at: &'static str) {
            if self.dies == Some(at) {
                std::panic::resume_unwind(Box::new(at));
            }
        }
    }

    impl Computer for Restarting<'_> {
        fn os(&self) -> Os {
            Os::Android
        }
        fn check(&self, finding: &Value) -> Check {
            match self.check {
                Some("gone") => Check::Gone,
                Some(why) => Check::Unknown(why.into()),
                None if self.sent_at.get().is_some() && self.second() >= self.solved_at => Check::Gone,
                None => Check::Still(vec![finding.clone()]),
            }
        }
        fn connection(&self) -> Connection {
            panic!("not asked")
        }
        fn network(&self) -> Value {
            panic!("not asked")
        }
        fn working_dns(&self, servers: &[String]) -> Vec<String> {
            servers.iter().filter(|s| self.dns.contains(&s.as_str())).cloned().collect()
        }
        fn network_number(&self) -> Value {
            json!(self.number.get())
        }
        fn quality(&self, speed: bool) -> Option<Quality> {
            let mut all = self.quality.borrow_mut();
            let now = (!all.is_empty()).then(|| all.remove(0))?;
            let mbps = now.mbps.filter(|_| speed);
            Some(Quality { channel: now.channel.or(Some(self.on_channel.get())), mbps, ..now })
        }
        fn channel(&self) -> Option<u8> {
            Some(self.on_channel.get())
        }
        fn in_router(
            &self,
            known: &Known,
            login: &Login,
            job: &Job,
            signs_in: &dyn Fn() -> bool,
            signed_in: &dyn Fn(&Value) -> bool,
        ) -> Result<Did, Trouble> {
            assert_eq!((known.gateway.as_str(), login.password.as_str()), ("192.168.1.1", SECRET));
            assert_eq!(known.network, self.number.get(), "the network where the phone is now");
            if !signs_in() {
                return Err(Trouble::Stopped);
            }
            self.log.borrow_mut().push("login".into());
            let does = self.does.borrow_mut().remove(0);
            if let Err(trouble @ (Trouble::WrongPassword | Trouble::NotPossible)) = does {
                return Err(trouble);
            }
            let kept = json!({"old": {"DNSServers": "10.0.0.1"}, "ours": {"DNSServers": "1.1.1.1,8.8.8.8"}});
            let channels = json!({"old": {"adv_channel": "0"}, "ours": {"adv_channel": "11"}});
            let wps = json!({"old": {"wpsEn": "1"}, "ours": {"wpsEn": "0"}});
            let key = job.key();
            let (name, kept) = match job {
                Job::Look | Job::Snapshot => ("look", Value::Null),
                Job::Reconnect => ("line", Value::Null),
                Job::Dns(Dns::Use(servers)) => {
                    self.log.borrow_mut().push(format!("first {}", servers[0]));
                    ("dns", kept)
                }
                Job::Dns(Dns::Back { old, ours }) => {
                    assert_eq!((&kept["old"], &kept["ours"]), (*old, *ours));
                    ("dns back", kept)
                }
                Job::Channel(Channel::Use { from, to }) => {
                    assert_eq!((*from, *to), (4, 11));
                    ("channel", channels)
                }
                Job::Channel(Channel::Back { old, ours }) => {
                    assert_eq!((&channels["old"], &channels["ours"]), (*old, *ours));
                    ("channel back", channels)
                }
                Job::Switch(Turn::Use(_)) => ("switch", wps),
                Job::Switch(Turn::Back { old, ours, .. }) => {
                    assert_eq!((&wps["old"], &wps["ours"]), (*old, *ours));
                    ("switch back", wps)
                }
            };
            if !signed_in(&kept) {
                return Err(Trouble::Stopped);
            }
            let noted = self.cache.fixes(None, 1).unwrap().remove(0);
            assert_eq!(noted.details[key], kept, "A6 knows before it's sent");
            assert_eq!(noted.details["sent_at"].is_string(), name != "look");
            self.log.borrow_mut().push(name.into());
            self.die(name);
            self.sent_at.set(Some(self.passed.get()));
            if matches!(does, Ok(Did::Dns(ChangeEnd::Done { restarts: true }))) {
                self.number.set("8"); // It joins again after the restart.
            }
            if does == Ok(Did::Channel(ChangeEnd::Done { restarts: false })) {
                self.number.set(if name == "channel" { "8" } else { "9" });
                self.on_channel.set(if name == "channel" { 11 } else { 4 });
            }
            does
        }
        fn current(&self, _: &Difference) -> Result<Value, String> {
            Err("not on a phone".into())
        }
        fn change(&self, _: &Difference) -> Outcome {
            panic!("nothing may be changed on a phone")
        }
        fn one_off(&self, _: &Cache, _: &OneOff) -> Outcome {
            panic!("not asked")
        }
        fn is_admin(&self) -> bool {
            true
        }
        fn wait(&self, _: u64) {}
        fn restart_router(
            &self,
            known: &Known,
            login: &Login,
            signs_in: &dyn Fn() -> bool,
            signed_in: &dyn Fn() -> bool,
        ) -> Result<(), Trouble> {
            assert_eq!((known.gateway.as_str(), login.password.as_str()), ("192.168.1.1", SECRET));
            assert_eq!((&known.network, known.router.get("evidence")), (&json!("7"), None));
            assert_eq!(known.router["key"], "192.168.1.1|tenda_ac|AC10|-");
            self.die("before the login");
            if !signs_in() {
                return Err(Trouble::Stopped);
            }
            self.log.borrow_mut().push("login".into());
            // Before it was sent, A6 knew.
            assert!(self.cache.fixes(None, 1).unwrap()[0].details["login_at"].is_string());
            self.die("signing in");
            if let (Some(trouble), false) = (self.trouble, self.let_in) {
                return Err(trouble);
            }
            if !signed_in() {
                return Err(Trouble::Stopped);
            }
            self.die("before it left");
            if let Some(trouble) = self.trouble {
                return Err(trouble);
            }
            *self.noted.borrow_mut() = self.cache.fixes(None, 1).unwrap()[0].details.clone();
            self.log.borrow_mut().push("restart".into());
            self.sent_at.set(Some(self.passed.get()));
            Ok(())
        }
        fn router_state(&self, known: &Known) -> RouterState {
            assert_eq!(known.router["family"], "tenda_ac");
            if self.second() >= 30 {
                self.die("while it's away");
            }
            (self.states)(self.second())
        }
        fn awake(&self, on: bool) {
            self.log.borrow_mut().push(if on { "awake" } else { "asleep" }.into());
        }
        fn now(&self) -> (Instant, SystemTime) {
            (self.start.0 + self.passed.get(), self.start.1 + self.passed.get())
        }
        fn nap(&self, time: Duration) {
            self.passed.set(self.passed.get() + time);
            if let Some((_, long)) =
                self.sleeps.get().filter(|(at, _)| self.sent_at.get().is_some() && self.second() >= *at)
            {
                self.sleeps.set(None);
                self.passed.set(self.passed.get() + long);
            }
        }
    }

    fn at_home() -> Value {
        json!({"gateway": "192.168.1.1", "phone": {"checked": "wifi", "network": "7", "vpn": false, "wifi": {"open": false}},
               "router": {"brand": "Tenda", "model": "AC10", "family": "tenda_ac", "kind": null, "id": null,
                          "supported": true, "certain": true, "evidence": ["its page names Tenda"]}})
    }

    /// Restarts it, and returns how it ended, how often the password was accepted, and
    /// the steps that were told: "restarting", "back join" and so on.
    fn restart(pc: &Restarting, cache: &Cache) -> (Result<(Status, &'static str), String>, usize, Vec<String>) {
        restart_for("internet_unreachable", pc, cache)
    }

    fn restart_for(
        rule: &str,
        pc: &Restarting,
        cache: &Cache,
    ) -> (Result<(Status, &'static str), String>, usize, Vec<String>) {
        let (accepted, steps) = (Cell::new(0), RefCell::new(vec![]));
        let say = |progress: Progress| {
            if let Progress::Restart { step, join, .. } = progress {
                steps.borrow_mut().push(format!("{}{}", step.name(), if join { " join" } else { "" }));
            }
        };
        let engine = Engine { pc, cache, ask: &|_| panic!("the manager asks"), say: &say, stop: &|| false };
        let login = Login { username: "admin".into(), password: SECRET.into(), saved_for: None };
        let down = finding(rule, "internet", "not-fixable");
        let end = engine.restart_router(&down, &at_home(), &login, &|| accepted.set(accepted.get() + 1));
        assert_eq!(pc.count("awake"), pc.count("asleep"), "the screen may go off again");
        (end, accepted.get(), steps.into_inner())
    }

    use RouterState::{Away, Back, Elsewhere, Silent, Vpn};

    /// At home with a crowded channel.
    fn crowded() -> Value {
        let mut scan = at_home();
        scan["wifi_connection"] = json!({"band": "2.4 GHz", "channel": 4});
        scan["channel_recommendation"] = json!({"2.4ghz": {"recommended_channel": 11}});
        scan
    }

    fn quality(loss: f64, jitter: f64) -> Quality {
        Quality { loss: Some(loss), jitter_ms: Some(jitter), ..Default::default() }
    }

    /// Does one job in the pretend router, and returns how it ended and what was done.
    fn job(pc: &Restarting, cache: &Cache, action: &str) -> ((Status, &'static str), Vec<String>) {
        let engine = Engine { pc, cache, ask: &|_| panic!("the manager asks"), say: &|_| {}, stop: &|| false };
        let login = Login { username: "admin".into(), password: SECRET.into(), saved_for: None };
        let (down, home) = (finding("internet_unreachable", "internet", "not-fixable"), at_home());
        let accepted = Cell::new(0);
        let yes = || accepted.set(accepted.get() + 1);
        let end = match action {
            RECONNECT_LINE => engine.reconnect_line(&down, &home, &login, &yes),
            ROUTER_DNS => engine.router_dns(&down, &home, &login, &yes),
            WIFI_CHANNEL => engine.wifi_channel(&finding("wifi_crowded", "wifi", FIX_NONE), &crowded(), &login, &yes),
            // For a Wi-Fi with which nothing is wrong.
            "calm" => {
                let calm = finding("wifi_channel_recommendation", "2.4ghz", "guided-fix");
                engine.wifi_channel(&calm, &crowded(), &login, &yes)
            }
            WPS_OFF => {
                engine.router_switch(WPS_OFF, &finding("wps_enabled", "Shop", "guided-fix"), &home, &login, &yes)
            }
            ROUTER_DHCP => engine.router_switch(ROUTER_DHCP, &down, &home, &login, &yes),
            LOOK_ROUTER => engine.look_router(&down, &home, &login, &yes).map(|told| match told {
                Ok(told) => {
                    assert_eq!(told["line"], "up");
                    (Status::Looked, LOOKED)
                }
                Err(why) => (Status::Failed, why),
            }),
            id => engine.put_back_in_router(id.parse().unwrap(), &home, &login, &yes),
        };
        assert_eq!(pc.count("awake"), pc.count("asleep"), "the screen may go off again");
        let log: Vec<String> =
            pc.log.borrow().iter().filter(|l| !l.contains("awake") && *l != "asleep").cloned().collect();
        assert_eq!(accepted.get() > 0, log.len() > 1 || end == Ok((Status::Failed, "not_possible")) && !log.is_empty());
        for fix in cache.fixes(None, 20).unwrap() {
            assert!(!fix.details.to_string().contains(SECRET));
            assert!(fix.finished_at.is_some() && fix.details["reason"].is_string(), "{}", fix.details);
        }
        (end.unwrap(), log)
    }

    #[test]
    fn a_look_and_a_reconnect() {
        with_cache("jobs", |cache| {
            let with = |does: Result<Did, Trouble>, solved_at, state| Restarting {
                does: RefCell::new(vec![does]),
                solved_at,
                ..Restarting::new(cache, move |s| if state == Silent { ordinary(s) } else { state })
            };
            let line = |again| Ok(Did::Line(again));
            let told = Ok(Did::Told(json!({"line": "up"})));
            for (does, action, solved_at, state, end, log) in [
                (told, LOOK_ROUTER, 0, Back, (Status::Looked, LOOKED), vec!["login", "look"]),
                (line(Again::Line), RECONNECT_LINE, 40, Back, (Status::Fixed, LINE_BACK), vec!["login", "line"]),
                (
                    line(Again::Line),
                    RECONNECT_LINE,
                    999,
                    Back,
                    (Status::NoHelp, LINE_STILL_DOWN),
                    vec!["login", "line"],
                ),
                (
                    line(Again::Line),
                    RECONNECT_LINE,
                    40,
                    Away,
                    (Status::Unconfirmed, OTHER_NETWORK),
                    vec!["login", "line"],
                ),
                (line(Again::Restart), RECONNECT_LINE, 100, Silent, (Status::Fixed, SOLVED), vec!["login", "line"]),
                (Err(Trouble::LineOff), RECONNECT_LINE, 0, Back, (Status::Failed, "line_off"), vec!["login", "line"]),
                (Err(Trouble::NotPossible), RECONNECT_LINE, 0, Back, (Status::Failed, "not_possible"), vec!["login"]),
                (Err(Trouble::WrongPassword), LOOK_ROUTER, 0, Back, (Status::Failed, "wrong_password"), vec!["login"]),
            ] {
                let pc = with(does, solved_at, state);
                assert_eq!(job(&pc, cache, action), (end, log.iter().map(|l| l.to_string()).collect()), "{end:?}");
            }
            let fixes = cache.fixes(None, 20).unwrap();
            assert_eq!((fixes.len(), &fixes[7].details["told"]), (8, &Value::Null), "only that it was done");
            assert!(!fixes.iter().any(can_undo));
            // One wrong password, and one restart: both count for the limits of all four.
            assert_eq!(blocked(cache, &at_home()).unwrap(), None);
            for _ in 0..2 {
                job(&with(Err(Trouble::WrongPassword), 0, Back), cache, LOOK_ROUTER);
            }
            assert_eq!(blocked(cache, &at_home()).unwrap(), Some("tries"));
        });
    }

    #[test]
    fn another_dns_in_the_router() {
        let done = |restarts| Ok(Did::Dns(ChangeEnd::Done { restarts }));
        type Case = (&'static str, Vec<Result<Did, Trouble>>, u64, RouterState, (Status, &'static str), bool);
        let cases: Vec<Case> = vec![
            ("it helps", vec![done(true)], 100, Silent, (Status::Fixed, SOLVED), true),
            ("it doesn't", vec![done(true), done(false)], 9999, Silent, (Status::NoHelp, DNS_BACK), false),
            (
                "and can't be put back",
                vec![done(true), Err(Trouble::NoAnswer)],
                9999,
                Silent,
                (Status::Unconfirmed, DNS_LEFT),
                true,
            ),
            (
                "and somebody else changed it",
                vec![done(true), Ok(Did::Dns(ChangeEnd::Other))],
                9999,
                Silent,
                (Status::NoHelp, DNS_OTHER),
                false,
            ),
            (
                "the router answers oddly",
                vec![Ok(Did::Dns(ChangeEnd::Back))],
                0,
                Back,
                (Status::RolledBack, DNS_BACK),
                false,
            ),
            (
                "and nobody knows",
                vec![Ok(Did::Dns(ChangeEnd::Unknown))],
                0,
                Back,
                (Status::UndoFailed, DNS_UNKNOWN),
                true,
            ),
            ("the phone joins again", vec![done(false)], 40, Back, (Status::Fixed, SOLVED), true),
            ("it doesn't join", vec![done(false), done(false)], 9999, Back, (Status::NoHelp, DNS_BACK), false),
            ("another Wi-Fi", vec![done(true)], 0, Elsewhere, (Status::Unconfirmed, OTHER_NETWORK), true),
            ("refused", vec![Err(Trouble::Refused)], 0, Back, (Status::Failed, "refused"), false),
        ];
        for (n, (name, does, solved_at, state, end, can_go_back)) in cases.into_iter().enumerate() {
            with_cache(&format!("dns{n}"), |cache| {
                let pc = Restarting {
                    does: RefCell::new(does),
                    solved_at,
                    ..Restarting::new(cache, move |s| if state == Silent { ordinary(s) } else { state })
                };
                let (ended, log) = job(&pc, cache, ROUTER_DNS);
                assert_eq!(ended, end, "{name}: {log:?}");
                assert!(pc.does.borrow().is_empty(), "{name}: {log:?}");
                let fixes = cache.fixes(None, 9).unwrap();
                let its = fixes.iter().find(|f| f.action == ROUTER_DNS).unwrap();
                assert_eq!(
                    (can_undo(its), undoable(cache).unwrap().len()),
                    (can_go_back, usize::from(can_go_back)),
                    "{name}"
                );
                if !can_go_back {
                    return;
                }
                // The way for settings of this device isn't the one for this.
                let engine = Engine { pc: &pc, cache, ask: &|_| false, say: &|_| {}, stop: &|| false };
                assert!(engine.undo_if(None, &|_| panic!("nothing to show")).is_err());
                // Later, from the history.
                let again = Restarting { does: RefCell::new(vec![done(false)]), ..Restarting::new(cache, |_| Back) };
                let (ended, log) = job(&again, cache, &its.id.to_string());
                assert_eq!(
                    (ended, log),
                    ((Status::Fixed, DNS_BACK), vec!["login".into(), "dns back".into()]),
                    "{name}"
                );
                assert!(undoable(cache).unwrap().is_empty(), "{name}");
                assert_eq!(cache.fixes(None, 9).unwrap().iter().find(|f| f.id == its.id).unwrap().status, UNDONE);
            });
        }
        with_cache("no_dns", |cache| {
            let pc = Restarting { dns: &[], ..Restarting::new(cache, |_| Back) };
            assert_eq!(job(&pc, cache, ROUTER_DNS), ((Status::Failed, "not_possible"), vec![]), "nobody signed in");
            let does = RefCell::new(vec![done(true)]);
            let pc = Restarting { dns: &["8.8.8.8"], does, ..Restarting::new(cache, ordinary) };
            let (end, log) = job(&pc, cache, ROUTER_DNS);
            assert_eq!((end, &*log[1]), ((Status::Fixed, SOLVED), "first 8.8.8.8"));
        });
    }

    #[test]
    fn a_cut_off_change_of_the_dns_counts_as_a_restart() {
        let fix = |action: &str, details: Value| Fix {
            id: 1,
            started_at: String::new(),
            finished_at: None,
            finding_id: String::new(),
            rule_id: String::new(),
            action: action.into(),
            status: String::new(),
            details,
        };
        for (details, counts) in [
            (json!({"sent_at": "x"}), true),
            (json!({"sent_at": "x", "reason": "cut_off"}), true),
            (json!({"sent_at": "x", "reason": "solved", "gone": true}), true),
            (json!({"sent_at": "x", "reason": "cut_off", "restarted": false}), false),
            (json!({"sent_at": "x", "reason": "refused"}), false),
            (json!({"reason": "cut_off"}), false),
        ] {
            assert_eq!(has_restarted(&fix(ROUTER_DNS, details.clone())), counts, "{details}");
        }
        assert!(!has_restarted(&fix(WIFI_CHANNEL, json!({"sent_at": "x", "gone": true}))));
    }

    #[test]
    fn another_channel_for_the_wifi() {
        let done = || Ok(Did::Channel(ChangeEnd::Done { restarts: false }));
        let says = |end| Ok(Did::Channel(end));
        let gone = |second: u64| if (3..30).contains(&second) { Away } else { Back };
        let (bad, good) = (quality(20.0, 50.0), quality(0.0, 8.0));
        type States = fn(u64) -> RouterState;
        type Case = (&'static str, Vec<Result<Did, Trouble>>, Vec<Quality>, States, (Status, &'static str), bool);
        let cases: Vec<Case> = vec![
            ("it helps", vec![done()], vec![bad, good], gone, (Status::Fixed, CHANNEL_BETTER), true),
            ("the Wi-Fi never went", vec![done()], vec![bad, good], |_| Back, (Status::Fixed, CHANNEL_BETTER), true),
            ("it doesn't", vec![done(), done()], vec![bad, bad], gone, (Status::NoHelp, CHANNEL_BACK), false),
            (
                "a little better is chance",
                vec![done(), done()],
                vec![bad, quality(15.0, 45.0)],
                gone,
                (Status::NoHelp, CHANNEL_BACK),
                false,
            ),
            (
                "one thing better and another worse",
                vec![done(), done()],
                vec![quality(20.0, 10.0), quality(0.0, 60.0)],
                gone,
                (Status::NoHelp, CHANNEL_BACK),
                false,
            ),
            (
                "and can't be put back",
                vec![done(), Err(Trouble::NoAnswer)],
                vec![bad, bad],
                gone,
                (Status::Unconfirmed, CHANNEL_LEFT),
                true,
            ),
            (
                "and somebody else changed it",
                vec![done(), says(ChangeEnd::Other)],
                vec![bad, bad],
                gone,
                (Status::NoHelp, CHANNEL_OTHER),
                false,
            ),
            (
                "the phone comes back on another channel",
                vec![says(ChangeEnd::Unknown), done()],
                vec![bad],
                gone,
                (Status::NoHelp, CHANNEL_BACK),
                false,
            ),
            (
                "the router answers oddly",
                vec![says(ChangeEnd::Back)],
                vec![bad],
                |_| Back,
                (Status::RolledBack, CHANNEL_BACK),
                false,
            ),
            (
                "the phone doesn't come back",
                vec![done()],
                vec![bad],
                |s| if s < 3 { Back } else { Away },
                (Status::Unconfirmed, OTHER_NETWORK),
                true,
            ),
            (
                "nor does the Wi-Fi",
                vec![done()],
                vec![bad],
                |s| if s < 3 { Back } else { Silent },
                (Status::Unconfirmed, NOT_BACK),
                true,
            ),
            ("refused", vec![Err(Trouble::Refused)], vec![bad], |_| Back, (Status::Failed, "refused"), false),
        ];
        for (n, (name, does, its, states, end, can_go_back)) in cases.into_iter().enumerate() {
            with_cache(&format!("channel{n}"), |cache| {
                let fake = Restarting::new(cache, states);
                let pc = Restarting { does: RefCell::new(does), quality: RefCell::new(its), ..fake };
                let (ended, log) = job(&pc, cache, WIFI_CHANNEL);
                assert_eq!(ended, end, "{name}: {log:?}");
                assert!(pc.does.borrow().is_empty() && pc.quality.borrow().is_empty(), "{name}: {log:?}");
                assert!(pc.count("channel") <= 1 && pc.count("login") <= 2, "{name}: {log:?}");
                let fixes = cache.fixes(None, 9).unwrap();
                let its = fixes.iter().find(|f| f.action == WIFI_CHANNEL).unwrap();
                assert_eq!(
                    (can_undo(its), undoable(cache).unwrap().len()),
                    (can_go_back, can_go_back.into()),
                    "{name}"
                );
                // No restart, so it doesn't count as one. And not again so soon, unless nothing was changed.
                assert!(!has_restarted(its));
                assert_eq!(had_channel(cache, &crowded()).unwrap(), name != "refused", "{name}");
                if name != "refused" {
                    let again = Restarting::new(cache, |_| Back);
                    assert_eq!(job(&again, cache, WIFI_CHANNEL), ((Status::Failed, "not_possible"), vec![]), "{name}");
                }
                if !can_go_back {
                    return;
                }
                let engine = Engine { pc: &pc, cache, ask: &|_| false, say: &|_| {}, stop: &|| false };
                assert!(engine.undo_if(None, &|_| panic!("nothing to show")).is_err());
                let again = Restarting { does: RefCell::new(vec![done()]), ..Restarting::new(cache, |_| Back) };
                let (ended, log) = job(&again, cache, &its.id.to_string());
                let expected = ((Status::Fixed, CHANNEL_BACK), vec!["login".to_string(), "channel back".into()]);
                assert_eq!((ended, log), expected, "{name}");
                assert!(undoable(cache).unwrap().is_empty(), "{name}");
            });
        }
        with_cache("no_channel", |cache| {
            let with =
                |its: Vec<Quality>| Restarting { quality: RefCell::new(its), ..Restarting::new(cache, |_| Back) };
            // Nobody signs in: it's fine now, the router answers no ping, nobody knows, or the phone
            // is on another channel than in the check.
            let other = Quality { channel: Some(36), ..bad };
            for (its, end) in [
                (vec![good], (Status::AlreadyGone, SOLVED)),
                (vec![quality(100.0, 0.0)], (Status::Failed, "stopped")),
                (vec![], (Status::Failed, "stopped")),
                (vec![other], (Status::Failed, "stopped")),
            ] {
                assert_eq!(job(&with(its), cache, WIFI_CHANNEL), (end, vec![]));
            }
            assert!(cache.fixes(None, 9).unwrap().is_empty());
        });
        // The speed counts only if it was what was wrong.
        let slow = |mbps| Quality { mbps: Some(mbps), ..quality(0.0, 5.0) };
        assert!(slow(6.0).is_better_than(&slow(2.0)) && !slow(2.5).is_better_than(&slow(2.0)));
        assert!(!quality(0.0, 5.0).is_better_than(&slow(2.0)), "nobody has measured it");
        assert!(!Quality { mbps: Some(1.0), ..good }.is_better_than(&Quality { mbps: Some(9.0), ..bad }));
        assert!(!quality(100.0, 0.0).is_better_than(&bad) && !Quality::default().is_better_than(&bad));
    }

    /// Android ends the app right after it was sent.
    #[test]
    fn a_job_that_was_cut_off_is_never_sent_again() {
        for (n, (action, dies, solved_at, end)) in [
            (RECONNECT_LINE, "line", 0, Some((Status::Fixed, LINE_BACK))),
            (ROUTER_DNS, "dns", 0, Some((Status::Fixed, SOLVED))),
            (ROUTER_DNS, "dns", 9999, Some((Status::Unconfirmed, DNS_LEFT))),
            (WIFI_CHANNEL, "channel", 0, Some((Status::Fixed, CHANNEL_BETTER))),
            (WIFI_CHANNEL, "channel", 9999, Some((Status::Unconfirmed, CHANNEL_LEFT))),
            (WPS_OFF, "switch", 0, Some((Status::Unconfirmed, CUT_OFF))),
            (LOOK_ROUTER, "look", 0, None),
        ]
        .into_iter()
        .enumerate()
        {
            with_cache(&format!("cut{n}"), |cache| {
                let does = vec![Ok(Did::Line(Again::Line))];
                let pc = Restarting { dies: Some(dies), does: RefCell::new(does), ..Restarting::new(cache, ordinary) };
                pc.quality.replace(vec![quality(20.0, 50.0)]);
                let died = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| job(&pc, cache, action)));
                assert!(died.is_err());
                let found = cut_off_restart(cache).unwrap().unwrap();
                let Some(end) = end else {
                    assert!(matches!(found, CutOff::BeforeSending));
                    return;
                };
                let CutOff::Watchable(fix) = found else { panic!("{action}") };
                let later = Restarting { solved_at, ..Restarting::new(cache, ordinary) };
                later.sent_at.set(Some(Duration::ZERO));
                later.quality.replace(vec![quality(if solved_at == 0 { 0.0 } else { 20.0 }, 10.0)]);
                let engine = Engine { pc: &later, cache, ask: &|_| false, say: &|_| {}, stop: &|| false };
                assert_eq!(engine.resume_restart(&fix), end, "{action}");
                assert_eq!(later.count("login"), 0);
                assert_eq!(
                    undoable(cache).unwrap().len(),
                    usize::from([ROUTER_DNS, WIFI_CHANNEL, WPS_OFF].contains(&action))
                );
                assert!(cut_off_restart(cache).unwrap().is_none());
            });
        }
    }

    #[test]
    fn a_switch_and_its_way_back() {
        with_cache("switch", |cache| {
            let with = |does| Restarting { does: RefCell::new(vec![does]), ..Restarting::new(cache, |_| Back) };
            let end = |end| Ok(Did::Switch(end));
            let done = ChangeEnd::Done { restarts: false };
            assert_eq!(small_is_due(cache, &at_home(), WPS_OFF), Ok(true));
            for (action, does, ends, can_go_back) in [
                (WPS_OFF, end(ChangeEnd::Back), (Status::RolledBack, SWITCH_BACK), false),
                (WPS_OFF, end(ChangeEnd::Unknown), (Status::UndoFailed, SWITCH_UNKNOWN), true),
                (WPS_OFF, Err(Trouble::NotPossible), (Status::Failed, "not_possible"), false),
                (WPS_OFF, Err(Trouble::WrongPassword), (Status::Failed, "wrong_password"), false),
                (ROUTER_DHCP, end(done), (Status::Unconfirmed, SWITCHED), true),
                (WPS_OFF, end(done), (Status::Fixed, SWITCHED), true),
            ] {
                assert_eq!(job(&with(does), cache, action).0, ends);
                let last = cache.fixes(None, 1).unwrap().remove(0);
                assert_eq!((last.action.as_str(), can_undo(&last)), (action, can_go_back), "{ends:?}");
                assert!(!has_restarted(&last));
            }
            // Not every day, and only what is small.
            assert_eq!(small_is_due(cache, &at_home(), WPS_OFF), Ok(false));
            assert_eq!(small_is_due(cache, &at_home(), WIFI_CHANNEL), Ok(true));
            assert_eq!(small_is_due(cache, &at_home(), RESTART_ROUTER), Ok(false));
            let mut other = at_home();
            other["router"]["family"] = json!("tplink_luci");
            assert_eq!(small_is_due(cache, &other, WPS_OFF), Ok(true));
            let id = cache.fixes(None, 1).unwrap()[0].id;
            let back = job(&with(end(done)), cache, &id.to_string());
            assert_eq!(back, ((Status::Fixed, SWITCH_BACK), vec!["login".into(), "switch back".into()]));
            assert!(!undoable(cache).unwrap().contains(&id));
        });
    }

    #[test]
    fn a_calm_wifi_only_moves_if_nothing_gets_worse() {
        let (good, bad) = (quality(0.0, 5.0), quality(20.0, 50.0));
        let done = || Ok(Did::Channel(ChangeEnd::Done { restarts: false }));
        for (n, (after, end)) in [
            (good, (Status::Fixed, CHANNEL_QUIETER)),
            (Quality::default(), (Status::Fixed, CHANNEL_QUIETER)),
            (bad, (Status::NoHelp, CHANNEL_BACK)),
        ]
        .into_iter()
        .enumerate()
        {
            with_cache(&format!("calm{n}"), |cache| {
                let pc = Restarting { does: RefCell::new(vec![done(), done()]), ..Restarting::new(cache, |_| Back) };
                pc.quality.replace(vec![good, after]);
                assert_eq!(job(&pc, cache, "calm").0, end);
                assert!(had_channel(cache, &crowded()).unwrap());
            });
        }
    }

    #[test]
    fn small_repairs_are_offered_without_a_fault() {
        let names = |rule: &str, verdict: Value, scan: &Value, blocked| -> Vec<&str> {
            offers(Os::Android, rule, &verdict, scan, blocked).iter().map(|o| o.action).collect()
        };
        let none = [""; 0];
        let scan = crowded();
        let quiet = "wifi_channel_recommendation";
        assert_eq!(names(quiet, Value::Null, &scan, None), [WIFI_CHANNEL]);
        assert_eq!(names("wps_enabled", Value::Null, &scan, Some("twice")), [WPS_OFF]);
        assert_eq!(names("wps_enabled", Value::Null, &scan, Some("locked")), none);
        assert_eq!(names("telnet_open", Value::Null, &scan, None), none);
        assert_eq!(offers(Os::Windows, "wps_enabled", &Value::Null, &scan, None), []);
        let mut open = scan.clone();
        open["phone"]["wifi"]["open"] = json!(true);
        assert_eq!(names("wps_enabled", Value::Null, &open, None), none);
        let mut other = scan.clone();
        other["router"]["family"] = json!("tplink_c80");
        assert_eq!(
            (names(quiet, Value::Null, &other, None), names("wps_enabled", Value::Null, &other, None)),
            (vec![], vec![])
        );
        // Only if no other router gives the addresses.
        let card = json!({"card": "dhcp_off"});
        assert_eq!(names("x", card.clone(), &scan, None), none);
        let mut typed = scan.clone();
        typed["phone"]["link"] = json!({"fixed_address": true});
        assert_eq!(names("x", card, &typed, None), [ROUTER_DHCP]);
        assert_eq!(names("x", Value::Null, &typed, None), none);
    }

    #[test]
    fn what_can_be_offered_in_the_router() {
        let verdict = json!({"restart": true});
        let names = |rule: &str, scan: &Value, blocked| -> Vec<&str> {
            offers(Os::Android, rule, &verdict, scan, blocked).iter().map(|o| o.action).collect()
        };
        let with = |changes: &[(&str, Value)]| {
            let mut scan = at_home();
            scan["internet"] = json!({"reachable": true});
            scan["router"]["family"] = json!("tplink_gdpr");
            changes.iter().for_each(|(path, v)| *scan.pointer_mut(path).unwrap() = v.clone());
            scan
        };
        let (line, names_fail) = ("internet_unreachable", "dns_not_resolving");
        assert_eq!(names(line, &with(&[]), None), [RESTART_ROUTER, RECONNECT_LINE]);
        assert_eq!(names(names_fail, &with(&[]), None), [RESTART_ROUTER, ROUTER_DNS]);
        assert_eq!(names(names_fail, &with(&[("/internet/reachable", json!(false))]), None), [RESTART_ROUTER]);
        assert_eq!(names(names_fail, &with(&[]), Some("twice")), [""; 0]);
        // Only a guess how these are told.
        let deco = with(&[("/router/family", json!("tplink_deco"))]);
        assert_eq!(
            (names(line, &deco, None), names(names_fail, &deco, None)),
            (vec![RESTART_ROUTER], vec![RESTART_ROUTER])
        );
        let tenda = with(&[("/router/family", json!("tenda_ac"))]);
        assert_eq!((names(line, &tenda, None), names(names_fail, &tenda, None).len()), (vec![RESTART_ROUTER], 2));
        for scan in [
            with(&[("/router/supported", json!(false))]),
            with(&[("/phone/vpn", json!(true))]),
            with(&[("/phone/wifi/open", json!(true))]),
        ] {
            assert_eq!(names(names_fail, &scan, None), [""; 0]);
            assert!(!can_look(Os::Android, &verdict, &scan, None));
        }
        // Another channel only for a crowded one, where the phone and the router both fit.
        let crowd = |changes: &[(&str, Value)]| {
            let mut scan = crowded();
            changes.iter().for_each(|(path, v)| *scan.pointer_mut(path).unwrap() = v.clone());
            names("wifi_crowded", &scan, None)
        };
        assert_eq!(crowd(&[]), [RESTART_ROUTER, WIFI_CHANNEL]);
        for rule in ["internet_unreachable", "dns_not_resolving", "throughput_critically_low", "wifi_weak_signal"] {
            assert!(!names(rule, &crowded(), None).contains(&WIFI_CHANNEL), "{rule}");
        }
        for change in [
            ("/wifi_connection/band", json!("5 GHz")),
            ("/wifi_connection/channel", json!(11)),
            ("/wifi_connection/channel", Value::Null),
            ("/channel_recommendation/2.4ghz/recommended_channel", json!(13)),
            ("/channel_recommendation/2.4ghz/recommended_channel", Value::Null),
            ("/router/family", json!("tplink_rpm")),
        ] {
            assert_eq!(crowd(&[change]), [RESTART_ROUTER]);
        }
        assert_eq!(names("wifi_crowded", &crowded(), Some("twice")), [""; 0]);
        for card in LOOK_FOR {
            let verdict = json!({"card": card, "restart": false});
            assert!(can_look(Os::Android, &verdict, &with(&[]), None), "{card}");
            assert!(!can_look(Os::Android, &verdict, &with(&[("/phone/vpn", json!(true))]), None), "{card}");
            assert!(offers(Os::Android, "verdict", &verdict, &with(&[]), None).is_empty(), "{card}");
        }
        for (blocked, can) in [
            (None, true),
            (Some("twice"), true),
            (Some("tries"), false),
            (Some("locked"), false),
            (Some(NOT_BACK), false),
        ] {
            assert_eq!(can_look(Os::Android, &verdict, &with(&[]), blocked), can);
        }
        assert!(
            !can_look(Os::Windows, &verdict, &with(&[]), None) && !can_look(Os::Android, &json!({}), &with(&[]), None)
        );
    }

    /// A `stop` at every moment of a restart: what's on its way is finished, nothing new is sent,
    /// and the waiting ends at once.
    #[test]
    fn a_stop_sends_nothing_more() {
        let login = Login { username: "admin".into(), password: SECRET.into(), saved_for: None };
        let down = finding("internet_unreachable", "internet", "not-fixable");
        // How often `stop` is asked before it says yes, until the restart ends by itself.
        for asked in 0..400_u32 {
            let mut over = false;
            with_cache(&format!("stop{asked}"), |cache| {
                let pc = Restarting::new(cache, ordinary);
                let (left, stopped_at) = (Cell::new(asked), Cell::new(None));
                let stop = || {
                    let now = left.get() == 0;
                    left.set(left.get().saturating_sub(1));
                    if now && stopped_at.get().is_none() {
                        stopped_at.set(Some((pc.passed.get(), pc.count("login"), pc.count("restart"))));
                    }
                    now
                };
                let engine = Engine { pc: &pc, cache, ask: &|_| false, say: &|_| {}, stop: &stop };
                let (status, reason) = engine.restart_router(&down, &at_home(), &login, &|| {}).unwrap();
                let (logins, sent) = (pc.count("login"), pc.count("restart"));
                let fixes = cache.fixes(None, 9).unwrap();
                let Some((at, logins_then, sent_then)) = stopped_at.get() else {
                    assert_eq!((status, reason), (Status::Fixed, SOLVED));
                    over = true;
                    return;
                };
                assert_eq!((logins, sent), (logins_then, sent_then), "{asked}: nothing was sent after it");
                assert!(pc.passed.get() - at <= STOP_EVERY, "{asked}: it didn't wait");
                if sent == 1 {
                    // It may have been over at that very moment.
                    assert!([(Status::Unconfirmed, CUT_OFF), (Status::Fixed, SOLVED)].contains(&(status, reason)));
                } else {
                    assert_eq!((status, reason), (Status::Failed, CUT_OFF), "{asked}");
                }
                assert!(fixes.len() <= 1 && fixes.iter().all(|f| f.status == status.name()), "{asked}");
                // Who was let in has missed nothing, and a login that wasn't sent is none.
                assert_eq!(blocked(cache, &at_home()).unwrap(), None);
                assert!(fixes.iter().all(|f| f.details["login_at"].is_string() == (logins == 1)), "{asked}");
                assert!(!fixes.iter().any(|f| f.details.to_string().contains(SECRET)));
            });
            if over {
                assert!(asked > 20, "{asked}");
                return;
            }
        }
        panic!("it never ends");
    }

    #[test]
    fn waits_for_the_line_and_for_the_router() {
        with_cache("waits", |cache| {
            let down = finding("internet_unreachable", "internet", "not-fixable");
            let never = || false;
            let waits = |pc: &Restarting, stop: &dyn Fn() -> bool, router: bool| {
                pc.sent_at.set(Some(Duration::ZERO)); // So that its "seconds" count from now.
                let engine = Engine { pc, cache, ask: &|_| false, say: &|_| {}, stop };
                let helped = if router {
                    engine.watch_router(&down, &at_home(), ROUTER_LIMIT)
                } else {
                    matches!(engine.watch_line(&down, LINE_LIMIT), Check::Gone)
                };
                assert_eq!((pc.count("awake"), pc.count("asleep")), (1, 1), "the screen stays on meanwhile");
                (helped, pc.second())
            };
            assert_eq!(waits(&Restarting::new(cache, |_| Back), &never, false), (true, 100));
            let out = Restarting { solved_at: 999, ..Restarting::new(cache, |_| Back) };
            assert_eq!(waits(&out, &never, false), (false, 120));
            // Two looks in a row, so one answer in between isn't enough.
            let starting = |second| if second == 30 || second >= 60 { Back } else { Silent };
            let out = Restarting { solved_at: 999, ..Restarting::new(cache, starting) };
            assert_eq!(waits(&out, &never, true), (true, 63));
            let out = Restarting { solved_at: 999, ..Restarting::new(cache, |_| Silent) };
            assert_eq!(waits(&out, &never, true), (false, 240));
            // A router that can't be asked: then the problem itself tells.
            assert_eq!(waits(&Restarting::new(cache, |_| Silent), &never, true), (true, 102));
            for router in [false, true] {
                let out = Restarting { solved_at: 999, ..Restarting::new(cache, |_| Silent) };
                let (helped, second) = waits(&out, &|| out.second() >= 41, router);
                assert!(!helped && (41..=51).contains(&second), "{second}");
            }
            assert!(cache.fixes(None, 9).unwrap().is_empty(), "waiting is no repair");
            for (state, why) in [(Away, Some(OTHER_NETWORK)), (Elsewhere, Some(OTHER_NETWORK)), (Vpn, Some(VPN_ON))]
                .into_iter()
                .chain([(Silent, None), (Back, None)])
            {
                let pc = Restarting::new(cache, move |_| state);
                let engine = Engine { pc: &pc, cache, ask: &|_| false, say: &|_| {}, stop: &never };
                assert_eq!(engine.is_away(&at_home()), why);
            }
        });
    }

    fn ordinary(second: u64) -> RouterState {
        if (3..78).contains(&second) { Silent } else { Back }
    }

    #[test]
    fn a_restart_and_how_it_can_end() {
        type States = Box<dyn Fn(u64) -> RouterState>;
        // The phone goes to mobile data meanwhile, or to another Wi-Fi, and comes back or not.
        let through = |state: RouterState, back_at: u64| -> States {
            Box::new(move |s| match s {
                0..3 => Back,
                3..10 => Silent,
                s if s < back_at => state,
                _ => Back,
            })
        };
        type Case<'a> = (&'a str, States, u64, Status, &'a str, &'a [&'a str]);
        let cases: Vec<Case> = vec![
            ("solved", Box::new(ordinary), 100, Status::Fixed, SOLVED, &["restarting", "back"]),
            ("no internet", Box::new(ordinary), 9999, Status::NoHelp, NO_INTERNET, &["restarting", "back"]),
            ("late", Box::new(ordinary), 190, Status::Fixed, SOLVED, &["restarting", "back"]),
            ("too late", Box::new(ordinary), 220, Status::NoHelp, NO_INTERNET, &["restarting", "back"]),
            (
                "stays off",
                Box::new(|s| if s < 3 { Back } else { Silent }),
                0,
                Status::Unconfirmed,
                NOT_BACK,
                &["restarting"],
            ),
            ("ignores it", Box::new(|_| Back), 0, Status::Failed, STILL_ON, &["restarting"]),
            // One look that fails is nothing.
            (
                "a short silence",
                Box::new(|s| if s == 20 { Silent } else { Back }),
                0,
                Status::Failed,
                STILL_ON,
                &["restarting"],
            ),
            (
                "mobile data has internet",
                through(Away, 9999),
                0,
                Status::Unconfirmed,
                OTHER_NETWORK,
                &["restarting", "restarting join"],
            ),
            (
                "another Wi-Fi",
                through(Elsewhere, 9999),
                0,
                Status::Unconfirmed,
                OTHER_NETWORK,
                &["restarting", "restarting join"],
            ),
            // One that Android starts by itself. The Wi-Fi settings wouldn't help.
            ("a VPN", through(Vpn, 9999), 0, Status::Unconfirmed, VPN_ON, &["restarting"]),
            (
                "a VPN at the end",
                Box::new(|s| match s {
                    3..20 => Silent,
                    0..25 => Back,
                    _ => Vpn,
                }),
                26,
                Status::Unconfirmed,
                VPN_ON,
                &["restarting", "back"],
            ),
            ("a VPN for a moment", through(Vpn, 60), 0, Status::Fixed, SOLVED, &["restarting", "back"]),
            (
                "joined again",
                through(Away, 150),
                0,
                Status::Fixed,
                SOLVED,
                &["restarting", "restarting join", "restarting", "back"],
            ),
            ("a short time on mobile data", through(Away, 60), 0, Status::Fixed, SOLVED, &["restarting", "back"]),
            // Back for a moment and then on mobile data, whose internet doesn't count.
            (
                "leaves at the end",
                Box::new(|s| match s {
                    3..20 => Silent,
                    0..25 => Back,
                    _ => Away,
                }),
                26,
                Status::Unconfirmed,
                OTHER_NETWORK,
                &["restarting", "back", "back join"],
            ),
        ];
        for (name, states, solved_at, status, reason, steps) in cases {
            with_cache(&name.replace(' ', "-"), |cache| {
                let pc = Restarting { solved_at, ..Restarting::new(cache, states) };
                let (end, accepted, told) = restart(&pc, cache);
                assert_eq!((end, accepted), (Ok((status, reason)), 1), "{name}");
                assert_eq!(told[0], "signing_in", "{name}");
                assert_eq!(told[1..], *steps, "{name}");
                assert_eq!((pc.count("login"), pc.count("restart")), (1, 1), "{name}");
                assert!(pc.second() < 60 * 7, "{name}: {} seconds", pc.second());
                // Before it left, A6 knew.
                let noted = pc.noted.borrow();
                assert_eq!(noted["phase"], "sending", "{name}");
                assert!(noted["sent_at"].is_string());
                let fix = &cache.fixes(None, 9).unwrap()[..];
                assert_eq!((fix.len(), fix[0].status.as_str()), (1, status.name()), "{name}");
                let details = &fix[0].details;
                assert_eq!(
                    (&details["reason"], &details["gone"] == true),
                    (&json!(reason), reason != STILL_ON),
                    "{name}"
                );
                assert!(!details.to_string().contains(SECRET) && !can_undo(&fix[0]), "{name}");
            });
        }
    }

    #[test]
    fn a_restart_that_is_not_sent() {
        for trouble in Trouble::ALL {
            for let_in in [false, true] {
                with_cache(&format!("trouble-{let_in}-{}", trouble.name()), |cache| {
                    let mut pc = Restarting::new(cache, |_| panic!("nothing to look at"));
                    (pc.trouble, pc.let_in) = (Some(trouble), let_in);
                    let (end, accepted, told) = restart(&pc, cache);
                    assert_eq!(end, Ok((Status::Failed, trouble.name())));
                    assert_eq!((accepted, told.len(), pc.count("login")), (usize::from(let_in), 1, 1));
                    let fix = &cache.fixes(None, 9).unwrap()[0];
                    assert_eq!((fix.status.as_str(), &fix.details["reason"]), ("failed", &json!(trouble.name())));
                    assert!(fix.finished_at.is_some());
                });
            }
        }
        // The problem went away by itself, or can't be seen any more.
        for (check, end) in
            [("gone", (Status::AlreadyGone, SOLVED)), ("on another network", (Status::Failed, "stopped"))]
        {
            with_cache("not-needed", |cache| {
                let mut pc = Restarting::new(cache, |_| Back);
                pc.check = Some(check);
                assert_eq!(restart(&pc, cache).0, Ok(end));
                assert!(pc.log.borrow().is_empty() && cache.fixes(None, 9).unwrap().is_empty());
            });
        }
    }

    /// What A6 doesn't know is not done.
    #[test]
    fn no_restart_that_cannot_be_noted() {
        // The first note is about the login, the second one about the restart.
        for (name, when, fits, logins) in
            [("start", "INSERT", 0, 0), ("login", "UPDATE", 0, 0), ("restart", "UPDATE", 1, 1)]
        {
            with_cache(name, |cache| {
                let db = std::env::temp_dir().join(format!("a3-{}-{name}/c.db", std::process::id()));
                let sql = format!(
                    "CREATE TABLE noted (id INTEGER);
                     CREATE TRIGGER full BEFORE {when} ON fixes WHEN (SELECT count(*) FROM noted) >= {fits}
                         BEGIN SELECT RAISE(ABORT, 'disk is full'); END;
                     CREATE TRIGGER fits AFTER {when} ON fixes BEGIN INSERT INTO noted VALUES (1); END;"
                );
                super::a4_rollback::a1_discovery::a6_cache::connect(&db).unwrap().execute_batch(&sql).unwrap();
                let pc = Restarting::new(cache, |_| Back);
                let (end, _, _) = restart(&pc, cache);
                assert!(end.unwrap_err().contains("disk is full"), "{name}");
                assert_eq!((pc.count("login"), pc.count("restart")), (logins, 0), "{name}");
            });
        }
    }

    /// Android ends the app in each phase. Afterwards nothing is ever sent again.
    #[test]
    fn a_restart_that_is_cut_off() {
        for (at, phase, sent) in [
            ("before the login", "signing_in", 0),
            ("signing in", "signing_in", 0),
            ("before it left", "sending", 0),
            ("while it's away", "waiting", 1),
        ] {
            with_cache(&at.replace(' ', "-"), |cache| {
                let pc = Restarting { dies: Some(at), ..Restarting::new(cache, ordinary) };
                let died = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| restart(&pc, cache)));
                assert!(died.is_err() && pc.count("restart") == sent, "{at}");
                let fix = cache.fixes(None, 9).unwrap().remove(0);
                assert_eq!((fix.status.as_str(), &fix.details["phase"]), (STARTED, &json!(phase)), "{at}");

                match cut_off_restart(cache).unwrap().unwrap() {
                    CutOff::BeforeSending => {
                        assert_eq!(phase, "signing_in");
                        let fix = cache.fixes(None, 9).unwrap().remove(0);
                        assert_eq!((fix.status.as_str(), &fix.details["reason"]), ("failed", &json!(CUT_OFF)));
                    }
                    CutOff::Watchable(fix) => {
                        // The app is opened again, and the router is just coming back.
                        let again = Restarting::new(cache, |s| if s < 10 { Silent } else { Back });
                        again.sent_at.set(Some(Duration::ZERO));
                        let again = Restarting { solved_at: 12, ..again };
                        let engine = Engine { pc: &again, cache, ask: &|_| false, say: &|_| {}, stop: &|| false };
                        assert_eq!(engine.resume_restart(&fix), (Status::Fixed, SOLVED), "{at}");
                        assert_eq!((again.count("login"), again.count("awake"), again.count("asleep")), (0, 1, 1));
                        assert_eq!(statuses(cache), ["fixed"]);
                    }
                    CutOff::TooLate => panic!("{at}: it's young"),
                }
                assert!(cut_off_restart(cache).unwrap().is_none(), "{at}: only once");
            });
        }
        // The app is ended three times while it signs in. The router may have counted them all.
        for (at, why) in [("signing in", Some("tries")), ("before the login", None)] {
            with_cache("cut-off-logins", |cache| {
                for _ in 0..MAX_MISSED {
                    assert_eq!(blocked(cache, &at_home()).unwrap(), None);
                    let pc = Restarting { dies: Some(at), ..Restarting::new(cache, ordinary) };
                    let died = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| restart(&pc, cache)));
                    assert!(died.is_err());
                    assert!(matches!(cut_off_restart(cache).unwrap(), Some(CutOff::BeforeSending)));
                }
                assert_eq!(blocked(cache, &at_home()).unwrap(), why, "{at}");
            });
        }
        // Opened again when everything was over: nobody saw it go.
        for (solved_at, end) in [(0, (Status::Fixed, SOLVED)), (9999, (Status::Unconfirmed, CUT_OFF))] {
            with_cache("over", |cache| {
                let details = json!({"phase": "waiting", "sent_at": now_utc(), "gateway": "192.168.1.1",
                                     "router": known(&at_home()).router, "target": "internet"});
                cache.start_fix("x", "internet_unreachable", RESTART_ROUTER, STARTED, &details).unwrap();
                let Some(CutOff::Watchable(fix)) = cut_off_restart(cache).unwrap() else { panic!() };
                let pc = Restarting { solved_at, ..Restarting::new(cache, |_| Back) };
                pc.sent_at.set(Some(Duration::ZERO));
                let engine = Engine { pc: &pc, cache, ask: &|_| false, say: &|_| {}, stop: &|| false };
                assert_eq!(engine.resume_restart(&fix), end);
            });
        }
        // The app died right before or right after the restart left, and nobody saw the router go. If the
        // internet is back, that's all that can be said.
        with_cache("nobody-knows", |cache| {
            let details = json!({"phase": "sending", "sent_at": now_utc(), "gateway": "192.168.1.1",
                                 "router": known(&at_home()).router, "target": "internet"});
            cache.start_fix("x", "internet_unreachable", RESTART_ROUTER, STARTED, &details).unwrap();
            let Some(CutOff::Watchable(fix)) = cut_off_restart(cache).unwrap() else { panic!() };
            let pc = Restarting { solved_at: 0, ..Restarting::new(cache, |_| Back) };
            pc.sent_at.set(Some(Duration::ZERO));
            let engine = Engine { pc: &pc, cache, ask: &|_| false, say: &|_| {}, stop: &|| false };
            assert_eq!(engine.resume_restart(&fix), (Status::Fixed, WORKS));
        });
        // Long ago, and from the future.
        for sent_at in ["2020-01-01T00:00:00.000000+00:00", "2199-01-01T00:00:00.000000+00:00", "x"] {
            with_cache("old", |cache| {
                let details = json!({"phase": "waiting", "sent_at": sent_at});
                cache.start_fix("x", "internet_unreachable", RESTART_ROUTER, STARTED, &details).unwrap();
                assert!(matches!(cut_off_restart(cache).unwrap(), Some(CutOff::TooLate)), "{sent_at}");
                assert_eq!(statuses(cache), ["unconfirmed"]);
            });
        }
    }

    /// The internet works, but slowly. Each look costs megabytes, so there are only a few.
    #[test]
    fn a_restart_for_a_slow_connection() {
        for (n, rule) in SLOW.into_iter().enumerate() {
            with_cache(&format!("slow{n}"), |cache| {
                let pc = Restarting::new(cache, ordinary);
                assert_eq!(restart_for(rule, &pc, cache).0, Ok((Status::Fixed, SOLVED)), "{rule}");
                let pc = Restarting { solved_at: 9999, ..Restarting::new(cache, ordinary) };
                assert_eq!(restart_for(rule, &pc, cache).0, Ok((Status::NoHelp, STILL_SLOW)), "{rule}");
                assert!((78..125).contains(&pc.second()), "{}", pc.second());
                // The same limit as for every other problem.
                assert_eq!(blocked(cache, &at_home()).unwrap(), Some("twice"));
                assert!(offers(Os::Android, rule, &json!({"restart": true}), &at_home(), Some("twice")).is_empty());
            });
        }
    }

    /// Whatever the router, the phone and its clock do: one restart, an end in time, and no
    /// end that says more than the last looks have shown.
    #[test]
    fn a_restart_ends_honestly_whatever_happens() {
        let mut random = super::a4_rollback::a1_discovery::util::broken::Random(7);
        with_cache("anything", |cache| {
            let mut ends = std::collections::BTreeSet::new();
            for round in 0..300 {
                // For so many "seconds" each.
                let mut parts = vec![(random.below(8) as u64, Back)];
                for _ in 0..1 + random.below(6) {
                    parts.push((
                        random.below(150) as u64,
                        [Back, Back, Silent, Silent, Away, Elsewhere, Vpn][random.below(7)],
                    ));
                }
                let state_at = |second: u64| {
                    let mut end = 0;
                    let now = parts.iter().find(|(long, _)| {
                        end += long;
                        second < end
                    });
                    now.or(parts.last()).unwrap().1
                };
                let looks = RefCell::new(vec![]);
                let states = |second| {
                    looks.borrow_mut().push(state_at(second));
                    state_at(second)
                };
                let solved_at = [0, 90, 200, 9999][random.below(4)];
                let mut pc = Restarting { solved_at, ..Restarting::new(cache, states) };
                if random.below(3) == 0 {
                    pc.sleeps = Cell::new(Some((random.below(200) as u64, seconds(random.below(4000) as u64))));
                }
                let slept = pc.sleeps.get().map_or(0, |(_, long)| (long.as_millis() / seconds(1).as_millis()) as u64);
                let (end, _, _) = restart(&pc, cache);
                let (status, reason) = end.unwrap();
                let looks = looks.borrow();
                let (last, story) =
                    (*looks.last().unwrap(), format!("{round}: {parts:?} {solved_at} {slept}: {reason}"));
                assert_eq!((pc.count("login"), pc.count("restart")), (1, 1), "{story}");
                assert!(pc.second() <= slept + 60 * 7, "{story}: {} seconds", pc.second());
                let away = [Away, Elsewhere, Vpn].contains(&last);
                assert_eq!(status == Status::Fixed, reason == SOLVED, "{story}");
                let fits = match reason {
                    SOLVED => {
                        last == Back && pc.second() >= solved_at && looks.iter().filter(|l| **l == Back).count() > 1
                    }
                    NO_INTERNET => !away && looks.iter().any(|l| *l != Back),
                    NOT_BACK => last == Silent,
                    OTHER_NETWORK => away && last != Vpn,
                    VPN_ON => last == Vpn,
                    STILL_ON => !looks.windows(2).any(|two| !two.contains(&Back)),
                    CUT_OFF => slept > 0,
                    other => panic!("{other}"),
                };
                assert!(fits, "{story} {looks:?}");
                ends.insert(reason);
            }
            assert_eq!(
                ends.len(),
                RESTART_ENDS.len() - 2,
                "all but WORKS, which is for an app that was closed, and STILL_SLOW: {ends:?}"
            );
        });
    }

    /// The phone slept while the router was gone, so nobody can say that it wasn't.
    #[test]
    fn a_phone_that_slept_does_not_call_the_router_stubborn() {
        for (long, reason) in [(Duration::from_secs(60), CUT_OFF), (Duration::from_millis(100), STILL_ON)] {
            with_cache("slept", |cache| {
                let mut pc = Restarting { solved_at: u64::MAX, ..Restarting::new(cache, |_| Back) };
                pc.sleeps = Cell::new(Some((4, long)));
                assert_eq!(restart(&pc, cache).0.unwrap().1, reason);
            });
        }
        // It slept past every limit. Once awake it still looks: the Wi-Fi comes back first, then the router's internet.
        with_cache("slept-long", |cache| {
            let states = |s| match s {
                3..30 => Silent,
                30..30_010 => Away,
                _ => Back,
            };
            let mut pc = Restarting { solved_at: 30_020, ..Restarting::new(cache, states) };
            pc.sleeps = Cell::new(Some((31, seconds(29_970))));
            assert_eq!(restart(&pc, cache).0.unwrap(), (Status::Fixed, SOLVED));
        });
    }

    #[test]
    fn the_limits_of_a_restart() {
        let scan = at_home();
        let add = |cache: &Cache, key: &str, reason: &str, sent: bool, scan_id: i64| {
            let mut details = json!({"router": {"key": key}, "scan_id": scan_id, "reason": reason});
            if sent {
                details["sent_at"] = json!(now_utc());
            }
            let id = cache.start_fix("f", "internet_unreachable", RESTART_ROUTER, STARTED, &details).unwrap();
            cache.finish_fix(id, "failed", &details).unwrap();
        };
        let (here, there) = ("192.168.1.1|tenda_ac|AC10|-", "192.168.0.1|tenda_ac|AC10|-");
        type Past<'a> = &'a [(&'a str, &'a str, bool)];
        let cases: &[(Past, Option<&str>)] = &[
            (&[], None),
            (&[(here, NO_INTERNET, true)], None),
            (&[(here, SOLVED, true), (here, NO_INTERNET, true)], Some("twice")),
            // A short check knows less about it, or this one does.
            (&[("192.168.1.1|tenda_ac|-|0123456789abcdef", SOLVED, true), (here, STILL_ON, true)], Some("twice")),
            (&[(there, SOLVED, true), (here, NO_INTERNET, true)], None),
            (&[(here, "refused", true), (here, "stopped", true), (here, SOLVED, true)], None),
            (&[(here, "wrong_password", false); 2], None),
            (&[(here, "wrong_password", false); 3], Some("tries")),
            (
                &[(here, "wrong_password", false), (there, "wrong_password", false), (here, "wrong_password", false)],
                None,
            ),
            (&[(here, "locked", false)], Some("locked")),
            (&[(here, "locked", false), (here, "busy", false)], Some("locked")),
            (&[(here, "no_answer", false), (here, "busy", false), (here, "no_password", false)], None),
            (&[(here, NOT_BACK, true)], Some(NOT_BACK)),
            (&[(here, NOT_BACK, true), (here, "wrong_password", false)], None),
        ];
        for (i, (rows, expected)) in cases.iter().enumerate() {
            let name = format!("limits-{i}");
            with_cache(&name, |cache| {
                let latest = cache.write_scan(&scan, None).unwrap();
                rows.iter().for_each(|(key, reason, sent)| add(cache, key, reason, *sent, latest));
                assert_eq!(blocked(cache, &scan).unwrap(), *expected, "{rows:?}");
                assert!(expected.is_none_or(|why| BLOCKED.contains(&why)));
                assert_eq!(blocked(cache, &json!({"gateway": "192.168.1.1", "router": null})).unwrap(), None);
                // Days later, and while the clock is wrong.
                for (at, clock) in [("now", "-9 years"), ("now", "+9 years")] {
                    let db = std::env::temp_dir().join(format!("a3-{}-{name}/c.db", std::process::id()));
                    let sql = "UPDATE fixes SET started_at = strftime('%Y-%m-%dT%H:%M:%S+00:00', ?1, ?2)";
                    super::a4_rollback::a1_discovery::a6_cache::connect(&db)
                        .unwrap()
                        .execute(sql, [at, clock])
                        .unwrap();
                    let left = expected.filter(|why| *why == NOT_BACK);
                    assert_eq!(blocked(cache, &scan).unwrap(), left, "{clock}: {rows:?}");
                }
                cache.write_scan(&scan, None).unwrap();
                assert_eq!(blocked(cache, &scan).unwrap(), None, "a check has seen it again");
            });
        }
    }

    /// A router may count every sign-in that failed, whatever it said, and lock its page for
    /// everybody. So the app counts them all, and not those that got in.
    #[test]
    fn every_login_that_did_not_get_in_counts() {
        for trouble in Trouble::ALL {
            for let_in in [false, true] {
                with_cache(&format!("missed-{let_in}-{}", trouble.name()), |cache| {
                    for tries in 0..MAX_MISSED {
                        let before = blocked(cache, &at_home()).unwrap();
                        assert!(before != Some("tries"), "{trouble:?} {let_in} {tries}: {before:?}");
                        let mut pc = Restarting::new(cache, |_| Back);
                        (pc.trouble, pc.let_in) = (Some(trouble), let_in);
                        let _ = restart(&pc, cache);
                        assert_eq!(pc.count("login"), 1);
                    }
                    // `Stopped` comes only after the router let us in.
                    let missed = !let_in && trouble != Trouble::Stopped;
                    let why = blocked(cache, &at_home()).unwrap();
                    assert_eq!(why == Some("tries"), missed, "{trouble:?} {let_in}: {why:?}");
                });
            }
        }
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
