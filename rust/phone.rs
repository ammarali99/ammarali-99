//! The app on an Android phone: everything between the engines and Android.
//!
//! The screen is `phone.html`, shown by a small Java part (`android/`) in the
//! phone's own browser part. Java passes the page's commands to `Engine.handle`
//! here, and this file passes the manager's events back. It also gives the
//! engines what only Android knows: Java collects "facts" about the network, A1
//! makes a scan of them, and settings screens are opened through Java too.
//!
//! What can happen on a phone and not on a computer:
//!   - Android uses mobile data when the Wi-Fi has no internet. During a check all
//!     our tests go through the network that is checked, and never longer.
//!   - The person leaves the app, and Android stops it. Then the check starts over.
//!   - Android ends the app while the person is in the settings.
//!
//! Nothing is ever changed by itself. The only password is that of the person's own
//! router, for looking at its line and repairing it. It's kept only if they want that, in a file whose key
//! Android locks with one that never leaves the phone. It's sent only to that router,
//! over the Wi-Fi that was checked, in the way of the router's own page. That isn't safe
//! from somebody on the same Wi-Fi, see "Limits of the restart" in README.md.
//!
//! If the app was built with the address of our server, a person can agree to share finished
//! faults, and newer advice comes from there (`a7_sync.rs`). Nothing else ever leaves the phone.
//! The model for the auto fix comes by itself after the first check, with a plain request that says
//! nothing about the person, and also while the app isn't on the screen (`LoadService.java`). It runs on the phone, in a process of its own (`AiService.java`).
//!
//! VERSION: 0.9.0
//!
//! CHANGELOG
//! 0.11.0 -- The app's hand in Android's settings (Hand.java). The page doesn't draw itself anew
//! for every message of the download.
//! 0.10.0 -- The box in front of the router, the passwords, the routers of the home and "Synchronizing".
//! 0.9.0 -- The AI is loaded by itself and in the background. "Loaded successfully" only after it answered on this
//!          phone, and then there's no bar any more.
//! 0.8.0 -- The page has a new look: the network drawn in sparks, red where the fault is, blue at work and green
//!          when all is well. A tap on the red part opens the ways to fix it. The lights of this router, in words.
//! 0.7.0 -- "Something is still wrong" for who has trouble though the internet works, and the new
//!          questions on the page. Android also tells whether battery saver or roaming is on, how much the
//!          phone is loading, whether its mobile data works, and the time of day.
//! 0.6.0 -- The app can also look inside the router, let it connect again and give it another DNS,
//!          with the same checks before the password is sent as for a restart. Another DNS can be
//!          put back from the history, also with a typed password.
//!          The page "Smart helper" for a model that the person can load: what it is, its size, its
//!          terms, loading, pause, on, off and remove. Without a model for this phone nothing
//!          of it can be seen.
//! 0.5.0 -- The auto fix (see manager.rs): the page starts it, shows its steps, stops it, and says
//!          how it ended. A look at the network can run beside it, so that "Stop" works at once.
//!          A drawing for every step (`data/drawings.svg`), for who can't read well, and a clock
//!          for the 30 seconds and the 2 minutes. The page names the internet company and asks
//!          once whether that's right; another one can be picked or typed.
//! 0.4.2 -- Only in that app for our tests: the emulator's router can also say which one it is.
//! 0.4.1 -- Only in the app for our tests on an emulator: the emulator's own Wi-Fi, which has no
//!          password, can count as one that has. Without that the restart can't be tried there.
//! 0.4.0 -- Helping others: the page asks what helped, shows exactly what would be sent, and
//!          sends it only after a yes. None of it is there if the app was built without the
//!          address of our server. Tests can set the clock. Under the verdict stands what to
//!          try next, one step at a time, and in the end whom to call.
//! 0.3.1 -- A saved password goes to a router only if that says which one it is, and it's
//!          the one that took it. No password is sent over a Wi-Fi of which Android
//!          doesn't say that it has one. While the router's password is on the screen,
//!          Android takes no picture of the app.
//! 0.3.0 -- A page that shows which router this is, and can send that to us. The app
//!          can restart the router, watches it come back, and goes on with that if
//!          Android ended the app meanwhile.
//! 0.2.0 -- Finds out who is at fault: the page can say what the person wants to fix and
//!          what they see, and share a ready message for the internet company. The
//!          line at the top says whether there's a SIM card. Mobile data that is
//!          switched off is a problem with a button.
//! 0.1.1 -- After a visit to the settings the check waits until the phone is connected
//!          again. A check that's disturbed over and over ends with a message instead
//!          of half a result. No problem of the Wi-Fi counts as solved on mobile data.
//!          Android tests a network again inside the check, and seldom.
//! 0.1.0 -- First version.

// Desktop builds make an empty library of this.
#![cfg(any(feature = "phone", test))]
#![allow(dead_code)]

#[path = "manager.rs"]
mod manager;

#[cfg(not(test))]
use a1_discovery::phone::run as look_around;
use base64::prelude::{BASE64_STANDARD, Engine as _};
#[cfg(test)]
use bridge::{driver, look_around};
use chrono::{DateTime, Utc};
use manager::a3_fix::a4_rollback::Outcome;
use manager::a3_fix::a4_rollback::a1_discovery::a6_cache::Cache;
use manager::a3_fix::a4_rollback::a1_discovery::router::{self, Login, Trouble};
use manager::a3_fix::a4_rollback::a1_discovery::util::Os;
use manager::a3_fix::a4_rollback::a1_discovery::{self, Skip};
use manager::a3_fix::a4_rollback::diff::Difference;
use manager::a3_fix::{
    Check, Computer, Connection, Did, Job, Known, OneOff, Quality, RouterState, Screen, a2_rules, wifi_has_password,
};
use manager::a7_sync;
use manager::credential_manager::KeyLock;
use manager::{Emit, Lang, Machine, Manager, Problem, locked, text};
use serde_json::{Value, json};
use std::net::Ipv4Addr;
use std::path::Path;
use std::sync::{Arc, Condvar, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

pub const VERSION: &str = "0.11.0";

const PAGE: &str = include_str!("phone.html");
/// The drawings for what a person does by hand. They go where the page has its other ones.
const DRAWINGS: &str = include_str!("data/drawings.svg");
/// A longer command can't come from our page.
const LONGEST_COMMAND: usize = 64 * 1024;
/// How long the person may stay in the settings.
const VISIT_LIMIT: Duration = Duration::from_secs(10 * 60);
/// So long after the app was opened it looks around for the first time, and then every so often.
const FIRST_GLANCE: Duration = Duration::from_secs(6);
const NEXT_GLANCE: Duration = Duration::from_secs(60);
/// A check that was stopped for longer than this may have missed answers.
const SHORT_BREAK: Duration = Duration::from_secs(5);
/// Joining a Wi-Fi takes this long at most.
const JOINING: Duration = Duration::from_secs(8);
/// After a visit to the settings the Wi-Fi itself may have to start first.
const AFTER_VISIT: Duration = Duration::from_secs(if cfg!(test) { 3 } else { 20 });
/// How long Android's own test of a network that it doesn't trust is waited for...
const TESTING: Duration = Duration::from_secs(4);
/// ...and of one that it trusts although nothing gets through. There Android itself
/// waits 12.5 seconds for a name before it gives up.
const TESTING_AGAIN: Duration = Duration::from_secs(16);
/// Android isn't asked about the same network more often than this.
const ASK_AGAIN: Duration = Duration::from_secs(30 * 60);
/// But sooner if it trusts a network that let nothing through. Its trust can be from
/// before the router froze, and then the phone itself would look guilty.
const DOUBT_AGAIN: Duration = Duration::from_secs(2 * 60);
/// A check that is disturbed this often is given up.
const ATTEMPTS: u32 = 4;

/// The Java part. `what` is one of the words in Engine.java. None means that it
/// couldn't, or that there's nothing to say.
pub trait Shell: Send + Sync {
    fn call(&self, what: &str, argument: &str) -> Option<String>;
}

/// What happened to the app's window.
struct Life {
    visible: bool,
    since: Instant,
    /// How often the person came back, and left.
    resumed: u32,
    paused: u32,
    /// How often the app was away for more than a short break.
    breaks: u32,
    network_changed: Instant,
    /// When the person came back from the settings.
    returned: Option<Instant>,
}

/// Android, as the engines see it.
pub struct Phone {
    shell: Mutex<Arc<dyn Shell>>,
    life: Mutex<Life>,
    happened: Condvar,
    /// One check at a time has our sockets on the network it checks.
    bound: Mutex<()>,
    /// The network that Android was last asked to test again, and what it thought of it.
    asked: Mutex<Option<([Value; 2], Instant)>>,
    #[cfg(feature = "test-server")]
    folder: std::path::PathBuf,
}

/// Puts everything back that "begin" changed, also when a check crashes.
struct Bound<'a>(&'a Phone, #[allow(dead_code)] MutexGuard<'a, ()>);

impl Drop for Bound<'_> {
    fn drop(&mut self) {
        self.0.call("end", "");
    }
}

impl Phone {
    pub fn new(shell: Arc<dyn Shell>) -> Phone {
        let now = Instant::now();
        let life =
            Life { visible: true, since: now, resumed: 0, paused: 0, breaks: 0, network_changed: now, returned: None };
        Phone {
            shell: Mutex::new(shell),
            life: Mutex::new(life),
            happened: Condvar::new(),
            bound: Mutex::new(()),
            asked: Mutex::new(None),
            #[cfg(feature = "test-server")]
            folder: std::path::PathBuf::new(),
        }
    }

    fn call(&self, what: &str, argument: &str) -> Option<String> {
        // Not called with the lock on: a call can take seconds.
        let shell = locked(&self.shell).clone();
        shell.call(what, argument)
    }

    /// What Android says about the network now. `around` also looks for other
    /// Wi-Fi networks, which takes some seconds.
    fn facts(&self, around: bool) -> Option<Value> {
        let facts = self.call("facts", if around { "networks" } else { "" })?;
        #[allow(unused_mut)]
        let mut facts = serde_json::from_str(&facts).ok().filter(Value::is_object)?;
        #[cfg(feature = "test-server")]
        a1_discovery::lan::ASKS_EMULATORS_ROUTER
            .store(close_wifi_of_emulator(&mut facts, &self.folder), std::sync::atomic::Ordering::SeqCst);
        Some(facts)
    }

    fn signal(&self, what: &str) {
        let mut life = locked(&self.life);
        match what {
            "started" if !life.visible => {
                life.breaks += u32::from(life.since.elapsed() > SHORT_BREAK);
                (life.visible, life.since) = (true, Instant::now());
            }
            "stopped" if life.visible => (life.visible, life.since) = (false, Instant::now()),
            "resumed" => life.resumed += 1,
            "paused" => life.paused += 1,
            "changed" => life.network_changed = Instant::now(),
            _ => {}
        }
        self.happened.notify_all();
    }

    /// Waits until `ready`, at most until `end`. Returns whether it was.
    fn wait_until(&self, end: Instant, ready: impl Fn(&Life) -> bool) -> bool {
        let mut life = locked(&self.life);
        while !ready(&life) {
            let Some(left) = end.checked_duration_since(Instant::now()).filter(|l| !l.is_zero()) else { return false };
            // Not in one go: some conditions come true with time.
            let nap = left.min(Duration::from_secs(1));
            life = self.happened.wait_timeout(life, nap).unwrap_or_else(PoisonError::into_inner).0;
        }
        true
    }

    /// The facts once the phone has finished joining a network, if it is.
    fn settled_facts(&self, around: bool) -> Option<Value> {
        let start = Instant::now();
        loop {
            let facts = self.facts(false)?;
            let (changed, returned) = {
                let life = locked(&self.life);
                (life.network_changed.elapsed(), life.returned.is_some_and(|at| at.elapsed() < AFTER_VISIT))
            };
            let on = |key: &str| facts[key] == true;
            let at_home = facts["checked"] == "wifi" || facts["checked"] == "cable";
            // What a phone does by itself: it joins the Wi-Fi, gets an address, and
            // Android tests whether there's internet.
            let joins = !at_home && !on("airplane") && !on("vpn");
            let joining = joins && on("wifi_on") && changed < JOINING;
            let no_address = at_home && facts["link"]["address"].is_null();
            let untested = at_home && facts["validated"] == false && !on("captive");
            // The person has just changed something, so more is on its way.
            let soon = joins && (on("wifi_on") || facts["checked"] == "none") || no_address || untested;
            let wait = (joining || no_address) && start.elapsed() < JOINING
                || untested && changed < TESTING && start.elapsed() < TESTING
                || returned && soon;
            if !wait {
                return if around { self.facts(true) } else { Some(facts) };
            }
            std::thread::sleep(Duration::from_millis(500));
        }
    }

    /// Lets Android test the network again, and waits for a new opinion.
    fn ask_android(&self, before: &Value, limit: Duration) -> Option<Value> {
        self.call("retest", "")?;
        let end = Instant::now() + limit;
        let mut facts = before.clone();
        while facts["network"] == before["network"] && facts["validated"] == before["validated"] && Instant::now() < end
        {
            std::thread::sleep(Duration::from_millis(500));
            facts = self.facts(false)?;
        }
        Some(facts)
    }

    /// Asks Android when it and our tests don't agree, but not in every check.
    fn second_opinion(&self, facts: Value, scan: &Value) -> Value {
        let found = |key: &str, field: &str, value: bool| scan[key][field] == value;
        let works = found("internet", "reachable", true) && found("dns_resolution", "any_working", true);
        let (limit, seldom) = match facts["validated"].as_bool() {
            Some(false) if works && facts["captive"] != true => (TESTING, ASK_AGAIN),
            // It doesn't test a network for an app that it blocks.
            Some(true) if found("internet", "reachable", false) && facts["vpn"] != true && facts["blocked"] != true => {
                (TESTING_AGAIN, DOUBT_AGAIN)
            }
            _ => return facts,
        };
        // Once the line is back, Android's doubt is a new question.
        let about = [facts["network"].clone(), facts["validated"].clone()];
        {
            let mut asked = locked(&self.asked);
            if asked.as_ref().is_some_and(|(last, at)| *last == about && at.elapsed() < seldom) {
                return facts;
            }
            *asked = Some((about, Instant::now()));
        }
        self.ask_android(&facts, limit).unwrap_or(facts)
    }

    /// Everything A1 can find out. Fails rather than call the phone "not
    /// connected" only because Android didn't say anything.
    fn scan(&self, skip: Skip, stage: &dyn Fn(&'static str)) -> Result<Value, String> {
        // The network whose silent router was already waited for, and how long. People
        // leave the app to look at the router, and that must not start the wait again.
        let mut waited: Option<(Value, Value)> = None;
        // The fixed address with which a Wi-Fi was lost again. See below.
        let mut lost: Option<Value> = None;
        for _ in 0..ATTEMPTS {
            self.wait_until(Instant::now() + VISIT_LIMIT, |life| life.visible);
            let breaks = locked(&self.life).breaks;
            let around = !skip.wifi;
            let facts = self.settled_facts(around).ok_or("Android didn't say what the network looks like")?;
            let before = waited.as_ref().filter(|(network, _)| *network == facts["network"]);
            let mut scan = {
                let _bound = match self.bind() {
                    Err(_) if has_fixed_address(&facts) => continue, // Just lost.
                    bound => bound?,
                };
                look_around(&facts, Skip { wait: skip.wait || before.is_some(), ..skip }, stage)
            };
            if let Some(latency) = scan["gateway_latency"].as_object_mut() {
                if let Some(seconds) = latency.get("waited_s") {
                    waited = Some((facts["network"].clone(), seconds.clone()));
                } else if let Some((_, seconds)) = before {
                    latency.insert("waited_s".into(), seconds.clone());
                }
            }
            let mut after = self.facts(false).unwrap_or_default();
            if same_network(&after, &facts) {
                after = self.second_opinion(after, &scan);
            }
            let life = locked(&self.life);
            let stopped = life.breaks != breaks || !life.visible && life.since.elapsed() > SHORT_BREAK;
            drop(life);
            if !stopped && same_network(&after, &facts) {
                a1_discovery::phone::settle(&mut scan, &after);
                return Ok(scan);
            }
            if !stopped && lost_twice(&facts, &scan, &mut lost) {
                a1_discovery::phone::settle(&mut scan, &facts);
                return Ok(scan);
            }
        }
        // Half a result could blame the wrong one.
        Err("the network kept changing, or the app was left, during every attempt".into())
    }

    /// From now on our tests go through the network that is checked.
    fn bind(&self) -> Result<Bound<'_>, String> {
        self.bind_to("")
    }

    /// The same, but only if that is the one with this number. Android gives every
    /// connection a new one, so what's meant for the Wi-Fi at home gets nowhere else.
    fn bind_to(&self, network: &str) -> Result<Bound<'_>, String> {
        let bound = Bound(self, locked(&self.bound));
        // Otherwise mobile data could answer for a Wi-Fi without internet.
        self.call("begin", network)
            .map(|_| bound)
            .ok_or("Android didn't let the app use the network that is checked".into())
    }

    /// The line at the top of the page: what Android says, without a check.
    fn live(&self) -> Option<Value> {
        let facts = self.facts(false)?;
        let connection = facts["checked"].as_str().unwrap_or("none");
        let internet = match (connection, facts["validated"].as_bool()) {
            ("none", _) => Some(false),
            (_, validated) => validated.map(|ok| ok && facts["captive"] != true),
        };
        Some(json!({
            "type": "phone", "connection": connection, "wifi": facts["wifi"]["ssid"],
            "signal": manager::a5_report::signal_bars(a1_discovery::phone::signal(&facts["wifi"])), "internet": internet,
            "airplane": facts["airplane"] == true, "vpn": facts["vpn"] == true,
            "sim": facts["mobile"]["sim"] == "ready",
            "permissions": {"nearby": "not_needed", "wifi_name": facts["location"]},
        }))
    }
}

/// Whether a check began and ended on the same network.
fn same_network(a: &Value, b: &Value) -> bool {
    ["network", "checked", "vpn"].iter().all(|key| a[*key] == b[*key])
}

fn has_fixed_address(facts: &Value) -> bool {
    facts["checked"] == "wifi" && facts["vpn"] != true && facts["link"]["fixed_address"] == true
}

/// With a fixed address from another network the router never answers. Then many phones leave the Wi-Fi and join it
/// again, without end, so a check that waits for a quiet moment would never find the reason. True when the Wi-Fi was
/// lost a second time with the same address, and nothing had answered in both tries. Once can be a walk out of the house.
fn lost_twice(facts: &Value, scan: &Value, lost: &mut Option<Value>) -> bool {
    let silent = scan["gateway_latency"]["loss_percent"].as_f64() == Some(100.0);
    if !has_fixed_address(facts) || !silent || scan["internet"]["reachable"] != false {
        return false;
    }
    let address = facts["link"]["address"].clone();
    lost.replace(address.clone()) == Some(address)
}

/// What the manager needs from the phone.
struct PhoneMachine(Arc<Phone>);

impl Machine for PhoneMachine {
    fn scan(&self, skip: Skip, stage: &dyn Fn(&'static str)) -> Value {
        // The manager says it to the person: "the check stopped before it was finished".
        self.0.scan(skip, stage).unwrap_or_else(|why| panic!("{why}"))
    }
    fn computer(&self) -> Box<dyn Computer> {
        Box::new(PhoneComputer(self.0.clone()))
    }
    fn os(&self) -> Os {
        Os::Android
    }
    fn key_lock(&self) -> Box<dyn KeyLock> {
        Box::new(Keystore(self.0.clone()))
    }
    fn lang(&self) -> &'static str {
        match self.0.facts(false) {
            Some(facts) if facts["lang"] == "ar" => "ar",
            _ => "en",
        }
    }
    fn version(&self) -> &'static str {
        VERSION
    }
    fn now(&self) -> DateTime<Utc> {
        self.0.now()
    }
    fn glance(&self) -> Option<Value> {
        let phone = &*self.0;
        let facts = phone.facts(false).filter(|facts| facts["checked"] == "wifi" && facts["vpn"] != true)?;
        let _bound = phone.bind_to(facts["network"].as_str()?).ok()?;
        Some(driver::glance(phone, &facts))
    }
    fn strength(&self) -> Option<Value> {
        self.0.strength()
    }
    fn hand(&self) -> Option<bool> {
        let said: Value = serde_json::from_str(&self.0.call("hand", "")?).ok()?;
        said["on"].as_bool()
    }
    fn think(&self, job: &Value) -> Option<String> {
        self.0.call("think", &job.to_string())
    }
    fn stop_thinking(&self) {
        self.0.call("think_stop", "");
    }
    fn background(&self, notice: Option<&Value>) -> bool {
        self.0.call("load", &notice.map(Value::to_string).unwrap_or_default()).is_some()
    }
    fn on_network(
        &self,
        any: bool,
        part: &mut dyn FnMut() -> Result<u64, a7_sync::Trouble>,
    ) -> Option<Result<u64, a7_sync::Trouble>> {
        self.0.on_network(any, part)
    }
}

/// Android's own place for keys. What it locked only this app on this phone can unlock.
struct Keystore(Arc<Phone>);

impl KeyLock for Keystore {
    fn lock(&self, key: &[u8]) -> Result<Vec<u8>, String> {
        let sealed = self.0.call("seal", &BASE64_STANDARD.encode(key));
        sealed.map(String::into_bytes).ok_or("Android didn't lock the key".into())
    }
    fn unlock(&self, stored: &[u8]) -> Result<Vec<u8>, String> {
        let sealed = std::str::from_utf8(stored).map_err(|_| "the key isn't valid".to_string())?;
        let key = self.0.call("unseal", sealed).and_then(|key| BASE64_STANDARD.decode(key).ok());
        key.ok_or("Android didn't unlock the key".into())
    }
}

/// The router itself, as `router.rs` speaks with it. The tests have a pretend one.
#[cfg(not(test))]
mod driver {
    use super::{Did, Job, Login, Phone, Trouble, a1_discovery};
    use a1_discovery::{lan, router};
    use serde_json::{Value, json};
    use std::net::Ipv4Addr;

    pub fn identify(_: &Phone, gateway: Ipv4Addr) -> Value {
        router::identify(gateway, &json!(lan::upnp_devices().0))
    }
    pub fn glance(_: &Phone, facts: &Value) -> Value {
        a1_discovery::phone::glance(facts)
    }
    pub fn restart(
        _: &Phone,
        gateway: Ipv4Addr,
        its: &Value,
        login: &Login,
        signed_in: &dyn Fn() -> bool,
    ) -> Result<(), Trouble> {
        router::restart(gateway, its, login, signed_in)
    }
    pub fn in_router(
        _: &Phone,
        gateway: Ipv4Addr,
        its: &Value,
        login: &Login,
        job: &Job,
        signed_in: &dyn Fn(&Value) -> bool,
    ) -> Result<Did, Trouble> {
        let in_now = || signed_in(&Value::Null);
        match job {
            Job::Look => router::look_inside(gateway, its, login, &in_now).map(Did::Told),
            Job::Snapshot => router::snapshot(gateway, its, login, &in_now).map(Did::Told),
            Job::Reconnect => router::reconnect(gateway, its, login, &in_now).map(Did::Line),
            Job::Dns(dns) => router::set_dns(gateway, its, login, dns, signed_in).map(Did::Dns),
            Job::Switch(turn) => router::turn(gateway, its, login, turn, signed_in).map(Did::Switch),
            Job::Channel(channel) => router::set_channel(gateway, its, login, channel, signed_in).map(Did::Channel),
        }
    }
    /// Those of the servers that answer over the network that is bound.
    pub fn working_dns(_: &Phone, servers: &[String]) -> Vec<String> {
        let tested = a1_discovery::probes::dns_resolution(servers);
        let tested = tested["servers_tested"].as_array().into_iter().flatten();
        tested.filter(|t| t["working"] == true).filter_map(|t| t["server"].as_str().map(String::from)).collect()
    }
    pub fn answers(_: &Phone, gateway: Ipv4Addr, its: &Value) -> bool {
        router::answers(gateway, its)
    }
    /// The pings to the router, and a download if it's wanted, as in a scan.
    pub fn quality(_: &Phone, gateway: &str, proxy: Option<&Value>) -> (Value, Value) {
        let latency = a1_discovery::probes::wifi_latency(gateway);
        (latency, proxy.map(a1_discovery::probes::throughput).unwrap_or_default())
    }
}

/// Whether the phone is on the Wi-Fi where that router was seen, and nobody else can
/// listen there more easily than on any other.
fn is_its_wifi(facts: &Value, known: &Known) -> bool {
    facts["checked"] == "wifi"
        && facts["network"].is_string()
        && facts["network"] == known.network
        && facts["link"]["gateway"] == known.gateway.as_str()
        && wifi_has_password(facts) != Some(false)
        && ![&facts["vpn"], &facts["metered"]].iter().any(|v| **v == true)
}

/// The `router::key` of what was found now. A model that only this look knows is left out.
fn key_now(found: &Value, known: &Known) -> String {
    let mut found = found.clone();
    if known.router["model"].is_null() {
        found["model"] = Value::Null;
    }
    router::key(&known.gateway, &found)
}

/// Whether it's the router on the sheet that the person said yes to. It may be known
/// better now, but nothing that was known may be different or missing: a router that
/// keeps quiet about which one it is could be another one.
fn is_the_one(found: &Value, known: &Known) -> bool {
    let (now, then) = (key_now(found, known), known.router["key"].as_str().unwrap_or_default());
    found["supported"] == true && router::is_same(&now, then) && (router::has_id(&now) || !router::has_id(then))
}

/// The channel of the Wi-Fi where the phone is.
fn channel_of(scan: &Value) -> Option<u8> {
    scan["wifi_connection"]["channel"].as_u64().and_then(|channel| u8::try_from(channel).ok())
}

/// What A3 needs from the phone.
struct PhoneComputer(Arc<Phone>);

/// Why nothing can be said about a problem while the phone is on another network
/// than the one that had it. The silence of its rule isn't "solved" then.
fn undecided(rule: &str, scan: &Value) -> Option<&'static str> {
    let checked = scan["phone"]["checked"].as_str().unwrap_or("none");
    let at_home = ["wifi", "cable"].contains(&checked) && scan["phone"]["vpn"] != true;
    let null = |key: &str, field: &str| scan[key][field].is_null();
    match rule {
        // On mobile data nothing is seen of the Wi-Fi that has the problem.
        "gateway_not_found" | "phone_fixed_address" | "dns_not_configured" | "proxy_configured" | "captive_portal"
            if !at_home =>
        {
            Some("the phone isn't on the Wi-Fi right now")
        }
        // It works only if this Wi-Fi was seen to work, names and all.
        "internet_unreachable" | "dns_not_resolving" if !at_home => Some("the phone isn't on the Wi-Fi right now"),
        "internet_unreachable" | "dns_not_resolving"
            if scan["internet"]["reachable"] != true || scan["dns_resolution"]["any_working"] == false =>
        {
            Some("the internet doesn't work yet")
        }
        "phone_android_unsure" if checked != "wifi" => Some("the phone isn't on the Wi-Fi right now"),
        "wifi_radio_software_off" if checked == "none" && scan["phone"]["airplane"] == true => {
            Some("airplane mode is on now")
        }
        "phone_mobile_data_off" if checked == "none" && scan["phone"]["airplane"] == true => {
            Some("airplane mode is on now")
        }
        "phone_not_connected" | "phone_on_mobile_data" | "phone_private_dns_broken" | "clock_not_synced"
            if checked == "none" =>
        {
            Some("the phone isn't connected right now")
        }
        "phone_data_saver" if scan["phone"]["data_saver"] == true => Some("Data Saver is still on"),
        // That it isn't slow has to be measured.
        "gateway_high_latency" if null("gateway_latency", "avg_ms") => Some("the router didn't answer"),
        "throughput_critically_low" if null("throughput", "mbps") => Some("the speed couldn't be measured"),
        "phone_app_blocked" | "phone_vpn_lock" if scan["internet"]["reachable"] != true => {
            Some("the app still can't reach the internet")
        }
        "dns_not_configured" if scan["gateway"].is_null() => Some("the phone has no address from the router"),
        "captive_portal" if scan["captive_portal"]["error"].is_string() && scan["internet"]["reachable"] != true => {
            Some("the test page for login screens didn't answer")
        }
        "phone_private_dns_broken" if scan["internet"]["reachable"] != true => {
            Some("the internet can't be reached at all right now")
        }
        "clock_not_synced" if null("clock_drift", "synchronized") => {
            Some("nothing says what the right time is, because the internet can't be reached")
        }
        _ => None,
    }
}

impl PhoneComputer {
    /// Everything that has to be right before a password leaves the phone, and then `job`.
    fn at_the_router<T>(
        &self,
        known: &Known,
        login: &Login,
        signs_in: &dyn Fn() -> bool,
        signed_in: &dyn Fn(&Value) -> bool,
        job: impl FnOnce(&Phone, Ipv4Addr, &Value, &dyn Fn(&Value) -> bool) -> Result<T, Trouble>,
    ) -> Result<T, Trouble> {
        let phone = &*self.0;
        let there = || phone.facts(false).is_some_and(|facts| is_its_wifi(&facts, known));
        let (Some(network), Ok(gateway)) = (known.network.as_str(), known.gateway.parse::<Ipv4Addr>()) else {
            return Err(Trouble::Stopped);
        };
        if !there() {
            return Err(Trouble::Stopped);
        }
        let _bound = phone.bind_to(network).map_err(|_| Trouble::Stopped)?;
        // The password goes only to a router that was recognised just now. One of its
        // signs can get lost on the way, so it's looked at twice.
        let mut its = driver::identify(phone, gateway);
        if !is_the_one(&its, known) {
            its = driver::identify(phone, gateway);
        }
        let (now, then) = (key_now(&its, known), known.router["key"].as_str().unwrap_or_default());
        if !is_the_one(&its, known) {
            let silent = its["brand"].is_null() && its["family"].is_null();
            // It only didn't say which one it is. That can work the next time.
            let quiet = router::is_same(&now, then) && !router::has_id(&now);
            return Err(if silent || quiet { Trouble::NoAnswer } else { Trouble::NotUnderstood });
        }
        // Nobody typed this one now, so nobody but this comparison sees where it goes.
        if login.saved_for.as_ref().is_some_and(|saved_for| !router::is_surely(saved_for, &now)) {
            return Err(Trouble::NotUnderstood);
        }
        if !signs_in() {
            return Err(Trouble::Stopped);
        }
        job(phone, gateway, &its, &|kept: &Value| there() && signed_in(kept))
    }
}

impl Computer for PhoneComputer {
    fn os(&self) -> Os {
        Os::Android
    }

    fn check(&self, finding: &Value) -> Check {
        let rule = finding["rule_id"].as_str().unwrap_or_default();
        if rule == "wifi_crowded" {
            // The neighbours don't go away. Whether it still suffers from them is what counts.
            return match self.quality(true).and_then(|now| now.suffers()) {
                Some(true) => Check::Still(vec![finding.clone()]),
                Some(false) => Check::Gone,
                None => Check::Unknown("nobody knows how good the Wi-Fi is now".into()),
            };
        }
        // For these Android's own words are enough, and for the first ones no
        // connection has to be waited for.
        let switches = [
            "phone_airplane_mode",
            "wifi_radio_software_off",
            "phone_mobile_data_off",
            "phone_data_saver",
            "vpn_active",
        ];
        let known = ["phone_not_connected", "phone_on_mobile_data", "proxy_configured", "dns_not_configured"];
        let skip = Skip {
            devices: true,
            ports: true,
            wifi: true,
            internet: known.contains(&rule),
            upnp: true,
            firewall: true,
            dhcp_probe: true,
            mdns: true,
            traceroute: true,
            pmtu: true,
            captive_portal: false,
            throughput: rule != "throughput_critically_low",
            plan: finding["evidence"]["throughput"]["plan_mbps"].as_u64().and_then(|plan| u32::try_from(plan).ok()),
            nat_type: true,
            wait: true,
            router: true,
        };
        let scan = if switches.contains(&rule) {
            let facts = self.0.facts(false).ok_or("Android didn't say what the network looks like".to_string());
            facts.map(|facts| {
                let mut scan = a1_discovery::phone::from_facts(&facts);
                scan["internet"]["reachable"] = Value::Null;
                scan
            })
        } else {
            self.0.scan(skip, &|_| {})
        };
        let scan = match scan {
            Ok(scan) => scan,
            Err(why) => return Check::Unknown(why),
        };
        let (findings, errors) = a2_rules::evaluate(&scan);
        let still: Vec<Value> = findings.into_iter().filter(|f| f["finding_id"] == finding["finding_id"]).collect();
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

    fn visit(&self, screen: Screen) -> Outcome {
        let phone = &self.0;
        let (resumed, paused) = {
            let life = locked(&phone.life);
            (life.resumed, life.paused)
        };
        let hand = || phone.call("hand", "").and_then(|text| serde_json::from_str::<Value>(&text).ok());
        // Without the app's hand it's the same page as always.
        let taps = screen == Screen::Address && hand().is_some();
        let place = if taps || screen != Screen::Address { screen } else { Screen::WifiList };
        phone.call("open", place.name()).ok_or("the settings didn't open")?;
        let start = Instant::now();
        // On a divided screen the settings can open beside the app. Then nobody
        // leaves, and only the change itself tells.
        phone.wait_until(start + VISIT_LIMIT, |life| {
            let left = life.paused != paused;
            let beside = !left && start.elapsed() > Duration::from_secs(4);
            let changed = life.network_changed > start;
            life.resumed != resumed && left || beside && (changed || start.elapsed() > Duration::from_secs(60))
        });
        locked(&phone.life).returned = Some(Instant::now());
        if taps {
            let end = hand().map(|hand| hand["end"].as_str().unwrap_or_default().to_string()).unwrap_or_default();
            return Ok(format!("the app's own taps in the settings: {end}"));
        }
        Ok("the person came back from the settings".into())
    }

    fn restart_router(
        &self,
        known: &Known,
        login: &Login,
        signs_in: &dyn Fn() -> bool,
        signed_in: &dyn Fn() -> bool,
    ) -> Result<(), Trouble> {
        let signed_in = |_: &Value| signed_in();
        self.at_the_router(known, login, signs_in, &signed_in, |phone, gateway, its, signed_in| {
            driver::restart(phone, gateway, its, login, &|| signed_in(&Value::Null))
        })
    }

    fn in_router(
        &self,
        known: &Known,
        login: &Login,
        job: &Job,
        signs_in: &dyn Fn() -> bool,
        signed_in: &dyn Fn(&Value) -> bool,
    ) -> Result<Did, Trouble> {
        self.at_the_router(known, login, signs_in, signed_in, |phone, gateway, its, signed_in| {
            driver::in_router(phone, gateway, its, login, job, signed_in)
        })
    }

    fn working_dns(&self, servers: &[String]) -> Vec<String> {
        let Ok(_bound) = self.0.bind() else { return vec![] };
        driver::working_dns(&self.0, servers)
    }

    fn quality(&self, speed: bool) -> Option<Quality> {
        let phone = &*self.0;
        let facts = phone.facts(false).filter(|facts| facts["checked"] == "wifi" && facts["vpn"] != true)?;
        let scan = a1_discovery::phone::from_facts(&facts);
        let (gateway, _bound) = (scan["gateway"].as_str()?, phone.bind_to(facts["network"].as_str()?).ok()?);
        let proxy = speed.then_some(&scan["system_proxy_config"]);
        let (latency, load) = driver::quality(phone, gateway, proxy);
        Some(Quality {
            channel: channel_of(&scan),
            loss: latency["loss_percent"].as_f64(),
            jitter_ms: latency["jitter_ms"].as_f64(),
            mbps: load["mbps"].as_f64(),
        })
    }

    fn channel(&self) -> Option<u8> {
        channel_of(&a1_discovery::phone::from_facts(&self.0.facts(false)?))
    }

    fn network_number(&self) -> Value {
        self.0.facts(false).unwrap_or_default()["network"].take()
    }

    fn router_state(&self, known: &Known) -> RouterState {
        let phone = &*self.0;
        let Some(facts) = phone.facts(false) else { return RouterState::Away };
        if facts["vpn"] == true {
            return RouterState::Vpn;
        }
        let (Some(network), Some("wifi")) = (facts["network"].as_str(), facts["checked"].as_str()) else {
            return RouterState::Away;
        };
        let (gateway, number) = (&facts["link"]["gateway"], &known.network);
        if gateway.is_string() && *gateway != known.gateway.as_str() || !number.is_null() && facts["network"] != *number
        {
            return RouterState::Elsewhere;
        }
        // Without an address from it yet, it's still starting.
        let Some(gateway) = gateway.as_str().and_then(|ip| ip.parse().ok()) else { return RouterState::Silent };
        // The phone may have moved on just now.
        let Ok(_bound) = phone.bind_to(network) else { return RouterState::Away };
        if driver::answers(phone, gateway, &known.router) { RouterState::Back } else { RouterState::Silent }
    }

    fn awake(&self, on: bool) {
        self.0.call("awake", if on { "on" } else { "off" });
    }

    fn one_off(&self, _: &Cache, action: &OneOff) -> Outcome {
        match action {
            OneOff::Retest => {
                let facts = self.0.facts(false);
                let asked = facts.and_then(|facts| self.0.ask_android(&facts, TESTING));
                asked.map(|_| "Android tested the network again".into()).ok_or("Android didn't test it again".into())
            }
            _ => Err("a phone doesn't let an app do this".into()),
        }
    }

    fn another(&self) -> Option<Box<dyn Computer + Send>> {
        Some(Box::new(PhoneComputer(self.0.clone())))
    }

    // The rest is about changing settings, which no app may do on a phone.
    fn connection(&self) -> Connection {
        Connection::Nothing
    }
    fn network(&self) -> Value {
        Value::Null
    }
    fn current(&self, _: &Difference) -> Result<Value, String> {
        Err("a phone doesn't let an app read this".into())
    }
    fn change(&self, _: &Difference) -> Outcome {
        Err("a phone doesn't let an app change this".into())
    }
    fn is_admin(&self) -> bool {
        true
    }
    fn wait(&self, seconds: u64) {
        std::thread::sleep(Duration::from_secs(seconds));
    }
}

/// The whole app. There is one, for as long as Android lets the program live.
pub struct App {
    phone: Arc<Phone>,
    manager: Arc<Manager>,
    /// The last line at the top, so that the same one isn't sent again.
    last_live: Mutex<Value>,
    /// Held while the manager hears that the app was left, or is on the screen again.
    visits: Mutex<()>,
}

impl App {
    pub fn start(folder: &Path, shell: Arc<dyn Shell>) -> Result<App, String> {
        #[allow(unused_mut)]
        let mut phone = Phone::new(shell);
        #[cfg(feature = "test-server")]
        {
            phone.folder = folder.into();
        }
        let phone = Arc::new(phone);
        let to = phone.clone();
        let emit: Emit = Box::new(move |event| {
            to.call("emit", &event.to_string());
        });
        let manager = Arc::new(Manager::new(folder, Arc::new(PhoneMachine(phone.clone())), emit)?);
        // Before the page can ask for anything else.
        manager.resume();
        manager.start_helpers();
        Ok(App { phone, manager, last_live: Mutex::new(Value::Null), visits: Mutex::new(()) })
    }

    /// Android made the Java part anew.
    pub fn use_shell(&self, shell: Arc<dyn Shell>) {
        *locked(&self.phone.shell) = shell;
    }

    fn emit(&self, event: &Value) {
        self.phone.call("emit", &event.to_string());
    }

    fn show_live(&self, again: bool) {
        // Held until it's sent, so an older one never comes last.
        let mut last = locked(&self.last_live);
        if let Some(live) = self.phone.live()
            && (again || *last != live)
        {
            self.emit(&live);
            *last = live;
        }
    }

    pub fn signal(self: &Arc<App>, what: &str) {
        self.phone.signal(what);
        if ["changed", "resumed"].contains(&what) {
            let app = self.clone();
            std::thread::spawn(move || app.show_live(false));
        }
        if ["started", "stopped"].contains(&what) {
            // Android waits for this call, and the one before must not come after this one.
            let (app, visible) = (self.clone(), what == "started");
            std::thread::spawn(move || {
                let _order = locked(&app.visits);
                if visible != locked(&app.phone.life).visible {
                    return; // It has changed again meanwhile.
                }
                if visible {
                    app.manager.back();
                    app.synchronize();
                } else {
                    app.manager.leaving()
                }
            });
        }
    }

    /// As long as the app is on the screen: looks for new devices again and again, and once for the backup of the
    /// router. Never while it's left (Ammar, 2027-01-02).
    fn synchronize(self: &Arc<App>) {
        let app = self.clone();
        std::thread::spawn(move || {
            let visit = locked(&app.phone.life).since;
            let over = |life: &Life| !life.visible || life.since != visit;
            let mut pause = FIRST_GLANCE;
            app.manager.wants_backup();
            while !app.phone.wait_until(Instant::now() + pause, over) {
                app.manager.synchronize();
                pause = NEXT_GLANCE;
            }
        });
    }

    /// A command from the page. Anything else than a small JSON object is dropped.
    pub fn handle(self: &Arc<App>, command: &str) {
        if command.len() > LONGEST_COMMAND {
            return;
        }
        let Ok(command @ Value::Object(_)) = serde_json::from_str::<Value>(command) else { return };
        let word = |key: &str| command[key].as_str().unwrap_or_default();
        match word("do") {
            "ask_permission" | "share_report" | "share_router_check" | "share_message" | "save_report" | "open"
            | "saved" | "save_failed" => {
                let app = self.clone();
                std::thread::spawn(move || {
                    if let Err(problem) = app.with_android(&command) {
                        app.emit(&json!({"type": "error", "text": problem.plain, "technical": problem.technical}));
                    }
                });
            }
            "show" => {
                let app = self.clone();
                std::thread::spawn(move || app.show_live(true));
                self.manager.handle(command);
            }
            _ => self.manager.handle(command),
        }
    }

    /// The commands that need Android and none of the engines.
    fn with_android(&self, command: &Value) -> Result<(), Problem> {
        let word = |key: &str| command[key].as_str().unwrap_or_default();
        let failed = |en: &str, ar: &str, technical: &str| Problem { plain: text(en, ar), technical: technical.into() };
        let lang = if self.manager.settings()["lang"] == "ar" { Lang::Ar } else { Lang::En };
        let done = match (word("do"), word("what")) {
            ("ask_permission", "wifi_name") => self.phone.call("ask_permission", "wifi_name"),
            ("share_report", _) => self.phone.call("share", &self.manager.export(lang, false)?),
            ("share_message", _) => self.phone.call("share", &self.manager.message(lang, &command["scan_id"])?),
            ("share_router_check", _) => match self.manager.router_check()? {
                Some(text) => self.phone.call("share", &text),
                None => None,
            },
            ("save_report", _) => self.phone.call("save", &self.manager.export(lang, true)?),
            ("open", "app_settings") => self.phone.call("open", "app"),
            ("open", "wifi") => self.phone.call("open", Screen::WifiPanel.name()),
            // Never an address from the page: only the router of the last check.
            ("open", "router") => match self.manager.router_page()? {
                Some(address) => self.phone.call("router", &address),
                None => None,
            },
            ("saved", _) => {
                let name: String = word("path").chars().take(200).collect();
                self.emit(&json!({"type": "saved", "path": name}));
                return Ok(());
            }
            ("save_failed", _) => {
                let why: String = word("why").chars().take(200).collect();
                return Err(failed(
                    "The report couldn't be saved. Try another folder.",
                    "تعذر حفظ التقرير. جرّب مجلداً آخر.",
                    &why,
                ));
            }
            (_, what) => return Err(Problem::from(format!("unknown command {what:?}"))),
        };
        done.map(drop).ok_or_else(|| {
            let technical = format!("{} {}: Android didn't do it", word("do"), word("what"));
            failed("This couldn't be opened on this phone.", "تعذر فتح هذا على هذا الهاتف.", technical.trim())
        })
    }
}

/// The page. Names on the network are chosen by others. Even if one got into the
/// page as code, only the script with this one-time word may run.
pub fn page(nonce: &str) -> String {
    let safe: String = nonce.chars().filter(|c| c.is_ascii_alphanumeric() || "+/=-_".contains(*c)).collect();
    PAGE.replace("NONCE", &safe).replace("<!-- DRAWINGS -->", DRAWINGS)
}

/// What Engine.java calls. A crash never gets through to Java, which would end
/// the app.
#[cfg(feature = "phone")]
mod java {
    use super::{App, Shell, page};
    use jni::errors::{Error, ErrorPolicy, Result};
    use jni::objects::{Global, JClass, JObject, JString, JValue};
    use jni::{Env, EnvUnowned, JavaVM, jni_sig, jni_str};
    use std::any::Any;
    use std::path::Path;
    use std::sync::{Arc, Mutex, OnceLock};

    static APP: OnceLock<Arc<App>> = OnceLock::new();
    static STARTING: Mutex<()> = Mutex::new(());

    struct JavaShell {
        vm: JavaVM,
        shell: Global<JObject<'static>>,
    }

    impl Shell for JavaShell {
        fn call(&self, what: &str, argument: &str) -> Option<String> {
            let answer = self.vm.attach_current_thread(|env| -> Result<Option<String>> {
                let (what, argument) = (env.new_string(what)?, env.new_string(argument)?);
                let arguments = [JValue::Object(&what), JValue::Object(&argument)];
                let signature = jni_sig!("(Ljava/lang/String;Ljava/lang/String;)Ljava/lang/String;");
                let answer = env.call_method(&self.shell, jni_str!("call"), signature, &arguments);
                // It must not stay behind: the next call would fail because of it.
                if env.exception_check() {
                    env.exception_clear();
                }
                let answer = answer?.l()?;
                if answer.is_null() {
                    return Ok(None);
                }
                env.cast_local::<JString>(answer)?.try_to_string(env).map(Some)
            });
            answer.unwrap_or_else(|_| {
                log("Java didn't answer");
                None
            })
        }
    }

    /// Answers with nothing, and says why only in the phone's own log.
    pub(super) struct Nothing;

    impl<T: Default> ErrorPolicy<T, Error> for Nothing {
        type Captures<'a: 'b, 'b> = ();

        fn on_error<'a: 'b, 'b>(env: &mut Env<'a>, _: &mut (), _: Error) -> Result<T> {
            env.exception_clear();
            log("a call from Java failed");
            Ok(T::default())
        }
        fn on_panic<'a: 'b, 'b>(_: &mut Env<'a>, _: &mut (), _: Box<dyn Any + Send>) -> Result<T> {
            log("a call from Java crashed");
            Ok(T::default())
        }
    }

    /// Never with a name or an address in it: other programs can read this log.
    fn log(text: &str) {
        #[cfg(target_os = "android")]
        {
            #[link(name = "log")]
            unsafe extern "C" {
                fn __android_log_write(level: i32, tag: *const std::ffi::c_char, text: *const std::ffi::c_char) -> i32;
            }
            const WARN: i32 = 5;
            if let Ok(text) = std::ffi::CString::new(text) {
                // SAFETY: both texts end with a zero and outlive the call.
                unsafe { __android_log_write(WARN, c"NetworkApp".as_ptr(), text.as_ptr()) };
            }
        }
        #[cfg(not(target_os = "android"))]
        eprintln!("{text}");
    }

    fn start(folder: &str, shell: JavaShell) -> std::result::Result<(), String> {
        let _one = super::locked(&STARTING);
        let shell = Arc::new(shell);
        match APP.get() {
            Some(app) => app.use_shell(shell),
            None => {
                std::panic::set_hook(Box::new(|crash| {
                    // Only where, because the message could hold a name.
                    let place = crash.location().map(ToString::to_string).unwrap_or_default();
                    log(&format!("crashed at {place}"));
                }));
                let _ = APP.set(Arc::new(App::start(Path::new(folder), shell)?));
            }
        }
        Ok(())
    }

    #[unsafe(no_mangle)]
    extern "system" fn Java_io_github_ammarali99_networkapp_Engine_start<'a>(
        mut env: EnvUnowned<'a>,
        _: JClass<'a>,
        folder: JString<'a>,
        shell: JObject<'a>,
    ) -> JString<'a> {
        env.with_env(|env| {
            let folder = folder.try_to_string(env)?;
            let shell = JavaShell { vm: env.get_java_vm()?, shell: env.new_global_ref(&shell)? };
            let started = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| start(&folder, shell)));
            // Java takes null for "it runs", so a crash needs words of its own.
            match started.unwrap_or_else(|_| Err("the engines crashed while starting".into())) {
                Ok(()) => Ok(JString::null()),
                Err(why) => env.new_string(why),
            }
        })
        .resolve::<Nothing>()
    }

    #[unsafe(no_mangle)]
    extern "system" fn Java_io_github_ammarali99_networkapp_Engine_handle<'a>(
        mut env: EnvUnowned<'a>,
        _: JClass<'a>,
        command: JString<'a>,
    ) {
        env.with_env(|env| {
            let command = command.try_to_string(env)?;
            if let Some(app) = APP.get() {
                app.handle(&command);
            }
            Ok(())
        })
        .resolve::<Nothing>()
    }

    #[unsafe(no_mangle)]
    extern "system" fn Java_io_github_ammarali99_networkapp_Engine_signal<'a>(
        mut env: EnvUnowned<'a>,
        _: JClass<'a>,
        what: JString<'a>,
    ) {
        env.with_env(|env| {
            let what = what.try_to_string(env)?;
            if let Some(app) = APP.get() {
                app.signal(&what);
            }
            Ok(())
        })
        .resolve::<Nothing>()
    }

    #[unsafe(no_mangle)]
    extern "system" fn Java_io_github_ammarali99_networkapp_Engine_page<'a>(
        mut env: EnvUnowned<'a>,
        _: JClass<'a>,
        nonce: JString<'a>,
    ) -> JString<'a> {
        env.with_env(|env| {
            let nonce = nonce.try_to_string(env)?;
            env.new_string(page(&nonce))
        })
        .resolve::<Nothing>()
    }
}

// ---- Helping others (A7) ----

impl Phone {
    /// The time. In an app for tests `facts.clock` sets it.
    fn now(&self) -> DateTime<Utc> {
        #[cfg(any(test, feature = "test-server"))]
        if let Some(clock) = self.facts(false).as_ref().and_then(|facts| facts["clock"].as_str()) {
            return DateTime::parse_from_rfc3339(clock).expect("a test says the time").to_utc();
        }
        Utc::now()
    }
}

/// Only in the app for our tests on an emulator. The Wi-Fi of an emulator has no password, so the
/// app rightly never restarts a router there. With this file in the app's folder that Wi-Fi counts
/// as one with a password. Only an emulator has a router at this address. check_apk.sh looks for
/// the file's name in every app, so no other app can have this. Returns whether the door is open.
#[cfg(any(test, feature = "test-server"))]
fn close_wifi_of_emulator(facts: &mut Value, folder: &Path) -> bool {
    let file = folder.join(std::hint::black_box("test-door-closed-wifi"));
    let opens = facts["wifi"]["open"] == true && facts["link"]["gateway"] == "10.0.2.2" && file.exists();
    if opens {
        facts["wifi"]["open"] = json!(false);
    }
    opens
}

// ---- A model for AI1 ----

impl Phone {
    /// What Android says this phone is capable of, see `Machine::strength`.
    fn strength(&self) -> Option<Value> {
        serde_json::from_str(&self.call("strength", "")?).ok().filter(Value::is_object)
    }

    /// Runs `part` with our sockets on a Wi-Fi that costs nothing and has no VPN, or with `any` on
    /// whatever connection Android uses. None if there is none.
    fn on_network(
        &self,
        any: bool,
        part: &mut dyn FnMut() -> Result<u64, a7_sync::Trouble>,
    ) -> Option<Result<u64, a7_sync::Trouble>> {
        let facts = self.facts(false)?;
        if any {
            let _bound = locked(&self.bound);
            return (facts["default"] != "none").then(part);
        }
        // "Costs nothing" has to be said: a phone that doesn't know it gets no download.
        let free = facts["checked"] == "wifi" && facts["vpn"] == false && facts["metered"] == false;
        let _bound = self.bind_to(facts["network"].as_str().filter(|_| free)?).ok()?;
        Some(part())
    }
}

/// What Engine.java calls in the process of the model (AiService.java), which has no `App`.
#[cfg(feature = "phone")]
mod java_helper {
    use super::java::Nothing;
    use super::manager::ai1_advisor;
    use jni::EnvUnowned;
    use jni::objects::{JClass, JString};

    #[unsafe(no_mangle)]
    extern "system" fn Java_io_github_ammarali99_networkapp_Engine_think<'a>(
        mut env: EnvUnowned<'a>,
        _: JClass<'a>,
        job: JString<'a>,
    ) -> JString<'a> {
        env.with_env(|env| {
            let job = job.try_to_string(env)?;
            // Android's own threads for this have little room, and the library wants more.
            let thread = std::thread::Builder::new().stack_size(8 * 1024 * 1024);
            let answer = thread.spawn(move || ai1_advisor::think(&job)).ok().and_then(|thread| thread.join().ok());
            answer.map_or(Ok(JString::null()), |answer| env.new_string(answer))
        })
        .resolve::<Nothing>()
    }
}

#[cfg(test)]
#[path = "tests/phone/bridge.rs"]
mod bridge;

#[cfg(test)]
mod tests {
    use super::*;
    use manager::a3_fix::a2_rules::{CRITICAL, INFO, WARNING};
    use manager::credential_manager::search;
    use router::{ChangeEnd, Channel};
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use std::sync::mpsc::{Receiver, channel};

    /// A healthy phone at home, as Android 16 describes it.
    fn at_home() -> Value {
        json!({
            "api": 36, "lang": "ar", "airplane": false, "wifi_on": true, "auto_time": true, "checked": "wifi",
            "default": "wifi", "network": "432902426637", "vpn": false, "metered": false, "data_saver": false,
            "blocked": false, "validated": true, "captive": false,
            "link": {"interface": "wlan0", "address": "192.168.1.23", "prefix": 24, "gateway": "192.168.1.1",
                     "dns": ["192.168.1.1"], "dhcp_server": "192.168.1.1", "fixed_address": false, "mtu": 1500,
                     "private_dns_name": null, "proxy": null},
            "wifi": {"ssid": "MyHome", "rssi": -61, "frequency": 5180, "link_mbps": 390, "rx_mbps": 433,
                     "standard": "802.11ac", "open": false},
            "networks": [{"ssid": "MyHome", "frequency": 5180, "rssi": -61, "capabilities": "[WPA2-PSK-CCMP][ESS][WPS]"},
                         {"ssid": "Next door", "frequency": 5745, "rssi": -80, "capabilities": "[WPA2-PSK-CCMP][ESS]"}],
            "location": "granted", "saver": false, "busy_mbps": 0.2, "roaming": false, "other_mobile": "works",
            "clock": {"zone": "Asia/Baghdad", "month": 6, "day": 15, "hour": 13, "minute": 5},
        })
    }

    /// What the tests find in a healthy network.
    fn all_good() -> Value {
        json!({
            "gateway_latency": {"target": "192.168.1.1", "sent": 10, "received": 10, "loss_percent": 0.0, "avg_ms": 4.0,
                                "jitter_ms": 2.0, "answers_tcp": true},
            "internet": {"reachable": true, "checks": []},
            "dns_resolution": {"servers_tested": [{"server": "192.168.1.1", "working": true}], "any_working": true,
                               "raw_working": true},
            "captive_portal": {"portal_detected": false, "status_code": 204, "error": null},
            "clock_drift": {"synchronized": true, "offset_seconds": 1},
            "throughput": {"mbps": 21.5},
            "pool_usage": {"subnet": "192.168.1.0/24", "percent_used": 2.4, "used": 6, "total_usable": 254},
            "devices": [{"ip": "192.168.1.1", "open_ports": [53, 80]}, {"ip": "192.168.1.23", "open_ports": []}],
        })
    }

    /// Puts in what's different, also deep inside.
    fn with(mut base: Value, changes: Value) -> Value {
        fn merge(base: &mut Value, changes: Value) {
            match (base, changes) {
                (Value::Object(base), Value::Object(changes)) => {
                    changes.into_iter().for_each(|(k, v)| merge(base.entry(k).or_insert(Value::Null), v));
                }
                (base, changes) => *base = changes,
            }
        }
        merge(&mut base, changes);
        base
    }

    /// The scan that `phone::run` makes of these facts and test results.
    fn scan(facts: &Value, found: Value) -> Value {
        let mut scan =
            with(a1_discovery::phone::from_facts(facts), if facts["checked"] == "none" { json!({}) } else { found });
        if scan["gateway"].is_null() {
            for key in ["gateway_latency", "pool_usage"] {
                scan[key] = json!({"target": null});
            }
        }
        scan
    }

    const NO_INTERNET: &str = r#"{"internet": {"reachable": false}, "dns_resolution": {"any_working": false, "raw_working": false},
        "captive_portal": {"status_code": null, "error": "no answer"}, "clock_drift": {"synchronized": null},
        "throughput": {"mbps": null}}"#;
    const SILENT_ROUTER: &str = r#"{"gateway_latency": {"received": 0, "loss_percent": 100.0, "avg_ms": null,
        "jitter_ms": null, "answers_tcp": false}}"#;

    /// Real situations, with exactly the problems each may show.
    #[test]
    fn each_situation_has_its_problems_and_no_others() {
        let parse = |text: &str| serde_json::from_str::<Value>(text).unwrap();
        let no_internet = || with(all_good(), parse(NO_INTERNET));
        let silent = || with(no_internet(), parse(SILENT_ROUTER));
        let on_mobile = || {
            with(
                at_home(),
                json!({"checked": "mobile", "default": "mobile", "metered": true, "wifi": null, "networks": [],
                "link": {"interface": "rmnet0", "address": "10.23.4.5", "prefix": 30, "gateway": "10.23.4.6",
                         "dns": ["10.0.0.1"], "dhcp_server": null, "fixed_address": null}}),
            )
        };
        let alone = || {
            with(
                at_home(),
                json!({"checked": "none", "default": "none", "network": null, "link": null, "wifi": null,
                                              "networks": [], "validated": false}),
            )
        };
        let good = "good good good good good";
        type Case = (&'static str, Value, Value, Vec<(&'static str, &'static str)>, &'static str);
        let cases: Vec<Case> = vec![
            ("healthy, WPS is only a note", at_home(), all_good(), vec![("wps_enabled", INFO)], good),
            (
                "no permission for names",
                with(at_home(), json!({"wifi": {"ssid": null}, "networks": [], "location": "ask"})),
                all_good(),
                vec![],
                good,
            ),
            (
                "Android 10 knows less",
                with(
                    at_home(),
                    json!({"api": 29, "networks": [], "wifi": {"standard": null, "open": null,
             "ssid": null}, "link": {"fixed_address": null, "dhcp_server": null, "mtu": null, "private_dns_name": null}}),
                ),
                all_good(),
                vec![],
                good,
            ),
            (
                "the router ignores pings",
                with(at_home(), json!({"networks": []})),
                with(all_good(), with(parse(SILENT_ROUTER), json!({"gateway_latency": {"answers_tcp": true}}))),
                vec![],
                good,
            ),
            (
                "the router ignores everything, but passes it on",
                with(at_home(), json!({"networks": []})),
                with(all_good(), parse(SILENT_ROUTER)),
                vec![("gateway_unreachable", INFO)],
                good,
            ),
            (
                "airplane mode",
                with(alone(), json!({"airplane": true, "wifi_on": false})),
                json!({}),
                vec![("phone_airplane_mode", CRITICAL)],
                "bad unknown unknown unknown unknown",
            ),
            (
                "airplane mode with Wi-Fi on again",
                with(at_home(), json!({"airplane": true, "networks": []})),
                all_good(),
                vec![],
                good,
            ),
            (
                "Wi-Fi off, no mobile data",
                with(alone(), json!({"wifi_on": false})),
                json!({}),
                vec![("wifi_radio_software_off", CRITICAL)],
                "good bad unknown unknown unknown",
            ),
            (
                "Wi-Fi off, mobile data on",
                with(on_mobile(), json!({"wifi_on": false})),
                all_good(),
                vec![("wifi_radio_software_off", INFO)],
                "good good unknown good good",
            ),
            (
                "mobile data is off too",
                with(alone(), json!({"mobile": {"sim": "ready", "data_on": false, "level": 3}})),
                json!({}),
                vec![("phone_not_connected", CRITICAL), ("phone_mobile_data_off", INFO)],
                "good bad unknown unknown unknown",
            ),
            (
                "Wi-Fi on, joined nothing",
                alone(),
                json!({}),
                vec![("phone_not_connected", CRITICAL)],
                "good bad unknown unknown unknown",
            ),
            (
                "mobile data",
                on_mobile(),
                all_good(),
                vec![("phone_on_mobile_data", INFO)],
                "good good unknown good good",
            ),
            (
                "mobile data without internet",
                on_mobile(),
                no_internet(),
                vec![("internet_unreachable", CRITICAL), ("phone_on_mobile_data", INFO)],
                "good good unknown bad unknown",
            ),
            (
                "VPN",
                with(at_home(), json!({"vpn": true, "networks": []})),
                all_good(),
                vec![("vpn_active", INFO)],
                "good good unknown good good",
            ),
            (
                "VPN without internet",
                with(at_home(), json!({"vpn": true, "networks": []})),
                no_internet(),
                vec![("vpn_active", CRITICAL)],
                "good good unknown bad unknown",
            ),
            (
                "an always-on VPN that isn't running lets nothing out",
                with(at_home(), json!({"default": "none", "blocked": true, "networks": []})),
                silent(),
                vec![("phone_vpn_lock", CRITICAL)],
                "bad unknown unknown unknown unknown",
            ),
            (
                "the same, and Android doubts the Wi-Fi",
                with(at_home(), json!({"default": "none", "blocked": null, "validated": false, "networks": []})),
                silent(),
                vec![("phone_vpn_lock", CRITICAL)],
                "bad unknown unknown unknown unknown",
            ),
            (
                "the phone's maker lets the app use no Wi-Fi",
                with(at_home(), json!({"networks": []})),
                with(silent(), json!({"gateway_latency": {"held_back": true}})),
                vec![("phone_app_blocked", CRITICAL)],
                "bad unknown unknown unknown unknown",
            ),
            (
                "Android lets the app use no Wi-Fi",
                with(at_home(), json!({"blocked": true, "networks": []})),
                silent(),
                vec![("phone_app_blocked", CRITICAL)],
                "bad unknown unknown unknown unknown",
            ),
            (
                "the router froze, and Android hasn't noticed",
                with(at_home(), json!({"networks": []})),
                silent(),
                vec![("gateway_unreachable", CRITICAL)],
                "good good bad unknown unknown",
            ),
            (
                "blocked for a moment, but the router answers",
                with(at_home(), json!({"blocked": true, "networks": []})),
                no_internet(),
                vec![("internet_unreachable", CRITICAL)],
                "good good good bad unknown",
            ),
            (
                "the app may use no mobile data",
                with(on_mobile(), json!({"default": "none", "blocked": true, "wifi_on": false})),
                no_internet(),
                vec![("phone_app_blocked", CRITICAL), ("wifi_radio_software_off", INFO)],
                "bad unknown unknown unknown unknown",
            ),
            (
                "the router answers, so the app isn't blocked",
                with(at_home(), json!({"networks": []})),
                no_internet(),
                vec![("internet_unreachable", CRITICAL)],
                "good good good bad unknown",
            ),
            (
                "sign-in page",
                with(at_home(), json!({"validated": false, "captive": true, "wifi": {"open": true}, "networks": []})),
                with(
                    no_internet(),
                    json!({"captive_portal": {"portal_detected": true, "status_code": 302, "error": null}}),
                ),
                vec![("captive_portal", CRITICAL)],
                "good good good bad unknown",
            ),
            (
                "the line is down",
                with(at_home(), json!({"validated": false, "networks": []})),
                no_internet(),
                vec![("internet_unreachable", CRITICAL)],
                "good good good bad unknown",
            ),
            (
                "the line is down, mobile data helps out",
                with(
                    at_home(),
                    json!({"validated": false, "default": "mobile",
             "networks": []}),
                ),
                no_internet(),
                vec![("internet_unreachable", CRITICAL)],
                "good good good bad unknown",
            ),
            (
                "the router is frozen",
                with(at_home(), json!({"validated": false, "networks": []})),
                silent(),
                vec![("gateway_unreachable", CRITICAL)],
                "good good bad unknown unknown",
            ),
            (
                "an address typed in for another network",
                with(
                    at_home(),
                    json!({"validated": false, "networks": [],
             "link": {"fixed_address": true, "dhcp_server": null}}),
                ),
                silent(),
                vec![("phone_fixed_address", CRITICAL)],
                "good good bad unknown unknown",
            ),
            (
                "a typed-in address that works",
                with(at_home(), json!({"networks": [], "link": {"fixed_address": true}})),
                all_good(),
                vec![],
                good,
            ),
            (
                "no address from the router",
                with(
                    at_home(),
                    json!({"validated": false, "networks": [],
             "link": {"address": null, "gateway": null, "dns": []}}),
                ),
                no_internet(),
                vec![("gateway_not_found", CRITICAL)],
                "good good bad unknown unknown",
            ),
            (
                "no DNS servers",
                with(at_home(), json!({"networks": [], "link": {"dns": []}})),
                with(
                    all_good(),
                    json!({"dns_resolution": {"servers_tested": [], "any_working": false, "raw_working": null}}),
                ),
                vec![("dns_not_configured", WARNING)],
                "good good good good bad",
            ),
            (
                "DNS of the provider is down",
                with(at_home(), json!({"networks": [], "validated": false})),
                with(
                    all_good(),
                    json!({"dns_resolution": {"any_working": false, "raw_working": false},
                                     "captive_portal": {"status_code": null, "error": "x"}}),
                ),
                vec![("dns_not_resolving", WARNING)],
                "good good good good bad",
            ),
            (
                "Private DNS is broken",
                with(
                    at_home(),
                    json!({"networks": [], "validated": false,
             "link": {"private_dns_name": "dns.example.net"}}),
                ),
                with(
                    all_good(),
                    json!({"dns_resolution": {"any_working": false}, "captive_portal": {"status_code": null, "error": "x"}}),
                ),
                vec![("phone_private_dns_broken", CRITICAL)],
                "good good good good bad",
            ),
            (
                "Private DNS is broken, and the router's own DNS wasn't heard either",
                with(at_home(), json!({"networks": [], "link": {"private_dns_name": "nobody.invalid"}})),
                with(all_good(), json!({"dns_resolution": {"any_working": false, "raw_working": false}})),
                vec![("phone_private_dns_broken", CRITICAL)],
                "good good good good bad",
            ),
            (
                "Android doesn't tell about a Private DNS",
                with(at_home(), json!({"networks": []})),
                with(all_good(), json!({"dns_resolution": {"any_working": false}})),
                vec![("phone_private_dns_broken", WARNING)],
                "good good good good bad",
            ),
            (
                "Private DNS that works",
                with(at_home(), json!({"networks": [], "link": {"private_dns_name": "one.one.one.one"}})),
                all_good(),
                vec![],
                good,
            ),
            (
                "Android isn't sure",
                with(at_home(), json!({"networks": [], "validated": false})),
                all_good(),
                vec![("phone_android_unsure", INFO)],
                good,
            ),
            (
                "Android isn't sure and uses mobile data",
                with(
                    at_home(),
                    json!({"networks": [], "validated": false,
             "default": "mobile"}),
                ),
                all_good(),
                vec![("phone_android_unsure", WARNING)],
                good,
            ),
            (
                "weak signal",
                with(at_home(), json!({"networks": [], "wifi": {"rssi": -83}})),
                all_good(),
                vec![("wifi_weak_signal", INFO)],
                "good weak good good good",
            ),
            (
                "weak signal that hurts",
                with(at_home(), json!({"networks": [], "wifi": {"rssi": -78}})),
                with(all_good(), json!({"gateway_latency": {"received": 7, "loss_percent": 30.0}})),
                vec![("gateway_packet_loss", WARNING), ("wifi_weak_signal", WARNING)],
                "good good weak good good",
            ),
            (
                "the clock is wrong",
                with(at_home(), json!({"networks": []})),
                with(all_good(), json!({"clock_drift": {"synchronized": false, "offset_seconds": -7200}})),
                vec![("clock_not_synced", WARNING)],
                "weak good good good good",
            ),
            (
                "a proxy",
                with(at_home(), json!({"networks": [], "link": {"proxy": "10.0.0.9:8080"}})),
                all_good(),
                vec![("proxy_configured", INFO)],
                good,
            ),
            (
                "a proxy, and no internet",
                with(at_home(), json!({"networks": [], "link": {"proxy": "10.0.0.9:8080"}})),
                no_internet(),
                vec![("internet_unreachable", CRITICAL), ("proxy_configured", WARNING)],
                "good good good bad unknown",
            ),
            (
                "Data Saver",
                with(on_mobile(), json!({"data_saver": true})),
                all_good(),
                vec![("phone_on_mobile_data", INFO), ("phone_data_saver", INFO)],
                "good good unknown good good",
            ),
            (
                "Data Saver at home does nothing",
                with(at_home(), json!({"data_saver": true, "networks": []})),
                all_good(),
                vec![],
                good,
            ),
            (
                "a network without a password",
                with(at_home(), json!({"networks": [], "wifi": {"open": true}})),
                all_good(),
                vec![("phone_wifi_open", INFO)],
                good,
            ),
            (
                "another phone's hotspot is small",
                with(at_home(), json!({"networks": [], "metered": true, "link": {"prefix": 29}})),
                with(all_good(), json!({"pool_usage": {"percent_used": 100.0, "used": 6, "total_usable": 6}})),
                vec![],
                good,
            ),
            (
                "a crowded channel",
                with(
                    at_home(),
                    json!({"wifi": {"frequency": 2437, "rssi": -60}, "networks": [
                {"ssid": "A", "frequency": 2437, "rssi": -50, "capabilities": "[WPA2]"},
                {"ssid": "B", "frequency": 2437, "rssi": -55, "capabilities": "[WPA2]"},
                {"ssid": "MyHome", "frequency": 2437, "rssi": -60, "capabilities": "[WPA2]"},
                {"ssid": "Six", "frequency": 5955, "rssi": -40, "capabilities": "[SAE]"}]}),
                ),
                all_good(),
                vec![("wifi_channel_recommendation", INFO)],
                good,
            ),
        ];
        for (name, facts, found, expected, way) in cases {
            let scan = scan(&facts, found);
            let (findings, errors) = a2_rules::evaluate(&scan);
            assert!(errors.is_empty(), "{name}: {errors:?}");
            let text = |f: &Value, key: &str| f[key].as_str().unwrap().to_string();
            let mut got: Vec<_> = findings.iter().map(|f| (text(f, "rule_id"), text(f, "severity"))).collect();
            let mut expected: Vec<_> = expected.iter().map(|(r, s)| (r.to_string(), s.to_string())).collect();
            got.sort();
            expected.sort();
            assert_eq!(got, expected, "{name}");
            for f in &findings {
                let summary = text(f, "summary").to_lowercase();
                assert!(
                    !["computer", "machine", "cabl", "fn-key"].iter().any(|w| summary.contains(w)),
                    "{name}: {summary}"
                );
                let class = f["fix_classification"].as_str().unwrap();
                let button = manager::a3_fix::button(Os::Android, f["rule_id"].as_str().unwrap());
                assert_eq!(button.is_some(), class != a2_rules::FIX_NONE, "{name}");
                assert!(a2_rules::PROBLEMS.contains(&f["rule_id"].as_str().unwrap()), "{name}");
            }
            let path = manager::a5_report::way(&scan);
            let path: Vec<&str> =
                ["phone", "link", "router", "internet", "websites"].map(|p| path[p].as_str().unwrap()).to_vec();
            assert_eq!(path.join(" "), way, "{name}");
        }
    }

    /// One of the situations in tests/phone/cases.json: its scan, and what A2 says.
    fn judged(case: &Value, parts: &Value) -> (Value, Option<Value>) {
        let put = |base: Value, changes: &Value| {
            changes.as_array().unwrap().iter().fold(base, |base, change| {
                let change = change.as_str().map_or(change, |part| &parts[part]);
                assert!(change.is_object(), "{change}");
                with(base, change.clone())
            })
        };
        let scan = scan(&put(at_home(), &case["facts"]), put(all_good(), &case["found"]));
        let usual: Vec<String> = serde_json::from_value(case["usual"].clone()).unwrap();
        let verdict = a2_rules::diagnose(&scan, &case["answers"], &usual);
        (scan, verdict)
    }

    /// Every situation gets exactly its card, and every card has a situation.
    #[test]
    fn every_card_is_a_case() {
        let file: Value = serde_json::from_str(include_str!("tests/phone/cases.json")).unwrap();
        let mut left = a2_rules::cards();
        let mut faults: Vec<String> = file["faults"].as_object().unwrap().keys().cloned().collect();
        for case in file["cases"].as_array().unwrap() {
            let name = &case["name"];
            let (scan, verdict) = judged(case, &file["parts"]);
            let found = |key: &str| verdict.as_ref().map_or(Value::Null, |v| v[key].clone());
            assert_eq!(found("card"), case["card"], "{name}");
            assert_eq!(found("restart") == true, case["restart"] == true, "{name}");
            left.retain(|card| case["card"] != *card);
            for fault in case["faults"].as_array().into_iter().flatten() {
                assert!(file["faults"][fault.to_string()].is_string(), "{name}: {fault}");
                faults.retain(|one| *one != fault.to_string());
            }

            let (findings, errors) = a2_rules::evaluate(&scan);
            assert!(errors.is_empty(), "{name}: {errors:?}");
            let report = manager::a5_report::build(manager::a5_report::Input {
                company: None,
                scan_id: 1,
                scanned_at: "2026-12-30T10:00:00+00:00",
                scan: &scan,
                findings,
                fixes: vec![],
                rollbacks: vec![],
                verdict: verdict.clone(),
                goal: None,
            });
            for lang in [Lang::En, Lang::Ar] {
                let sent = manager::a5_report::to_text(&report, lang);
                assert!(!["MyHome", "Office", "Next door"].iter().any(|n| sent.contains(n)), "{name}: {sent}");
            }
            let problems = report["problems"].as_array().unwrap();
            if !case["problem"].is_null() {
                let notes = report["notes"].as_array().into_iter().flatten();
                assert!(problems.iter().chain(notes).any(|p| p["rule_id"] == case["problem"]), "{name}: {report}");
            }
            let Some(verdict) = verdict else { continue };
            let first = &problems[0]["verdict"];
            assert_eq!(first["card"], case["card"], "{name}: the verdict comes first");
            // Whoever isn't sure gives no name, and a button leads somewhere.
            assert_eq!(first["blame"]["en"] == "Not certain yet", verdict["sure"] == "unsure", "{name}");
            let rule = problems[0]["rule_id"].as_str().unwrap();
            assert!(first["button"] == false || manager::a3_fix::button(Os::Android, rule).is_some(), "{name}: {rule}");
            for covered in ["gateway_not_found", "gateway_unreachable", "internet_unreachable", "phone_not_connected"] {
                assert!(problems[1..].iter().all(|p| p["rule_id"] != covered), "{name}: {covered} says it twice");
            }
            if !case["signs"].is_null() {
                assert_eq!(verdict["signs"], case["signs"], "{name}");
            }
            assert_eq!(verdict["wifi"], case["wifi"], "{name}");
            if let Some(path) = case["path"].as_str() {
                let places = ["phone", "link", "router", "internet", "websites"];
                let way = places.map(|p| report["facts"]["path"][p].as_str().unwrap()).join(" ");
                assert_eq!(way, path, "{name}");
            }
            // Anything else in the answers changes nothing but the card, and never crashes.
            for odd in [json!(null), json!([]), json!({"goal": 5, "light": {}, "x": "y"})] {
                a2_rules::diagnose(&scan, &odd, &[]);
            }
        }
        assert!(left.is_empty(), "no situation has these cards: {left:?}");
        assert!(faults.is_empty(), "no situation has these faults: {faults:?}");
    }

    /// A2 knows a router with a SIM card by the same list as router.rs.
    #[test]
    fn a_router_with_a_sim_card_is_known_as_one() {
        let has = |its: Value| {
            let scan = with(scan(&at_home(), all_good()), json!({"router": its}));
            a2_rules::signs_of(&scan, &json!({}), &[]).contains(&"sim_router".to_string())
        };
        let mut found = 0;
        for entry in router::catalogue() {
            for model in &entry.models {
                let its = json!({"maker": entry.maker, "model": format!("{model} V2.0")});
                let sim = router::facts(&its).unwrap().kind == "sim_router";
                assert_eq!(has(its.clone()), sim, "{its}");
                found += usize::from(sim);
            }
        }
        assert!(found > 10, "{found}");
        assert!(has(json!({"brand": "TP-Link", "model": "tl-mr6400"})) && has(json!({"family": "tplink_mr"})));
        assert!(!has(json!({"maker": "ZTE", "model": "TL-MR6400"})) && !has(json!(null)));
    }

    /// The situations again, as signs alone, for `a2_rules --check-library` and the server.
    /// UPDATE_CASES=1 writes the file anew.
    #[test]
    fn the_situations_as_signs_are_up_to_date() {
        let file: Value = serde_json::from_str(include_str!("tests/phone/cases.json")).unwrap();
        let mut lines = Vec::new();
        for case in file["cases"].as_array().unwrap() {
            let (scan, verdict) = judged(case, &file["parts"]);
            let usual: Vec<String> = serde_json::from_value(case["usual"].clone()).unwrap();
            let signs = a2_rules::signs_of(&scan, &case["answers"], &usual);
            let card = verdict.map_or(Value::Null, |verdict| verdict["card"].clone());
            // What a case holds is enough to find its card again.
            assert_eq!(json!(a2_rules::choose(&signs)), card, "{}", case["name"]);
            let signs = signs.iter().map(|sign| format!("{sign:?}")).collect::<Vec<_>>().join(", ");
            lines.push(format!("  {{\"name\": {}, \"signs\": [{signs}], \"card\": {card}}}", case["name"]));
        }
        let about = "What a scan says, as signs alone, and the card that has to come out. Used by a2_rules \
                     --check-library, on the server too. Made from cases.json by a test in phone.rs: UPDATE_CASES=1.";
        let new = format!("{{\n\"about\": \"{about}\",\n\"situations\": [\n{}\n]}}\n", lines.join(",\n"));
        if std::env::var_os("UPDATE_CASES").is_some() {
            std::fs::write(concat!(env!("CARGO_MANIFEST_DIR"), "/tests/phone/cases_signs.json"), &new).unwrap();
            return;
        }
        // Windows may have the file with other line ends.
        let old = include_str!("tests/phone/cases_signs.json").replace("\r\n", "\n");
        assert!(old == new, "tests/phone/cases_signs.json isn't up to date. Run this test with UPDATE_CASES=1");
    }

    /// What the app knows about one fault after some checks of it, as manager.rs would hand it to AI1.
    #[derive(Clone, Default)]
    struct Story {
        answers: Value,
        tried: Vec<Value>,
        picked: Vec<String>,
        cards: Vec<String>,
        quick: bool,
    }

    /// Everything that a person can do with a fault that stays, in every situation: answer, press the button, let it
    /// fail, or only check again. Whatever is suggested has to hold these rules.
    #[test]
    fn what_to_try_next_never_goes_wrong_in_any_situation() {
        use manager::{a3_fix, a5_report, ai1_advisor};
        let file: Value = serde_json::from_str(include_str!("tests/phone/cases.json")).unwrap();
        let router = json!({"brand": "TP-Link", "model": "TL-WR840N", "firmware": null, "family": "tplink_gdpr",
                            "kind": "pkcs1", "certain": true, "evidence": ["x"], "supported": true, "id": "x"});
        let not_arabic = regex::Regex::new("[A-Za-z]{2,}").unwrap();
        let on_devices = ["LOS", "VPN", "DNS", "PIN", "SIM", "IP", "WAN"];
        let latin = |text: &str| not_arabic.find_iter(text).any(|word| !on_devices.contains(&word.as_str()));
        let cases = file["cases"].as_array().unwrap();
        // It takes a while, so there are a few at a time.
        const PARTS: usize = 4;
        let explore = &|part: usize| {
            let (mut seen, mut kinds) = (0, std::collections::BTreeMap::<String, usize>::new());
            // Many situations look the same to AI1. Each look gets a number, and what was picked there and
            // checked once isn't checked again.
            let (mut looks, mut checked) = (std::collections::HashMap::new(), std::collections::HashMap::new());

            for case in cases.iter().skip(part).step_by(PARTS) {
                let usual: Vec<String> = serde_json::from_value(case["usual"].clone()).unwrap();
                for (known_router, blocked) in [(true, None), (true, Some("locked")), (false, None)] {
                    let (mut scan, _) = judged(case, &file["parts"]);
                    if known_router && scan["gateway"].is_null() {
                        continue; // There's none to know.
                    }
                    if known_router {
                        scan["router"] = router.clone();
                    }
                    let start = Story { answers: case["answers"].clone(), ..Default::default() };
                    let mut open = vec![(0, start.clone()), (0, Story { quick: true, ..start })];
                    let mut been = std::collections::HashSet::new();
                    // What only depends on the answers.
                    let mut known = std::collections::HashMap::new();
                    while let Some((checks, k)) = open.pop() {
                        // In which order it was picked makes no difference.
                        let sorted = |list: &[String]| list.iter().cloned().collect::<std::collections::BTreeSet<_>>();
                        let (picked, cards) = (sorted(&k.picked), sorted(&k.cards));
                        let same = format!("{} {:?} {picked:?} {cards:?} {}", k.answers, k.tried, k.quick);
                        if !been.insert(same) {
                            continue;
                        }
                        let known = known.entry(k.answers.to_string()).or_insert_with(|| {
                            let verdict = a2_rules::diagnose(&scan, &k.answers, &usual)?;
                            let signs = a2_rules::signs_of(&scan, &k.answers, &usual);
                            let report = a5_report::build(a5_report::Input {
                                company: None,
                                scan_id: 1,
                                scanned_at: "2026-12-30T10:00:00+00:00",
                                scan: &scan,
                                findings: a2_rules::evaluate(&scan).0,
                                fixes: vec![],
                                rollbacks: vec![],
                                verdict: Some(verdict.clone()),
                                goal: None,
                            });
                            let first = &report["problems"][0];
                            let rule = first["rule_id"].as_str().unwrap().to_string();
                            let offers = a3_fix::offers(Os::Android, &rule, &first["verdict"], &scan, blocked);
                            let offers: Vec<&str> = offers.iter().map(|offer| offer.action).collect();
                            let nearly = a2_rules::nearly(&signs);
                            let next = looks.len();
                            let look = *looks.entry(format!("{verdict} {signs:?} {rule} {offers:?}")).or_insert(next);
                            Some((verdict, signs, rule, offers, nearly, look))
                        });
                        let Some((verdict, signs, rule, offers, nearly, look)) = known else { continue };
                        let holds = |sign: &str| signs.iter().any(|s| s == sign);
                        let card = verdict["card"].as_str().unwrap().to_string();
                        let done = |what: &str| k.tried.iter().any(|t| t["what"] == what && t["end"] != "failed");
                        seen += 1;
                        let same = format!("{look} {:?} {picked:?} {cards:?} {} {}", k.tried, k.quick, k.answers);
                        let pick = checked.entry(same).or_insert_with(|| {
                            let name = format!(
                                "{}, {known_router} {blocked:?}, {} {:?} {:?}",
                                case["name"], k.answers, k.tried, k.picked
                            );
                            let advice = ai1_advisor::advise(&ai1_advisor::Situation {
                                signs,
                                verdict,
                                offers,
                                nearly,
                                tried: &k.tried,
                                quick: k.quick,
                                picked: &k.picked,
                                again: k.cards.contains(&card),
                            });
                            let pick = advice.as_ref().map_or("", |advice| advice.pick.as_str()).to_string();
                            if let Some(advice) = &advice {
                                let (kind, id) = pick.split_once(':').unwrap_or(("end", ""));
                                *kinds.entry(pick.clone()).or_insert(0) += 1;
                                assert!(
                                    kind == "ask" || kind == "end" || !k.picked.contains(&pick),
                                    "{name}: {pick} again"
                                );
                                assert!(kind != "do" || offers.contains(&id) && !done(id), "{name}: {pick}");
                                assert!(kind != "card" || id != card && verdict["sure"] != "certain", "{name}: {pick}");
                                let kept_out = holds("problem:phone_vpn_lock") || holds("problem:phone_app_blocked");
                                let more_to_see = k.quick && !kept_out && verdict["sure"] != "certain";
                                assert!(kind != "check" || more_to_see, "{name}: a whole check shows nothing new");
                                let answered = k.answers[id]
                                    .as_str()
                                    .is_some_and(|a| a != "other" && a2_rules::allowed_answers(id).contains(&a));
                                assert!(kind != "ask" || !answered, "{name}: {pick} was answered");
                                let tell = advice.tell.unwrap_or("nobody");
                                assert!(
                                    tell != "company" || !holds("goal_mobile") && !holds("hotspot"),
                                    "{name}: {tell}"
                                );
                                assert!(tell != "mobile" || !holds("on_wifi") || holds("sim_router"), "{name}: {tell}");
                                assert!(
                                    kind != "end" || verdict["who"] != "phone",
                                    "{name}: the settings are still there"
                                );

                                let restarted =
                                    k.tried.iter().any(|t| t["what"] == "restart_router" && t["end"] == "no-help");
                                let stored = json!({"pick": pick, "tell": advice.tell, "restarted": restarted,
                                                    "known": ai1_advisor::is_true(&pick, &signs)});
                                let text = if kind == "card" { a2_rules::card_text(id).unwrap() } else { Value::Null };
                                let said = a5_report::describe_advice(
                                    &stored,
                                    &text,
                                    &verdict,
                                    rule,
                                    "2026-12-30T10:00:00+00:00",
                                    None,
                                );
                                assert!(said["title"].is_object() && said["steps"].is_array(), "{name}: {said}");
                                let steps = said["steps"].to_string();
                                assert!(!restarted || !steps.contains("Unplug"), "{name}: that was just done");
                                for (key, value) in said.as_object().unwrap() {
                                    let mut texts = vec![value.clone()];
                                    while let Some(one) = texts.pop() {
                                        if one["en"].is_string() || one["ar"].is_string() {
                                            let (en, ar) =
                                                (one["en"].as_str().unwrap_or(""), one["ar"].as_str().unwrap_or(""));
                                            assert!(
                                                !en.trim().is_empty() && !ar.trim().is_empty(),
                                                "{name}: {key} {one}"
                                            );
                                            assert!(
                                                !en.to_lowercase().contains("cable") && !ar.contains("كيبل"),
                                                "{name}: {one}"
                                            );
                                            assert!(key == "message" || !latin(ar), "{name}: {ar}");
                                        } else if let Some(all) = one.as_array() {
                                            texts.extend(all.iter().cloned());
                                        } else if let Some(all) = one.as_object() {
                                            texts.extend(all.values().cloned());
                                        }
                                    }
                                }
                            }
                            pick
                        });
                        let pick = pick.clone();

                        assert!(checks < 12, "{}: {} {:?} never ends", case["name"], k.answers, k.picked);
                        let mut later = k.answers.clone();
                        later.as_object_mut().map(|answers| answers.remove("restarted"));
                        let next = Story {
                            answers: later,
                            picked: k.picked.iter().cloned().chain((!pick.is_empty()).then(|| pick.clone())).collect(),
                            cards: k.cards.iter().cloned().chain([card.clone()]).collect(),
                            quick: false,
                            ..k.clone()
                        };
                        // Every question that's on the page can be answered.
                        let asks = [verdict["question"].as_str(), pick.strip_prefix("ask:")];
                        for question in asks.into_iter().flatten() {
                            let page = a5_report::describe_question(question, &verdict["wifi"]);
                            for answer in page["answers"].as_array().unwrap().iter().map(|answer| &answer["id"]) {
                                let mut k = k.clone();
                                if !k.answers.is_object() {
                                    k.answers = json!({});
                                }
                                k.answers[question] = answer.clone();
                                open.push((checks, k));
                            }
                        }
                        if pick == "none" {
                            continue;
                        }
                        let stands_still =
                            if pick.is_empty() { k.cards.contains(&card) } else { k.picked.contains(&pick) };
                        if !stands_still {
                            open.push((checks + 1, next.clone()));
                        }
                        if k.tried.len() < 2 {
                            for what in offers.iter().filter(|what| !done(what)) {
                                let ends: &[&str] = match *what {
                                    "restart_router" => &["no-help", "unconfirmed", "failed"],
                                    _ => &["not-yet", "failed"],
                                };
                                for end in ends {
                                    let mut now = k.clone();
                                    now.tried.push(json!({"what": what, "end": end}));
                                    if *end == "no-help" {
                                        // The check that follows. What was picked before it isn't counted.
                                        now.cards.push(card.clone());
                                        now.answers["restarted"] = json!("yes");
                                        now.quick = false;
                                        open.push((checks + 1, now));
                                    } else {
                                        open.push((checks, now));
                                    }
                                }
                            }
                        }
                    }
                }
            }
            (seen, kinds)
        };
        let (mut seen, mut kinds) = (0, std::collections::BTreeMap::new());
        std::thread::scope(|scope| {
            let all: Vec<_> = (0..PARTS).map(|part| scope.spawn(move || explore(part))).collect();
            for (its, picks) in all.into_iter().map(|one| one.join().unwrap()) {
                seen += its;
                picks.into_iter().for_each(|(pick, n)| *kinds.entry(pick).or_insert(0) += n);
            }
        });
        println!("{seen} situations: {kinds:?}");
        assert!(seen > 3000, "{seen}");
    }

    /// Java should never send such facts, but a crash would be a poor answer.
    #[test]
    fn odd_facts_still_make_a_scan() {
        let odd = [
            json!(null),
            json!(true),
            json!(-1),
            json!(u64::MAX),
            json!(1e308),
            json!("<b>\u{202E}"),
            json!([]),
            json!({}),
            json!([[], 7]),
        ];
        let paths = [
            "",
            "/checked",
            "/vpn",
            "/wifi_on",
            "/airplane",
            "/metered",
            "/default",
            "/validated",
            "/link",
            "/link/address",
            "/link/prefix",
            "/link/gateway",
            "/link/dns",
            "/link/dns/0",
            "/link/proxy",
            "/link/fixed_address",
            "/link/private_dns_name",
            "/wifi",
            "/wifi/ssid",
            "/wifi/rssi",
            "/wifi/frequency",
            "/wifi/open",
            "/look",
            "/mobile",
            "/mobile/sim",
            "/mobile/data_on",
            "/mobile/level",
            "/networks",
            "/networks/0",
            "/networks/0/ssid",
            "/networks/0/frequency",
            "/networks/0/rssi",
            "/networks/0/capabilities",
        ];
        for path in paths {
            for value in &odd {
                let mobile = json!({"sim": "ready", "data_on": true, "level": 3});
                let mut facts = with(at_home(), json!({"look": "fresh", "mobile": mobile}));
                *facts.pointer_mut(path).unwrap() = value.clone();
                let scan = a1_discovery::phone::from_facts(&facts);
                a2_rules::evaluate(&scan);
                a2_rules::diagnose(&scan, value, &["MyHome".into()]);
                a2_rules::usual_wifi(&[scan.clone(), value.clone()]);
                manager::a5_report::way(&scan);
            }
        }
    }

    // ---- A pretend Android ----

    #[derive(Default)]
    struct Pretend {
        facts: Mutex<Value>,
        /// What is called, except for reading the facts.
        calls: Mutex<Vec<String>>,
        events: Mutex<Option<std::sync::mpsc::Sender<Value>>>,
        /// The answer to "open".
        opens: bool,
        /// Between "begin" and "end".
        bound: AtomicUsize,
        most_bound: AtomicUsize,
        router: bridge::Plays,
        /// Android's key is another one now.
        lost_key: AtomicBool,
    }

    impl Shell for Pretend {
        fn call(&self, what: &str, argument: &str) -> Option<String> {
            match what {
                "facts" => {
                    let facts = locked(&self.facts).clone();
                    return (!facts.is_null()).then(|| facts.to_string());
                }
                "emit" => {
                    if let Some(events) = &*locked(&self.events) {
                        let _ = events.send(serde_json::from_str(argument).unwrap());
                    }
                    return None;
                }
                "begin" => {
                    // "end" comes in any case.
                    let now = self.bound.fetch_add(1, Ordering::SeqCst) + 1;
                    self.most_bound.fetch_max(now, Ordering::SeqCst);
                    let facts = locked(&self.facts);
                    let refuses = facts["refuses"] == "begin" || !argument.is_empty() && facts["network"] != argument;
                    return (!refuses).then(|| "ok".into());
                }
                "end" => {
                    self.bound.fetch_sub(1, Ordering::SeqCst);
                    return Some("ok".into());
                }
                // The same as reading the facts.
                "strength" => {
                    let strength = locked(&self.facts)["strength"].clone();
                    return strength.is_object().then(|| strength.to_string());
                }
                // What these say isn't for `calls`.
                "seal" | "unseal" => {
                    let lost = what == "unseal" && self.lost_key.load(Ordering::SeqCst);
                    return bridge::keystore(what, argument).filter(|_| !lost);
                }
                "pretend_router" => {
                    assert_eq!(self.bound.load(Ordering::SeqCst), 1, "only through the checked Wi-Fi");
                    return self.router.call(&mut locked(&self.facts), argument);
                }
                "retest" => {
                    // What Android will say after that.
                    let mut facts = locked(&self.facts);
                    if facts["retested"].is_boolean() {
                        facts["validated"] = facts["retested"].clone();
                    }
                }
                _ => {}
            }
            locked(&self.calls).push(format!("{what} {}", argument.chars().take(60).collect::<String>()));
            (what != "open" || self.opens).then(|| "ok".into())
        }
    }

    fn folder(name: &str) -> PathBuf {
        let folder = std::env::temp_dir().join(format!("phone-{}-{name}", std::process::id()));
        let _ = std::fs::remove_dir_all(&folder);
        folder
    }

    fn app(name: &str, facts: Value, opens: bool) -> (Arc<App>, Arc<Pretend>, Receiver<Value>) {
        let (send, events) = channel();
        let shell =
            Arc::new(Pretend { facts: Mutex::new(facts), events: Mutex::new(Some(send)), opens, ..Default::default() });
        (Arc::new(App::start(&folder(name), shell.clone()).unwrap()), shell, events)
    }

    fn wait_for(events: &Receiver<Value>, kind: &str) -> Value {
        loop {
            let event = events.recv_timeout(Duration::from_secs(40)).expect(kind);
            if event["type"] == kind && !(kind == "question" && event["text"].is_null()) {
                return event;
            }
        }
    }

    /// A model's file comes only over a Wi-Fi that costs nothing, and "costs nothing" has to be known. With a second
    /// yes any connection will do.
    #[test]
    fn a_model_comes_only_over_the_right_connection() {
        let wifi = json!({"checked": "wifi", "default": "wifi", "network": "7", "vpn": false, "metered": false});
        for (change, free, any) in [
            (json!({}), true, true),
            (json!({"metered": true}), false, true),
            (json!({"metered": null}), false, true),
            (json!({"vpn": true}), false, true),
            (json!({"vpn": null}), false, true),
            (json!({"checked": "mobile", "default": "mobile"}), false, true),
            (json!({"checked": "cable", "default": "cable"}), false, true),
            (json!({"network": null}), false, true),
            // The Wi-Fi is fine, while Android itself uses mobile data.
            (json!({"default": "mobile"}), true, true),
            (json!({"checked": "none", "default": "none", "network": null}), false, false),
        ] {
            let (app, shell, _) = app("model-network", with(wifi.clone(), change.clone()), true);
            for (with_yes, expected) in [(false, free), (true, any)] {
                let mut bound = None;
                let done = PhoneMachine(app.phone.clone()).on_network(with_yes, &mut || {
                    bound = Some(shell.bound.load(Ordering::SeqCst));
                    Ok(7)
                });
                assert_eq!(done, expected.then_some(Ok(7)), "{change} {with_yes}");
                // Only the free one is held: a network that comes or goes meanwhile changes nothing for our sockets.
                assert_eq!(bound, expected.then_some(usize::from(!with_yes)), "{change} {with_yes}");
                assert_eq!(shell.bound.load(Ordering::SeqCst), 0, "{change}: it's let go");
            }
        }
    }

    fn airplane() -> Value {
        json!({"api": 34, "lang": "ar", "airplane": true, "wifi_on": false, "checked": "none", "default": "none",
               "network": null, "vpn": false, "metered": false, "data_saver": false, "validated": false, "captive": false,
               "link": null, "wifi": null, "networks": [], "location": "ask"})
    }

    /// Mobile data on a phone without Wi-Fi: nothing here needs a real network.
    fn wifi_off() -> Value {
        with(airplane(), json!({"airplane": false}))
    }

    #[test]
    fn a_visit_that_solves_it() {
        let (app, shell, events) = app("visit", airplane(), true);
        app.handle(r#"{"do":"show"}"#);
        let state = wait_for(&events, "state");
        assert_eq!((&state["platform"], &state["settings"]["lang"]), (&json!("android"), &json!("ar")));
        assert_eq!(
            state["settings"],
            json!({"lang": "ar", "check_every_hours": 0, "welcomed": false, "look": "around"})
        );
        assert_eq!(state["features"]["restore"], false);
        app.handle(r#"{"do":"check"}"#);
        let state = wait_for(&events, "state");
        let problem = &state["report"]["problems"][0];
        assert_eq!((&problem["rule_id"], &problem["button"]["kind"]), (&json!("phone_airplane_mode"), &json!("visit")));
        assert_eq!(state["report"]["facts"]["path"]["phone"], "bad");
        let id = problem["finding_id"].clone();

        app.handle(&json!({"do": "fix", "finding_id": id}).to_string());
        let question = wait_for(&events, "question");
        assert_eq!((&question["kind"], &question["text"]["en"]), (&json!("visit"), &json!("Turn airplane mode off")));
        assert_eq!(question["steps"].as_array().unwrap().len(), 1, "coming back is no step of its own");
        assert!(question["steps"][0]["picture"] == "airplane" && question["yes"]["ar"].is_string());
        app.handle(r#"{"do":"show"}"#);
        assert_eq!(wait_for(&events, "state")["now"]["type"], "question", "a new page can draw it again");
        app.handle(r#"{"do":"answer","yes":true}"#);
        while wait_for(&events, "repair")["waiting"] != true {}
        while !locked(&shell.calls).contains(&"open airplane".to_string()) {
            std::thread::sleep(Duration::from_millis(10));
        }
        app.signal("paused");
        app.signal("stopped");
        *locked(&shell.facts) = with(wifi_off(), json!({"wifi_on": true}));
        app.signal("started");
        app.signal("resumed");
        // First the news, then the end of the visit: the page never has the old
        // result as the current one, not even for a moment.
        let state = wait_for(&events, "state");
        assert_eq!((&state["busy"], &state["report"]["outdated"]), (&json!(true), &json!(true)));
        assert_eq!(state["report"]["problems"][0]["solved"], true);
        let visited = events.recv_timeout(Duration::from_secs(5)).unwrap();
        assert_eq!((&visited["type"], &visited["status"]), (&json!("visited"), &json!("fixed")));
        assert_eq!(visited["finding_id"], id);
        // The next problem shows up by itself.
        wait_for(&events, "check");
        let state = wait_for(&events, "state");
        assert_eq!(state["report"]["problems"][0]["rule_id"], "phone_not_connected");
        assert_eq!(state["report"]["outdated"], false);
        assert_eq!((&state["busy"], &state["now"], &state["logins"]), (&json!(false), &Value::Null, &json!([])));
        assert_eq!(state["history"][0]["status"], "fixed");
        assert_eq!(state["history"][0]["can_undo"], false);
        assert_eq!(shell.bound.load(Ordering::SeqCst), 0);
    }

    #[test]
    fn a_problem_that_went_away_by_itself() {
        let (app, shell, events) = app("gone", airplane(), true);
        app.handle(r#"{"do":"check","quick":true}"#);
        let id = wait_for(&events, "state")["report"]["problems"][0]["finding_id"].clone();
        *locked(&shell.facts) = with(wifi_off(), json!({"wifi_on": true}));
        app.handle(&json!({"do": "fix", "finding_id": id}).to_string());
        assert_eq!(wait_for(&events, "visited")["status"], "already-gone");
        assert!(locked(&shell.calls).is_empty(), "nothing to open");
        let state = wait_for(&events, "state");
        assert_eq!(state["report"]["problems"][0]["rule_id"], "phone_not_connected");
    }

    /// The Wi-Fi needs a few seconds to come back, and the check waits for it.
    #[test]
    fn a_check_after_a_visit_waits_for_the_connection() {
        let shell = Arc::new(Pretend { facts: Mutex::new(wifi_off()), opens: true, ..Default::default() });
        let phone = Arc::new(Phone::new(shell.clone()));
        locked(&phone.life).network_changed = Instant::now() - JOINING * 2;
        let begin = Instant::now();
        assert_eq!(phone.settled_facts(false).unwrap()["checked"], "none");
        assert!(begin.elapsed() < Duration::from_secs(1), "without a visit nothing is on its way");
        locked(&phone.life).returned = Some(Instant::now());
        std::thread::scope(|threads| {
            threads.spawn(|| {
                std::thread::sleep(Duration::from_millis(1200));
                *locked(&shell.facts) = at_home();
            });
            assert_eq!(phone.settled_facts(false).unwrap()["checked"], "wifi");
        });
        // If nothing comes, the waiting ends too.
        *locked(&shell.facts) = wifi_off();
        locked(&phone.life).returned = Some(Instant::now());
        assert_eq!(phone.settled_facts(false).unwrap()["checked"], "none");
    }

    #[test]
    fn android_is_asked_again_only_when_it_helps_and_seldom() {
        let shell = Arc::new(Pretend::default());
        let phone = Phone::new(shell.clone());
        let working = json!({"internet": {"reachable": true}, "dns_resolution": {"any_working": true}});
        let dead = json!({"internet": {"reachable": false}, "dns_resolution": {"any_working": false}});
        let ask = |facts: Value, scan: &Value| {
            *locked(&shell.facts) = facts.clone();
            locked(&shell.calls).clear();
            let answer = phone.second_opinion(facts, scan)["validated"].clone();
            (answer, locked(&shell.calls).len())
        };
        let unsure = |network: &str| with(at_home(), json!({"validated": false, "retested": true, "network": network}));
        assert_eq!(ask(unsure("1"), &working), (json!(true), 1), "Android looks again and is content");
        assert_eq!(ask(unsure("1"), &working), (json!(false), 0), "not in every check");
        assert_eq!(ask(unsure("2"), &working), (json!(true), 1), "another network");
        assert_eq!(ask(unsure("3"), &dead), (json!(false), 0), "it's right, there is no internet");
        let sure = |network: &str| with(at_home(), json!({"retested": false, "network": network}));
        assert_eq!(ask(sure("4"), &working), (json!(true), 0));
        assert_eq!(ask(sure("4"), &dead), (json!(false), 1), "the line broke since it looked");
        assert_eq!(ask(sure("4"), &dead), (json!(true), 0), "not twice in two minutes");
        locked(&phone.asked).as_mut().unwrap().1 -= DOUBT_AGAIN;
        assert_eq!(ask(sure("4"), &dead), (json!(false), 1), "the router may have frozen after that");
        assert_eq!(ask(unsure("4"), &working), (json!(true), 1), "the line is back, and Android should know");
        assert_eq!(ask(unsure("4"), &working), (json!(false), 0), "works anyway, so that can wait");
        assert_eq!(ask(with(sure("5"), json!({"vpn": true})), &dead), (json!(true), 0));
        assert_eq!(ask(with(sure("7"), json!({"blocked": true})), &dead), (json!(true), 0), "it wouldn't look");
        // Android that doesn't answer costs a few seconds, once.
        let begin = Instant::now();
        assert_eq!(ask(with(unsure("6"), json!({"retested": null})), &working), (json!(false), 1));
        assert!(begin.elapsed() < TESTING + Duration::from_secs(2));
    }

    #[test]
    fn a_visit_that_does_not_solve_it() {
        for (opens, status) in [(true, "not-yet"), (false, "failed")] {
            let (app, _, events) = app(status, wifi_off(), opens);
            app.handle(r#"{"do":"check","quick":true}"#);
            let state = wait_for(&events, "state");
            let id = &state["report"]["problems"][0]["finding_id"];
            app.handle(&json!({"do": "fix", "finding_id": id}).to_string());
            wait_for(&events, "question");
            app.handle(r#"{"do":"answer","yes":true}"#);
            if opens {
                while wait_for(&events, "repair")["waiting"] != true {}
                std::thread::sleep(Duration::from_millis(300));
                app.signal("paused");
                app.signal("resumed");
                assert_eq!(wait_for(&events, "visited")["status"], status);
            }
            let state = wait_for(&events, "state");
            let problem = &state["report"]["problems"][0];
            assert_eq!((&problem["result"]["status"], &problem["solved"]), (&json!(status), &json!(false)));
        }
    }

    #[test]
    fn a_visit_that_android_cut_off() {
        let (app, _, events) = app("killed", airplane(), true);
        app.handle(r#"{"do":"check","quick":true}"#);
        let id = wait_for(&events, "state")["report"]["problems"][0]["finding_id"].clone();
        app.handle(&json!({"do": "fix", "finding_id": id}).to_string());
        wait_for(&events, "question");
        app.handle(r#"{"do":"answer","yes":true}"#);
        while wait_for(&events, "repair")["waiting"] != true {}
        // The program starts anew while the old one never got to the end.
        let again = Arc::new(Pretend { facts: Mutex::new(airplane()), ..Default::default() });
        let folder = std::env::temp_dir().join(format!("phone-{}-killed", std::process::id()));
        let state = App::start(&folder, again).unwrap().manager.state().unwrap();
        assert!(state["notice"]["en"].as_str().unwrap().starts_with("Welcome back"), "{}", state["notice"]);
        assert_eq!(state["history"][0]["status"], "unconfirmed");
        app.signal("paused");
        app.signal("resumed");
    }

    #[test]
    fn what_only_android_can_do() {
        let (app, shell, events) = app("android", airplane(), true);
        app.handle(r#"{"do":"check","quick":true}"#);
        wait_for(&events, "state");
        let calls = |command: Value, expected: &str| {
            locked(&shell.calls).clear();
            app.handle(&command.to_string());
            let end = Instant::now() + Duration::from_secs(5);
            while locked(&shell.calls).is_empty() && Instant::now() < end {
                std::thread::sleep(Duration::from_millis(5));
            }
            let calls = locked(&shell.calls).join("|");
            assert!(calls.starts_with(expected), "{command}: {calls:?}");
        };
        calls(json!({"do": "ask_permission", "what": "wifi_name"}), "ask_permission wifi_name");
        calls(json!({"do": "open", "what": "app_settings"}), "open app");
        calls(json!({"do": "open", "what": "wifi"}), "open wifi_panel");
        calls(json!({"do": "share_report"}), "share توجد مشكلة في شبكتك");
        calls(json!({"do": "save_report"}), "save <!DOCTYPE html>");
        app.handle(r#"{"do":"saved","path":"a.html"}"#);
        assert_eq!(wait_for(&events, "saved")["path"], "a.html");
        // Refused, and nothing of it reaches Android.
        locked(&shell.calls).clear();
        for command in [
            json!({"do": "open", "what": "router"}),
            json!({"do": "open", "what": "router", "address": "http://evil.example/"}),
            json!({"do": "open", "what": "http://evil.example/"}),
            json!({"do": "open", "what": "airplane"}),
            json!({"do": "ask_permission", "what": "camera"}),
            json!({"do": "save_failed", "why": "x"}),
            json!({"do": "share_router_check"}),
            json!({"do": "undo", "fix_id": 1}),
            json!({"do": "restore", "scan_id": 1, "put_back": true}),
            json!({"do": "save_login", "device": "x", "username": "x", "password": "x"}),
            json!({"do": "nonsense"}),
            json!({}),
        ] {
            app.handle(&command.to_string());
            assert!(!wait_for(&events, "error")["text"]["ar"].as_str().unwrap().is_empty(), "{command}");
        }
        assert!(locked(&shell.calls).is_empty(), "{:?}", locked(&shell.calls));
        let folder = std::env::temp_dir().join(format!("phone-{}-android", std::process::id()));
        let files: Vec<_> = std::fs::read_dir(folder).unwrap().map(|f| f.unwrap().file_name()).collect();
        assert!(!files.iter().any(|f| f.to_string_lossy().contains("credentials")), "{files:?}");
        // Dropped without a word.
        while events.recv_timeout(Duration::from_millis(500)).is_ok() {}
        let long = json!({"do": "show", "x": "a".repeat(LONGEST_COMMAND)}).to_string();
        for junk in ["", "x", "[]", "null", "\"show\"", "{\"do\":", "[{\"do\":\"show\"}]", &long] {
            app.handle(junk);
        }
        assert!(events.recv_timeout(Duration::from_millis(500)).is_err());
    }

    fn on_mobile_data() -> Value {
        with(
            airplane(),
            json!({"airplane": false, "wifi_on": true, "checked": "mobile", "default": "mobile", "network": "7",
                   "look": "no_permission", "mobile": {"sim": "ready", "data_on": true, "level": 3},
                   "link": {"address": "10.23.4.5", "prefix": 30, "gateway": "10.23.4.6", "dns": []}}),
        )
    }

    /// From the first question to the answer who is at fault, without a new scan.
    #[test]
    fn a_person_answers_questions() {
        let (app, _, events) = app("tell", on_mobile_data(), true);
        // The goal is known, so nothing goes over mobile data.
        app.handle(r#"{"do":"check","goal":"home"}"#);
        let state = wait_for(&events, "state");
        let report = &state["report"];
        let id = report["scan_id"].as_i64().unwrap();
        assert_eq!((&report["facts"]["internet"], &report["facts"]["goal"]), (&Value::Null, &json!("home")));
        let first = &report["problems"][0];
        assert_eq!((&first["verdict"]["card"], &first["button"]["kind"]), (&json!("ask_home_seen"), &json!("visit")));
        assert_eq!(
            (&first["rule_id"], &first["verdict"]["answered"]),
            (&json!("phone_on_mobile_data"), &json!("goal"))
        );

        let tell = |question: &str, answer: Value| {
            app.handle(&json!({"do": "tell", "scan_id": id, "question": question, "answer": answer}).to_string());
            let state = wait_for(&events, "state");
            assert_eq!((&state["report"]["scan_id"], &state["checks"].as_array().unwrap().len()), (&json!(id), &1));
            state["report"]["problems"][0].clone()
        };
        let p = tell("home_seen", json!("no"));
        assert_eq!((&p["verdict"]["card"], &p["finding_id"]), (&json!("ask_at_home"), &json!("verdict")));
        assert_eq!((&p["button"], &p["can_fix"]), (&Value::Null, &json!(false)));
        assert_eq!(p["verdict"]["answered"], "home_seen");
        let p = tell("at_home", json!("yes"));
        assert_eq!((&p["verdict"]["card"], &p["verdict"]["who"]), (&json!("router_off_maybe"), &json!("router")));
        assert_eq!(tell("at_home", json!("no"))["verdict"]["card"], "away", "another answer takes its place");
        assert_eq!(tell("at_home", Value::Null)["verdict"]["card"], "ask_at_home", "taken back");
        assert_eq!(tell("home_seen", json!("yes"))["verdict"]["card"], "home_in_sight");
        assert_eq!(tell("goal", Value::Null)["verdict"]["card"], "choose_goal");

        // Refused, and the report stays as it is.
        for (scan, question, answer) in [
            (json!(id - 1), "goal", json!("home")),
            (json!(id + 1), "goal", json!("home")),
            (json!(null), "goal", json!("home")),
            (json!(id), "goal", json!("Home")),
            (json!(id), "goal", json!(5)),
            (json!(id), "light", json!({})),
            (json!(id), "", json!("yes")),
            (json!(id), "age", json!(null)),
        ] {
            let command = json!({"do": "tell", "scan_id": scan, "question": question, "answer": answer});
            app.handle(&command.to_string());
            assert!(!wait_for(&events, "error")["text"]["ar"].as_str().unwrap().is_empty(), "{command}");
            let state = wait_for(&events, "state");
            assert_eq!(state["report"]["problems"][0]["verdict"]["card"], "choose_goal", "{command}");
        }
        app.handle(r#"{"do":"check","goal":"money"}"#);
        wait_for(&events, "error");
        assert_eq!(wait_for(&events, "state")["checks"].as_array().unwrap().len(), 1);

        // An answer belongs to its check. The next one asks again.
        app.handle(r#"{"do":"check","goal":"home"}"#);
        let state = wait_for(&events, "state");
        assert_eq!(state["report"]["problems"][0]["verdict"]["card"], "ask_home_seen");
        app.handle(&json!({"do": "tell", "scan_id": id, "question": "goal", "answer": "home"}).to_string());
        assert!(wait_for(&events, "error")["technical"].as_str().unwrap().contains("isn't the latest"));
    }

    /// A red light, and what the internet company gets to read.
    #[test]
    fn a_ready_message_names_nobody() {
        let (app, shell, events) = app("message", on_mobile_data(), true);
        let folder = std::env::temp_dir().join(format!("phone-{}-message", std::process::id()));
        let mut cache = Cache::open(&folder.join("network_cache.db"), &folder.join("network_cache.key")).unwrap();
        let found = with(all_good(), serde_json::from_str(NO_INTERNET).unwrap());
        let mut check = |facts: &Value| {
            let scan = scan(facts, found.clone());
            let id = cache.write_check(&scan, None, &a2_rules::evaluate(&scan).0).unwrap();
            app.handle(r#"{"do":"show"}"#);
            (id, wait_for(&events, "state")["report"]["problems"][0]["verdict"].clone())
        };
        // Nothing to tell anybody before it's known what's meant.
        let (id, first) = check(&on_mobile_data());
        assert_eq!((&first["card"], &first["message"]), (&json!("choose_goal"), &Value::Null));
        app.handle(&json!({"do": "share_message", "scan_id": id}).to_string());
        assert!(wait_for(&events, "error")["technical"].as_str().unwrap().contains("no message"));

        // The company can be told before the question is answered, without a word about the light.
        let (id, first) = check(&with(at_home(), json!({"validated": false})));
        assert_eq!(first["card"], "ask_light");
        assert!(first["message"]["en"].as_str().is_some_and(|m| !m.contains("LOS")));

        app.handle(&json!({"do": "tell", "scan_id": id, "question": "light", "answer": "red"}).to_string());
        let first = wait_for(&events, "state")["report"]["problems"][0].clone();
        assert_eq!(
            (&first["verdict"]["card"], &first["rule_id"]),
            (&json!("fibre_cut"), &json!("internet_unreachable"))
        );
        assert_eq!(first["verdict"]["blame"]["ar"], "المؤكد: الخط أو جهاز الفايبر");
        for lang in [Lang::En, Lang::Ar] {
            let message = app.manager.message(lang, &json!(id)).ok().unwrap();
            assert!(message.contains("LOS"), "{message}");
            assert!(!["MyHome", "192.168", "Next door"].iter().any(|private| message.contains(private)), "{message}");
        }
        app.with_android(&json!({"do": "share_message", "scan_id": id})).ok().unwrap();
        assert!(locked(&shell.calls)[0].starts_with("share مرحباً، الإنترنت في بيتي"), "in the page's language");

        // Only what's on the screen: not another check's message, and none after a newer check.
        let refused = |scan: Value| {
            let problem = app.with_android(&json!({"do": "share_message", "scan_id": scan})).err().unwrap();
            assert!(problem.technical.contains("isn't the latest"), "{}", problem.technical);
        };
        [json!(null), json!(id - 1), json!(id + 1), json!(id.to_string())].into_iter().for_each(refused);
        check(&with(at_home(), json!({"validated": false})));
        refused(json!(id));
        assert_eq!(locked(&shell.calls).len(), 1);
    }

    #[test]
    fn the_router_page_is_only_the_checked_router() {
        let (app, shell, _) = app("router", airplane(), true);
        let folder = std::env::temp_dir().join(format!("phone-{}-router", std::process::id()));
        let cache = Cache::open(&folder.join("network_cache.db"), &folder.join("network_cache.key")).unwrap();
        for (gateway, ports, page) in [
            ("192.168.1.1", json!([53, 80]), Some("http://192.168.1.1/")),
            ("192.168.1.1", json!([53]), None),
            ("8.8.8.8", json!([80]), None),
            ("evil.example/", json!([80]), None),
        ] {
            cache
                .write_scan(&json!({"gateway": gateway, "devices": [{"ip": gateway, "open_ports": ports}]}), None)
                .unwrap();
            assert_eq!(app.manager.router_page().unwrap().as_deref(), page);
        }
        cache
            .write_scan(&json!({"gateway": "10.0.0.1", "devices": [{"ip": "10.0.0.1", "open_ports": [80]}]}), None)
            .unwrap();
        app.with_android(&json!({"do": "open", "what": "router"})).ok().unwrap();
        assert_eq!(*locked(&shell.calls), ["router http://10.0.0.1/"]);
    }

    // ---- The restart of the router ----

    const SECRET: &str = "Zq7!geheim";
    /// Which one of its model the router is, as `router.rs` tells it.
    const THIS_ONE: &str = "0123456789abcdef";

    /// At home without internet, with a router that the app can restart.
    fn at_home_without_internet() -> Value {
        let found = with(all_good(), serde_json::from_str(NO_INTERNET).unwrap());
        let router = json!({"brand": "TP-Link", "model": "TL-WR840N", "firmware": null, "family": "tplink_gdpr",
                            "kind": "pkcs1", "certain": true, "evidence": ["x"], "supported": true, "id": THIS_ONE});
        let mut facts = with(at_home(), json!({"validated": false, "retested": false}));
        facts["found"] = with(found, json!({"router": router}));
        facts["router_plays"] = json!({
            "password": SECRET, "states": ["back", "silent", "silent", "back"], "told": {"line": "down"},
            "then": {"validated": true, "retested": null, "found": all_good()},
        });
        facts
    }

    fn wait_for_end(events: &Receiver<Value>) -> Vec<Value> {
        let mut said = vec![];
        loop {
            let event = events.recv_timeout(Duration::from_secs(40)).unwrap();
            let over = event["type"] == "state" && event["busy"] == false;
            said.push(event);
            if over {
                return said;
            }
        }
    }

    fn ended(said: &[Value]) -> &str {
        said.iter().find(|e| e["type"] == "visited").unwrap()["status"].as_str().unwrap()
    }

    /// From the button to the internet that works again, through everything but Java. The
    /// password stays in the vault, which only this phone's Android can open.
    #[test]
    fn the_app_restarts_the_router() {
        let (app, shell, events) = app("restart", at_home_without_internet(), true);
        app.handle(r#"{"do":"check"}"#);
        let mut said = wait_for_end(&events);
        let press = |answer: Value| {
            let state = app.manager.state().unwrap();
            let problem = &state["report"]["problems"][0];
            assert_eq!(problem["button"]["kind"], "restart", "{problem}");
            app.handle(&json!({"do": "fix", "finding_id": problem["finding_id"]}).to_string());
            let question = wait_for(&events, "question");
            let answer = with(json!({"do": "answer", "yes": true}), answer);
            app.handle(&answer.to_string());
            let said = wait_for_end(&events);
            (question, said)
        };
        let (question, more) = press(json!({"password": SECRET, "name": "admin", "remember": true}));
        assert_eq!((&question["router"], &question["saved"]), (&json!("TP-Link TL-WR840N"), &json!(false)));
        assert_eq!(ended(&more), "fixed");
        assert_eq!(more.last().unwrap()["report"]["status"], "good");
        said.extend(more);
        assert_eq!(*locked(&shell.router.log), ["login admin", "restart"]);
        // The screen stays on meanwhile, and goes back to normal.
        assert_eq!(*locked(&shell.calls), ["awake on", "awake off"]);

        // The next time without typing.
        *locked(&shell.facts) = at_home_without_internet();
        app.handle(r#"{"do":"check"}"#);
        said.extend(wait_for_end(&events));
        let (question, more) = press(json!({}));
        assert_eq!((question["saved"].clone(), ended(&more)), (json!(true), "fixed"));
        said.extend(more);
        // In between the check looked inside the router by itself.
        let log = ["login admin", "restart", "login admin", "look", "login admin", "restart"];
        assert_eq!(*locked(&shell.router.log), log);

        // Android's key is gone, so it's asked again.
        assert_eq!(app.manager.state().unwrap()["router_check"]["saved"], true);
        shell.lost_key.store(true, Ordering::SeqCst);
        assert_eq!(app.manager.state().unwrap()["router_check"]["saved"], false);

        // ---- The search ----
        let shapes = search::shapes("admin", SECRET);
        let clean = |what: &str, text: &str| search::is_clean(what, text.as_bytes(), &shapes);
        said.iter().for_each(|event| clean("an event", &event.to_string()));
        app.handle(r#"{"do":"share_report"}"#);
        app.handle(r#"{"do":"share_router_check"}"#);
        app.handle(r#"{"do":"save_report"}"#);
        let end = Instant::now() + Duration::from_secs(5);
        while locked(&shell.calls).len() < 9 && Instant::now() < end {
            std::thread::sleep(Duration::from_millis(10));
        }
        assert_eq!(locked(&shell.calls).len(), 9);
        clean("a call", &locked(&shell.calls).join("\n"));
        clean("the state", &app.manager.state().unwrap().to_string());
        let folder = std::env::temp_dir().join(format!("phone-{}-restart", std::process::id()));
        search::folder_is_clean(&folder, &shapes);
        assert_eq!(shell.bound.load(Ordering::SeqCst), 0);
    }

    /// Between the check and the yes the last bit of internet went too. The phone is still on
    /// its Wi-Fi, so nobody may say that it changed its network.
    #[test]
    fn a_problem_that_got_worse_is_not_another_network() {
        let names = json!({"found": {"internet": {"reachable": true}, "dns_resolution": {"raw_working": false}}});
        let facts = at_home_without_internet();
        let (app, shell, events) = app("restart-worse", with(facts.clone(), names), true);
        app.handle(r#"{"do":"check"}"#);
        let state = wait_for_end(&events).pop().unwrap();
        let problem = &state["report"]["problems"][0];
        assert_eq!((&problem["rule_id"], &problem["button"]["kind"]), (&json!("dns_not_resolving"), &json!("restart")));
        app.handle(&json!({"do": "fix", "finding_id": problem["finding_id"]}).to_string());
        wait_for(&events, "question");
        *locked(&shell.facts) = facts;
        app.handle(&json!({"do": "answer", "yes": true, "password": SECRET}).to_string());
        let said = wait_for_end(&events);
        let end = said.iter().find(|e| e["type"] == "visited").unwrap();
        let (en, ar) = (end["text"]["en"].as_str().unwrap(), end["text"]["ar"].as_str().unwrap());
        assert!(en.contains("or the problem changed") && en.ends_with("Check again."), "{en}");
        assert!(ar.contains("أو تغيّرت المشكلة") && ar.ends_with("افحص مرة أخرى."), "{ar}");
        assert!(locked(&shell.router.log).is_empty(), "nothing was sent");
    }

    /// On a crowded channel, where pings get lost until the router moves.
    fn on_a_crowded_channel() -> Value {
        let bad = json!({"loss_percent": 20.0, "jitter_ms": 45.0, "mbps": 2.0});
        let good = json!({"loss_percent": 0.0, "jitter_ms": 4.0, "mbps": 18.0});
        with(
            at_home_without_internet(),
            json!({"wifi": {"frequency": 2437}, "router_plays": {
                "quality": bad, "channel_then": {"wifi": {"frequency": 2412}, "router_plays": {"quality": good}},
                "channel_back_then": {"wifi": {"frequency": 2437}}}}),
        )
    }

    /// The channel goes the same way as every password: to that router, over that Wi-Fi.
    #[test]
    fn the_channel_through_the_phone() {
        let computer = |facts: Value| {
            let shell = Arc::new(Pretend { facts: Mutex::new(facts), ..Default::default() });
            (PhoneComputer(Arc::new(Phone::new(shell.clone()))), shell)
        };
        let finding = json!({"rule_id": "wifi_crowded", "finding_id": "x"});
        let (phone, shell) = computer(on_a_crowded_channel());
        let before = phone.quality(true).unwrap();
        assert_eq!((before.channel, before.loss, before.mbps), (Some(6), Some(20.0), Some(2.0)));
        assert_eq!(phone.quality(false).unwrap().mbps, None, "no download that nobody asked for");
        assert!(matches!(phone.check(&finding), Check::Still(_)));

        let noted = Mutex::new(Value::Null);
        let note = |kept: &Value| {
            *locked(&noted) = kept.clone();
            true
        };
        let job = Job::Channel(Channel::Use { from: 6, to: 1 });
        let did = phone.in_router(&known(), &typed(), &job, &|| true, &note);
        assert!(matches!(did, Ok(Did::Channel(ChangeEnd::Done { restarts: false }))));
        assert_eq!((phone.channel(), phone.quality(true).unwrap().suffers()), (Some(1), Some(false)));
        assert!(matches!(phone.check(&finding), Check::Gone));
        let noted = locked(&noted).clone();
        let job = Job::Channel(Channel::Back { old: &noted["old"], ours: &noted["ours"] });
        phone.in_router(&known(), &typed(), &job, &|| true, &|_| true).unwrap();
        assert_eq!(phone.channel(), Some(6));
        assert_eq!(*locked(&shell.router.log), ["login admin", "channel", "login admin", "channel_back"]);
        assert_eq!(shell.bound.load(Ordering::SeqCst), 0);

        // Another Wi-Fi now: nothing is sent.
        let (phone, shell) = computer(with(on_a_crowded_channel(), json!({"network": "8"})));
        let job = Job::Channel(Channel::Use { from: 6, to: 1 });
        assert!(phone.in_router(&known(), &typed(), &job, &|| true, &|_| true).is_err());
        assert!(locked(&shell.router.log).is_empty());
        // Nobody knows how good a Wi-Fi is that the phone isn't on.
        for away in [json!({"checked": "mobile"}), json!({"vpn": true}), json!({"refuses": "begin"})] {
            let (phone, _) = computer(with(on_a_crowded_channel(), away.clone()));
            assert!(phone.quality(true).is_none() && matches!(phone.check(&finding), Check::Unknown(_)), "{away}");
        }
    }

    /// What Android tells by itself is in the scan, for A2, and no name of a Wi-Fi with it.
    #[test]
    fn what_the_phone_tells_by_itself_is_in_the_scan() {
        let scan = a1_discovery::phone::from_facts(&at_home());
        for key in ["saver", "busy_mbps", "roaming", "other_mobile", "clock"] {
            assert!(!scan["phone"][key].is_null(), "{key}");
            assert_eq!(scan["phone"][key], at_home()[key], "{key}");
        }
        assert!(!scan["phone"].to_string().contains("MyHome"));
    }

    /// What A3 knows of the router in that check.
    fn known() -> Known {
        let router = json!({"brand": "TP-Link", "model": "TL-WR840N", "family": "tplink_gdpr", "kind": "pkcs1", "id": THIS_ONE,
                            "certain": true, "supported": true,
                            "key": format!("192.168.1.1|tplink_gdpr|TL-WR840N|{THIS_ONE}")});
        Known { gateway: "192.168.1.1".into(), router, network: json!("432902426637") }
    }

    /// The password goes to that router on that Wi-Fi, and to nothing else.
    #[test]
    fn a_password_goes_only_to_the_router_of_the_check() {
        let same = known;
        let network = |network: Value| Known { network, ..known() };
        let unknown_model = || {
            let mut known = known();
            known.router =
                with(known.router, json!({"model": null, "key": format!("192.168.1.1|tplink_gdpr|-|{THIS_ONE}")}));
            known
        };
        let nameless = || {
            let mut known = known();
            known.router = with(known.router, json!({"id": null, "key": "192.168.1.1|tplink_gdpr|TL-WR840N|-"}));
            known
        };
        let router = |changes: Value| json!({"found": {"router": changes}});
        let nothing: Vec<&str> = vec![];
        for (name, changes, known, end, log) in [
            ("as in the check", json!({}), same(), Ok(()), vec!["login admin", "restart"]),
            ("its model is known only now", json!({}), unknown_model(), Ok(()), vec!["login admin", "restart"]),
            ("it says only now which one it is", json!({}), nameless(), Ok(()), vec!["login admin", "restart"]),
            ("it never says", router(json!({"id": null})), nameless(), Ok(()), vec!["login admin", "restart"]),
            (
                "it doesn't say any more which one it is",
                router(json!({"id": null})),
                same(),
                Err(Trouble::NoAnswer),
                nothing.clone(),
            ),
            (
                "another one of the same model",
                router(json!({"id": "fedcba9876543210"})),
                same(),
                Err(Trouble::NotUnderstood),
                nothing.clone(),
            ),
            ("a VPN", json!({"vpn": true}), same(), Err(Trouble::Stopped), nothing.clone()),
            ("joined again", json!({"network": "8"}), same(), Err(Trouble::Stopped), nothing.clone()),
            ("nothing to compare", json!({}), network(Value::Null), Err(Trouble::Stopped), nothing.clone()),
            ("mobile data", json!({"checked": "mobile"}), same(), Err(Trouble::Stopped), nothing.clone()),
            ("a cable", json!({"checked": "cable"}), same(), Err(Trouble::Stopped), nothing.clone()),
            (
                "another address",
                json!({"link": {"gateway": "192.168.0.1"}}),
                same(),
                Err(Trouble::Stopped),
                nothing.clone(),
            ),
            ("an open Wi-Fi", json!({"wifi": {"open": true}}), same(), Err(Trouble::Stopped), nothing.clone()),
            (
                "Android doesn't say if it's open",
                json!({"wifi": {"open": null}}),
                same(),
                Err(Trouble::Stopped),
                nothing.clone(),
            ),
            (
                "an old Android never says it",
                json!({"api": 30, "wifi": {"open": null}}),
                same(),
                Ok(()),
                vec!["login admin", "restart"],
            ),
            ("a hotspot", json!({"metered": true}), same(), Err(Trouble::Stopped), nothing.clone()),
            ("Android doesn't bind", json!({"refuses": "begin"}), same(), Err(Trouble::Stopped), nothing.clone()),
            (
                "silent",
                router(json!({"brand": null, "family": null, "supported": false})),
                same(),
                Err(Trouble::NoAnswer),
                nothing.clone(),
            ),
            (
                "another model",
                router(json!({"model": "TL-WR841N"})),
                same(),
                Err(Trouble::NotUnderstood),
                nothing.clone(),
            ),
            (
                "another kind of page",
                router(json!({"family": "tplink_luci"})),
                same(),
                Err(Trouble::NotUnderstood),
                nothing.clone(),
            ),
            (
                "not certain any more",
                router(json!({"supported": false})),
                same(),
                Err(Trouble::NotUnderstood),
                nothing.clone(),
            ),
            (
                "a wrong password",
                json!({"router_plays": {"password": "another"}}),
                same(),
                Err(Trouble::WrongPassword),
                vec!["login admin"],
            ),
        ] {
            let facts = with(at_home_without_internet(), changes);
            let shell = Arc::new(Pretend { facts: Mutex::new(facts), ..Default::default() });
            let computer = PhoneComputer(Arc::new(Phone::new(shell.clone())));
            let (signs_in, signed_in) = (AtomicUsize::new(0), AtomicUsize::new(0));
            let noted = || {
                assert!(locked(&shell.router.log).is_empty(), "{name}: noted before it's sent");
                signs_in.fetch_add(1, Ordering::SeqCst) == 0
            };
            let count = || signed_in.fetch_add(1, Ordering::SeqCst) == 0;
            assert_eq!(computer.restart_router(&known, &typed(), &noted, &count), end, "{name}");
            assert_eq!(*locked(&shell.router.log), log, "{name}");
            assert_eq!(signs_in.load(Ordering::SeqCst), usize::from(!log.is_empty()), "{name}");
            assert_eq!(signed_in.load(Ordering::SeqCst), usize::from(end.is_ok()), "{name}");
            assert_eq!(shell.bound.load(Ordering::SeqCst), 0, "{name}");

            // The same for everything else that the app does in there.
            let dns = || router::Dns::Use([[1, 1, 1, 1].into(), [8, 8, 8, 8].into()]);
            for (job, its) in [(Job::Look, "look"), (Job::Reconnect, "line"), (Job::Dns(dns()), "dns")] {
                locked(&shell.router.log).clear();
                let ended = computer.in_router(&known, &typed(), &job, &|| true, &|_| true).map(|_| ());
                assert_eq!(ended, end, "{name}: {its}");
                let log: Vec<&str> = log.iter().map(|line| if *line == "restart" { its } else { line }).collect();
                assert_eq!(*locked(&shell.router.log), log, "{name}: {its}");
                assert_eq!(shell.bound.load(Ordering::SeqCst), 0, "{name}: {its}");
            }
        }

        // The phone moves on between the login and the restart.
        let shell = Arc::new(Pretend { facts: Mutex::new(at_home_without_internet()), ..Default::default() });
        struct Moves(Arc<Pretend>);
        impl Shell for Moves {
            fn call(&self, what: &str, argument: &str) -> Option<String> {
                let answer = self.0.call(what, argument);
                if argument.starts_with("login") {
                    locked(&self.0.facts)["network"] = json!("8");
                }
                answer
            }
        }
        let computer = PhoneComputer(Arc::new(Phone::new(Arc::new(Moves(shell.clone())))));
        let end = computer.restart_router(&known(), &typed(), &|| true, &|| panic!("it isn't there any more"));
        assert_eq!((end, &*locked(&shell.router.log)), (Err(Trouble::Stopped), &vec!["login admin".to_string()]));

        // What can't be noted first isn't sent.
        let shell = Arc::new(Pretend { facts: Mutex::new(at_home_without_internet()), ..Default::default() });
        let computer = PhoneComputer(Arc::new(Phone::new(shell.clone())));
        let end = computer.restart_router(&known(), &typed(), &|| false, &|| panic!("nobody signed in"));
        assert_eq!((end, locked(&shell.router.log).len()), (Err(Trouble::Stopped), 0));
    }

    /// The door for the tests on an emulator is as narrow as it can be. And without the feature
    /// nobody goes through it: the facts stay as Android tells them, and nothing is sent.
    #[test]
    fn only_the_emulators_own_wifi_can_count_as_closed() {
        let folder = folder("door");
        std::fs::create_dir_all(&folder).unwrap();
        let emulator =
            with(at_home_without_internet(), json!({"wifi": {"open": true}, "link": {"gateway": "10.0.2.2"}}));
        let close = |before: &Value| {
            let (before, mut facts) = (before.clone(), before.clone());
            let opens = close_wifi_of_emulator(&mut facts, &folder);
            assert_eq!(opens, facts != before);
            facts
        };
        assert_eq!(close(&emulator), emulator, "without the file");
        std::fs::write(folder.join("test-door-closed-wifi"), "").unwrap();
        assert_eq!(close(&emulator), with(emulator.clone(), json!({"wifi": {"open": false}})), "and nothing else");
        for other in [
            json!({"link": {"gateway": "192.168.1.1"}}),
            json!({"link": {"gateway": null}}),
            json!({"wifi": {"open": null}}),
            json!({"wifi": null}),
        ] {
            let facts = with(emulator.clone(), other);
            assert_eq!(close(&facts), facts);
        }
        let shell = Arc::new(Pretend { facts: Mutex::new(emulator.clone()), ..Default::default() });
        #[allow(unused_mut)]
        let mut phone = Phone::new(shell.clone());
        #[cfg(feature = "test-server")]
        {
            phone.folder = folder.clone();
        }
        let phone = Arc::new(phone);
        let open = !cfg!(feature = "test-server");
        assert_eq!(phone.facts(false).unwrap()["wifi"]["open"], open);
        let known = Known { gateway: "10.0.2.2".into(), ..known() };
        assert_eq!(is_its_wifi(&phone.facts(false).unwrap(), &known), !open);
        if open {
            let end =
                PhoneComputer(phone).restart_router(&known, &typed(), &|| panic!("noted"), &|| panic!("signed in"));
            assert_eq!((end, locked(&shell.router.log).len()), (Err(Trouble::Stopped), 0));
        }
        std::fs::remove_dir_all(folder).unwrap();
    }

    fn typed() -> Login {
        Login { username: "admin".into(), password: SECRET.into(), saved_for: None }
    }

    /// A saved password goes out without anybody looking, so the router has to say which one
    /// it is: when the password was saved, in the check, and right before it's sent.
    #[test]
    fn a_saved_password_goes_only_to_the_router_that_took_it() {
        let (other, key) = ("fedcba9876543210", |id: &str| format!("192.168.1.1|tplink_gdpr|TL-WR840N|{id}"));
        let sent = Ok(());
        for (name, saved_for, in_check, now, end) in [
            ("the same", key(THIS_ONE), Some(THIS_ONE), Some(THIS_ONE), sent),
            ("another one, seen in the check", key(THIS_ONE), Some(other), Some(other), Err(Trouble::NotUnderstood)),
            ("another one, seen only now", key(THIS_ONE), None, Some(other), Err(Trouble::NotUnderstood)),
            ("one that keeps quiet", key(THIS_ONE), None, None, Err(Trouble::NotUnderstood)),
            ("one that keeps quiet now", key(THIS_ONE), Some(THIS_ONE), None, Err(Trouble::NoAnswer)),
            ("saved for any of them", key("-"), Some(THIS_ONE), Some(THIS_ONE), Err(Trouble::NotUnderstood)),
            ("two that keep quiet", key("-"), None, None, Err(Trouble::NotUnderstood)),
        ] {
            let facts = with(at_home_without_internet(), json!({"found": {"router": {"id": now}}}));
            let shell = Arc::new(Pretend { facts: Mutex::new(facts), ..Default::default() });
            let computer = PhoneComputer(Arc::new(Phone::new(shell.clone())));
            let mut known = known();
            known.router = with(known.router, json!({"id": in_check, "key": key(in_check.unwrap_or("-"))}));
            let login = Login { saved_for: Some(saved_for), ..typed() };
            assert_eq!(computer.restart_router(&known, &login, &|| true, &|| true), end, "{name}");
            assert_eq!(locked(&shell.router.log).is_empty(), end.is_err(), "{name}: {:?}", locked(&shell.router.log));
        }
    }

    #[test]
    fn where_the_router_is_after_the_restart() {
        let back = json!({"router_plays": {"states": ["back"]}});
        let anew = || Known { network: Value::Null, ..known() };
        for (name, changes, known, state) in [
            ("it answers", json!({}), known(), RouterState::Back),
            ("it doesn't", json!({"router_plays": {"states": ["silent"]}}), known(), RouterState::Silent),
            ("no address from it yet", json!({"link": {"gateway": null}}), known(), RouterState::Silent),
            ("the Wi-Fi is off meanwhile", airplane(), known(), RouterState::Away),
            ("mobile data helps out", json!({"checked": "mobile"}), known(), RouterState::Away),
            ("Android doesn't bind", json!({"refuses": "begin"}), known(), RouterState::Away),
            ("another connection", json!({"network": "8"}), known(), RouterState::Elsewhere),
            ("the new connection after its restart", json!({"network": "8"}), anew(), RouterState::Back),
            ("another address", json!({"link": {"gateway": "10.0.0.1"}}), anew(), RouterState::Elsewhere),
            ("a VPN", json!({"vpn": true}), known(), RouterState::Vpn),
        ] {
            let facts = with(with(at_home_without_internet(), back.clone()), changes);
            let shell = Arc::new(Pretend { facts: Mutex::new(facts), ..Default::default() });
            let computer = PhoneComputer(Arc::new(Phone::new(shell.clone())));
            assert_eq!(computer.router_state(&known), state, "{name}");
            assert_eq!(shell.bound.load(Ordering::SeqCst), 0, "{name}");
        }
        let silent = PhoneComputer(Arc::new(Phone::new(Arc::new(Pretend::default()))));
        assert_eq!(silent.router_state(&known()), RouterState::Away, "Android says nothing");
    }

    /// Android ended the app while the router was off. The new one waits for the rest and
    /// never restarts it a second time.
    #[test]
    fn a_restart_that_android_cut_off() {
        let (first, _, events) = app("restart-killed", at_home_without_internet(), true);
        first.handle(r#"{"do":"check"}"#);
        let state = wait_for_end(&events).pop().unwrap();
        let id = state["report"]["problems"][0]["finding_id"].as_str().unwrap().to_string();
        let known = known();
        let details = json!({
            "phase": "waiting", "scan_id": state["report"]["scan_id"], "changes": [], "gateway": known.gateway,
            "router": known.router, "target": "internet",
            "sent_at": (chrono::Utc::now() - chrono::Duration::seconds(20)).to_rfc3339(),
        });
        let folder = std::env::temp_dir().join(format!("phone-{}-restart-killed", std::process::id()));
        let cache = Cache::open(&folder.join("network_cache.db"), &folder.join("network_cache.key")).unwrap();
        cache.start_fix(&id, "internet_unreachable", "restart_router", "started", &details).unwrap();
        drop((first, cache));

        let (send, events) = channel();
        // The Wi-Fi came back, so its number is a new one.
        let facts = with(
            at_home_without_internet(),
            json!({"network": "99", "router_plays": {"states": ["silent", "silent", "back"]}}),
        );
        let shell = Arc::new(Pretend {
            facts: Mutex::new(facts),
            events: Mutex::new(Some(send)),
            opens: true,
            ..Default::default()
        });
        let app = Arc::new(App::start(&folder, shell.clone()).unwrap());
        app.handle(r#"{"do":"show"}"#);
        let state = wait_for(&events, "state");
        assert_eq!((&state["busy"], &state["now"]["step"]), (&json!(true), &json!("restarting")));
        assert!(state["now"]["since"].as_u64().unwrap() >= 20);
        let said = wait_for_end(&events);
        assert_eq!(ended(&said), "fixed");
        assert_eq!(said.last().unwrap()["history"][0]["status"], "fixed");
        assert!(locked(&shell.router.log).is_empty(), "no login and no second restart");
        assert!(!locked(&shell.calls).iter().any(|c| c != "awake on" && c != "awake off"));
    }

    #[test]
    fn a_check_can_be_stopped_and_starts_over_after_a_break() {
        let phone = Phone::new(Arc::new(Pretend { facts: Mutex::new(airplane()), ..Default::default() }));
        let stages = Mutex::new(0);
        // Away for more than 5 seconds in the first try.
        let scan = phone.scan(Skip::default(), &|stage| {
            if stage == "devices" {
                let mut n = locked(&stages);
                *n += 1;
                if *n == 1 {
                    locked(&phone.life).breaks += 1;
                }
            }
        });
        assert_eq!((scan.unwrap()["phone"]["checked"].clone(), *locked(&stages)), (json!("none"), 2));

        // Away again and again: an error, never half a result.
        let stages = Mutex::new(0);
        let result = phone.scan(Skip::default(), &|stage| {
            if stage == "devices" {
                *locked(&stages) += 1;
                locked(&phone.life).breaks += 1;
            }
        });
        assert_eq!((result.is_err(), *locked(&stages)), (true, ATTEMPTS));

        // A wrong fixed address, with which the phone leaves the Wi-Fi and joins it again all the time.
        let fixed = |address: &str| with(at_home(), json!({"link": {"fixed_address": true, "address": address}}));
        let silent = || json!({"gateway_latency": {"loss_percent": 100.0}, "internet": {"reachable": false}});
        let lost = |tries: &[(Value, Value)]| {
            let mut lost = None;
            tries.iter().map(|(facts, scan)| lost_twice(facts, scan, &mut lost)).collect::<Vec<_>>()
        };
        let (here, there) = (fixed("192.168.77.50/24"), fixed("10.0.0.50/24"));
        assert_eq!(lost(&[(here.clone(), silent()), (here.clone(), silent())]), [false, true]);
        assert_eq!(lost(&[(here.clone(), silent()), (there, silent())]), [false, false], "two Wi-Fis");
        assert_eq!(lost(&[(here.clone(), silent()), (here, all_good())]), [false, false], "it answered");
        assert_eq!(lost(&[(at_home(), silent()), (at_home(), silent())]), [false, false], "the router's own address");

        // Android says nothing: no scan rather than "not connected".
        let phone = Phone::new(Arc::new(Pretend::default()));
        assert!(phone.scan(Skip::default(), &|_| {}).is_err());

        let (app, shell, events) = app("stop", with(wifi_off(), json!({"wifi_on": true})), true);
        app.signal("changed"); // Joining a network, so the check waits for it.
        app.handle(r#"{"do":"check"}"#);
        wait_for(&events, "check");
        std::thread::sleep(Duration::from_millis(300));
        app.handle(r#"{"do":"stop"}"#);
        let state = wait_for(&events, "state");
        assert_eq!((&state["busy"], &state["report"]), (&json!(false), &Value::Null));
        // The next one runs, and never at the same time as the rest of that one.
        app.handle(r#"{"do":"check"}"#);
        assert!(wait_for(&events, "state")["report"].is_object());
        assert_eq!(shell.most_bound.load(Ordering::SeqCst), 1);
        assert_eq!(shell.bound.load(Ordering::SeqCst), 0);
    }

    /// The person goes to look at the router while the app waits for it.
    #[test]
    fn a_silent_router_is_waited_for_once() {
        let mut facts = with(at_home(), json!({"validated": false}));
        facts["found"] = json!({
            "internet": {"reachable": false},
            "gateway_latency": {"sent": 4, "received": 0, "loss_percent": 100.0, "answers_tcp": false, "waited_s": 90},
        });
        for moves in [false, true] {
            let shell = Arc::new(Pretend { facts: Mutex::new(facts.clone()), ..Default::default() });
            let phone = Phone::new(shell.clone());
            let (starting, tries) = (Mutex::new(0), Mutex::new(0));
            let scan = phone.scan(Skip::default(), &|stage| match stage {
                "starting" => *locked(&starting) += 1,
                "devices" => {
                    let mut n = locked(&tries);
                    *n += 1;
                    if *n < 3 {
                        locked(&phone.life).breaks += 1;
                        if moves {
                            locked(&shell.facts)["network"] = json!(format!("another {n}"));
                        }
                    }
                }
                _ => {}
            });
            let latency = scan.unwrap()["gateway_latency"].clone();
            assert_eq!((&latency["waited_s"], *locked(&tries)), (&json!(90), 3));
            // The pretend wait has 3 parts. Another network has another router.
            assert_eq!(*locked(&starting), if moves { 9 } else { 3 });
        }
    }

    #[test]
    fn a_crash_never_leaves_the_app_on_one_network() {
        let shell = Arc::new(Pretend { facts: Mutex::new(airplane()), ..Default::default() });
        let phone = Phone::new(shell.clone());
        for _ in 0..2 {
            let crash = std::panic::AssertUnwindSafe(|| phone.scan(Skip::default(), &|_| panic!("a pretend crash")));
            assert!(std::panic::catch_unwind(crash).is_err());
            assert_eq!(shell.bound.load(Ordering::SeqCst), 0);
        }
    }

    #[test]
    fn the_line_at_the_top() {
        let line =
            |facts: Value| Phone::new(Arc::new(Pretend { facts: Mutex::new(facts), ..Default::default() })).live();
        assert_eq!(
            line(at_home()).unwrap(),
            json!({
                "type": "phone", "connection": "wifi", "wifi": "MyHome", "signal": 3, "internet": true, "airplane": false,
                "vpn": false, "sim": false, "permissions": {"nearby": "not_needed", "wifi_name": "granted"},
            })
        );
        let internet = |facts| line(facts).unwrap()["internet"].clone();
        assert_eq!(internet(airplane()), false);
        assert_eq!(internet(with(at_home(), json!({"captive": true}))), false);
        assert_eq!(internet(with(at_home(), json!({"validated": null}))), Value::Null);
        assert!(line(Value::Null).is_none(), "nothing rather than a guess");
    }

    #[test]
    fn silence_of_a_rule_is_not_always_solved() {
        let on = |checked: &str, more: Value| with(json!({"phone": {"checked": checked}}), more);
        let connected =
            json!({"gateway": "192.168.1.1", "internet": {"reachable": true}, "clock_drift": {"synchronized": true}});
        for rule in a2_rules::PHONE_VISITS {
            // What Android says about its own switches needs no connection.
            let own = [
                "phone_airplane_mode",
                "wifi_radio_software_off",
                "phone_mobile_data_off",
                "phone_data_saver",
                "vpn_active",
            ];
            // Turning Wi-Fi off and on again leaves the phone alone for a moment.
            assert_eq!(undecided(rule, &on("none", json!({}))).is_none(), own.contains(&rule), "{rule}");
            assert!(undecided(rule, &on("wifi", connected.clone())).is_none(), "{rule}");
            // Mobile data says nothing about the Wi-Fi.
            let of_the_wifi = [
                "gateway_not_found",
                "phone_fixed_address",
                "dns_not_configured",
                "proxy_configured",
                "captive_portal",
            ];
            assert_eq!(
                undecided(rule, &on("mobile", connected.clone())).is_some(),
                of_the_wifi.contains(&rule),
                "{rule}"
            );
        }
        assert!(
            undecided("phone_private_dns_broken", &on("wifi", json!({"internet": {"reachable": false}}))).is_some()
        );
        assert!(undecided("clock_not_synced", &on("wifi", json!({}))).is_some());
        assert!(undecided("phone_android_unsure", &on("mobile", connected.clone())).is_some());
        assert!(undecided("captive_portal", &on("wifi", with(connected, json!({"phone": {"vpn": true}})))).is_some());
        // Airplane mode instead of Wi-Fi: one switch for another.
        let airplane = json!({"phone": {"airplane": true}});
        assert!(undecided("wifi_radio_software_off", &on("none", airplane.clone())).is_some());
        assert!(undecided("phone_mobile_data_off", &on("none", airplane.clone())).is_some());
        assert!(undecided("wifi_radio_software_off", &on("wifi", airplane)).is_none());
        assert!(undecided("phone_vpn_lock", &on("wifi", json!({"internet": {"reachable": false}}))).is_some());
        // Nobody may call a slow Wi-Fi fast that wasn't measured.
        for (rule, key, field) in
            [("gateway_high_latency", "gateway_latency", "avg_ms"), ("throughput_critically_low", "throughput", "mbps")]
        {
            assert!(undecided(rule, &on("wifi", json!({key: {field: null}}))).is_some(), "{rule}");
            assert!(undecided(rule, &on("wifi", json!({key: {field: 20.0}}))).is_none(), "{rule}");
        }
        // The two that a restart of the router can solve.
        for rule in ["internet_unreachable", "dns_not_resolving"] {
            let works =
                |names: bool| json!({"internet": {"reachable": true}, "dns_resolution": {"any_working": names}});
            for (checked, more, clear) in [
                ("wifi", works(true), true),
                ("cable", works(true), true),
                ("wifi", works(false), false),
                ("wifi", json!({"internet": {"reachable": false}}), false),
                ("wifi", json!({"internet": {"reachable": null}}), false),
                ("wifi", with(works(true), json!({"phone": {"vpn": true}})), false),
                ("mobile", works(true), false),
                ("none", json!({}), false),
            ] {
                assert_eq!(undecided(rule, &on(checked, more.clone())).is_none(), clear, "{rule} {checked} {more}");
            }
        }
    }

    #[test]
    fn the_page_has_its_word_and_nothing_else() {
        let page = page("abc123==");
        assert!(page.contains("nonce=\"abc123==\"") && !page.contains("NONCE"));
        assert!(!super::page("\"><script>").contains("\"><script>\""));
        assert!(!page.contains("DRAWINGS"));
        for name in a2_rules::PICTURES {
            assert_eq!(page.matches(&format!("id=\"do-{name}\"")).count(), 1, "{name}");
        }
    }
}
