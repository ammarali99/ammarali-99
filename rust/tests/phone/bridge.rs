//! The real engine for the real page: `seam.mjs` starts this and passes everything on, as the Java part does on a phone.
//! Android and the network are played by the script, one JSON object per line:
//!   in:  {"do": ...} from the page, {"facts": {...}} what Android says from now on, {"signal": "resumed"}
//!   out: {"event": {...}} for the page, {"call": ["open", "wifi"]} for Android
//! `facts.found` is what A1's tests find, `facts.stage_ms` how long each part of a check takes. With
//! `found.gateway_latency.waited_s` the check waits for the router first, for 3 such parts.
//! `facts.router_plays` is the router that is restarted, see `Plays`. What it's asked comes out as
//! {"router": "login admin"}, {"router": "restart"}: never the password.
//! `facts.strength` is what the phone is capable of, and `facts.thinks` what the model's process says: a text, or null if
//! it ended. Each question comes out as {"thinks": its text}. The models are those of `test-models.json` in the folder.
//! `facts.clock` is the time, such as "2027-01-10T10:00:00Z". Built with the feature `test-server`, A7 talks to the server
//! that A7_SERVER and A7_KEYS name when this starts. Without them there is none, as in an app without a server.

use super::*;
use router::{Again, ChangeEnd, Channel, Dns, Turn};
use std::io::{BufRead, Write};

/// A router for the script and for the tests in phone.rs. What A1 finds in `facts.found.router` is what
/// it is. `facts.router_plays`, all of it optional:
///   login     "ok", or the word of a trouble that the login ends with
///   password  the right one; any other is wrong
///   refuses   it lets us in, and then doesn't restart
///   states    whether it answers, look by look after the restart: ["back", "silent", ...]. The last one stays
///   then      changes to `facts` once that last one is reached
///   told      what it says of its line, as `router::look_inside` does, or the word of a trouble
///   line      how a reconnect ends: "line", "restart", or the word of a trouble
///   line_then changes to `facts` after that
///   dns       how another DNS ends: "done", "back", "unknown", or the word of a trouble
///   dns_back  the same for putting the earlier one back
#[derive(Default)]
pub struct Plays {
    looks: std::sync::atomic::AtomicUsize,
    /// What it was asked.
    pub log: Mutex<Vec<String>>,
}

impl Plays {
    /// New facts, so the states start over.
    pub fn start_over(&self) {
        self.looks.store(0, std::sync::atomic::Ordering::SeqCst);
    }

    /// One of the calls that `driver` makes.
    pub fn call(&self, facts: &mut Value, argument: &str) -> Option<String> {
        let (what, more) = argument.split_once('\n').unwrap_or((argument, ""));
        let plays = facts["router_plays"].clone();
        let answer = match what {
            "identify" => facts["found"]["router"].to_string(),
            "login" => {
                let (name, password) = more.split_once('\n').unwrap();
                locked(&self.log).push(format!("login {name}"));
                let wrong = plays["password"].as_str().is_some_and(|right| right != password);
                if wrong { "wrong_password".into() } else { plays["login"].as_str().unwrap_or("ok").to_string() }
            }
            "restart" if plays["refuses"] == true => "refused".into(),
            "restart" => {
                locked(&self.log).push("restart".into());
                self.start_over();
                "ok".into()
            }
            "look" => {
                locked(&self.log).push("look".into());
                plays["told"].to_string()
            }
            "line" => {
                locked(&self.log).push("line".into());
                self.start_over();
                if let Some(then) = facts["router_plays"].as_object_mut().and_then(|p| p.shift_remove("line_then")) {
                    merge(facts, then);
                }
                plays["line"].as_str().unwrap_or("line").to_string()
            }
            "dns" | "dns_back" => {
                locked(&self.log).push(what.into());
                self.start_over();
                plays[what].as_str().unwrap_or("done").to_string()
            }
            "channel" | "channel_back" => {
                locked(&self.log).push(what.into());
                let word = plays[what].as_str().unwrap_or("done").to_string();
                // The Wi-Fi moves, and is what the test says it is there.
                if word == "done"
                    && let Some(then) =
                        facts["router_plays"].as_object_mut().and_then(|p| p.shift_remove(&format!("{what}_then")))
                {
                    merge(facts, then);
                }
                word
            }
            "quality" => plays["quality"].to_string(),
            "working_dns" => facts["found"]["internet"]["reachable"].to_string(),
            "answers" => {
                let states = plays["states"].as_array().cloned().unwrap_or_default();
                let look = self.looks.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                if look + 1 >= states.len()
                    && let Some(then) =
                        facts["router_plays"].as_object_mut().and_then(|plays| plays.shift_remove("then"))
                {
                    merge(facts, then);
                }
                states.get(look).or(states.last())?.as_str()?.to_string()
            }
            _ => panic!("{what}"),
        };
        Some(answer)
    }
}

fn merge(base: &mut Value, changes: Value) {
    match (base, changes) {
        (Value::Object(base), Value::Object(changes)) => {
            changes.into_iter().for_each(|(k, v)| merge(base.entry(k).or_insert(Value::Null), v));
        }
        (base, changes) => *base = changes,
    }
}

/// `router.rs` as phone.rs uses it, with that router. The rules are the real one's: one login, then
/// `signed_in`, then one restart.
pub mod driver {
    use super::*;

    fn ask(phone: &Phone, what: &str) -> String {
        phone.call("pretend_router", what).unwrap_or_default()
    }
    pub fn identify(phone: &Phone, _: Ipv4Addr) -> Value {
        serde_json::from_str(&ask(phone, "identify")).unwrap_or_default()
    }
    pub fn glance(_: &Phone, facts: &Value) -> Value {
        let mut scan = a1_discovery::phone::from_facts(facts);
        merge(&mut scan, facts["found"].clone());
        scan
    }
    pub fn restart(
        phone: &Phone,
        _: Ipv4Addr,
        its: &Value,
        login: &Login,
        signed_in: &dyn Fn() -> bool,
    ) -> Result<(), Trouble> {
        assert_eq!(its["supported"], true);
        let outcome = |word: String| Trouble::from_name(&word).map_or(Ok(()), Err);
        outcome(ask(phone, &format!("login\n{}\n{}", login.username, login.password)))?;
        if !signed_in() {
            return Err(Trouble::Stopped);
        }
        outcome(ask(phone, "restart"))
    }
    pub fn in_router(
        phone: &Phone,
        _: Ipv4Addr,
        its: &Value,
        login: &Login,
        job: &Job,
        signed_in: &dyn Fn(&Value) -> bool,
    ) -> Result<Did, Trouble> {
        assert_eq!(its["supported"], true);
        let trouble = |word: &str| Trouble::from_name(word).map_or(Ok(()), Err);
        trouble(&ask(phone, &format!("login\n{}\n{}", login.username, login.password)))?;
        let noted = match job {
            Job::Dns(_) => json!({"old": {"DNSServers": "10.0.0.1"}, "ours": {"DNSServers": "1.1.1.1,8.8.8.8"}}),
            Job::Channel(Channel::Use { from, to }) => {
                json!({"old": {"Channel": from.to_string()}, "ours": {"Channel": to.to_string()}})
            }
            Job::Channel(Channel::Back { old, ours }) => json!({"old": old, "ours": ours}),
            Job::Switch(Turn::Use(_)) => json!({"old": {"wpsEn": "1"}, "ours": {"wpsEn": "0"}}),
            Job::Switch(Turn::Back { old, ours, .. }) => json!({"old": old, "ours": ours}),
            _ => Value::Null,
        };
        if !signed_in(&noted) {
            return Err(Trouble::Stopped);
        }
        let (word, back) = match job {
            Job::Look | Job::Snapshot => {
                let told: Value = serde_json::from_str(&ask(phone, "look")).unwrap();
                trouble(told.as_str().unwrap_or_default())?;
                return if told.is_object() { Ok(Did::Told(told)) } else { Err(Trouble::NotUnderstood) };
            }
            Job::Reconnect => (ask(phone, "line"), false),
            Job::Dns(Dns::Use(_)) => (ask(phone, "dns"), false),
            Job::Dns(Dns::Back { old, ours }) => {
                assert_eq!((&noted["old"], &noted["ours"]), (*old, *ours));
                (ask(phone, "dns_back"), true)
            }
            Job::Channel(Channel::Use { .. }) => (ask(phone, "channel"), false),
            Job::Channel(Channel::Back { .. }) => (ask(phone, "channel_back"), true),
            Job::Switch(Turn::Use(_)) => (ask(phone, "switch"), false),
            Job::Switch(Turn::Back { .. }) => (ask(phone, "switch_back"), true),
        };
        trouble(&word)?;
        let change = |end| match job {
            Job::Channel(_) => Did::Channel(end),
            Job::Switch(_) => Did::Switch(end),
            _ => Did::Dns(end),
        };
        Ok(match word.as_str() {
            "line" => Did::Line(Again::Line),
            "restart" => Did::Line(Again::Restart),
            "done" => change(ChangeEnd::Done { restarts: !back && matches!(job, Job::Dns(_)) }),
            "back" => change(ChangeEnd::Back),
            "other" => change(ChangeEnd::Other),
            _ => change(ChangeEnd::Unknown),
        })
    }
    pub fn working_dns(phone: &Phone, servers: &[String]) -> Vec<String> {
        if ask(phone, "working_dns") == "true" { servers.to_vec() } else { vec![] }
    }
    pub fn quality(phone: &Phone, _: &str, proxy: Option<&Value>) -> (Value, Value) {
        let told: Value = serde_json::from_str(&ask(phone, "quality")).unwrap_or_default();
        (told.clone(), if proxy.is_some() { told } else { Value::Null })
    }
    pub fn answers(phone: &Phone, _: Ipv4Addr, its: &Value) -> bool {
        assert!(its["key"].is_string() && its["evidence"].is_null());
        ask(phone, "answers") == "back"
    }
}

/// Like Android's own place for keys, as far as a test can see.
pub fn keystore(what: &str, argument: &str) -> Option<String> {
    let turn = |bytes: Vec<u8>| -> Vec<u8> { bytes.into_iter().map(|b| b ^ 0x5a).collect() };
    let bytes = BASE64_STANDARD.decode(argument.strip_prefix("sealed:").unwrap_or(argument)).ok()?;
    let turned = BASE64_STANDARD.encode(turn(bytes));
    Some(if what == "seal" { format!("sealed:{turned}") } else { turned })
}

struct Script(Mutex<Value>, Plays);

fn say(line: Value) {
    let mut out = std::io::stdout().lock();
    writeln!(out, "{line}").and_then(|()| out.flush()).unwrap();
}

impl Shell for Script {
    fn call(&self, what: &str, argument: &str) -> Option<String> {
        match what {
            "facts" => {
                let mut facts = locked(&self.0).clone();
                if argument != "networks" || facts["location"] != "granted" {
                    facts["networks"] = json!([]);
                }
                return Some(facts.to_string());
            }
            "emit" => {
                say(json!({"event": serde_json::from_str::<Value>(argument).unwrap()}));
                return None;
            }
            "strength" => {
                let strength = locked(&self.0)["strength"].clone();
                return strength.is_object().then(|| strength.to_string());
            }
            "think" => {
                let job: Value = serde_json::from_str(argument).unwrap();
                say(json!({"thinks": job["text"]}));
                return locked(&self.0)["thinks"].as_str().map(String::from);
            }
            "think_stop" => return Some("ok".into()),
            // Whether the app may tap in the settings, and how that ended.
            "hand" => {
                let hand = locked(&self.0)["hand"].clone();
                return hand.is_object().then(|| hand.to_string());
            }
            "begin" => {
                let facts = locked(&self.0);
                if !argument.is_empty() && facts["network"] != argument {
                    return None;
                }
            }
            "end" => {}
            "seal" | "unseal" => return keystore(what, argument),
            "pretend_router" => {
                let answer = self.1.call(&mut locked(&self.0), argument);
                locked(&self.1.log).drain(..).for_each(|line| say(json!({"router": line})));
                return answer;
            }
            _ => say(json!({"call": [what, argument]})),
        }
        let refused = locked(&self.0)["refuses"] == what;
        (!refused).then(|| "ok".into())
    }
}

/// Instead of A1's tests, if the script says what they find.
pub fn look_around(facts: &Value, skip: Skip, stage: &dyn Fn(&'static str)) -> Value {
    let Some(found) = facts["found"].as_object() else { return a1_discovery::phone::run(facts, skip, stage) };
    let mut facts = facts.clone();
    let pause = Duration::from_millis(facts["stage_ms"].as_u64().unwrap_or(0));
    for key in ["found", "stage_ms", "refuses", "router_plays", "clock", "strength", "thinks"] {
        facts.as_object_mut().unwrap().shift_remove(key);
    }
    let mut scan = a1_discovery::phone::from_facts(&facts);
    let waits = !skip.wait && !skip.internet && found["gateway_latency"]["waited_s"].is_number();
    for name in ["computer", "starting", "starting", "starting", "devices", "wifi", "internet", "router"] {
        if name != "starting" || waits {
            stage(name);
            std::thread::sleep(pause);
        }
    }
    if skip.internet {
        scan["internet"]["reachable"] = Value::Null;
    }
    if facts["checked"] == "none" {
        return scan;
    }
    for (key, value) in found {
        let mut value = value.clone();
        if key == "router" && skip.upnp && value["supported"] == true {
            // Most routers tell their model only over UPnP.
            (value["supported"], value["model"], value["id"]) = (json!(false), Value::Null, Value::Null);
        }
        let left_out = match key.as_str() {
            "devices" | "pool_usage" => skip.devices || scan["gateway"].is_null(),
            "gateway_latency" => scan["gateway"].is_null(),
            "upnp_gateway" => skip.upnp,
            "router" => skip.router || scan["gateway_latency"]["answers_tcp"] != true,
            "throughput" => skip.throughput || facts["metered"] == true,
            "internet" | "dns_resolution" | "clock_drift" => skip.internet,
            "captive_portal" => skip.internet && facts["captive"] != true,
            _ => false,
        };
        if !left_out {
            scan[key] = value;
        }
    }
    if !waits && let Some(latency) = scan["gateway_latency"].as_object_mut() {
        latency.shift_remove("waited_s");
    }
    scan
}

#[test]
#[ignore = "for seam.mjs"]
fn bridge() {
    let folder = std::env::var("SEAM_FOLDER").expect("SEAM_FOLDER");
    let mut lines = std::io::stdin().lock().lines().map(|line| line.unwrap());
    let read = |line: &str| serde_json::from_str::<Value>(line).unwrap();
    let shell = Arc::new(Script(Mutex::new(read(&lines.next().unwrap())["facts"].clone()), Plays::default()));
    let app = Arc::new(App::start(Path::new(&folder), shell.clone()).unwrap());
    say(json!({"ready": true}));
    for line in lines {
        let command = read(&line);
        if command["facts"].is_object() {
            *locked(&shell.0) = command["facts"].clone();
            shell.1.start_over();
        } else if let Some(what) = command["signal"].as_str() {
            app.signal(what);
        } else {
            app.handle(&line);
        }
    }
}
