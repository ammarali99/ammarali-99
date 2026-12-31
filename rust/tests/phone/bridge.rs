//! The real engine for the real page: `seam.mjs` starts this and passes everything on, as the Java part does on a phone.
//! Android and the network are played by the script, one JSON object per line:
//!   in:  {"do": ...} from the page, {"facts": {...}} what Android says from now on, {"signal": "resumed"}
//!   out: {"event": {...}} for the page, {"call": ["open", "wifi"]} for Android
//! `facts.found` is what A1's tests find, `facts.stage_ms` how long each part of a check takes. With
//! `found.gateway_latency.waited_s` the check waits for the router first, for 3 such parts.

use super::*;
use std::io::{BufRead, Write};

struct Script(Mutex<Value>);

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
            "begin" | "end" => {}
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
    for key in ["found", "stage_ms", "refuses"] {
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
            scan[key] = value.clone();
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
    let shell = Arc::new(Script(Mutex::new(read(&lines.next().unwrap())["facts"].clone())));
    let app = Arc::new(App::start(Path::new(&folder), shell.clone()).unwrap());
    say(json!({"ready": true}));
    for line in lines {
        let command = read(&line);
        if command["facts"].is_object() {
            *locked(&shell.0) = command["facts"].clone();
        } else if let Some(what) = command["signal"].as_str() {
            app.signal(what);
        } else {
            app.handle(&line);
        }
    }
}
