//! Test helper for tests/a4/compare.py, run with fake OS tools on PATH.
//!     parity_a4 OS                  prints the settings A4 compares, as JSON
//!     parity_a4 OS BASELINE.json    compares, puts everything back, and prints the differences
//! Hosts-file lines are compared but never removed here: that file is real.

#[path = "../a4_rollback.rs"]
mod a4_rollback;
use a4_rollback::a1_discovery::{interfaces, local, system, util::Os, wifi};
use a4_rollback::{diff, settings};
use serde_json::{Value, json};

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let os = match args[1].as_str() {
        "windows" => Os::Windows,
        "macos" => Os::MacOs,
        _ => Os::Linux,
    };
    let Some(path) = args.get(2) else {
        let live = json!({
            "interfaces": interfaces::interface_status(os).0,
            "interface_network_config": local::interface_network_config(os).0,
            "wifi_radio_state": wifi::radio_state(os).0,
            "hosts_file": system::hosts_file(os).0,
            "system_proxy_config": system::proxy_config(os).0,
            "wifi_power_save": if os == Os::Linux { json!(wifi::power_save().0) } else { Value::Null },
        });
        return println!("{live}");
    };
    let cases: Vec<Value> = serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
    let live = diff::Live::read(os);
    for baseline in cases {
        let (mut differences, _) = diff::differences(os, &baseline, &live);
        for d in &mut differences {
            if d.revertible && d.category != "hosts_file_entries" {
                d.action = Some(if settings::revert(os, d).is_ok() { "reverted" } else { "failed" });
            }
        }
        println!("{}", json!(differences));
        // Marks the end of this case in the fake tools' log.
        let _ = std::process::Command::new("next-case").status();
    }
}
