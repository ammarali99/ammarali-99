//! One-off repairs that aren't a rollback. Each is recorded in the cache,
//! whether it worked or not.

use crate::Outcome;
use crate::settings::{command, run_all};
use a1_discovery::firewall;
use a1_discovery::util::{CmdError, Os, run, run_quiet};
use a6_cache::{Cache, FindingFilter};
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

fn disable_rule(os: Os, rule: &Value) -> Outcome {
    if os != Os::Windows {
        return Err("Firewall rules can only be switched off on Windows so far. Linux and macOS have no way to \
                    switch one rule off, only to delete it."
            .into());
    }
    let commands = disable_commands(rule)?;
    let still_there = || {
        let (rules, errors) = firewall::blocking_rules(os);
        if rules.is_empty() && !errors.is_empty() {
            return Err(format!("could not read the firewall rules: {}", errors.join("; ")));
        }
        Ok(rules.iter().any(|r| json!(r) == *rule))
    };
    if !still_there()? {
        return Ok("That rule isn't blocking anything any more, so nothing was changed.".into());
    }
    let done = run_all(os, &commands)?;
    if still_there()? {
        return Err(format!("{done}, but the rule is still blocking"));
    }
    let undo = done.trim_start_matches("Ran: ").replace("enable=no", "enable=yes");
    Ok(format!("{done} (switched off, not deleted). To switch it back on: {undo}"))
}

fn disable_commands(rule: &Value) -> Result<Vec<Vec<String>>, String> {
    let name = rule["name"].as_str().filter(|n| !n.is_empty() && *n != "unnamed rule");
    let name = name.ok_or("This finding doesn't name a firewall rule to switch off.")?;
    if name.starts_with("Windows Firewall profile default") {
        return Err("This is the Windows Firewall's own default setting, not a rule, so there's no rule to switch \
                    off. Change it in Windows Defender Firewall, under Properties, Outbound connections."
            .into());
    }
    let mut command = command!["netsh", "advfirewall", "firewall", "set", "rule", format!("name={name}")];
    // netsh changes every rule with this name, so narrow it to the one found.
    if let Some(direction @ ("in" | "out")) = rule["direction"].as_str() {
        command.push(format!("dir={direction}"));
    }
    if let Some(protocol @ ("tcp" | "udp")) = rule["protocol"].as_str() {
        command.push(format!("protocol={protocol}"));
    }
    command.extend(command!["new", "enable=no"]);
    Ok(vec![command])
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn firewall_command_names_one_rule() {
        let rule = json!({"name": "Block DNS", "direction": "out", "protocol": "udp"});
        assert_eq!(
            disable_commands(&rule).unwrap()[0][5..],
            ["name=Block DNS", "dir=out", "protocol=udp", "new", "enable=no"]
        );
        for name in ["Windows Firewall profile default (Outbound connections: Block)", "unnamed rule", ""] {
            assert!(disable_commands(&json!({"name": name})).is_err());
        }
        assert!(disable_commands(&Value::Null).is_err());
    }
}
