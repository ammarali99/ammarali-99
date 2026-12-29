//! Local firewall rules that could explain a connectivity problem. A1 only
//! gathers them; deciding whether one is to blame is A2's job.

use crate::util::*;
use serde::Serialize;
use std::collections::HashMap;

#[derive(Serialize, Debug, PartialEq)]
pub struct Rule {
    pub name: String,
    pub direction: Option<String>,
    pub protocol: String,
    pub port: Option<u16>,
    pub service: String,
    pub action: String,
}

/// The only ports looked at. Each maps to a symptom A2 can recognise, so a
/// customer's unrelated custom rule is never blamed. UDP 443 is HTTP/3.
const PORTS: [(u16, &str, &[&str]); 5] = [
    (53, "DNS", &["tcp", "udp"]),
    (80, "HTTP", &["tcp"]),
    (443, "HTTPS", &["tcp", "udp"]),
    (67, "DHCP (server)", &["udp"]),
    (68, "DHCP (client)", &["udp"]),
];

/// Handles "53", "53,80" and "50-60".
fn port_matches(field: &str, port: u16) -> bool {
    field.split(',').map(str::trim).any(|part| match part.split_once('-') {
        Some((lo, hi)) => match (lo.trim().parse::<u16>(), hi.trim().parse::<u16>()) {
            (Ok(lo), Ok(hi)) => (lo..=hi).contains(&port),
            _ => false,
        },
        None => part.parse() == Ok(port),
    })
}

fn service_for(field: &str, protocol: &str) -> Option<(u16, &'static str)> {
    PORTS
        .iter()
        .find(|(port, _, protocols)| protocols.contains(&protocol) && port_matches(field, *port))
        .map(|(port, service, _)| (*port, *service))
}

pub fn blocking_rules(os: Os) -> (Vec<Rule>, Errors) {
    let mut errors = Errors::new();
    let rules = match os {
        Os::Windows => {
            let mut rules = windows_rules(&mut errors);
            if windows_blocks_outbound(&mut errors) == Some(true) {
                rules.push(Rule {
                    name: "Windows Firewall profile default (Outbound connections: Block)".into(),
                    direction: Some("out".into()),
                    protocol: "all".into(),
                    port: None,
                    service: "ALL".into(),
                    action: "block".into(),
                });
            }
            rules
        }
        Os::Linux => iptables_rules(&mut errors).or_else(|| nft_rules(&mut errors)).unwrap_or_else(|| {
            errors.push("could not read firewall rules via iptables or nft".into());
            vec![]
        }),
        Os::MacOs => pf_rules(&mut errors),
    };
    (rules, errors)
}

fn windows_rules(errors: &mut Errors) -> Vec<Rule> {
    let argv = ["netsh", "advfirewall", "firewall", "show", "rule", "name=all"];
    let label = "netsh advfirewall firewall show rule";
    let missing = "netsh not found (unexpected on Windows)";
    let Some(out) = run_or_report(&argv, 20.0, label, missing, errors) else { return vec![] };

    let mut blocks: Vec<HashMap<&str, &str>> = Vec::new();
    for line in out.lines() {
        if line.starts_with("Rule Name:") {
            blocks.push(HashMap::new());
        }
        if let (Some(rule), Some((key, value))) = (blocks.last_mut(), line.split_once(':')) {
            rule.insert(key.trim(), value.trim());
        }
    }
    if blocks.is_empty() {
        errors
            .push("netsh advfirewall ran but no rules were parsed -- output may not match the expected format".into());
    }
    blocks.iter().filter_map(windows_rule).collect()
}

fn windows_rule(rule: &HashMap<&str, &str>) -> Option<Rule> {
    let get = |k: &str| rule.get(k).copied().unwrap_or("").to_lowercase();
    if get("Enabled") != "yes" || get("Action") != "block" {
        return None;
    }
    let protocol = get("Protocol");
    let direction = get("Direction");
    let outbound = direction == "out";
    let icmp = protocol.starts_with("icmp");
    // A rule limited to certain remote addresses doesn't block everything.
    let every_address = matches!(get("RemoteIP").as_str(), "" | "any");
    let blanket = outbound && every_address && (protocol == "any" || get("RemotePort") == "any");
    let (port, service) = if icmp {
        (None, "ICMP")
    } else if blanket {
        (None, "ALL")
    } else {
        // Going out, the service's port is the remote one.
        let remote = if outbound { service_for(&get("RemotePort"), &protocol) } else { None };
        let (port, service) = remote.or_else(|| service_for(&get("LocalPort"), &protocol))?;
        (Some(port), service)
    };
    Some(Rule {
        name: rule.get("Rule Name").copied().filter(|n| !n.is_empty()).unwrap_or("unnamed rule").into(),
        direction: Some(direction).filter(|d| !d.is_empty()),
        protocol: if icmp { "icmp".into() } else { protocol },
        port,
        service: service.into(),
        action: "block".into(),
    })
}

/// Whether the active Windows profile blocks outbound traffic by default.
/// This is a setting, not a rule, so the rule list never shows it.
fn windows_blocks_outbound(errors: &mut Errors) -> Option<bool> {
    let label = "netsh advfirewall show currentprofile";
    let missing = "netsh not found (unexpected on Windows)";
    let out = run_or_report(&["netsh", "advfirewall", "show", "currentprofile"], 10.0, label, missing, errors)?;
    // Older layout: "Outbound connections : Allow". Current Windows prints
    // both directions together: "Firewall Policy  BlockInbound,AllowOutbound".
    if let Some(answer) = cap(re!(r"(?i)Outbound connections\s*:\s*(\w+)"), &out) {
        return Some(answer.eq_ignore_ascii_case("block"));
    }
    if let Some(answer) = cap(re!(r"(?i)Firewall Policy\s+\w+,(Block|Allow)Outbound"), &out) {
        return Some(answer.eq_ignore_ascii_case("block"));
    }
    errors.push(
        "netsh advfirewall show currentprofile ran but no outbound setting was found -- output may not match the \
         expected format"
            .into(),
    );
    None
}

/// The curated service for a single port on a Linux/macOS rule line.
fn single_port(re: &regex::Regex, line: &str, protocol: &str) -> Option<(u16, &'static str)> {
    service_for(&cap(re, line)?, protocol)
}

/// None means "couldn't read the rules" (so try nft); an empty list means
/// "read them, nothing relevant".
fn iptables_rules(errors: &mut Errors) -> Option<Vec<Rule>> {
    let Some(out) = run_or_report(&["iptables", "-L", "-n"], 10.0, "iptables -L", "iptables not installed", errors)
    else {
        let last = errors.last().map(|e| e.to_lowercase()).unwrap_or_default();
        if last.contains("permission denied") || last.contains("not running") {
            errors.push("Reading iptables rules usually needs root -- try running with sudo.".into());
        }
        return None;
    };
    let direction = |chain: &str| match chain {
        "INPUT" => "in".to_string(),
        "OUTPUT" => "out".to_string(),
        "FORWARD" => "forward".to_string(),
        other => other.to_string(),
    };
    let mut rules = Vec::new();
    let mut chain = String::new();
    for line in out.lines() {
        if let Some(c) = re!(r"^Chain (\S+)(?:\s*\(policy (\w+)\))?").captures(line) {
            chain = c[1].to_string();
            let policy = c.get(2).map_or("", |m| m.as_str());
            if matches!(policy, "DROP" | "REJECT") && matches!(chain.as_str(), "INPUT" | "OUTPUT") {
                rules.push(Rule {
                    name: format!("{chain} chain default policy: {policy}"),
                    direction: Some(direction(&chain)),
                    protocol: "all".into(),
                    port: None,
                    service: "ALL".into(),
                    action: policy.to_lowercase(),
                });
            }
            continue;
        }
        let mut words = line.split_whitespace();
        let (Some(target @ ("DROP" | "REJECT")), Some(protocol)) = (words.next(), words.next()) else { continue };
        // Some systems print protocol numbers instead of names.
        let protocol = match protocol {
            "0" => "all",
            "1" => "icmp",
            "6" => "tcp",
            "17" => "udp",
            "58" => "icmpv6",
            p => p,
        };
        let icmp = protocol.starts_with("icmp");
        let (port, service) = match protocol {
            _ if icmp => (None, "ICMP"),
            "all" => (None, "ALL"),
            _ => match single_port(re!(r"dpt:(\d+)"), line, protocol) {
                Some((port, service)) => (Some(port), service),
                None => continue,
            },
        };
        rules.push(Rule {
            name: format!("{chain} chain: {target} {protocol}"),
            direction: Some(direction(&chain)),
            protocol: if icmp { "icmp" } else { protocol }.into(),
            port,
            service: service.into(),
            action: target.to_lowercase(),
        });
    }
    Some(rules)
}

/// Shared by nft and pf: classifies one line that is known to block.
/// Naming no protocol at all means it blocks everything.
fn classify_line(line: &str, icmp: bool, port_re: &regex::Regex) -> Option<(String, Option<u16>, &'static str)> {
    let lower = line.to_lowercase();
    let protocol = ["udp", "tcp"].into_iter().find(|p| lower.contains(p));
    let port = protocol.and_then(|p| single_port(port_re, &lower, p));
    match (icmp, port, protocol) {
        (true, port, _) => Some(("icmp".into(), port.map(|p| p.0), "ICMP")),
        (_, Some((port, service)), Some(p)) => Some((p.into(), Some(port), service)),
        (_, None, None) => Some(("all".into(), None, "ALL")),
        _ => None,
    }
}

fn nft_rules(errors: &mut Errors) -> Option<Vec<Rule>> {
    let Some(out) = run_or_report(&["nft", "list", "ruleset"], 10.0, "nft list ruleset", "nft not installed", errors)
    else {
        if errors.last().is_some_and(|e| e.to_lowercase().contains("permission denied")) {
            errors.push("Reading nftables rules usually needs root -- try running with sudo.".into());
        }
        return None;
    };
    let rule = |line: &str| {
        let action = cap(re!(r"(?i)\b(drop|reject)\b"), line)?;
        let icmp = re!(r"(?i)\bicmpx?(v6)?\b").is_match(line);
        let (protocol, port, service) = classify_line(line, icmp, re!(r"dport\s+(\d+)"))?;
        let has_drop = re!(r"(?i)\bdrop\b").is_match(line);
        Some(Rule {
            name: line.to_string(),
            direction: None,
            protocol,
            port,
            service: service.into(),
            action: if has_drop { "drop".into() } else { action.to_lowercase() },
        })
    };
    Some(out.lines().map(str::trim).filter_map(rule).collect())
}

fn pf_rules(errors: &mut Errors) -> Vec<Rule> {
    let argv = ["pfctl", "-sr"];
    let Some(out) = run_or_report(&argv, 10.0, "pfctl -sr", "pfctl not found (unexpected on macOS)", errors) else {
        let last = errors.last().map(|e| e.to_lowercase()).unwrap_or_default();
        if last.contains("must be root") || last.contains("permission") {
            errors.push("Reading pf rules needs root -- try running with sudo.".into());
        }
        return vec![];
    };
    let rule = |line: &str| {
        let lower = line.to_lowercase();
        if !re!(r"^block\b").is_match(&lower) {
            return None;
        }
        let (protocol, port, service) = classify_line(line, lower.contains("icmp"), re!(r"port\s*=?\s*(\d+)"))?;
        let direction = cap(re!(r"\b(in|out)\b"), &lower);
        Some(Rule {
            name: line.to_string(),
            direction,
            protocol,
            port,
            service: service.into(),
            action: "block".into(),
        })
    };
    out.lines().map(str::trim).filter_map(rule).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ports() {
        assert!(port_matches("53,80", 80));
        assert!(port_matches("50-60", 53));
        assert!(!port_matches("Any", 53));
        assert!(!port_matches("", 53));
    }

    fn windows(fields: &[(&'static str, &'static str)]) -> Option<Rule> {
        let mut rule = HashMap::from([("Rule Name", "r"), ("Enabled", "Yes"), ("Action", "Block")]);
        rule.extend(fields.iter().copied());
        windows_rule(&rule)
    }

    #[test]
    fn windows_outbound_dns_block_uses_remote_port() {
        let rule =
            windows(&[("Direction", "Out"), ("Protocol", "UDP"), ("LocalPort", "Any"), ("RemotePort", "53")]).unwrap();
        assert_eq!((rule.port, rule.service.as_str()), (Some(53), "DNS"));
    }

    #[test]
    fn windows_blanket_needs_every_address() {
        let any = windows(&[("Direction", "Out"), ("Protocol", "Any"), ("RemoteIP", "Any")]).unwrap();
        assert_eq!(any.service, "ALL");
        assert_eq!(windows(&[("Direction", "Out"), ("Protocol", "Any"), ("RemoteIP", "203.0.113.9/32")]), None);
        assert_eq!(windows(&[("Direction", "In"), ("Protocol", "Any")]), None);
    }
}
