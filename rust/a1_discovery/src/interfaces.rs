//! Network adapters: on/off state, link speed, VPN detection, drivers.

use crate::local::{macos_hardware_ports, unindented_blocks};
use crate::util::*;
use serde::Serialize;
use serde_json::{Map, Value, json};
use std::collections::HashMap;

#[derive(Serialize, Clone, Debug)]
pub struct Interface {
    pub name: String,
    #[serde(rename = "type")]
    pub kind: String,
    /// Is the adapter itself switched on?
    pub admin_enabled: bool,
    /// Is it carrying a link right now? An adapter can be on but unplugged.
    pub connected: Option<bool>,
    pub mtu: Option<i64>,
}

fn guess_type(name: &str) -> &'static str {
    let n = name.to_lowercase();
    if n.contains("wi-fi") || n.contains("wifi") || n.contains("wlan") || n.starts_with("wl") {
        "wifi"
    } else if n.contains("ethernet") || n.starts_with("eth") || n.starts_with("en") {
        "ethernet"
    } else {
        "other"
    }
}

pub fn interface_status(os: Os) -> (Vec<Interface>, Errors) {
    let mut errors = Errors::new();
    let list = match os {
        Os::Windows => windows_status(&mut errors),
        Os::Linux => linux_status(&mut errors),
        Os::MacOs => macos_status(&mut errors),
    };
    (list, errors)
}

fn windows_status(errors: &mut Errors) -> Vec<Interface> {
    let argv = ["netsh", "interface", "show", "interface"];
    let missing = "netsh not found (unexpected on Windows)";
    let Some(out) = run_or_report(&argv, 10.0, "netsh interface show interface", missing, errors) else {
        return vec![];
    };
    let mtu: HashMap<String, i64> = run_quiet(&["netsh", "interface", "ipv4", "show", "subinterfaces"], 10.0)
        .unwrap_or_default()
        .lines()
        .filter_map(|l| {
            let parts: Vec<&str> = l.split_whitespace().collect();
            Some((parts.get(4..).filter(|n| !n.is_empty())?.join(" "), parts[0].parse().ok()?))
        })
        .collect();
    let list: Vec<Interface> = out
        .lines()
        .filter_map(|l| {
            // Admin State / State / Type / Interface Name (may hold spaces)
            let c = re!(r"^\s*(Enabled|Disabled)\s+(\S+)\s+\S+\s+(.+?)\s*$").captures(l)?;
            let name = c[3].to_string();
            Some(Interface {
                kind: guess_type(&name).into(),
                admin_enabled: &c[1] == "Enabled",
                connected: Some(&c[2] == "Connected"),
                mtu: mtu.get(&name).copied(),
                name,
            })
        })
        .collect();
    if list.is_empty() {
        let snippet: Vec<&str> = out.lines().take(6).collect();
        errors.push(format!(
            "netsh ran but no interface rows were recognized -- output may not match the expected format. \
             First lines:\n{}",
            snippet.join("\n")
        ));
    }
    list
}

fn linux_status(errors: &mut Errors) -> Vec<Interface> {
    let argv = ["ip", "-o", "link", "show"];
    let Some(out) = run_or_report(&argv, 10.0, "ip link show", "`ip` command not found", errors) else {
        return vec![];
    };
    let list: Vec<Interface> = out
        .lines()
        .filter_map(|l| {
            let c = re!(r"^\d+:\s+([^:@]+)[:@].*?<([^>]*)>").captures(l)?;
            let flag = |f| c[2].split(',').any(|x| x == f);
            (&c[1] != "lo").then(|| Interface {
                name: c[1].to_string(),
                kind: guess_type(&c[1]).into(),
                admin_enabled: flag("UP"),
                connected: Some(flag("LOWER_UP")),
                mtu: cap_num(re!(r"\bmtu\s+(\d+)"), l),
            })
        })
        .collect();
    if list.is_empty() {
        errors.push("ip link show ran but found no non-loopback interfaces".into());
    }
    list
}

fn macos_status(errors: &mut Errors) -> Vec<Interface> {
    let Some(out) = run_or_report(&["ifconfig"], 10.0, "ifconfig", "ifconfig not found", errors) else {
        return vec![];
    };
    // Names alone don't say which is which on a Mac: en0 can be either.
    let kinds: HashMap<String, &str> = macos_hardware_ports()
        .into_iter()
        .filter_map(|(dev, port)| {
            if port.contains("Wi-Fi") || port.contains("AirPort") {
                Some((dev, "wifi"))
            } else {
                port.contains("Ethernet").then_some((dev, "ethernet"))
            }
        })
        .collect();
    let list: Vec<Interface> = unindented_blocks(&out)
        .iter()
        .filter_map(|b| {
            let c = re!(r"^(\w+):\s*flags=[0-9a-fA-F]+<([^>]*)>").captures(b)?;
            (&c[1] != "lo0").then(|| Interface {
                name: c[1].to_string(),
                kind: kinds.get(&c[1]).copied().unwrap_or_else(|| guess_type(&c[1])).into(),
                admin_enabled: c[2].split(',').any(|f| f == "UP"),
                connected: cap(re!(r"status:\s*(\w+)"), b).map(|s| s == "active"),
                mtu: cap_num(re!(r"\bmtu\s+(\d+)"), b),
            })
        })
        .collect();
    if list.is_empty() {
        errors.push("ifconfig ran but found no non-loopback interfaces".into());
    }
    list
}

/// Interfaces whose name marks them as a VPN or tunnel.
pub fn vpn_adapters(os: Os, interfaces: &[Interface]) -> Value {
    let pattern = match os {
        Os::Windows => re!(r"(?i)(tap|tun|vpn|wintun|wireguard)"),
        Os::Linux => re!(r"^(tun|tap|wg)\d+"),
        // Also used by Apple's own features, so not proof of a VPN.
        Os::MacOs => re!(r"^utun\d+"),
    };
    interfaces.iter().filter(|i| pattern.is_match(&i.name)).map(|i| json!({"name": i.name, "type": i.kind})).collect()
}

const WMIC_MISSING: &str = "wmic not found -- it's a deprecated tool Microsoft is phasing out of \
                            newer Windows versions, this machine may not have it";

/// Rows of `wmic ... /format:csv` output as column -> value.
fn wmic_rows(out: &str) -> Vec<HashMap<String, String>> {
    let mut lines = out.lines().filter(|l| !l.trim().is_empty());
    let Some(header) = lines.next() else { return vec![] };
    let header: Vec<&str> = header.split(',').map(str::trim).collect();
    lines
        .map(|l| l.split(',').map(str::trim).collect::<Vec<_>>())
        .filter(|parts| parts.len() == header.len())
        .map(|parts| header.iter().zip(parts).map(|(k, v)| (k.to_string(), v.to_string())).collect())
        .collect()
}

/// Link speed and duplex. Duplex isn't available on Windows without
/// PowerShell, so it stays empty there rather than being guessed.
pub fn link_info(os: Os, interfaces: &[Interface]) -> (Value, Errors) {
    let mut errors = Errors::new();
    let mut data = Map::new();
    let entry = |speed: Option<i64>, duplex: Option<String>| json!({"speed_mbps": speed, "duplex": duplex});
    match os {
        Os::Linux => {
            for i in interfaces {
                let sys = |f| std::fs::read_to_string(format!("/sys/class/net/{}/{f}", i.name)).unwrap_or_default();
                // A down or virtual interface reports -1: unknown.
                let mut speed = sys("speed").trim().parse().ok().filter(|s| *s > 0);
                let mut duplex = Some(sys("duplex").trim().to_string()).filter(|d| d == "full" || d == "half");
                if (speed.is_none() || duplex.is_none())
                    && let Some(out) = run_quiet(&["ethtool", &i.name], 10.0)
                {
                    speed = speed.or_else(|| cap_num(re!(r"Speed:\s*(\d+)Mb/s"), &out));
                    duplex = duplex.or_else(|| cap(re!(r"Duplex:\s*(Full|Half)"), &out).map(|d| d.to_lowercase()));
                }
                data.insert(i.name.clone(), entry(speed, duplex));
            }
            if data.is_empty() {
                errors.push("no interfaces found to read link speed/duplex for".into());
            }
        }
        Os::MacOs => {
            for i in interfaces {
                let argv = ["ifconfig", &i.name];
                let media = match run(&argv, 10.0) {
                    Err(CmdError::NotFound) => {
                        errors.push("ifconfig not found".into());
                        break;
                    }
                    Ok(out) if out.ok => cap(re!(r"media:[^\n(]*\(([^)]*)\)"), &out.stdout).unwrap_or_default(),
                    _ => String::new(),
                };
                let duplex = ["full", "half"].into_iter().find(|d| media.contains(&format!("{d}-duplex")));
                data.insert(i.name.clone(), entry(cap_num(re!(r"(\d+)base"), &media), duplex.map(str::to_string)));
            }
            if data.is_empty() {
                errors.push("ifconfig ran but no interfaces returned media info".into());
            }
        }
        Os::Windows => {
            let argv = ["wmic", "nic", "where", "NetEnabled=true", "get", "Name,Speed", "/format:csv"];
            if let Some(out) = run_or_report(&argv, 20.0, "wmic nic", WMIC_MISSING, &mut errors) {
                for row in wmic_rows(&out) {
                    let Some(name) = row.get("Name").filter(|n| !n.is_empty()) else { continue };
                    let speed = row.get("Speed").and_then(|s| s.parse::<i64>().ok()).map(|s| s / 1_000_000);
                    data.insert(name.clone(), entry(speed, None));
                }
                if data.is_empty() {
                    errors.push(
                        "wmic ran but no enabled NICs were parsed -- output may not match the expected format".into(),
                    );
                }
            }
        }
    }
    (Value::Object(data), errors)
}

/// Driver name and version per adapter.
pub fn driver_info(os: Os, interfaces: &[Interface]) -> (Value, Errors) {
    let mut errors = Errors::new();
    let mut data = Map::new();
    match os {
        Os::Windows => {
            let argv = [
                "wmic",
                "path",
                "win32_pnpsigneddriver",
                "where",
                "DeviceName like '%Network%'",
                "get",
                "DeviceName,DriverVersion,DriverDate",
                "/format:csv",
            ];
            if let Some(out) = run_or_report(&argv, 20.0, "wmic path win32_pnpsigneddriver", WMIC_MISSING, &mut errors)
            {
                for row in wmic_rows(&out) {
                    let get = |k: &str| row.get(k).filter(|v| !v.is_empty());
                    let Some(name) = get("DeviceName") else { continue };
                    data.insert(
                        name.clone(),
                        json!({"driver_version": get("DriverVersion"), "driver_date": get("DriverDate")}),
                    );
                }
                if data.is_empty() {
                    errors.push(
                        "wmic ran but no network device driver rows were parsed -- output may not match the \
                         expected format"
                            .into(),
                    );
                }
            }
        }
        Os::Linux => {
            for i in interfaces {
                let out = match run(&["ethtool", "-i", &i.name], 10.0) {
                    Ok(out) if out.ok => out.stdout,
                    Ok(out) => {
                        errors.push(format!("ethtool -i {} failed: {}", i.name, out.message()));
                        continue;
                    }
                    Err(CmdError::NotFound) => {
                        errors.push("ethtool not installed".into());
                        break;
                    }
                    Err(e) => {
                        errors.push(e.describe(&format!("ethtool -i {}", i.name)));
                        continue;
                    }
                };
                let field = |name: &str| out.lines().find(|l| l.starts_with(name)).map(after_colon);
                let mut entry = json!({
                    "driver": field("driver:"),
                    "version": field("version:"),
                    "firmware_version": field("firmware-version:").filter(|v| !v.is_empty()),
                });
                if let Some(driver) = field("driver:").filter(|d| !d.is_empty())
                    && let Some(info) = run_quiet(&["modinfo", driver], 10.0)
                    && let Some(magic) = cap(re!(r"(?m)^vermagic:\s*(.+)$"), &info)
                {
                    entry["vermagic"] = json!(magic.trim());
                }
                data.insert(i.name.clone(), entry);
            }
            if data.is_empty() && errors.is_empty() {
                errors.push("no interfaces found to read driver info for".into());
            }
        }
        Os::MacOs => {
            let out = run_or_report(
                &["system_profiler", "SPNetworkDataType"],
                15.0,
                "system_profiler SPNetworkDataType",
                "system_profiler not found (unexpected on macOS)",
                &mut errors,
            );
            if let Some(out) = out {
                let mut service = None;
                for line in out.lines() {
                    if let Some(name) = cap(re!(r"^\s{4}(\S.*):\s*$"), line) {
                        service = Some(name);
                    }
                    if let (Some(device), Some(service)) = (cap(re!(r"BSD Device Name:\s*(\S+)"), line), &service) {
                        data.insert(device, json!({"service_name": service}));
                    }
                }
                if data.is_empty() {
                    errors.push(
                        "system_profiler ran but no network services with a BSD device name were found -- macOS \
                         driver info via CLI is genuinely less standardized than Linux/Windows here"
                            .into(),
                    );
                }
            }
        }
    }
    (Value::Object(data), errors)
}
