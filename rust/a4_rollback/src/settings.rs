//! Puts one setting back. Each change is a short list of system commands, or
//! a file or Windows API call where there's no command for it.
//!
//! All of these need Administrator or root.

use crate::Outcome;
use crate::diff::Difference;
use a1_discovery::util::{Os, run};
use a1_discovery::{local, system, wifi};
use serde_json::Value;

type Command = Vec<String>;

macro_rules! command {
    ($($part:expr),+ $(,)?) => { vec![$($part.to_string()),+] };
}
pub(crate) use command;

fn needs_admin(os: Os) -> &'static str {
    match os {
        Os::Windows => "this needs an elevated (Administrator) Command Prompt, if it isn't one already",
        Os::Linux | Os::MacOs => "this needs root, if it isn't running as root already",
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
    let was_on = d.baseline == "on" || d.baseline == true;
    let name = &d.target;
    let commands = match d.category {
        "interface_admin_state" => admin_state(os, name, was_on)?,
        "interface_mtu" => mtu(os, name, &d.baseline)?,
        "interface_dns" => {
            let servers: Vec<&str> = d.baseline.as_array().into_iter().flatten().filter_map(Value::as_str).collect();
            dns(os, name, d.connection_name.as_deref(), &servers)?
        }
        "interface_ip_mode" => address(os, name, d.connection_name.as_deref(), &d.baseline)?,
        "wifi_radio" => return wifi_radio(os, was_on),
        "hosts_file_entries" => return remove_hosts_line(&system::hosts_path(os), &d.current),
        "system_proxy_config" => return proxy(os, &d.baseline),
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
            command!["netsh", "interface", "set", "interface", name, if on { "admin=enable" } else { "admin=disable" }]
        }
        Os::Linux => command!["ip", "link", "set", name, if on { "up" } else { "down" }],
        Os::MacOs => {
            let service = mac_service(name, None)?;
            command!["networksetup", "-setnetworkserviceenabled", service, if on { "on" } else { "off" }]
        }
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
    }])
}

/// No servers means "use the ones DHCP gives", not "no DNS".
fn dns(os: Os, name: &str, connection: Option<&str>, servers: &[&str]) -> Result<Vec<Command>, String> {
    Ok(match os {
        Os::Windows => {
            let Some((first, rest)) = servers.split_first() else {
                return Ok(vec![command!["netsh", "interface", "ip", "set", "dns", name, "dhcp"]]);
            };
            let mut commands = vec![command!["netsh", "interface", "ip", "set", "dns", name, "static", first]];
            for (i, server) in rest.iter().enumerate() {
                let index = format!("index={}", i + 2);
                commands.push(command!["netsh", "interface", "ip", "add", "dns", name, server, index]);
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
    })
}

/// Back to DHCP, or to the fixed address in the baseline.
fn address(os: Os, name: &str, connection: Option<&str>, baseline: &Value) -> Result<Vec<Command>, String> {
    let field = |key: &str| baseline[key].as_str().ok_or_else(|| format!("the baseline has no {key} for {name}"));
    let fixed = match field("mode")? {
        "dhcp" => None,
        _ => Some((field("ip_address")?, field("subnet_mask")?, field("gateway")?)),
    };
    Ok(match (os, fixed) {
        (Os::Windows, None) => vec![command!["netsh", "interface", "ip", "set", "address", name, "dhcp"]],
        (Os::Windows, Some((ip, mask, gateway))) => {
            vec![command!["netsh", "interface", "ip", "set", "address", name, "static", ip, mask, gateway]]
        }
        (Os::Linux, _) => {
            let connection = connection.ok_or_else(|| format!("no nmcli connection name known for {name}"))?;
            // Clearing the old fixed address matters: NetworkManager would
            // otherwise keep it next to the one from DHCP.
            let (method, addresses, gateway) = match fixed {
                None => ("auto", String::new(), ""),
                Some((ip, mask, gateway)) => ("manual", format!("{ip}/{}", prefix_length(mask)?), gateway),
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
            vec![command!["networksetup", "-setmanual", mac_service(name, connection)?, ip, mask, gateway]]
        }
    })
}

/// "255.255.255.0" -> 24
fn prefix_length(mask: &str) -> Result<u32, String> {
    let bits = mask.parse::<std::net::Ipv4Addr>().map(u32::from).map_err(|_| format!("{mask} isn't a subnet mask"))?;
    if bits.leading_ones() == bits.count_ones() { Ok(bits.count_ones()) } else { Err(format!("{mask} isn't valid")) }
}

fn wifi_radio(os: Os, on: bool) -> Outcome {
    match os {
        Os::Linux => run_all(os, &[command!["rfkill", if on { "unblock" } else { "block" }, "wifi"]]),
        #[cfg(windows)]
        Os::Windows => crate::windows::set_wifi_radio(on),
        #[cfg(not(windows))]
        Os::Windows => Err("the Windows Wi-Fi radio can only be set on Windows".into()),
        Os::MacOs => Err("macOS has no separate software switch for the Wi-Fi radio".into()),
    }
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
    std::fs::write(path, kept.concat()).map_err(|e| format!("could not write {path}: {e} -- this needs admin"))?;
    Ok(format!("Removed \"{target}\" from the hosts file"))
}

fn proxy(os: Os, baseline: &Value) -> Outcome {
    match os {
        #[cfg(windows)]
        Os::Windows => crate::windows::set_proxy(baseline["proxy_enabled"] == true, baseline["proxy_server"].as_str()),
        #[cfg(not(windows))]
        Os::Windows => Err(format!("the Windows proxy ({baseline}) can only be set on Windows")),
        Os::Linux => Err("a Linux proxy can't be changed for programs that are already running".into()),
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
        std::fs::remove_file(path).unwrap();
    }
}
