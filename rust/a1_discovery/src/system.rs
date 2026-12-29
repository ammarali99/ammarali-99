//! Operating-system settings that affect the network: routes, leases,
//! hosts file, proxy, DNS cache, IPv6 and clock.

use crate::interfaces::Interface;
use crate::local::{macos_hardware_ports, nmcli_connected_devices, unindented_blocks, windows_adapter_header};
use crate::util::*;
use serde::Serialize;
use serde_json::{Map, Value, json};
use std::net::IpAddr;

/// Lease, IPv6 and DNS-suffix details from one `ipconfig /all` run, shared
/// by three checks. Empty on other systems.
#[derive(Default)]
pub struct IpconfigExtra {
    suffixes: Vec<String>,
    adapters: Vec<(String, AdapterExtra)>,
}

#[derive(Default)]
struct AdapterExtra {
    dhcp_server: Option<String>,
    lease_obtained: Option<String>,
    lease_expires: Option<String>,
    ipv6: Vec<String>,
    ipv6_gateway: Option<String>,
}

pub fn ipconfig_extra(os: Os) -> (IpconfigExtra, Errors) {
    let mut errors = Errors::new();
    if os != Os::Windows {
        return (IpconfigExtra::default(), errors);
    }
    let missing = "ipconfig not found (unexpected on Windows)";
    let out = run_or_report(&["ipconfig", "/all"], 10.0, "ipconfig /all", missing, &mut errors);
    let extra = out.map(|o| parse_ipconfig_extra(&o)).unwrap_or_default();
    if extra.adapters.is_empty() && errors.is_empty() {
        errors.push("ipconfig /all ran but no adapter blocks were recognized".into());
    }
    (extra, errors)
}

fn parse_ipconfig_extra(out: &str) -> IpconfigExtra {
    let mut extra = IpconfigExtra::default();
    let mut in_suffixes = false;
    for raw in out.lines() {
        if let Some(name) = windows_adapter_header(raw) {
            extra.adapters.push((name.trim().to_string(), AdapterExtra::default()));
            continue;
        }
        let line = raw.trim();
        let Some((_, adapter)) = extra.adapters.last_mut() else {
            // The top section, where the suffix list lives. Extra suffixes
            // follow on lines of their own.
            if let Some(first) = cap(re!(r"DNS Suffix Search List[.\s]*:\s*(.*)$"), line) {
                extra.suffixes.extend(Some(first).filter(|f| !f.is_empty()));
                in_suffixes = true;
            } else if in_suffixes && re!(r"^[\w.\-]+$").is_match(line) {
                extra.suffixes.push(line.to_string());
            } else {
                in_suffixes = false;
            }
            continue;
        };
        if let Some(v) = cap(re!(r"DHCP Server[.\s]*:\s*([\d.]+)"), line) {
            adapter.dhcp_server = Some(v);
        } else if let Some(v) = cap(re!(r"Lease Obtained[.\s]*:\s*(.+)"), line) {
            adapter.lease_obtained = Some(v);
        } else if let Some(v) = cap(re!(r"Lease Expires[.\s]*:\s*(.+)"), line) {
            adapter.lease_expires = Some(v);
        } else if let Some(v) = cap(re!(r"IPv6 Address[.\s()a-zA-Z]*:\s*([0-9a-fA-F:]+)"), line) {
            adapter.ipv6.push(v);
        } else if let Some(v) = cap(re!(r"Default Gateway[.\s]*:\s*([0-9a-fA-F]*:[0-9a-fA-F:]*:[0-9a-fA-F:]*)"), line) {
            adapter.ipv6_gateway = Some(v);
        }
    }
    extra
}

/// Which DHCP server gave each interface its address, and for how long.
/// Windows gives start and end times; Linux and macOS only a duration.
pub fn dhcp_leases(os: Os, extra: &IpconfigExtra, interfaces: &[Interface]) -> (Value, Errors) {
    let mut errors = Errors::new();
    let mut data = Map::new();
    match os {
        Os::Windows => {
            for (name, a) in &extra.adapters {
                data.insert(
                    name.clone(),
                    json!({
                        "dhcp_server": a.dhcp_server,
                        "lease_obtained": a.lease_obtained,
                        "lease_expires": a.lease_expires,
                    }),
                );
            }
            if data.is_empty() {
                errors.push("no DHCP lease info found in ipconfig /all output".into());
            }
        }
        Os::Linux => {
            let missing = "nmcli not installed -- DHCP lease info needs NetworkManager";
            let Some(connected) = nmcli_connected_devices(missing, &mut errors) else {
                return (Value::Object(data), errors);
            };
            for i in interfaces {
                let name = &i.name;
                let label = format!("nmcli device show {name}");
                let argv = ["nmcli", "-t", "-f", "DHCP4.OPTION", "device", "show", name];
                let out = connected
                    .contains(name)
                    .then(|| run_or_report(&argv, 10.0, &label, "nmcli not installed", &mut errors))
                    .flatten();
                let entry = match out {
                    Some(out) => json!({
                        "dhcp_server": cap(re!(r"dhcp_server_identifier\s*=\s*(\S+)"), &out),
                        "lease_time_seconds": cap_num::<i64>(re!(r"dhcp_lease_time\s*=\s*(\d+)"), &out),
                    }),
                    None => json!("unknown"),
                };
                data.insert(name.clone(), entry);
            }
            if data.is_empty() {
                errors.push("no interfaces found to check DHCP lease info for".into());
            }
        }
        Os::MacOs => {
            for i in interfaces {
                let out = match run(&["ipconfig", "getpacket", &i.name], 5.0) {
                    Ok(out) if out.ok && !out.stdout.trim().is_empty() => out.stdout,
                    Err(CmdError::NotFound) => {
                        errors.push("ipconfig (Apple's, not Windows') not found -- unexpected on macOS".into());
                        break;
                    }
                    _ => continue,
                };
                let lease = cap(re!(r"lease_time[^:=\n]*[:=]\s*0x([0-9a-fA-F]+)"), &out);
                data.insert(
                    i.name.clone(),
                    json!({
                        "dhcp_server": cap(re!(r"server_identifier[^:=\n]*[:=]\s*([\d.]+)"), &out),
                        "lease_time_seconds": lease.and_then(|l| i64::from_str_radix(&l, 16).ok()),
                    }),
                );
            }
            if data.is_empty() {
                errors.push(
                    "ipconfig getpacket returned nothing for any interface -- may not be on DHCP, or the lease \
                     cache is empty"
                        .into(),
                );
            }
        }
    }
    (Value::Object(data), errors)
}

/// Domains the OS appends to a short name ("printer" -> "printer.office").
pub fn dns_suffixes(os: Os, extra: &IpconfigExtra) -> (Vec<String>, Errors) {
    let mut errors = Errors::new();
    let mut data: Vec<String> = Vec::new();
    match os {
        Os::Windows => {
            data = extra.suffixes.clone();
            if data.is_empty() {
                errors.push("no DNS suffix search list found in ipconfig /all output".into());
            }
        }
        Os::Linux => match std::fs::read_to_string("/etc/resolv.conf") {
            Ok(text) => {
                let lines = text.lines().map(str::trim).filter(|l| l.starts_with("search") || l.starts_with("domain"));
                data = lines.flat_map(|l| l.split_whitespace().skip(1)).map(str::to_string).collect();
                if data.is_empty() {
                    errors.push("/etc/resolv.conf was read but no 'search'/'domain' line was found".into());
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => errors.push("/etc/resolv.conf not found".into()),
            Err(e) => errors.push(format!("could not read /etc/resolv.conf: {e}")),
        },
        Os::MacOs => {
            let missing = "scutil not found (unexpected on macOS)";
            if let Some(out) = run_or_report(&["scutil", "--dns"], 10.0, "scutil --dns", missing, &mut errors) {
                for c in re!(r"search domain\[\d+\]\s*:\s*(\S+)").captures_iter(&out) {
                    if !data.iter().any(|d| *d == c[1]) {
                        data.push(c[1].to_string());
                    }
                }
                if data.is_empty() {
                    errors.push("scutil --dns ran but no search domain entries were found".into());
                }
            }
        }
    }
    (data, errors)
}

pub fn routing_table(os: Os) -> (Vec<Value>, Errors) {
    let mut errors = Errors::new();
    let mut routes: Vec<Value> = Vec::new();
    match os {
        Os::Windows => {
            for family in ["ipv4", "ipv6"] {
                let argv = ["netsh", "interface", family, "show", "route"];
                let label = format!("netsh interface {family} show route");
                let missing = "netsh not found (unexpected on Windows)";
                let Some(out) = run_or_report(&argv, 10.0, &label, missing, &mut errors) else { continue };
                // Publish / Type / Metric / Prefix / Index / Gateway or name
                for line in out.lines().skip_while(|l| !l.trim().starts_with("---")).skip(1) {
                    let p: Vec<&str> = line.split_whitespace().collect();
                    if p.len() >= if family == "ipv4" { 6 } else { 5 } {
                        routes.push(json!({
                            "family": family, "destination": p[3], "metric": to_int(p[2]),
                            "interface_idx": p[4], "gateway": p.get(5),
                        }));
                    }
                }
            }
            if routes.is_empty() && errors.is_empty() {
                errors.push("netsh ran but no routes were parsed -- output may not match the expected format".into());
            }
        }
        Os::Linux => {
            let argv = ["ip", "route", "show"];
            if let Some(out) = run_or_report(&argv, 10.0, "ip route show", "`ip` command not found", &mut errors) {
                for line in out.lines() {
                    let p: Vec<&str> = line.split_whitespace().collect();
                    let Some(destination) = p.first() else { continue };
                    let after = |word| p.iter().position(|x| *x == word).and_then(|i| p.get(i + 1).copied());
                    routes.push(json!({
                        "family": "ipv4", "destination": destination, "gateway": after("via"),
                        "interface": after("dev"), "metric": after("metric").and_then(to_int),
                    }));
                }
                if routes.is_empty() {
                    errors.push("ip route show ran but returned no routes".into());
                }
            }
        }
        Os::MacOs => {
            let argv = ["netstat", "-rn", "-f", "inet"];
            let missing = "netstat not found (unexpected on macOS)";
            if let Some(out) = run_or_report(&argv, 10.0, "netstat -rn -f inet", missing, &mut errors) {
                for line in out.lines().skip_while(|l| !l.trim().starts_with("Destination")).skip(1) {
                    let p: Vec<&str> = line.split_whitespace().collect();
                    if p.len() >= 4 {
                        routes.push(json!({
                            "family": "ipv4", "destination": p[0], "gateway": p[1], "flags": p[2], "interface": p[3],
                        }));
                    }
                }
                if routes.is_empty() {
                    errors.push("netstat -rn -f inet ran but no routes were parsed".into());
                }
            }
        }
    }
    (routes, errors)
}

#[derive(Serialize, Debug, PartialEq)]
pub struct HostsEntry {
    ip: String,
    hostnames: Vec<String>,
    /// False for a commented-out line, kept because it can be a clue.
    active: bool,
    line_raw: String,
}

pub fn hosts_path(os: Os) -> String {
    if os == Os::Windows {
        let root = std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".into());
        format!(r"{root}\System32\drivers\etc\hosts")
    } else {
        "/etc/hosts".into()
    }
}

/// The hosts file. Always read, since A4 needs it as a baseline.
pub fn hosts_file(os: Os) -> (Vec<HostsEntry>, Errors) {
    let path = hosts_path(os);
    let bytes = match std::fs::read(&path) {
        Ok(b) => b,
        Err(e) => {
            return (
                vec![],
                vec![match e.kind() {
                    std::io::ErrorKind::NotFound => format!("hosts file not found at {path}"),
                    std::io::ErrorKind::PermissionDenied => format!("permission denied reading {path}"),
                    _ => format!("could not read {path}: {e}"),
                }],
            );
        }
    };
    let entries = parse_hosts(&String::from_utf8_lossy(&bytes));
    let mut errors = Errors::new();
    if entries.is_empty() {
        errors.push(format!("{path} was read but no host entries (active or commented-out) were parsed"));
    }
    (entries, errors)
}

fn parse_hosts(text: &str) -> Vec<HostsEntry> {
    text.lines()
        .filter_map(|line| {
            let trimmed = line.trim();
            let mut words = trimmed.trim_start_matches('#').split_whitespace();
            let ip = words.next()?;
            // A zone ("fe80::1%lo0") is valid here but not part of the IP.
            ip.split('%').next()?.parse::<IpAddr>().ok()?;
            let hostnames: Vec<String> = words.filter(|w| !w.starts_with('#')).map(str::to_string).collect();
            (!hostnames.is_empty()).then(|| HostsEntry {
                ip: ip.to_string(),
                hostnames,
                active: !trimmed.starts_with('#'),
                line_raw: line.to_string(),
            })
        })
        .collect()
}

/// Proxy settings. Always read, since A4 needs them as a baseline.
pub fn proxy_config(os: Os) -> (Value, Errors) {
    let mut errors = Errors::new();
    let mut data = Map::new();
    match os {
        Os::Windows => windows_proxy(&mut data, &mut errors),
        Os::Linux => {
            for name in ["http_proxy", "https_proxy", "no_proxy"] {
                let lower = std::env::var(name).ok().filter(|v| !v.is_empty());
                data.insert(name.into(), json!(lower.or_else(|| std::env::var(name.to_uppercase()).ok())));
            }
            // Not every Linux machine has GNOME, or a desktop at all.
            if let Some(mode) = run_quiet(&["gsettings", "get", "org.gnome.system.proxy", "mode"], 5.0) {
                data.insert("gnome_proxy_mode".into(), json!(mode.trim().trim_matches('\'')));
            }
        }
        Os::MacOs => {
            let missing = "scutil not found (unexpected on macOS)";
            if let Some(out) = run_or_report(&["scutil", "--proxy"], 10.0, "scutil --proxy", missing, &mut errors) {
                for line in out.lines() {
                    if let Some(c) = re!(r"^\s*(\w+)\s*:\s*(.+)").captures(line) {
                        data.insert(c[1].to_string(), json!(c[2].trim()));
                    }
                }
                if data.is_empty() {
                    errors.push("scutil --proxy ran but no key-value pairs were parsed".into());
                }
            }
        }
    }
    (Value::Object(data), errors)
}

#[cfg(windows)]
fn windows_proxy(data: &mut Map<String, Value>, errors: &mut Errors) {
    let path = r"Software\Microsoft\Windows\CurrentVersion\Internet Settings";
    let key = match winreg::RegKey::predef(winreg::enums::HKEY_CURRENT_USER).open_subkey(path) {
        Ok(key) => key,
        Err(e) => {
            errors.push(format!("could not open Internet Settings registry key: {e}"));
            return;
        }
    };
    let enabled = key.get_value::<u32, _>("ProxyEnable").ok();
    if enabled.is_none() {
        errors.push("ProxyEnable value not found in the registry".into());
    }
    data.insert("proxy_enabled".into(), json!(enabled.map(|e| e != 0)));
    data.insert("proxy_server".into(), json!(key.get_value::<String, _>("ProxyServer").ok()));
    data.insert("auto_config_url".into(), json!(key.get_value::<String, _>("AutoConfigURL").ok()));
}

#[cfg(not(windows))]
fn windows_proxy(_: &mut Map<String, Value>, errors: &mut Errors) {
    errors.push("the Windows registry can only be read on Windows".into());
}

/// Names the OS has recently looked up. Only Windows has a real tool for
/// this; Linux gives totals only, and macOS nothing without root.
pub fn dns_cache(os: Os) -> (Vec<Value>, Errors) {
    let mut errors = Errors::new();
    let mut data = Vec::new();
    match os {
        Os::Windows => {
            let missing = "ipconfig not found (unexpected on Windows)";
            let argv = ["ipconfig", "/displaydns"];
            if let Some(out) = run_or_report(&argv, 10.0, "ipconfig /displaydns", missing, &mut errors) {
                data = parse_dns_cache(&out);
                if data.is_empty() {
                    errors.push(
                        "ipconfig /displaydns ran but no cached records were parsed -- the cache may genuinely be empty"
                            .into(),
                    );
                }
            }
        }
        Os::Linux => {
            let missing = "resolvectl not found -- this machine isn't using systemd-resolved, and no per-entry or \
                           aggregate DNS cache source is read here";
            let argv = ["resolvectl", "statistics"];
            if let Some(out) = run_or_report(&argv, 10.0, "resolvectl statistics", missing, &mut errors) {
                let counters = re!(r"(Current Cache Size|Cache Hits|Cache Misses)\s*:\s*(\d+)");
                let stats: Map<String, Value> = counters
                    .captures_iter(&out)
                    .filter_map(|c| Some((c[1].to_string(), json!(c[2].parse::<i64>().ok()?))))
                    .collect();
                errors.push(
                    "Linux has no true per-entry DNS cache dump tool -- this is aggregate resolvectl statistics \
                     (hit/miss/cache-size counts), not a real per-name dump like Windows' ipconfig /displaydns gives. \
                     Treat this as 'is the cache being used at all', not 'what's in it'."
                        .into(),
                );
                if stats.is_empty() {
                    errors.push("resolvectl statistics ran but no hit/miss/cache-size counters were parsed".into());
                } else {
                    data.push(json!({"aggregate_stats": stats}));
                }
            }
        }
        Os::MacOs => errors.push(
            "No clean, non-root way to dump the DNS cache on macOS -- the only known method (killall -INFO \
             mDNSResponder, then scraping the result out of syslog) needs root and is fragile enough that it's not \
             worth building."
                .into(),
        ),
    }
    (data, errors)
}

fn parse_dns_cache(out: &str) -> Vec<Value> {
    let mut data: Vec<Value> = Vec::new();
    for line in out.lines().map(str::trim) {
        if line.contains('.') && re!(r"^[\w.\-]+$").is_match(line) {
            data.push(json!({"name": line, "type": null, "ttl": null, "data": null}));
            continue;
        }
        let Some(current) = data.last_mut() else { continue };
        if let Some(kind) = cap_num::<i64>(re!(r"^Record Type[.\s]*:\s*(\d+)"), line) {
            current["type"] = json!(kind);
        } else if let Some(ttl) = cap_num::<i64>(re!(r"^Time To Live[.\s]*:\s*(\d+)"), line) {
            current["ttl"] = json!(ttl);
        } else if let Some(value) = cap(re!(r"^(?:A \(Host\)|CNAME|AAAA|PTR)[^:]*:\s*(.+)$"), line) {
            current["data"] = json!(value);
        }
    }
    data
}

/// IPv6 addresses, gateway and DNS, and whether the machine runs IPv4,
/// IPv6 or both.
pub fn ipv6_status(os: Os, ipv4_present: bool, extra: &IpconfigExtra) -> (Value, Errors) {
    let mut errors = Errors::new();
    let mut interfaces = Map::new();
    let mut gateway: Option<String> = None;
    let mut dns: Vec<String> = Vec::new();
    match os {
        Os::Windows => {
            for (name, a) in &extra.adapters {
                if !a.ipv6.is_empty() {
                    interfaces.insert(name.clone(), json!({"addresses": a.ipv6}));
                }
                gateway = gateway.or_else(|| a.ipv6_gateway.clone());
            }
            if interfaces.is_empty() {
                errors.push("no IPv6 addresses found in ipconfig /all output".into());
            }
        }
        Os::Linux => {
            let argv = ["ip", "-6", "addr", "show"];
            if let Some(out) = run_or_report(&argv, 10.0, "ip -6 addr show", "`ip` command not found", &mut errors) {
                for block in unindented_blocks(&out) {
                    let Some(name) = cap(re!(r"^\d+:\s+([^:@]+)[:@]"), &block).filter(|n| n != "lo") else { continue };
                    let addresses: Vec<Value> = re!(r"inet6\s+([0-9a-fA-F:]+)/(\d+)\s+scope\s+(\S+)")
                        .captures_iter(&block)
                        .map(|c| json!({"address": &c[1], "prefix_len": c[2].parse::<u8>().ok(), "scope": &c[3]}))
                        .collect();
                    interfaces.insert(name, json!({"addresses": addresses}));
                }
                if interfaces.is_empty() {
                    errors.push("ip -6 addr show ran but found no non-loopback IPv6 addresses".into());
                }
            }
            gateway = run_quiet(&["ip", "-6", "route", "show", "default"], 10.0)
                .and_then(|o| cap(re!(r"default via ([0-9a-fA-F:]+)"), &o));
            for name in interfaces.keys() {
                let argv = ["nmcli", "-t", "-f", "IP6.DNS", "device", "show", name];
                for c in re!(r"(?m)^IP6\.DNS\[\d+\]:(.+)$").captures_iter(&run_quiet(&argv, 10.0).unwrap_or_default()) {
                    let server = c[1].trim().to_string();
                    if !server.is_empty() && !dns.contains(&server) {
                        dns.push(server);
                    }
                }
            }
        }
        Os::MacOs => {
            if let Some(out) = run_or_report(&["ifconfig"], 10.0, "ifconfig", "ifconfig not found", &mut errors) {
                for block in unindented_blocks(&out) {
                    let Some(name) = cap(re!(r"^(\w+):"), &block).filter(|n| n != "lo0") else { continue };
                    let addresses: Vec<Value> = re!(r"inet6\s+([0-9a-fA-F:]+)(?:%\w+)?\s+prefixlen\s+(\d+)")
                        .captures_iter(&block)
                        .map(|c| json!({"address": &c[1], "prefix_len": c[2].parse::<u8>().ok()}))
                        .collect();
                    if !addresses.is_empty() {
                        interfaces.insert(name, json!({"addresses": addresses}));
                    }
                }
                if interfaces.is_empty() {
                    errors.push("ifconfig ran but found no non-loopback IPv6 addresses".into());
                }
            }
            for (device, service) in macos_hardware_ports() {
                let Some(entry) = interfaces.get_mut(&device) else { continue };
                let info = run(&["networksetup", "-getinfo", &service], 10.0).map(|o| o.stdout).unwrap_or_default();
                if let Some(mode) = cap(re!(r"IPv6:\s*(.+)"), &info) {
                    entry["ipv6_config_mode"] = json!(mode.trim());
                }
            }
        }
    }
    let has_ipv6 = interfaces.values().any(|i| i["addresses"].as_array().is_some_and(|a| !a.is_empty()));
    let stack = match (has_ipv6, ipv4_present) {
        (true, true) => "dual_stack",
        (true, false) => "ipv6_only",
        (false, true) => "ipv4_only",
        (false, false) => "unknown",
    };
    let data = json!({"interfaces": interfaces, "default_gateway": gateway, "dns_servers": dns, "stack_type": stack});
    (data, errors)
}

/// Whether the OS says its clock is in sync. Deliberately reads the OS's
/// own answer rather than asking a time server, which would be one more
/// internet test than was approved.
pub fn clock_sync(os: Os) -> (Value, Errors) {
    let mut errors = Errors::new();
    let mut synchronized: Option<bool> = None;
    let mut offset: Option<f64> = None;
    let mut source: Option<String> = None;
    match os {
        Os::Windows => {
            let missing = "w32tm not found (unexpected on Windows)";
            let argv = ["w32tm", "/query", "/status"];
            if let Some(out) = run_or_report(&argv, 10.0, "w32tm /query /status", missing, &mut errors) {
                source = cap(re!(r"Source:[ \t]*(\S.*)"), &out).map(|s| s.trim().to_string());
                synchronized = source.as_ref().map(|s| !s.contains("Local CMOS Clock"));
                if source.is_none() {
                    errors.push("w32tm /query /status ran but no Source line was found".into());
                }
            }
        }
        Os::Linux => {
            let argv = ["timedatectl", "show"];
            let missing = "timedatectl not installed";
            if let Some(out) = run_or_report(&argv, 10.0, "timedatectl show", missing, &mut errors) {
                synchronized = cap(re!(r"NTPSynchronized=(\w+)"), &out).map(|s| s == "yes");
                if synchronized.is_none() {
                    errors.push("timedatectl show ran but no NTPSynchronized field was found".into());
                }
            }
            // chrony, where it's used, also knows how far off the clock is.
            let chrony = run_quiet(&["chronyc", "tracking"], 10.0).unwrap_or_default();
            if let Some(c) = re!(r"System time\s*:\s*([\d.]+)\s*seconds\s*(fast|slow)").captures(&chrony) {
                offset = c[1].parse().ok().map(|o: f64| if &c[2] == "slow" { -o } else { o });
                source = Some("chrony".into());
            }
        }
        Os::MacOs => {
            let label = "systemsetup -getusingnetworktime";
            let missing = "systemsetup not found (unexpected on macOS)";
            let argv = ["systemsetup", "-getusingnetworktime"];
            if let Some(out) = run_or_report(&argv, 10.0, label, missing, &mut errors) {
                synchronized = cap(re!(r"(?i)Network Time:\s*(On|Off)"), &out).map(|s| s.eq_ignore_ascii_case("on"));
                if synchronized.is_none() {
                    errors.push(format!("{label} ran but no Network Time on/off line was found"));
                    // It reports "needs administrator access" as a success.
                    if out.to_lowercase().contains("administrator") {
                        errors.push("systemsetup usually needs root to read this -- try running with sudo.".into());
                    }
                }
            }
        }
    }
    let data = json!({
        "synchronized": synchronized, "offset_seconds": offset, "source": source,
        "note": "This only reflects the OS's own last successful sync status -- if the machine's own NTP client is \
                 itself stopped or broken, this can't independently detect real drift (that would need an \
                 independent live NTP query, which A1 deliberately doesn't do).",
    });
    (data, errors)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hosts_lines() {
        let text = "127.0.0.1 localhost\r\n\r\n# just a comment\r\n#0.0.0.0 ads.example # old\r\n::1 ip6-localhost\r\n";
        let entries = parse_hosts(text);
        assert_eq!(entries.len(), 3);
        assert!(entries[0].active && !entries[1].active);
        assert_eq!(entries[1].hostnames, ["ads.example", "old"]);
        assert_eq!(entries[1].line_raw, "#0.0.0.0 ads.example # old");
    }

    #[test]
    fn windows_dns_cache() {
        let out = "Windows IP Configuration\n\n    www.example.com\n    ----------------------------------------\n    \
                   Record Name . . . . . : www.example.com\n    Record Type . . . . . : 1\n    \
                   Time To Live  . . . . : 86\n    Data Length . . . . . : 4\n    \
                   A (Host) Record . . . : 93.184.216.34\n";
        assert_eq!(
            parse_dns_cache(out),
            [json!({"name": "www.example.com", "type": 1, "ttl": 86, "data": "93.184.216.34"})]
        );
    }
}
