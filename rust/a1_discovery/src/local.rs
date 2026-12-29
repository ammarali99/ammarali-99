//! This machine's own addressing: IP, subnet, gateway, DNS servers,
//! static/DHCP mode, and per-interface configuration.

use crate::util::*;
use serde::Serialize;
use serde_json::{Map, Value, json};
use std::net::{IpAddr, Ipv4Addr, UdpSocket};

/// An IPv4 network such as 192.168.1.0/24.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Net {
    base: u32,
    prefix: u8,
}

impl Net {
    pub fn containing(ip: Ipv4Addr, prefix: u8) -> Net {
        let prefix = prefix.min(32);
        Net { base: u32::from(ip) & Self::mask(prefix), prefix }
    }

    fn mask(prefix: u8) -> u32 {
        u32::MAX.checked_shl(32 - u32::from(prefix)).unwrap_or(0)
    }

    fn size(&self) -> u64 {
        1u64 << (32 - self.prefix)
    }

    /// Whether `ip` could belong to a device here. The network and broadcast
    /// addresses can't, though Windows lists the broadcast one in ARP.
    pub fn is_host(&self, ip: Ipv4Addr) -> bool {
        let ip = u32::from(ip);
        if ip & Self::mask(self.prefix) != self.base {
            return false;
        }
        self.prefix >= 31 || (ip != self.base && ip != self.base | !Self::mask(self.prefix))
    }

    pub fn hosts(&self) -> Vec<Ipv4Addr> {
        let last = self.base | !Self::mask(self.prefix);
        (self.base..=last).map(Ipv4Addr::from).filter(|ip| self.is_host(*ip)).collect()
    }
}

impl std::fmt::Display for Net {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}/{}", Ipv4Addr::from(self.base), self.prefix)
    }
}

/// This machine's LAN IP and subnet. Connecting a UDP socket sends no
/// packets; it only asks the OS which local address it would use, so this
/// works with no internet connection.
pub fn local_ip_and_subnet(os: Os) -> (Ipv4Addr, Net) {
    let ip = routed_ip().or_else(hostname_ip).unwrap_or(Ipv4Addr::LOCALHOST);
    (ip, Net::containing(ip, prefix_for_ip(os, ip).unwrap_or(24)))
}

fn routed_ip() -> Option<Ipv4Addr> {
    let socket = UdpSocket::bind("0.0.0.0:0").ok()?;
    socket.connect("8.8.8.8:80").ok()?;
    match socket.local_addr().ok()?.ip() {
        IpAddr::V4(ip) if !ip.is_unspecified() => Some(ip),
        _ => None,
    }
}

fn hostname_ip() -> Option<Ipv4Addr> {
    let name = dns_lookup::get_hostname().ok()?;
    dns_lookup::lookup_host(&name).ok()?.into_iter().find_map(|ip| match ip {
        IpAddr::V4(ip) => Some(ip),
        IpAddr::V6(_) => None,
    })
}

/// Splits tool output into sections that start at an unindented line, which
/// is how both Windows `ipconfig` and macOS `ifconfig` separate adapters.
pub fn unindented_blocks(text: &str) -> Vec<String> {
    let mut blocks: Vec<String> = Vec::new();
    for line in text.lines() {
        if line.trim().is_empty() {
            continue;
        }
        if !line.starts_with(char::is_whitespace) || blocks.is_empty() {
            blocks.push(String::new());
        }
        let block = blocks.last_mut().expect("just pushed");
        block.push_str(line);
        block.push('\n');
    }
    blocks
}

/// Whether `ip` appears as a whole address ("192.168.1.1" is not in
/// "192.168.1.10").
fn mentions_ip(text: &str, ip: Ipv4Addr) -> bool {
    let ip = ip.to_string();
    re!(r"\d+\.\d+\.\d+\.\d+").find_iter(text).any(|m| m.as_str() == ip)
}

fn block_with_ip(text: &str, ip: Ipv4Addr) -> Option<String> {
    unindented_blocks(text).into_iter().find(|b| mentions_ip(b, ip))
}

/// The real subnet prefix for our IP, or None (the caller then assumes /24,
/// the usual case on home and small-office networks).
fn prefix_for_ip(os: Os, ip: Ipv4Addr) -> Option<u8> {
    match os {
        Os::Windows => {
            let block = block_with_ip(&run_quiet(&["ipconfig"], 10.0)?, ip)?;
            let mask: Ipv4Addr = cap_num(re!(r"Subnet Mask[.\s]*:\s*([\d.]+)"), &block)?;
            Some(u32::from(mask).count_ones() as u8)
        }
        Os::Linux => {
            let out = run_quiet(&["ip", "-o", "-f", "inet", "addr", "show"], 10.0)?;
            let line = out.lines().find(|l| l.contains(&format!("inet {ip}/")))?;
            cap_num(re!(r"inet \S+/(\d+)"), line)
        }
        Os::MacOs => {
            let block = block_with_ip(&run_quiet(&["ifconfig"], 10.0)?, ip)?;
            // Several addresses can share an adapter; use our own line.
            let line = block.lines().find(|l| l.contains(&format!("inet {ip} ")))?;
            let mask = cap(re!(r"netmask 0x([0-9a-fA-F]+)"), line)?;
            Some(u32::from_str_radix(&mask, 16).ok()?.count_ones() as u8)
        }
    }
}

fn interface_for_ip(os: Os, ip: Ipv4Addr) -> Option<String> {
    match os {
        Os::Windows => None,
        Os::Linux => {
            let out = run_quiet(&["ip", "-o", "-f", "inet", "addr", "show"], 10.0)?;
            let line = out.lines().find(|l| l.contains(&format!("inet {ip}/")))?;
            line.split_whitespace().nth(1).map(str::to_string)
        }
        Os::MacOs => cap(re!(r"^(\w+):"), &block_with_ip(&run_quiet(&["ifconfig"], 10.0)?, ip)?),
    }
}

pub fn default_gateway(os: Os, local_ip: Ipv4Addr) -> Option<String> {
    match os {
        Os::Windows => {
            let blocks = unindented_blocks(&run_quiet(&["ipconfig"], 10.0)?);
            // Prefer the adapter we actually route through: a VPN or
            // virtual adapter can list a gateway of its own first.
            let ours = blocks.iter().filter(|b| mentions_ip(b, local_ip));
            ours.chain(blocks.iter()).find_map(|b| windows_gateway(b))
        }
        Os::Linux => cap(re!(r"default via (\d[\d.]+)"), &run_quiet(&["ip", "route", "show", "default"], 10.0)?),
        Os::MacOs => cap(re!(r"gateway:\s*(\d[\d.]+)"), &run_quiet(&["route", "-n", "get", "default"], 10.0)?),
    }
}

/// The IPv4 "Default Gateway" in one ipconfig section. With IPv6 active,
/// Windows prints the IPv6 gateway first and the IPv4 one on its own line
/// below, so continuation lines count too.
fn windows_gateway(block: &str) -> Option<String> {
    let mut lines = block.lines().skip_while(|l| !l.trim().starts_with("Default Gateway"));
    let first = lines.next()?;
    let value = first.split_once(" : ").map_or("", |(_, v)| v);
    std::iter::once(value)
        .chain(lines.take_while(|l| !l.contains(" : ")))
        .map(str::trim)
        .find(|v| v.parse::<Ipv4Addr>().is_ok())
        .map(str::to_string)
}

/// Configured DNS servers. Reads local settings only; never queries one.
pub fn dns_servers(os: Os) -> (Vec<String>, Errors) {
    let mut servers: Vec<String> = Vec::new();
    let mut errors = Errors::new();
    if os == Os::Windows {
        let Some(out) = ipconfig_all(&mut errors) else { return (servers, errors) };
        let mut in_dns_block = false;
        for line in out.lines() {
            in_dns_block = windows_dns_line(line.trim(), in_dns_block, &mut servers);
        }
        if servers.is_empty() {
            errors.push("ipconfig /all ran but no \"DNS Servers\" line was found for any adapter".into());
        }
    } else {
        match std::fs::read_to_string("/etc/resolv.conf") {
            Ok(text) => servers.extend(
                text.lines()
                    .filter(|l| l.trim().starts_with("nameserver"))
                    .filter_map(|l| l.split_whitespace().nth(1))
                    .map(str::to_string),
            ),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => errors.push("/etc/resolv.conf not found".into()),
            Err(e) => errors.push(format!("could not read /etc/resolv.conf: {e}")),
        }
        if servers.is_empty() && os == Os::MacOs {
            let out = run_or_report(&["scutil", "--dns"], 10.0, "scutil --dns", "scutil not found", &mut errors);
            if let Some(out) = out {
                servers.extend(re!(r"nameserver\[\d+\]\s*:\s*([\d.]+)").captures_iter(&out).map(|c| c[1].to_string()));
                if servers.is_empty() {
                    errors.push("scutil --dns ran but no nameserver entries were found".into());
                }
            }
        }
    }
    let mut unique = Vec::new();
    for s in servers {
        if !unique.contains(&s) {
            unique.push(s);
        }
    }
    (unique, errors)
}

/// Handles one trimmed ipconfig line while collecting DNS servers. Returns
/// whether we're still inside a "DNS Servers" list. IPv6 servers are skipped,
/// since A1's DNS test and A4's DNS fix are both IPv4.
fn windows_dns_line(line: &str, in_block: bool, servers: &mut Vec<String>) -> bool {
    if line.starts_with("DNS Servers") {
        servers.extend(cap(re!(r":\s*([\d.]+)\s*$"), line));
        return true;
    }
    let address = line.split('%').next().unwrap_or("").parse::<IpAddr>();
    if in_block && matches!(address, Ok(IpAddr::V4(_))) {
        servers.push(line.to_string());
    }
    in_block && address.is_ok()
}

fn ipconfig_all(errors: &mut Errors) -> Option<String> {
    run_or_report(&["ipconfig", "/all"], 10.0, "ipconfig /all", "ipconfig not found (unexpected on Windows)", errors)
}

/// How much of the scanned subnet is in use. Known gap: this is the whole
/// subnet, not the router's real DHCP range, which only the router knows.
pub fn pool_usage(net: Net, device_count: usize) -> Value {
    let total = net.size().saturating_sub(2).max(1);
    let used = (device_count as u64).min(total);
    json!({
        "subnet": net.to_string(),
        "total_usable": total,
        "used": used,
        "free": total - used,
        "percent_used": round_to(used as f64 / total as f64 * 100.0, 1),
    })
}

/// Whether this machine's address came from DHCP or was typed in by hand:
/// "dhcp", "static" or "unknown". Linux needs NetworkManager to tell.
pub fn ip_assignment_mode(os: Os, local_ip: Ipv4Addr) -> (&'static str, Errors) {
    let mut errors = Errors::new();
    let mode = ip_mode(os, local_ip, &mut errors).unwrap_or("unknown");
    (mode, errors)
}

fn ip_mode(os: Os, local_ip: Ipv4Addr, errors: &mut Errors) -> Option<&'static str> {
    if os == Os::Windows {
        let out = ipconfig_all(errors)?;
        let answer = block_with_ip(&out, local_ip).and_then(|b| cap(re!(r"DHCP Enabled[.\s]*:\s*(Yes|No)"), &b));
        if answer.is_none() {
            errors.push(format!("ipconfig /all ran but no adapter block contained {local_ip}"));
        }
        return answer.map(|a| if a == "Yes" { "dhcp" } else { "static" });
    }
    let Some(iface) = interface_for_ip(os, local_ip) else {
        errors.push(format!("could not find a network interface for {local_ip}"));
        return None;
    };
    if os == Os::MacOs {
        return match run(&["ipconfig", "getpacket", &iface], 5.0) {
            Ok(out) if out.ok && !out.stdout.trim().is_empty() => Some("dhcp"),
            Ok(_) => Some("static"),
            Err(e) => {
                errors.push(e.describe("ipconfig getpacket"));
                None
            }
        };
    }
    let active = run_or_report(
        &["nmcli", "-t", "-f", "NAME,DEVICE", "con", "show", "--active"],
        10.0,
        "nmcli con show",
        "nmcli not installed",
        errors,
    )?;
    let connection = active.lines().find_map(|l| match l.split(':').collect::<Vec<_>>()[..] {
        [name, device] if device == iface => Some(name.to_string()),
        _ => None,
    });
    let Some(connection) = connection else {
        errors.push(format!("no active nmcli connection found for interface {iface}"));
        return None;
    };
    nmcli_mode(&connection, &iface, errors)
}

fn nmcli_mode(connection: &str, iface: &str, errors: &mut Errors) -> Option<&'static str> {
    let out = match run(&["nmcli", "-t", "-f", "ipv4.method", "con", "show", connection], 10.0) {
        Ok(out) => out.stdout,
        Err(e) => {
            errors.push(e.describe("nmcli con show"));
            return None;
        }
    };
    match out.trim().rsplit(':').next().unwrap_or("") {
        "auto" => Some("dhcp"),
        "manual" => Some("static"),
        other => {
            errors.push(format!("nmcli reported ipv4.method='{other}' for {iface}, not auto/manual"));
            None
        }
    }
}

/// (device, service name) pairs on macOS, e.g. ("en0", "Wi-Fi").
pub fn macos_hardware_ports() -> Vec<(String, String)> {
    let Some(out) = run_quiet(&["networksetup", "-listallhardwareports"], 10.0) else { return vec![] };
    out.split("\n\n")
        .filter_map(|block| {
            let port = cap(re!(r"Hardware Port: (.+)"), block)?;
            let device = cap(re!(r"Device: (\w+)"), block)?;
            Some((device, port.trim().to_string()))
        })
        .collect()
}

#[derive(Serialize, Default)]
struct NetConfig {
    dns_servers: Vec<String>,
    ip_assignment_mode: Mode,
    ip_address: Option<String>,
    subnet_mask: Option<String>,
    gateway: Option<String>,
    connection_name: Option<String>,
}

#[derive(Serialize, Default)]
#[serde(rename_all = "lowercase")]
enum Mode {
    Dhcp,
    Static,
    #[default]
    Unknown,
}

impl Mode {
    fn from(mode: Option<&str>) -> Mode {
        match mode {
            Some("dhcp") => Mode::Dhcp,
            Some("static") => Mode::Static,
            _ => Mode::Unknown,
        }
    }
}

/// DNS, static/DHCP mode and address per interface. This is the baseline A4
/// compares against when it rolls settings back. An interface the OS tool
/// doesn't manage is left out rather than guessed at.
pub fn interface_network_config(os: Os) -> (Value, Errors) {
    let mut errors = Errors::new();
    let mut config = Map::new();
    match os {
        Os::Windows => {
            if let Some(out) = ipconfig_all(&mut errors) {
                config = parse_windows_network_config(&out);
                if config.is_empty() {
                    errors.push("ipconfig /all ran but no adapter blocks were recognized".into());
                }
            }
        }
        Os::Linux => linux_network_config(&mut config, &mut errors),
        Os::MacOs => {
            for (device, service) in macos_hardware_ports() {
                let ask = |flag| run(&["networksetup", flag, &service], 10.0).map(|o| o.stdout).unwrap_or_default();
                let info = ask("-getinfo");
                let Some(ip) = cap(re!(r"IP address:\s*(\d[\d.]*)"), &info) else { continue };
                let entry = NetConfig {
                    // Only shows DNS typed in by hand, not DHCP-provided.
                    dns_servers: ask("-getdnsservers")
                        .lines()
                        .map(str::trim)
                        .filter(|l| re!(r"^\d{1,3}(\.\d{1,3}){3}$").is_match(l))
                        .map(str::to_string)
                        .collect(),
                    ip_assignment_mode: if info.contains("DHCP Configuration") {
                        Mode::Dhcp
                    } else if info.contains("Manual") {
                        // networksetup prints "Manual Configuration"; the
                        // Python version looks for "Manually".
                        Mode::Static
                    } else {
                        Mode::Unknown
                    },
                    ip_address: Some(ip),
                    subnet_mask: cap(re!(r"Subnet mask:\s*(\d[\d.]*)"), &info),
                    gateway: cap(re!(r"Router:\s*(\d[\d.]*)"), &info),
                    connection_name: Some(service.clone()),
                };
                config.insert(device, json!(entry));
            }
            if config.is_empty() {
                errors.push("networksetup ran but no active hardware ports were found".into());
            }
        }
    }
    (Value::Object(config), errors)
}

/// The adapter name if this is an "Ethernet adapter Ethernet:" style line.
pub fn windows_adapter_header(line: &str) -> Option<String> {
    cap(re!(r"^(?:Ethernet adapter|Wireless LAN adapter|Tunnel adapter|Unknown adapter) (.+):\s*$"), line)
}

fn parse_windows_network_config(out: &str) -> Map<String, Value> {
    let mut adapters: Vec<(String, NetConfig)> = Vec::new();
    let mut in_dns_block = false;
    let mut in_gateway_block = false;
    for raw in out.lines() {
        if let Some(name) = windows_adapter_header(raw) {
            adapters.push((name.trim().to_string(), NetConfig::default()));
            (in_dns_block, in_gateway_block) = (false, false);
            continue;
        }
        let Some((_, entry)) = adapters.last_mut() else { continue };
        let line = raw.trim();
        in_dns_block = windows_dns_line(line, in_dns_block, &mut entry.dns_servers);
        if in_dns_block {
            in_gateway_block = false;
            continue;
        }
        if in_gateway_block && !raw.contains(" : ") {
            if entry.gateway.is_none() && line.parse::<Ipv4Addr>().is_ok() {
                entry.gateway = Some(line.to_string());
            }
            continue;
        }
        in_gateway_block = line.starts_with("Default Gateway");
        if let Some(answer) = cap(re!(r"DHCP Enabled[.\s]*:\s*(Yes|No)"), line) {
            entry.ip_assignment_mode = if answer == "Yes" { Mode::Dhcp } else { Mode::Static };
        } else if let Some(ip) = cap(re!(r"IPv4 Address[.\s]*:\s*([\d.]+)"), line) {
            entry.ip_address = Some(ip);
        } else if let Some(mask) = cap(re!(r"Subnet Mask[.\s]*:\s*([\d.]+)"), line) {
            entry.subnet_mask = Some(mask);
        } else if in_gateway_block {
            entry.gateway = cap(re!(r"Default Gateway[.\s]*:\s*(\d{1,3}(?:\.\d{1,3}){3})\s*$"), line);
        }
    }
    adapters.into_iter().map(|(name, cfg)| (name, json!(cfg))).collect()
}

/// Interfaces NetworkManager reports as connected.
pub fn nmcli_connected_devices(missing: &str, errors: &mut Errors) -> Option<Vec<String>> {
    let out = run_or_report(&["nmcli", "-t", "-f", "DEVICE,STATE", "device"], 10.0, "nmcli device", missing, errors)?;
    Some(
        out.lines()
            .filter_map(|l| match l.split(':').collect::<Vec<_>>()[..] {
                [device, "connected"] => Some(device.to_string()),
                _ => None,
            })
            .collect(),
    )
}

fn linux_network_config(config: &mut Map<String, Value>, errors: &mut Errors) {
    let missing = "nmcli not installed -- per-interface network config needs NetworkManager";
    let Some(devices) = nmcli_connected_devices(missing, errors) else { return };
    for iface in devices {
        let fields = "IP4.DNS,IP4.ADDRESS,IP4.GATEWAY,GENERAL.CONNECTION";
        let label = format!("nmcli device show {iface}");
        let argv = ["nmcli", "-t", "-f", fields, "device", "show", &iface];
        let Some(out) = run_or_report(&argv, 10.0, &label, "nmcli not installed", errors) else { continue };
        let mut entry = NetConfig::default();
        for line in out.lines() {
            if let Some(dns) = cap(re!(r"^IP4\.DNS\[\d+\]:(.+)"), line) {
                entry.dns_servers.push(dns.trim().to_string());
            } else if let Some(c) = re!(r"^IP4\.ADDRESS\[\d+\]:([\d.]+)/(\d+)").captures(line) {
                entry.ip_address = Some(c[1].to_string());
                let mask = Net::mask(c[2].parse().unwrap_or(24).min(32));
                entry.subnet_mask = Some(Ipv4Addr::from(mask).to_string());
            } else if let Some(gw) = cap(re!(r"^IP4\.GATEWAY:(.+)"), line) {
                entry.gateway = Some(gw.trim().to_string()).filter(|g| !g.is_empty());
            } else if let Some(name) = cap(re!(r"^GENERAL\.CONNECTION:(.+)"), line) {
                entry.connection_name = Some(name.trim().to_string());
            }
        }
        if let Some(connection) = entry.connection_name.clone() {
            entry.ip_assignment_mode = Mode::from(nmcli_mode(&connection, &iface, errors));
        }
        config.insert(iface, json!(entry));
    }
    if config.is_empty() {
        errors.push("nmcli ran but reported no connected devices".into());
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn network_ranges() {
        let net = Net::containing(Ipv4Addr::new(192, 168, 1, 77), 24);
        assert_eq!(net.to_string(), "192.168.1.0/24");
        assert_eq!(net.hosts().len(), 254);
        assert!(!net.is_host(Ipv4Addr::new(192, 168, 1, 255)), "broadcast is not a device");
        assert!(!net.is_host(Ipv4Addr::new(192, 168, 2, 1)));
        assert_eq!(Net::containing(Ipv4Addr::new(10, 0, 0, 5), 32).hosts().len(), 1);
        assert_eq!(Net::containing(Ipv4Addr::new(10, 0, 0, 5), 31).hosts().len(), 2);
        assert_eq!(pool_usage(net, 30)["percent_used"], json!(11.8));
    }

    #[test]
    fn ip_match_is_exact() {
        assert!(!mentions_ip("IPv4 Address : 192.168.1.10", Ipv4Addr::new(192, 168, 1, 1)));
        assert!(mentions_ip("IPv4 Address : 192.168.1.1(Preferred)", Ipv4Addr::new(192, 168, 1, 1)));
    }

    #[test]
    fn windows_gateway_after_ipv6() {
        let block = "Wireless LAN adapter Wi-Fi:\n   IPv4 Address. . . : 192.168.1.5\n   \
                     Default Gateway . . . . . : fe80::1%12\n                               192.168.1.1\n";
        assert_eq!(windows_gateway(block).as_deref(), Some("192.168.1.1"));
        let cfg = parse_windows_network_config(block);
        assert_eq!(cfg["Wi-Fi"]["gateway"], "192.168.1.1");
        assert_eq!(windows_gateway("X:\n   Default Gateway . . . . . : \n"), None);
    }

    #[test]
    fn windows_dns_list_with_ipv6() {
        let out = "Ethernet adapter Ethernet:\n   DNS Servers . . . . . . . . . . . : fe80::1%4\n        fe80::2%4\n        \
                   192.168.1.1\n        8.8.8.8\n   NetBIOS over Tcpip. . . . . . . . : Enabled\n";
        assert_eq!(parse_windows_network_config(out)["Ethernet"]["dns_servers"], json!(["192.168.1.1", "8.8.8.8"]));
    }
}
