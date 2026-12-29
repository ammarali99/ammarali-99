//! Devices on the local network: ARP, vendor, UPnP, mDNS and DHCP servers.

use crate::probes::dns_query;
use crate::util::*;
use roxmltree::{Document, Node};
use serde_json::{Map, Value, json};
use socket2::{Domain, Protocol, Socket, Type};
use std::collections::{BTreeMap, BTreeSet};
use std::net::{IpAddr, Ipv4Addr, SocketAddr, SocketAddrV4, UdpSocket};
use std::sync::LazyLock;
use std::time::{Duration, Instant};

/// IP -> MAC from the OS's ARP table. Finds devices that ignore ping, since
/// every device has to answer ARP to use the network at all.
pub fn arp_table(os: Os) -> BTreeMap<Ipv4Addr, String> {
    if os == Os::Linux {
        let text = std::fs::read_to_string("/proc/net/arp").unwrap_or_default();
        return text
            .lines()
            .skip(1)
            .filter_map(|l| {
                let parts: Vec<&str> = l.split_whitespace().collect();
                let mac = parts.get(3)?.to_uppercase();
                (mac != "00:00:00:00:00:00").then_some((parts[0].parse().ok()?, mac))
            })
            .collect();
    }
    parse_arp_a(&run_quiet(&["arp", "-a"], 30.0).unwrap_or_default())
}

fn parse_arp_a(text: &str) -> BTreeMap<Ipv4Addr, String> {
    // macOS drops leading zeros ("8:0:27:..."), so allow one digit.
    let row = re!(r"(\d{1,3}(?:\.\d{1,3}){3}).*?\b((?:[0-9A-Fa-f]{1,2}[:-]){5}[0-9A-Fa-f]{1,2})\b");
    text.lines()
        .filter_map(|l| {
            let c = row.captures(l)?;
            let octets: Vec<String> = c[2].split([':', '-']).map(|o| format!("{:0>2}", o.to_uppercase())).collect();
            Some((c[1].parse().ok()?, octets.join(":")))
        })
        .collect()
}

/// The IEEE's list of who makes which MAC addresses, sorted by prefix, from
/// the `oui-data` package (see data/oui-data-LICENSE.txt).
static VENDORS: LazyLock<Vec<(&str, &str)>> =
    LazyLock::new(|| include_str!("../data/oui.txt").lines().filter_map(|l| l.split_once('\t')).collect());

/// Brands this app's customers know by a shorter name than the registered one.
const BRANDS: [(&str, &str); 6] = [
    ("tp-link", "TP-Link"),
    ("tenda", "Tenda"),
    ("routerboard", "MikroTik"),
    ("mikrotik", "MikroTik"),
    ("cisco", "Cisco"),
    ("vmware", "VMware (virtual)"),
];

/// Who made the device, from its MAC address. Phones that use a random
/// "private" address have no maker to look up.
pub fn vendor(mac: Option<&str>) -> &'static str {
    let digits: String = mac.unwrap_or("").chars().filter(char::is_ascii_hexdigit).collect();
    // Small makers share a 6-digit block, so try the longer prefixes first.
    let name = [9, 7, 6].into_iter().filter_map(|n| digits.get(..n)).find_map(|prefix| {
        let i = VENDORS.binary_search_by_key(&prefix, |(p, _)| p).ok()?;
        Some(VENDORS[i].1)
    });
    let Some(name) = name else { return "Unknown" };
    let lower = name.to_lowercase();
    BRANDS.iter().find(|(start, _)| lower.starts_with(start)).map_or(name, |(_, brand)| brand)
}

/// The device's name according to the OS resolver.
pub fn hostname(ip: Ipv4Addr) -> Option<String> {
    let name = dns_lookup::lookup_addr(&IpAddr::V4(ip)).ok()?;
    // With no name on record the resolver just echoes the address.
    (name != ip.to_string()).then_some(name)
}

pub fn guess_role(is_gateway: bool, ports: &[u16]) -> &'static str {
    if is_gateway {
        "router/gateway"
    } else if ports.contains(&22) {
        "ssh host"
    } else if ports.iter().any(|p| [80, 443, 8080].contains(p)) {
        "web-admin device"
    } else {
        "end-user device"
    }
}

/// Two devices fighting over one IP show up as its MAC changing between
/// the ARP reads before and after the ping sweep.
pub fn duplicate_ips(os: Os, before: &BTreeMap<Ipv4Addr, String>, after: &BTreeMap<Ipv4Addr, String>) -> Value {
    let conflicts: Vec<Value> = after
        .iter()
        .filter_map(|(ip, mac)| {
            let old = before.get(ip).filter(|old| *old != mac)?;
            Some(json!({"ip": ip, "mac_before": old, "mac_after": mac}))
        })
        .collect();
    let mut kernel_log: Vec<String> = Vec::new();
    if os == Os::Linux {
        // Often needs root; an unreadable log is normal, not an error.
        let log = run_quiet(&["dmesg"], 5.0).unwrap_or_default();
        let lines: Vec<&str> = log.lines().collect();
        let recent = &lines[lines.len().saturating_sub(200)..];
        let hits = recent.iter().filter(|l| l.to_lowercase().contains("duplicate address detected"));
        kernel_log = hits.map(|l| l.trim().to_string()).collect();
    }
    json!({
        "conflicts": conflicts,
        "dmesg_matches": kernel_log,
        "note": "Best-effort only, not a guarantee: this catches a MAC address change for the same IP between two \
                 ARP-table reads taken a few seconds apart (around the ping sweep), plus (Linux only) any \
                 'duplicate address detected' kernel log line still in the dmesg buffer. A duplicate that doesn't \
                 change MAC during that exact window, or whose kernel log entry has since rotated out, will not be \
                 caught.",
    })
}

/// Collects datagrams until `window` has passed.
fn listen(socket: &UdpSocket, window: Duration) -> Vec<(Vec<u8>, SocketAddr)> {
    let deadline = Instant::now() + window;
    let mut received = Vec::new();
    let mut buf = vec![0u8; 9000];
    while let Some(left) = deadline.checked_duration_since(Instant::now()).filter(|d| !d.is_zero()) {
        // Windows refuses a zero timeout, so keep it at a millisecond.
        if socket.set_read_timeout(Some(left.max(Duration::from_millis(1)))).is_err() {
            break;
        }
        match socket.recv_from(&mut buf) {
            Ok((len, from)) => received.push((buf[..len].to_vec(), from)),
            Err(e) => match e.kind() {
                std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut => break,
                // Windows reports an earlier send's ICMP error, or an
                // oversized packet, here. Neither ends the listening.
                _ => std::thread::sleep(Duration::from_millis(5)),
            },
        }
    }
    received
}

/// A UDP socket on a fixed port, shared with any other program using it.
fn shared_udp_socket(port: u16) -> std::io::Result<UdpSocket> {
    let socket = Socket::new(Domain::IPV4, Type::DGRAM, Some(Protocol::UDP))?;
    socket.set_reuse_address(true)?;
    #[cfg(unix)]
    let _ = socket.set_reuse_port(true);
    socket.bind(&SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, port).into())?;
    Ok(socket.into())
}

// ---- UPnP ----------------------------------------------------------------

const UPNP_NS: &str = "urn:schemas-upnp-org:device-1-0";
const LAN_TIMEOUT: Duration = Duration::from_secs(3);

/// Asks the LAN "who speaks UPnP?" and returns the description addresses.
fn ssdp_locations(target: &str) -> Vec<String> {
    let request = format!(
        "M-SEARCH * HTTP/1.1\r\nHOST: 239.255.255.250:1900\r\nMAN: \"ssdp:discover\"\r\nMX: 2\r\nST: {target}\r\n\r\n"
    );
    let Ok(socket) = UdpSocket::bind("0.0.0.0:0") else { return vec![] };
    if socket.send_to(request.as_bytes(), "239.255.255.250:1900").is_err() {
        return vec![];
    }
    let mut locations = Vec::new();
    for (data, _) in listen(&socket, LAN_TIMEOUT) {
        let text = String::from_utf8_lossy(&data);
        if let Some(url) = cap(re!(r"(?im)^LOCATION:\s*(\S+)"), &text)
            && !locations.contains(&url)
        {
            locations.push(url);
        }
    }
    locations
}

/// For devices on the LAN, so never through a proxy.
fn lan_agent() -> ureq::Agent {
    ureq::Agent::config_builder().timeout_global(Some(LAN_TIMEOUT)).proxy(None).build().new_agent()
}

fn fetch_text(url: &str) -> Option<String> {
    lan_agent().get(url).call().ok()?.body_mut().read_to_string().ok()
}

fn child_text(node: Node, name: &str) -> Option<String> {
    let child = node.children().find(|c| c.has_tag_name((UPNP_NS, name)))?;
    Some(child.text().unwrap_or("").to_string())
}

/// "http://192.168.1.1:5000" from a full address.
fn base_url(url: &str) -> Option<String> {
    let uri: ureq::http::Uri = url.parse().ok()?;
    Some(format!("{}://{}", uri.scheme_str()?, uri.authority()?))
}

/// (control URL, service type) of the first service whose type contains one
/// of `wanted`, however deeply it's nested.
fn find_service(doc: &Document, base: &str, wanted: &[&str]) -> Option<(String, String)> {
    doc.descendants().filter(|n| n.has_tag_name((UPNP_NS, "service"))).find_map(|service| {
        let kind = child_text(service, "serviceType")?;
        if !wanted.iter().any(|w| kind.contains(w)) {
            return None;
        }
        let control = child_text(service, "controlURL").filter(|c| !c.is_empty())?;
        let url =
            if control.starts_with("http") { control } else { format!("{base}/{}", control.trim_start_matches('/')) };
        Some((url, kind))
    })
}

/// Calls a UPnP action and returns the values in its reply by name.
fn soap_call(service: &(String, String), action: &str) -> Option<BTreeMap<String, String>> {
    let (url, kind) = service;
    let body = format!(
        "<?xml version=\"1.0\"?><s:Envelope xmlns:s=\"http://schemas.xmlsoap.org/soap/envelope/\" \
         s:encodingStyle=\"http://schemas.xmlsoap.org/soap/encoding/\"><s:Body>\
         <u:{action} xmlns:u=\"{kind}\"></u:{action}></s:Body></s:Envelope>"
    );
    let reply = lan_agent()
        .post(url)
        .header("Content-Type", "text/xml; charset=\"utf-8\"")
        .header("SOAPAction", format!("\"{kind}#{action}\""))
        .send(body)
        .ok()?
        .body_mut()
        .read_to_string()
        .ok()?;
    let doc = Document::parse(&reply).ok()?;
    let leaves = doc.descendants().filter(|n| n.is_element() && !n.children().any(|c| c.is_element()));
    Some(
        leaves
            .filter_map(|n| Some((n.tag_name().name().to_string(), n.text()?.trim().to_string())))
            .filter(|(_, v)| !v.is_empty())
            .collect(),
    )
}

/// Asks the router for its internet-side address, status and traffic over
/// UPnP, which needs no router password. It doesn't offer the DHCP client
/// list or range; those sit behind the router's own login.
pub fn upnp_gateway() -> (Value, Errors) {
    let mut errors = Errors::new();
    let info = query_gateway(&mut errors).unwrap_or_default();
    (Value::Object(info), errors)
}

fn query_gateway(errors: &mut Errors) -> Option<Map<String, Value>> {
    let locations = ssdp_locations("urn:schemas-upnp-org:device:InternetGatewayDevice:1");
    if locations.is_empty() {
        errors.push(
            "No UPnP Internet Gateway Device responded to SSDP discovery (some routers have UPnP turned off by \
             default)"
                .into(),
        );
        return None;
    }
    let described = locations.iter().find_map(|url| {
        let xml = fetch_text(url)?;
        Document::parse(&xml).ok()?;
        Some((base_url(url)?, xml))
    });
    let Some((base, xml)) = described else {
        errors.push(format!("Found {} UPnP device(s) but couldn't fetch/parse their description XML", locations.len()));
        return None;
    };
    let doc = Document::parse(&xml).ok()?;
    let Some(wan) = find_service(&doc, &base, &["WANIPConnection", "WANPPPConnection"]) else {
        errors.push("No WANIPConnection/WANPPPConnection service found in the UPnP device description".into());
        return None;
    };
    let mut info = Map::new();
    info.insert("control_url".into(), json!(wan.0));
    info.insert("service_type".into(), json!(wan.1));

    match soap_call(&wan, "GetExternalIPAddress").and_then(|r| r.get("NewExternalIPAddress").cloned()) {
        Some(ip) => drop(info.insert("external_ip".into(), json!(ip))),
        None => errors.push("GetExternalIPAddress did not return a usable response".into()),
    }
    match soap_call(&wan, "GetStatusInfo") {
        Some(status) if !status.is_empty() => {
            info.insert("connection_status".into(), json!(status.get("NewConnectionStatus")));
            info.insert("uptime_seconds".into(), json!(status.get("NewUptime")));
            info.insert("last_connection_error".into(), json!(status.get("NewLastConnectionError")));
        }
        _ => errors.push("GetStatusInfo did not return a usable response".into()),
    }
    // A bonus not every router offers, so its absence isn't an error.
    if let Some(traffic) = find_service(&doc, &base, &["WANCommonInterfaceConfig"]) {
        for (action, field, key) in [
            ("GetTotalBytesSent", "NewTotalBytesSent", "total_bytes_sent"),
            ("GetTotalBytesReceived", "NewTotalBytesReceived", "total_bytes_received"),
        ] {
            if let Some(value) = soap_call(&traffic, action).and_then(|r| r.get(field).cloned()) {
                info.insert(key.into(), json!(value));
            }
        }
    }
    let notes = sanity_notes(&info);
    info.insert("notes".into(), json!(notes));
    Some(info)
}

/// Whether an address can only exist inside a private network.
fn is_private(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(ip) => {
            let [a, b, c, _] = ip.octets();
            ip.is_private()
                || ip.is_loopback()
                || ip.is_link_local()
                || ip.is_documentation()
                || a == 0
                || a >= 240
                || (a == 198 && (b == 18 || b == 19))
                || (a == 192 && b == 0 && c == 0)
        }
        IpAddr::V6(ip) => ip.is_loopback() || ip.is_unspecified() || ip.is_unique_local() || ip.is_unicast_link_local(),
    }
}

/// Cheap routers often report nonsense over UPnP. Each check here comes
/// from a real Tenda router, and says so in plain words instead of passing
/// the number on as fact.
fn sanity_notes(info: &Map<String, Value>) -> Vec<String> {
    const YEAR: f64 = 365.0 * 24.0 * 3600.0;
    let text = |key: &str| info.get(key).and_then(Value::as_str).map(str::trim);
    let mut notes = Vec::new();
    if let Some(ip) = text("external_ip")
        && ip.parse().is_ok_and(is_private)
    {
        notes.push(format!(
            "external_ip ({ip}) is itself a private address -- a real WAN IP can't be private. This router is behind \
             another router/NAT (double-NAT), common with some FTTH ONT/modem setups. Port forwarding may need to \
             happen on the upstream device instead."
        ));
    }
    if let Some(uptime) = text("uptime_seconds").and_then(|u| u.parse::<u64>().ok())
        && uptime as f64 > 5.0 * YEAR
    {
        let years = round_to(uptime as f64 / YEAR, 1);
        notes.push(format!(
            "uptime_seconds ({uptime}, about {years:?} years) is implausible for a home router -- almost certainly a \
             bug in this router's UPnP firmware, not a real reading."
        ));
    }
    for key in ["total_bytes_sent", "total_bytes_received"] {
        if text(key) == Some("4294967295") {
            notes.push(format!(
                "{key} is exactly 2^32-1 -- the signature of either an overflowed/wrapped 32-bit counter or a \
                 \"not really supported\" sentinel value. Not a reliable measurement."
            ));
        }
    }
    notes
}

/// Every UPnP device on the LAN: TVs, printers, media boxes, routers.
pub fn upnp_devices() -> (Vec<Value>, Errors) {
    let locations = ssdp_locations("ssdp:all");
    if locations.is_empty() {
        return (vec![], vec!["No SSDP devices responded (some routers/devices have UPnP off by default)".into()]);
    }
    let describe = |url: &String| -> Option<Value> {
        let xml = fetch_text(url)?;
        let doc = Document::parse(&xml).ok()?;
        let device = doc.root_element().children().find(|c| c.has_tag_name((UPNP_NS, "device")));
        let field = |name| device.and_then(|d| child_text(d, name));
        let uri: ureq::http::Uri = url.parse().ok()?;
        Some(json!({
            "location": url,
            "ip": uri.host(),
            "device_type": field("deviceType"),
            "friendly_name": field("friendlyName"),
            "manufacturer": field("manufacturer"),
        }))
    };
    let devices: Vec<Value> = parallel_map(&locations, 8, describe).into_iter().flatten().collect();
    let (total, failed) = (locations.len(), locations.len() - devices.len());
    let mut errors = Errors::new();
    if devices.is_empty() {
        errors.push(format!("Found {total} SSDP responder(s) but couldn't fetch/parse any device description XML"));
    } else if failed > 0 {
        errors.push(format!("{failed} of {total} SSDP responder(s) didn't return usable description XML"));
    }
    (devices, errors)
}

// ---- mDNS ----------------------------------------------------------------

/// Reads a DNS name at `offset`, following compression pointers. Returns it
/// with the position just after it in the packet.
fn dns_name(data: &[u8], offset: usize) -> (String, usize) {
    let mut labels: Vec<String> = Vec::new();
    let mut pos = offset;
    let mut after = None;
    // The limit stops a malicious packet from sending us round in circles.
    for _ in 0..128 {
        let Some(&len) = data.get(pos) else { break };
        let len = usize::from(len);
        if len == 0 {
            after.get_or_insert(pos + 1);
            break;
        }
        if len & 0xC0 == 0xC0 {
            let Some(&low) = data.get(pos + 1) else { break };
            after.get_or_insert(pos + 2);
            pos = (len & 0x3F) << 8 | usize::from(low);
            continue;
        }
        let label = &data[pos + 1..data.len().min(pos + 1 + len)];
        labels.push(String::from_utf8_lossy(label).into_owned());
        pos += 1 + len;
    }
    (labels.join("."), after.unwrap_or(pos))
}

#[derive(Default)]
struct MdnsAnswers {
    names: BTreeSet<String>,
    services: BTreeSet<String>,
    txt: Map<String, Value>,
}

/// Adds what one mDNS packet says to `found`. None if it's too short to be
/// a DNS message; a record that doesn't make sense ends the reading early.
fn read_mdns(data: &[u8], found: &mut MdnsAnswers) -> Option<()> {
    let word = |i: usize| Some(usize::from(u16::from_be_bytes([*data.get(i)?, *data.get(i + 1)?])));
    data.get(11)?;
    let questions = word(4)?;
    let records = word(6)? + word(8)? + word(10)?;
    let mut pos = 12;
    for _ in 0..questions {
        pos = dns_name(data, pos).1 + 4;
    }
    for _ in 0..records {
        let (name, at) = dns_name(data, pos);
        let (Some(kind), Some(len)) = (word(at), word(at + 8)) else { break };
        let start = at + 10;
        let Some(value) = data.get(start..start + len) else { break };
        match kind {
            1 if len == 4 => {
                found.names.insert(format!("A:{}.{}.{}.{}", value[0], value[1], value[2], value[3]));
            }
            12 => {
                let target = dns_name(data, start).0;
                if !target.is_empty() {
                    found.services.insert(target);
                }
            }
            16 => {
                let mut rest = value;
                while let Some((&len, tail)) = rest.split_first() {
                    let Some(item) = tail.get(..usize::from(len)) else { break };
                    rest = &tail[usize::from(len)..];
                    let item = String::from_utf8_lossy(item);
                    match item.split_once('=') {
                        Some((k, v)) => drop(found.txt.insert(k.into(), json!(v))),
                        None if !item.is_empty() => drop(found.txt.insert(item.into(), json!(true))),
                        None => {}
                    }
                }
            }
            33 if !name.is_empty() => {
                found.names.insert(name);
            }
            _ => {}
        }
        pos = start + len;
    }
    Some(())
}

/// Devices announcing themselves over mDNS (Bonjour): printers, Apple and
/// Google devices, many smart-home gadgets.
pub fn mdns_devices() -> (Vec<Value>, Errors) {
    const GROUP: Ipv4Addr = Ipv4Addr::new(224, 0, 0, 251);
    let mut errors = Errors::new();
    let socket = match shared_udp_socket(5353) {
        Ok(s) => s,
        Err(e) => return (vec![], vec![format!("could not bind UDP port 5353 for mDNS discovery: {e}")]),
    };
    // Without turning loopback off we'd hear our own question and report
    // this machine as a device.
    let joined =
        socket.join_multicast_v4(&GROUP, &Ipv4Addr::UNSPECIFIED).and_then(|()| socket.set_multicast_loop_v4(false));
    if let Err(e) = joined {
        return (vec![], vec![format!("could not join the mDNS multicast group (224.0.0.251): {e}")]);
    }
    let query = dns_query("_services._dns-sd._udp.local", u16::from_be_bytes(random_bytes()), 12);
    if let Err(e) = socket.send_to(&query, (GROUP, 5353)) {
        return (vec![], vec![format!("could not send the mDNS query: {e}")]);
    }
    let mut by_ip: BTreeMap<IpAddr, MdnsAnswers> = BTreeMap::new();
    for (data, from) in listen(&socket, LAN_TIMEOUT) {
        if read_mdns(&data, by_ip.entry(from.ip()).or_default()).is_none() {
            errors.push(format!(
                "received an mDNS response from {} but couldn't parse its records (malformed/truncated packet) -- \
                 reporting the IP only",
                from.ip()
            ));
        }
    }
    if by_ip.is_empty() {
        errors.push(
            "No mDNS responses received within the discovery window (mDNS may be blocked/filtered, or no \
             Bonjour/Avahi-speaking devices are on the LAN)"
                .into(),
        );
    }
    let devices = by_ip
        .into_iter()
        .map(|(ip, a)| json!({"ip": ip, "names": a.names, "services": a.services, "txt": a.txt}))
        .collect();
    (devices, errors)
}

// ---- DHCP ----------------------------------------------------------------

fn dhcp_discover(xid: u32) -> Vec<u8> {
    let mut p = vec![0u8; 240];
    p[..4].copy_from_slice(&[1, 1, 6, 0]); // request, Ethernet, 6-byte MAC
    p[4..8].copy_from_slice(&xid.to_be_bytes());
    p[10] = 0x80; // please reply by broadcast
    if let Ok(Some(mac)) = mac_address::get_mac_address() {
        p[28..34].copy_from_slice(&mac.bytes());
    }
    p[236..240].copy_from_slice(&[0x63, 0x82, 0x53, 0x63]);
    p.extend([53, 1, 1, 255]); // message type: DISCOVER, end
    p
}

/// The address of the DHCP server that sent this reply to our question, or
/// None if the packet is something else.
fn dhcp_offer_server(packet: &[u8], xid: u32, sender: IpAddr) -> Option<IpAddr> {
    if packet.len() < 240 || packet[0] != 2 || packet[4..8] != xid.to_be_bytes() {
        return None;
    }
    let mut options = &packet[240..];
    while let Some((&code, rest)) = options.split_first() {
        if code == 255 {
            break;
        }
        if code == 0 {
            options = rest;
            continue;
        }
        let Some((&len, rest)) = rest.split_first() else { break };
        let Some(value) = rest.get(..usize::from(len)) else { break };
        if let (54, &[a, b, c, d]) = (code, value) {
            return Some(Ipv4Addr::new(a, b, c, d).into());
        }
        options = &rest[usize::from(len)..];
    }
    Some(sender)
}

/// Asks "who hands out addresses here?". More than one answer usually means
/// a second router was plugged in with its DHCP still on.
pub fn dhcp_servers() -> (Value, Errors) {
    let mut errors = Errors::new();
    let servers = probe_dhcp(&mut errors);
    if servers.is_empty() && errors.is_empty() {
        errors.push(
            "no DHCPOFFER responses seen within the discovery window -- either no DHCP server answered, or \
             broadcast/UDP 67-68 is filtered here; not necessarily a fault"
                .into(),
        );
    }
    (json!({"responding_servers": servers, "count": servers.len()}), errors)
}

fn probe_dhcp(errors: &mut Errors) -> Vec<IpAddr> {
    let socket = match shared_udp_socket(68) {
        Ok(s) => s,
        Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied => {
            errors.push(
                "Could not bind UDP port 68 (a privileged port) -- rogue DHCP server detection needs root/admin on \
                 Linux/macOS. Try running with sudo, or skip this check with --no-dhcp-probe."
                    .into(),
            );
            return vec![];
        }
        Err(e) => {
            errors.push(format!(
                "could not bind UDP port 68: {e} (a real DHCP client already running on this machine may already be \
                 using it)"
            ));
            return vec![];
        }
    };
    let xid = u32::from_be_bytes(random_bytes());
    let sent = socket.set_broadcast(true).and_then(|()| socket.send_to(&dhcp_discover(xid), "255.255.255.255:67"));
    if let Err(e) = sent {
        errors.push(format!("error during DHCP broadcast/listen: {e}"));
        return vec![];
    }
    let mut servers = Vec::new();
    for (data, from) in listen(&socket, Duration::from_millis(2500)) {
        if let Some(server) = dhcp_offer_server(&data, xid, from.ip())
            && !servers.contains(&server)
        {
            servers.push(server);
        }
    }
    servers
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn arp_formats() {
        let windows = "Interface: 192.168.1.5 --- 0xc\n  Internet Address      Physical Address      Type\n  \
                       192.168.1.1           c8-3a-35-11-22-33     dynamic\n";
        let mac =
            "? (192.168.1.1) at c8:3a:35:1:2:33 on en0 ifscope [ethernet]\n? (192.168.1.9) at (incomplete) on en0\n";
        assert_eq!(parse_arp_a(windows)[&Ipv4Addr::new(192, 168, 1, 1)], "C8:3A:35:11:22:33");
        let table = parse_arp_a(mac);
        assert_eq!(table[&Ipv4Addr::new(192, 168, 1, 1)], "C8:3A:35:01:02:33");
        assert_eq!(table.len(), 1);
        assert_eq!(vendor(Some("C8:3A:35:11:22:33")), "Tenda");
    }

    #[test]
    fn sanity_notes_from_the_tenda() {
        let info = json!({
            "external_ip": "192.168.100.2", "uptime_seconds": "838860800", "total_bytes_sent": "4294967295",
        });
        let notes = sanity_notes(info.as_object().unwrap());
        assert_eq!(notes.len(), 3);
        assert!(notes[1].contains("about 26.6 years"));
        let fine = json!({"external_ip": "8.8.4.4", "uptime_seconds": "86400"});
        assert!(sanity_notes(fine.as_object().unwrap()).is_empty());
    }

    #[test]
    fn finds_nested_upnp_service() {
        let xml = format!(
            "<root xmlns=\"{UPNP_NS}\"><device><deviceList><device><serviceList><service>\
             <serviceType>urn:schemas-upnp-org:service:WANIPConnection:1</serviceType>\
             <controlURL>ctl/IPConn</controlURL></service></serviceList></device></deviceList></device></root>"
        );
        let doc = Document::parse(&xml).unwrap();
        let (url, _) = find_service(&doc, "http://192.168.1.1:5000", &["WANIPConnection"]).unwrap();
        assert_eq!(url, "http://192.168.1.1:5000/ctl/IPConn");
    }

    #[test]
    fn mdns_records() {
        let mut packet = vec![0, 0, 0x84, 0, 0, 0, 0, 3, 0, 0, 0, 0];
        let record = |kind: u16, data: &[u8]| {
            let mut r = kind.to_be_bytes().to_vec();
            r.extend([0, 1, 0, 0, 0, 60]);
            r.extend((data.len() as u16).to_be_bytes());
            r.extend(data);
            r
        };
        packet.extend(b"\x04_ipp\x04_tcp\x05local\x00"); // starts at byte 12
        packet.extend(record(12, b"\x07Printer\xC0\x0C"));
        packet.extend(b"\xC0\x0C");
        packet.extend(record(1, &[192, 168, 1, 9]));
        packet.extend(b"\xC0\x0C");
        packet.extend(record(16, b"\x05ty=HP\x04duty"));
        let mut found = MdnsAnswers::default();
        read_mdns(&packet, &mut found).unwrap();
        assert!(found.services.contains("Printer._ipp._tcp.local"));
        assert!(found.names.contains("A:192.168.1.9"));
        assert_eq!(found.txt["ty"], "HP");
        assert_eq!(found.txt["duty"], true);
        // Truncated or looping packets must never panic or hang.
        for cut in 0..packet.len() {
            let _ = read_mdns(&packet[..cut], &mut MdnsAnswers::default());
        }
        assert_eq!(dns_name(b"\xC0\x00", 0).0, "");
    }

    #[test]
    fn dhcp_packets() {
        let mut packet = dhcp_discover(7);
        assert_eq!(packet.len(), 244);
        let sender = IpAddr::from([192, 168, 1, 1]);
        assert_eq!(dhcp_offer_server(&packet, 7, sender), None, "our own request is not an offer");
        packet[0] = 2;
        assert_eq!(dhcp_offer_server(&packet, 7, sender), Some(sender));
        packet.truncate(240);
        packet.extend([0, 54, 4, 10, 0, 0, 1, 255]);
        assert_eq!(dhcp_offer_server(&packet, 7, sender), Some(IpAddr::from([10, 0, 0, 1])));
        assert_eq!(dhcp_offer_server(&packet, 8, sender), None);
    }

    #[test]
    fn vendors() {
        assert!(VENDORS.is_sorted(), "binary search needs a sorted table");
        assert_eq!(vendor(Some("C8:3A:35:01:02:03")), "Tenda");
        assert_eq!(vendor(Some("50:C7:BF:01:02:03")), "TP-Link");
        assert_eq!(vendor(Some("6C:3B:6B:01:02:03")), "MikroTik");
        assert_eq!(vendor(Some("B0:47:BF:01:02:03")), "Samsung Electronics Co.,Ltd");
        assert_eq!(vendor(Some("DA:A1:19:01:02:03")), "Unknown");
        assert_eq!(vendor(None), "Unknown");
    }
}
