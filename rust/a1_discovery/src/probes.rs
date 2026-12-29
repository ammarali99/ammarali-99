//! Active checks: ping, ports, traceroute, and the seven deliberate
//! internet tests. Those seven are tests, not dependencies -- everything
//! else in A1 works with no internet at all.

use crate::util::*;
use serde::Serialize;
use serde_json::{Value, json};
use std::collections::HashSet;
use std::io::Read;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, TcpStream, ToSocketAddrs, UdpSocket};
use std::time::{Duration, Instant};

const INTERNET_TARGETS: [&str; 2] = ["1.1.1.1:443", "8.8.8.8:443"];
const TRACE_TARGET: &str = "1.1.1.1";
const USER_AGENT: &str = concat!("network_discovery-A1/", env!("CARGO_PKG_VERSION"));

/// One ping through the OS tool, which needs no admin rights. Returns the
/// tool's output if the target itself answered.
fn ping_once(os: Os, ip: &str) -> Option<String> {
    let argv = match os {
        Os::Windows => ["ping", "-n", "1", "-w", "1000", ip],
        // -W is milliseconds on macOS, seconds on Linux.
        Os::MacOs => ["ping", "-c", "1", "-W", "1000", ip],
        Os::Linux => ["ping", "-c", "1", "-W", "1", ip],
    };
    let out = run_quiet(&argv, 3.0)?;
    // Windows also reports success for "Destination host unreachable";
    // only a real reply carries a TTL.
    (os != Os::Windows || out.contains("TTL=")).then_some(out)
}

pub fn ping_sweep(os: Os, hosts: &[Ipv4Addr]) -> HashSet<Ipv4Addr> {
    let alive = parallel_map(hosts, 64, |ip| ping_once(os, &ip.to_string()).is_some());
    hosts.iter().zip(alive).filter(|(_, up)| *up).map(|(ip, _)| *ip).collect()
}

/// Packet loss, average delay and jitter to the router over a few pings.
pub fn gateway_latency(os: Os, gateway: Option<&str>) -> Value {
    let Some(gateway) = gateway else {
        return json!({
            "target": null, "sent": 0, "received": 0, "loss_percent": null, "avg_ms": null, "jitter_ms": null,
        });
    };
    const COUNT: usize = 4;
    let replies: Vec<String> = (0..COUNT).filter_map(|_| ping_once(os, gateway)).collect();
    let rtts: Vec<f64> = replies.iter().filter_map(|o| cap_num(re!(r"(?i)time[=<]\s*([\d.]+)\s*ms"), o)).collect();
    let mean = |v: &[f64]| (!v.is_empty()).then(|| round_to(v.iter().sum::<f64>() / v.len() as f64, 1));
    let steps: Vec<f64> = rtts.windows(2).map(|w| (w[1] - w[0]).abs()).collect();
    json!({
        "target": gateway,
        "sent": COUNT,
        "received": replies.len(),
        "loss_percent": round_to((COUNT - replies.len()) as f64 / COUNT as f64 * 100.0, 1),
        "avg_ms": mean(&rtts),
        "jitter_ms": mean(&steps),
    })
}

/// Which of the common service ports accept a connection.
pub fn open_ports(ip: Ipv4Addr) -> Vec<u16> {
    let ports = [22u16, 23, 53, 80, 443, 8080];
    let open = parallel_map(&ports, ports.len(), |port| {
        TcpStream::connect_timeout(&SocketAddr::from((ip, *port)), Duration::from_millis(500)).is_ok()
    });
    ports.into_iter().zip(open).filter(|(_, o)| *o).map(|(p, _)| p).collect()
}

#[derive(Serialize, Debug, PartialEq)]
pub struct Hop {
    pub hop: u32,
    pub ip: Option<String>,
    pub rtts_ms: Vec<f64>,
}

fn parse_hops(text: &str, line_re: &regex::Regex, rtt_re: &regex::Regex) -> Vec<Hop> {
    text.lines()
        .filter_map(|line| {
            let c = line_re.captures(line)?;
            let rest = c[2].trim();
            let silent = rest.starts_with("no reply") || rest.contains("Request timed out");
            let ip = if silent { None } else { cap(re!(r"(\d{1,3}(?:\.\d{1,3}){3})"), rest) };
            let rtts = rtt_re.captures_iter(rest).filter_map(|m| m[1].parse().ok());
            Some(Hop { hop: c[1].parse().ok()?, rtts_ms: if ip.is_some() { rtts.collect() } else { vec![] }, ip })
        })
        .collect()
}

/// Reads hop lines from traceroute, tracert or tracepath.
fn parse_trace(tool: &str, text: &str) -> Vec<Hop> {
    match tool {
        "tracepath" => {
            // It prints a hop twice when it learns something new about it.
            let mut hops = parse_hops(text, re!(r"^\s*(\d+)\??:\s+(.*)$"), re!(r"([\d.]+)ms"));
            hops.iter_mut().for_each(|h| h.rtts_ms.truncate(1));
            hops
        }
        _ => parse_hops(text, re!(r"^\s*(\d+)\s+(.*)$"), re!(r"([\d.]+)\s*ms")),
    }
}

/// The path to `target`, hop by hop, using the OS's own tool.
pub fn traceroute(os: Os, target: Option<&str>) -> (Vec<Hop>, Errors) {
    let Some(target) = target else {
        return (vec![], vec!["no gateway IP to traceroute to".into()]);
    };
    let commands: &[&[&str]] = match os {
        Os::Windows => &[&["tracert", "-d", "-h", "15"]],
        // Minimal Linux systems often have only tracepath.
        Os::Linux => &[&["traceroute", "-n", "-m", "15"], &["tracepath"]],
        Os::MacOs => &[&["traceroute", "-n", "-m", "15"]],
    };
    let mut errors = Errors::new();
    for command in commands {
        let tool = command[0];
        let argv: Vec<&str> = command.iter().copied().chain([target]).collect();
        let text = match run(&argv, 55.0) {
            Ok(out) => out.stdout,
            Err(CmdError::NotFound) => continue,
            Err(CmdError::TimedOut { partial }) => {
                // Silent hops are slow. What was traced so far is still
                // the useful part, so keep it.
                errors.push(format!("{tool} to {target} timed out"));
                partial
            }
            Err(e) => {
                errors.push(e.describe(tool));
                return (vec![], errors);
            }
        };
        let hops = parse_trace(tool, &text);
        if hops.is_empty() && errors.is_empty() {
            errors.push(format!("{tool} ran but no hops were parsed -- output may not match the expected format"));
        }
        return (hops, errors);
    }
    errors.push(match os {
        Os::Linux => "neither traceroute nor tracepath is installed".into(),
        _ => format!("{} not found", commands[0][0]),
    });
    (vec![], errors)
}

fn elapsed_ms(start: Instant) -> f64 {
    round_to(start.elapsed().as_secs_f64() * 1000.0, 1)
}

/// Internet test 1: can we open a connection to a well-known address?
/// Nothing is sent beyond the handshake.
pub fn internet_reachability() -> Value {
    let checks: Vec<Value> = INTERNET_TARGETS
        .iter()
        .map(|target| {
            let start = Instant::now();
            let addr: SocketAddr = target.parse().expect("constant address");
            let ok = TcpStream::connect_timeout(&addr, Duration::from_secs(2)).is_ok();
            json!({"target": target, "reachable": ok, "latency_ms": ok.then(|| elapsed_ms(start))})
        })
        .collect();
    json!({"reachable": checks.iter().any(|c| c["reachable"] == true), "checks": checks})
}

/// A minimal DNS question packet: header plus one question.
pub fn dns_query(hostname: &str, id: u16, qtype: u16) -> Vec<u8> {
    let mut packet = Vec::new();
    for word in [id, 0x0100, 1, 0, 0, 0] {
        packet.extend(word.to_be_bytes());
    }
    for label in hostname.split('.') {
        packet.push(label.len() as u8);
        packet.extend(label.as_bytes());
    }
    packet.push(0);
    packet.extend(qtype.to_be_bytes());
    packet.extend(1u16.to_be_bytes());
    packet
}

/// (response code, number of answers) if this is a reply to our question.
fn dns_reply(data: &[u8], id: u16) -> Option<(u16, u16)> {
    let word = |i: usize| Some(u16::from_be_bytes([*data.get(i)?, *data.get(i + 1)?]));
    data.get(11)?;
    if word(0)? != id {
        return None;
    }
    let flags = word(2)?;
    // A packet that isn't marked as a response can't count as working.
    let answers = if flags & 0x8000 != 0 { word(6)? } else { 0 };
    Some((flags & 0x000F, answers))
}

fn send_and_receive(request: &[u8], server: SocketAddr, timeout: Duration) -> std::io::Result<Vec<u8>> {
    let any: IpAddr = if server.is_ipv4() { Ipv4Addr::UNSPECIFIED.into() } else { Ipv6Addr::UNSPECIFIED.into() };
    let socket = UdpSocket::bind((any, 0))?;
    socket.set_read_timeout(Some(timeout))?;
    socket.send_to(request, server)?;
    let mut buf = vec![0u8; 2048];
    let (len, _) = socket.recv_from(&mut buf)?;
    buf.truncate(len);
    Ok(buf)
}

fn is_timeout(e: &std::io::Error) -> bool {
    matches!(e.kind(), std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut)
}

/// Internet test 2: does each configured DNS server actually resolve names?
/// Asks each one directly, which the OS resolver can't be made to do.
pub fn dns_resolution(servers: &[String]) -> Value {
    let test = |server: &String| -> (Option<f64>, Option<String>) {
        let Ok(ip) = server.split('%').next().unwrap_or("").parse::<IpAddr>() else {
            return (None, Some(format!("not a usable address: {server}")));
        };
        let id = u16::from_be_bytes(random_bytes());
        let start = Instant::now();
        match send_and_receive(&dns_query("example.com", id, 1), (ip, 53).into(), Duration::from_secs(2)) {
            Ok(data) => match dns_reply(&data, id) {
                Some((0, answers)) if answers > 0 => (Some(elapsed_ms(start)), None),
                Some((rcode, answers)) => {
                    (Some(elapsed_ms(start)), Some(format!("responded but rcode={rcode} answers={answers}")))
                }
                None => (None, Some("malformed or mismatched response".into())),
            },
            Err(e) if is_timeout(&e) => (None, Some("timed out".into())),
            Err(e) => (None, Some(e.to_string())),
        }
    };
    let tested: Vec<Value> = servers
        .iter()
        .map(|server| {
            let (latency, error) = test(server);
            json!({"server": server, "working": error.is_none(), "latency_ms": latency, "error": error})
        })
        .collect();
    json!({"any_working": tested.iter().any(|t| t["working"] == true), "servers_tested": tested})
}

/// Internet test 3: where along the way does the connection stop?
pub fn internet_traceroute(os: Os) -> Value {
    let (hops, errors) = traceroute(os, Some(TRACE_TARGET));
    json!({"target": TRACE_TARGET, "hops": hops, "errors": errors})
}

const PMTU_NOTE: &str = "This can't distinguish a true PMTU blackhole (a path silently drops oversized DF-set \
packets instead of returning an explicit ICMP type 3 code 4 'Fragmentation Needed') from a network/firewall that \
filters ICMP outright -- both look identical from ping's output alone.";

/// Internet test 4: do large packets silently vanish on the way out?
pub fn pmtu_blackhole(os: Os) -> Value {
    let mut errors = Errors::new();
    let mut results: Vec<(u32, bool, bool)> = Vec::new(); // size, success, told to fragment
    let mut tested = Vec::new();
    for size in [1400u32, 1450, 1472, 1500] {
        let s = size.to_string();
        let argv: Vec<&str> = match os {
            Os::Windows => vec!["ping", "-f", "-l", &s, "-n", "1", TRACE_TARGET],
            Os::MacOs => vec!["ping", "-D", "-s", &s, "-c", "1", TRACE_TARGET],
            Os::Linux => vec!["ping", "-M", "do", "-s", &s, "-c", "1", TRACE_TARGET],
        };
        let (mut success, mut frag, mut note) = (false, false, None);
        match run(&argv, 6.0) {
            Err(CmdError::NotFound) => {
                errors.push("ping not found".into());
                break;
            }
            Err(CmdError::TimedOut { .. }) => note = Some("timed out".to_string()),
            Err(e) => note = Some(e.describe("ping")),
            Ok(out) => {
                let text = format!("{}{}", out.stdout, out.stderr);
                success = out.ok && re!(r"1 (packets )?received|bytes from|TTL=").is_match(&text);
                if !success {
                    let lower = text.to_lowercase();
                    frag = lower.contains("frag") || lower.contains("message too long");
                    note = text.trim().lines().last().map(str::to_string);
                }
            }
        }
        results.push((size, success, frag));
        tested.push(json!({"size": size, "success": success, "frag_needed_reported": frag, "raw_note": note}));
    }
    json!({
        "target": TRACE_TARGET,
        "sizes_tested": tested,
        "blackhole_suspected": suspect_blackhole(&results),
        "note": PMTU_NOTE,
        "errors": errors,
    })
}

/// Small packets arriving while every large one disappears without an
/// explanation is the signature of a blackhole.
fn suspect_blackhole(results: &[(u32, bool, bool)]) -> Option<bool> {
    let small_ok = results.iter().any(|(size, ok, _)| *size < 1472 && *ok);
    let large: Vec<_> = results.iter().filter(|(size, ..)| *size >= 1472).collect();
    if !small_ok || large.is_empty() {
        None
    } else if large.iter().all(|(_, ok, frag)| !ok && !frag) {
        Some(true)
    } else {
        large.iter().any(|(_, ok, _)| *ok).then_some(false)
    }
}

/// The proxy this machine uses for `scheme` ("http" or "https"), if any,
/// from the settings `system::proxy_config` read. The two are looked up
/// separately: sending the plain-HTTP portal test to an HTTPS-only proxy
/// gets an error back, which looks just like a captive portal.
fn proxy_for(scheme: &str, config: &Value) -> Option<String> {
    let text = |key: &str| config[key].as_str().map(str::trim).filter(|v| !v.is_empty());
    if let Some(url) = text(&format!("{scheme}_proxy")) {
        return Some(url.to_string()); // Linux
    }
    if config["proxy_enabled"] == true {
        // Windows: "host:port", or "http=host:port;https=host:port"
        let server = text("proxy_server")?;
        let own = server.split(';').find_map(|p| p.trim().strip_prefix(scheme)?.strip_prefix('='));
        let address = if server.contains('=') { own? } else { server };
        return Some(if address.contains("://") { address.into() } else { format!("http://{address}") });
    }
    let key = scheme.to_uppercase(); // macOS
    (text(&format!("{key}Enable")) == Some("1")).then_some(())?;
    Some(format!("http://{}:{}", text(&format!("{key}Proxy"))?, text(&format!("{key}Port"))?))
}

/// An HTTP client that uses the machine's own proxy and trusted
/// certificates, as a browser on it would.
fn http_agent(timeout: Duration, proxy: Option<String>) -> ureq::Agent {
    use ureq::tls::{RootCerts, TlsConfig};
    ureq::Agent::config_builder()
        .timeout_global(Some(timeout))
        .proxy(proxy.and_then(|p| ureq::Proxy::new(&p).ok()))
        .user_agent(USER_AGENT)
        .http_status_as_error(false)
        .max_redirects(0)
        .max_redirects_will_error(false)
        .tls_config(TlsConfig::builder().root_certs(RootCerts::PlatformVerifier).build())
        .build()
        .new_agent()
}

/// Internet test 5: is a login page intercepting traffic? This address
/// normally answers 204 with nothing in it. Plain HTTP on purpose, since
/// that's what portals intercept. A redirect is itself the answer, so it
/// isn't followed.
pub fn captive_portal(proxy_config: &Value) -> Value {
    let agent = http_agent(Duration::from_secs(5), proxy_for("http", proxy_config));
    match agent.get("http://connectivitycheck.gstatic.com/generate_204").call() {
        Ok(mut resp) => {
            let status = resp.status().as_u16();
            let mut body = Vec::new();
            let _ = resp.body_mut().as_reader().take(2048).read_to_end(&mut body);
            json!({"portal_detected": status != 204 || !body.is_empty(), "status_code": status, "error": null})
        }
        Err(e) => json!({"portal_detected": false, "status_code": null, "error": format!("request failed: {e}")}),
    }
}

/// Internet test 6: real download speed, from a 2 MB file.
pub fn throughput(proxy_config: &Value) -> Value {
    let agent = http_agent(Duration::from_secs(15), proxy_for("https", proxy_config));
    let start = Instant::now();
    let download = || -> Result<u64, String> {
        let url = "https://speed.cloudflare.com/__down?bytes=2000000";
        let mut resp = agent.get(url).call().map_err(|e| format!("request failed: {e}"))?;
        if !resp.status().is_success() {
            return Err(format!("request failed: HTTP {}", resp.status()));
        }
        let read = std::io::copy(&mut resp.body_mut().as_reader(), &mut std::io::sink());
        read.map_err(|e| format!("download stopped: {e}"))
    };
    let result = download();
    let elapsed = start.elapsed().as_secs_f64();
    let bytes = *result.as_ref().unwrap_or(&0);
    let error = result.err().or_else(|| (bytes == 0).then(|| "downloaded 0 bytes".to_string()));
    json!({
        "mbps": (bytes > 0).then(|| round_to(bytes as f64 * 8.0 / elapsed / 1e6, 2)),
        "bytes_received": bytes,
        "elapsed_s": round_to(elapsed, 3),
        "error": error,
    })
}

const STUN_COOKIE: u32 = 0x2112_A442;

fn stun_request() -> (Vec<u8>, [u8; 12]) {
    let id: [u8; 12] = random_bytes();
    let mut packet = vec![0x00, 0x01, 0x00, 0x00];
    packet.extend(STUN_COOKIE.to_be_bytes());
    packet.extend(id);
    (packet, id)
}

/// Our public address and port from a STUN reply (IPv4 only).
fn stun_reply(data: &[u8], id: &[u8; 12]) -> Option<(Ipv4Addr, u16)> {
    if data.len() < 20 || data[0..2] != [0x01, 0x01] || &data[8..20] != id {
        return None;
    }
    let len = usize::from(u16::from_be_bytes([data[2], data[3]]));
    let mut attrs = &data[20..data.len().min(20 + len)];
    let (mut plain, mut xored) = (None, None);
    while attrs.len() >= 4 {
        let kind = u16::from_be_bytes([attrs[0], attrs[1]]);
        let len = usize::from(u16::from_be_bytes([attrs[2], attrs[3]]));
        let value = &attrs[4..attrs.len().min(4 + len)];
        if value.len() >= 8 && value[1] == 0x01 {
            let port = u16::from_be_bytes([value[2], value[3]]);
            let ip = u32::from_be_bytes([value[4], value[5], value[6], value[7]]);
            match kind {
                0x0020 => xored = Some((Ipv4Addr::from(ip ^ STUN_COOKIE), port ^ (STUN_COOKIE >> 16) as u16)),
                0x0001 => plain = Some((Ipv4Addr::from(ip), port)),
                _ => {}
            }
        }
        // Attributes are padded to a multiple of four bytes.
        attrs = attrs.get(4 + len.next_multiple_of(4)..).unwrap_or(&[]);
    }
    xored.or(plain)
}

/// Internet test 7: our public address, and a coarse guess at the NAT type
/// from whether two servers see the same outside port.
pub fn nat_type() -> Value {
    const SERVERS: [&str; 2] = ["stun.l.google.com:19302", "stun1.l.google.com:19302"];
    // Both questions must leave from the same local port: two sockets
    // would get different outside ports behind any kind of NAT.
    let socket = UdpSocket::bind("0.0.0.0:0");
    let ask = |server: &str| -> Result<(Ipv4Addr, u16), String> {
        let failed = |e: &std::io::Error| match is_timeout(e) {
            true => "STUN request to primary server timed out".to_string(),
            false => format!("STUN request failed: {e}"),
        };
        let socket = socket.as_ref().map_err(failed)?;
        let addr = server
            .to_socket_addrs()
            .map_err(|e| failed(&e))?
            .find(SocketAddr::is_ipv4)
            .ok_or("STUN request failed: the server has no IPv4 address")?;
        let (request, id) = stun_request();
        socket.set_read_timeout(Some(Duration::from_secs(3))).map_err(|e| failed(&e))?;
        socket.send_to(&request, addr).map_err(|e| failed(&e))?;
        let mut buf = [0u8; 2048];
        let (len, _) = socket.recv_from(&mut buf).map_err(|e| failed(&e))?;
        stun_reply(&buf[..len], &id).ok_or_else(|| {
            "STUN server responded but no MAPPED-ADDRESS/XOR-MAPPED-ADDRESS attribute was found".to_string()
        })
    };
    let first = ask(SERVERS[0]);
    let guess = first.as_ref().ok().and_then(|(_, port)| {
        let (_, second) = ask(SERVERS[1]).ok()?;
        Some(if second == *port {
            "cone (same external port seen by two STUN servers -- Full/Restricted/Port-Restricted Cone are \
             indistinguishable from this alone)"
        } else {
            "symmetric (a different external port was allocated per server -- consistent with Symmetric NAT)"
        })
    });
    json!({
        "public_ip": first.as_ref().ok().map(|(ip, _)| ip.to_string()),
        "public_port": first.as_ref().ok().map(|(_, port)| port),
        "server": SERVERS[0],
        "nat_type_guess": guess,
        "error": first.err(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hop(hop: u32, ip: Option<&str>, rtts: &[f64]) -> Hop {
        Hop { hop, ip: ip.map(str::to_string), rtts_ms: rtts.to_vec() }
    }

    #[test]
    fn trace_formats() {
        let unix = "traceroute to 1.1.1.1 (1.1.1.1), 15 hops max\n 1  192.0.2.1  0.177 ms  0.138 ms\n 2  * * *\n";
        assert_eq!(parse_trace("traceroute", unix), [hop(1, Some("192.0.2.1"), &[0.177, 0.138]), hop(2, None, &[])]);
        let windows =
            "  1    <1 ms     1 ms     2 ms  192.168.1.1 \n  2     *        *        *     Request timed out.\n";
        assert_eq!(parse_trace("tracert", windows), [hop(1, Some("192.168.1.1"), &[1.0, 1.0, 2.0]), hop(2, None, &[])]);
        let path = " 1?: [LOCALHOST]                      pmtu 1500\n 1:  192.0.2.1   0.177ms \n 2:  no reply\n";
        assert_eq!(parse_trace("tracepath", path)[1..], [hop(1, Some("192.0.2.1"), &[0.177]), hop(2, None, &[])]);
    }

    #[test]
    fn dns_packets() {
        let q = dns_query("example.com", 0xABCD, 1);
        assert_eq!(&q[12..25], b"\x07example\x03com\x00");
        assert_eq!(dns_reply(&[0xAB, 0xCD, 0x81, 0x80, 0, 1, 0, 2, 0, 0, 0, 0], 0xABCD), Some((0, 2)));
        assert_eq!(dns_reply(&q, 0xABCD), Some((0, 0)), "our own question echoed back is not an answer");
        assert_eq!(dns_reply(&q, 1), None);
    }

    #[test]
    fn stun_xor_address() {
        let (request, id) = stun_request();
        assert_eq!(request.len(), 20);
        let mut reply = vec![0x01, 0x01, 0, 12];
        reply.extend(STUN_COOKIE.to_be_bytes());
        reply.extend(id);
        reply.extend([0x00, 0x20, 0, 8, 0, 1]);
        reply.extend((40000u16 ^ 0x2112).to_be_bytes());
        reply.extend((u32::from(Ipv4Addr::new(203, 0, 113, 7)) ^ STUN_COOKIE).to_be_bytes());
        assert_eq!(stun_reply(&reply, &id), Some((Ipv4Addr::new(203, 0, 113, 7), 40000)));
        for cut in 0..reply.len() {
            let _ = stun_reply(&reply[..cut], &id); // must not panic
        }
    }

    #[test]
    fn proxy_per_scheme() {
        let linux = json!({"http_proxy": null, "https_proxy": "http://p:1"});
        assert_eq!(proxy_for("http", &linux), None);
        assert_eq!(proxy_for("https", &linux).as_deref(), Some("http://p:1"));
        let windows = |server: &str| json!({"proxy_enabled": true, "proxy_server": server});
        assert_eq!(proxy_for("http", &windows("10.0.0.9:8080")).as_deref(), Some("http://10.0.0.9:8080"));
        assert_eq!(proxy_for("https", &windows("http=a:1;https=b:2")).as_deref(), Some("http://b:2"));
        assert_eq!(proxy_for("http", &windows("https=b:2")), None);
        assert_eq!(proxy_for("http", &json!({"proxy_enabled": false, "proxy_server": "a:1"})), None);
        let mac = json!({"HTTPEnable": "1", "HTTPProxy": "c", "HTTPPort": "3128", "HTTPSEnable": "0"});
        assert_eq!(proxy_for("http", &mac).as_deref(), Some("http://c:3128"));
        assert_eq!(proxy_for("https", &mac), None);
    }

    #[test]
    fn blackhole_logic() {
        let ok = (1400, true, false);
        assert_eq!(suspect_blackhole(&[ok, (1472, false, false), (1500, false, false)]), Some(true));
        assert_eq!(suspect_blackhole(&[ok, (1472, true, false), (1500, false, true)]), Some(false));
        assert_eq!(suspect_blackhole(&[ok, (1472, false, true), (1500, false, true)]), None);
        assert_eq!(suspect_blackhole(&[(1400, false, false), (1500, false, false)]), None);
    }
}
