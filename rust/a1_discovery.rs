//! Module A1: offline network discovery.
//!
//! A Rust port of `network_discovery_v0.15.0.py`. The JSON it produces has
//! the same keys in the same order, so A2 reads either version's export.
//! It finds and reports; deciding what's wrong is A2's job.
//!
//! VERSION: 0.22.2
//!
//! CHANGELOG
//! 0.24.0 -- On a phone: tells the router's own "no internet" page from a café's, and measures
//! the download for some seconds if the person said what they pay for.
//! 0.23.0 -- On a phone: the box in front of the router is a part of the scan, and a short look for who is new.
//! 0.22.2 -- A clock that stands before the day on which the app was made is wrong, also without internet
//!           to compare it with. Knows the internet company by its addresses (isp.rs).
//! 0.22.1 -- Only in the app for our tests on an emulator: the question who speaks UPnP can also
//!           go straight to the emulator's router, because an emulator passes on none to everybody.
//! 0.22.0 -- Recognises the router without a password (`router`, see router.rs), and
//!           `--router-check` prints what it found. UPnP devices also tell their
//!           model, and a number made from their unique name. New keys are at the
//!           end, and no rule reads them.
//! 0.21.0 -- Asks the router over UPnP whether its internet side has a wire and a
//!           signal, and what kind of line it is. On a phone: a router that doesn't
//!           answer may just be starting, so it gets up to 90 seconds, and the scan
//!           says whether anything is at its address at all, and whether the phone
//!           itself refuses to send anything there.
//! 0.20.1 -- On a phone: an answer that isn't protected no longer proves that the
//!           internet works or what time it is while Android doubts the network.
//! 0.20.0 -- Runs on an Android phone too (`phone`): what Android says takes the
//!           place of the system's tools, pings need no special rights, and
//!           devices are found by whether they answer. No change on a computer.
//! 0.19.0 -- Safer on networks with hostile or broken devices, and never endless:
//!           a network larger than a /20 is searched only around this computer
//!           and its router, tools are only started from the system's own
//!           folders, a tool's leftover helper isn't waited for, and what other
//!           devices send has limits. UPnP is only read from the device that
//!           answered. Remarks in the hosts file are no longer names, a cut-off
//!           address is no longer a gateway, and a Linux firewall rule for one
//!           address, adapter or kind of packet no longer counts as a block.
//! 0.18.0 -- For the app window: `run_discovery` reports which stage it's in,
//!           and Windows tools no longer flash a black window when the program
//!           that runs them has none.
//!           Docker's firewall chains on Linux are no longer taken for rules on
//!           this computer's own traffic.
//! 0.17.0 -- The vendor table is now the full IEEE list instead of 17 entries
//!           (3 of which were wrong). DNS servers listed below two or more IPv6
//!           ones on Windows are no longer missed. Saving to the cache goes
//!           through the Rust A6.
//! 0.16.0 -- First Rust version. Everything v0.15.0 did, plus fixes for
//!           problems found while porting. They're listed in rust/README.md.

// Other engines load this file too, and none of them uses all of it.
#![allow(dead_code)]

#[path = "a6_cache.rs"]
pub mod a6_cache;
#[path = "isp.rs"]
pub mod isp;
#[path = "router.rs"]
pub mod router;

use a6_cache::to_ascii_json;
use a6_cache::{Cache, DEFAULT_DB, DEFAULT_KEY};
use clap::Parser;
use serde_json::{Value, json};
use std::collections::BTreeSet;
use std::net::Ipv4Addr;
use std::path::PathBuf;
use std::process::ExitCode;
use std::time::{Duration, Instant};
use util::{Errors, Os};

pub const VERSION: &str = "0.24.0";

/// Which optional steps to leave out.
#[derive(Default, Clone, Copy)]
pub struct Skip {
    pub ports: bool,
    pub wifi: bool,
    pub internet: bool,
    pub upnp: bool,
    pub firewall: bool,
    pub dhcp_probe: bool,
    pub mdns: bool,
    pub traceroute: bool,
    pub pmtu: bool,
    pub captive_portal: bool,
    pub throughput: bool,
    /// Only on a phone: the speed in Mbps that the person pays for here. Then the download is measured for
    /// some seconds over several connections, so that it can be compared.
    pub plan: Option<u32>,
    pub nat_type: bool,
    /// Only on a phone: a short look at one problem doesn't need the devices.
    pub devices: bool,
    /// Only on a phone: don't give a silent router time to start.
    pub wait: bool,
    /// Don't find out which router it is.
    pub router: bool,
}

fn warn(errors: &Errors) {
    for e in errors {
        println!("  ! {e}");
    }
}

/// The stages of a scan, in order. Names for a progress display. On a phone there
/// is "starting" too, while it waits for a silent router.
pub const STAGES: [&str; 6] = ["computer", "devices", "wifi", "internet", "firewall", "router"];

/// Unwraps a (result, errors) pair after printing the errors.
fn shown<T>((data, errors): (T, Errors)) -> (T, Errors) {
    warn(&errors);
    (data, errors)
}

/// A value for a progress line: strings without quotes, "?" for nothing.
fn show(v: &Value) -> String {
    match v {
        Value::Null => "?".into(),
        Value::String(s) => s.clone(),
        other => other.to_string(),
    }
}

/// Runs the whole scan, printing progress as it goes, and returns the
/// results in the shape A2 and A6 expect. `stage` is called with each of
/// `STAGES` as it starts.
pub fn run_discovery(os: Os, skip: Skip, stage: &dyn Fn(&'static str)) -> Value {
    stage("computer");
    println!("Detecting local network...");
    let (local_ip, net) = local::local_ip_and_subnet(os);
    let gateway = local::default_gateway(os, local_ip);
    let (dns_servers, dns_errors) = local::dns_servers(os);
    let (ip_mode, ip_mode_errors) = local::ip_assignment_mode(os, local_ip);
    println!("  Local IP: {local_ip} ({ip_mode})");
    println!("  Subnet:   {net}");
    println!("  Gateway:  {}", gateway.as_deref().unwrap_or("not found"));
    println!("  DNS:      {}", if dns_servers.is_empty() { "not found".into() } else { dns_servers.join(", ") });
    warn(&dns_errors);
    warn(&ip_mode_errors);

    let latency = probes::gateway_latency(os, gateway.as_deref());
    if gateway.is_some() {
        println!(
            "  Gateway latency: {}/{} replies, {}% loss, avg {}ms, jitter {}ms",
            latency["received"],
            latency["sent"],
            latency["loss_percent"],
            show(&latency["avg_ms"]),
            show(&latency["jitter_ms"])
        );
    }

    println!("Tracing route to gateway...");
    let (gateway_trace, gateway_trace_errors) = shown(probes::traceroute(os, gateway.as_deref()));

    println!("\nChecking network interfaces...");
    let (interfaces, interface_errors) = shown(interfaces::interface_status(os));
    for i in &interfaces {
        let admin = if i.admin_enabled { "enabled" } else { "DISABLED" };
        let link = match i.connected {
            None => "connected: unknown",
            Some(true) => "connected",
            Some(false) => "not connected",
        };
        let mtu = i.mtu.map_or("?".into(), |m| m.to_string());
        println!("  {:<12} type={:<9} {admin:<10} {link:<16} mtu={mtu}", i.name, i.kind);
    }
    let (net_config, net_config_errors) = shown(local::interface_network_config(os));
    let (link_info, link_info_errors) = shown(interfaces::link_info(os, &interfaces));
    let (extra, _) = shown(system::ipconfig_extra(os));
    let (leases, lease_errors) = shown(system::dhcp_leases(os, &extra, &interfaces));
    let (suffixes, suffix_errors) = shown(system::dns_suffixes(os, &extra));
    let vpn = interfaces::vpn_adapters(os, &interfaces);
    if let Some(list) = vpn.as_array().filter(|l| !l.is_empty()) {
        let names: Vec<String> = list.iter().map(|v| show(&v["name"])).collect();
        println!("  VPN/tunnel interface(s) detected: {}", names.join(", "));
    }
    let (drivers, driver_errors) = shown(interfaces::driver_info(os, &interfaces));

    println!("\nReading routing table...");
    let (routes, route_errors) = shown(system::routing_table(os));
    println!("  {} route(s) found", routes.len());

    let (radio, radio_errors) = wifi::radio_state(os);
    if !radio["hardware"].is_null() || !radio["software"].is_null() {
        println!("  Wi-Fi radio: hardware={} software={}", show(&radio["hardware"]), show(&radio["software"]));
        if radio["software"] == "off" {
            println!(
                "    Wi-Fi is software-disabled -- this is what Airplane Mode or an Fn-key Wi-Fi toggle turns off."
            );
        }
        if radio["hardware"] == "off" {
            println!("    Wi-Fi is hardware-disabled -- check for a physical Wi-Fi switch.");
        }
    }
    warn(&radio_errors);
    let (connection, connection_errors) = shown(wifi::connection_details(os));
    if !connection["ssid"].is_null() {
        println!(
            "  Wi-Fi connected: {} (rx={}Mbps tx={}Mbps)",
            show(&connection["ssid"]),
            show(&connection["rx_rate_mbps"]),
            show(&connection["tx_rate_mbps"])
        );
    }
    let (power_save, power_save_errors) = if os == Os::Linux { shown(wifi::power_save()) } else { (None, vec![]) };

    println!("\nReading hosts file...");
    let (hosts, hosts_errors) = shown(system::hosts_file(os));
    println!("Reading system proxy configuration...");
    let (proxy, proxy_errors) = shown(system::proxy_config(os));

    stage("devices");
    println!("\nPinging subnet (this can take a bit)...");
    let arp_before = lan::arp_table(os);
    // With no network at all the only address left is this machine's own
    // 127.x one, where every address "answers". Nothing real to find there.
    let offline = local_ip.is_loopback();
    if offline {
        println!("  ! This machine isn't connected to any network, so there are no devices to look for.");
    }
    let router_ip = gateway.as_deref().and_then(|g| g.parse().ok());
    let unsearched = net.unsearched(local_ip);
    if let Some(note) = unsearched {
        println!("  ! {note}");
    }
    let alive = probes::ping_sweep(os, &net.sweep_hosts(local_ip, router_ip));

    println!("Reading ARP table...");
    let arp = lan::arp_table(os);
    let duplicates = lan::duplicate_ips(os, &arp_before, &arp);
    let found_any = |key: &str| duplicates[key].as_array().is_some_and(|a| !a.is_empty());
    if found_any("conflicts") || found_any("dmesg_matches") {
        println!("  ! possible duplicate IP address activity detected -- see duplicate_ip in the results");
    }

    let (dhcp, dhcp_errors) = if skip.dhcp_probe {
        (json!({"responding_servers": [], "count": 0}), vec![])
    } else {
        println!("Probing for rogue DHCP servers (broadcast, needs root to bind port 68)...");
        let result = shown(lan::dhcp_servers());
        if result.0["count"] != 0 {
            println!("  DHCP server(s) that responded: {}", result.0["responding_servers"]);
        }
        result
    };

    // Answering ping or appearing in ARP both count: many devices ignore
    // ping, but none can ignore ARP.
    let ips: BTreeSet<_> =
        arp.keys().copied().filter(|ip| !offline && net.is_host(*ip)).chain(alive.iter().copied()).collect();
    let ips: Vec<_> = ips.into_iter().collect();
    println!("Found {} device(s). Gathering details...\n", ips.len());
    // With DNS down every name takes seconds, too long for thousands of devices.
    let names_until = Instant::now() + Duration::from_secs(120);
    let devices: Vec<Value> = util::parallel_map(&ips, 32, |ip| {
        let mac = arp.get(ip).map(String::as_str);
        let ports = if skip.ports { vec![] } else { probes::open_ports(*ip) };
        let is_gateway = gateway.as_deref() == Some(&ip.to_string());
        json!({
            "ip": ip,
            "mac": mac,
            "vendor": lan::vendor(mac),
            "hostname": if Instant::now() < names_until { lan::hostname(*ip) } else { None },
            "responded_to_ping": alive.contains(ip),
            "open_ports": ports,
            "role_guess": lan::guess_role(is_gateway, &ports),
        })
    });
    for d in &devices {
        println!(
            "  {:<15} mac={:<17} vendor={:<20} hostname={:<20} role={}",
            show(&d["ip"]),
            d["mac"].as_str().unwrap_or("unknown"),
            show(&d["vendor"]),
            d["hostname"].as_str().unwrap_or("-"),
            show(&d["role_guess"])
        );
    }
    let mut pool = local::pool_usage(net, devices.len());
    if let Some(note) = unsearched {
        pool["note"] = json!(note);
    }
    println!(
        "\nIP pool usage: {}/{} ({}%) -- across the scanned subnet, not necessarily the router's actual DHCP range",
        pool["used"], pool["total_usable"], pool["percent_used"]
    );

    stage("wifi");
    let (mut networks, mut wifi_errors, mut advice) = (vec![], vec![], json!({}));
    if !skip.wifi {
        println!("\nScanning Wi-Fi networks...");
        (networks, wifi_errors) = shown(wifi::scan_networks(os));
        for n in &networks {
            println!(
                "  {:<32} channel={:<4} signal={:<5} security={}",
                show(&n["ssid"]),
                show(&n["channel"]),
                show(&n["signal"]),
                show(&n["security"])
            );
        }
        advice = wifi::suggest_channel(&networks);
        for (band, info) in advice.as_object().into_iter().flatten() {
            println!(
                "  {band}: use channel {} (congestion by channel: {})",
                info["recommended_channel"], info["congestion_by_channel"]
            );
        }
        if networks.is_empty() && wifi_errors.is_empty() {
            println!("  No Wi-Fi networks found.");
        }
    }

    let (mdns, mdns_errors) = if skip.mdns {
        (vec![], vec![])
    } else {
        println!("\nDiscovering mDNS/Bonjour devices...");
        shown(lan::mdns_devices(Ipv4Addr::UNSPECIFIED))
    };
    for d in &mdns {
        println!("  {:<15} services={}", show(&d["ip"]), d["services"]);
    }

    stage("internet");
    let mut internet = json!({"reachable": null, "checks": []});
    let mut dns_resolution = json!({"servers_tested": [], "any_working": null});
    if !skip.internet {
        println!("\nChecking internet reachability...");
        internet = probes::internet_reachability();
        for c in internet["checks"].as_array().into_iter().flatten() {
            let state = if c["reachable"] == true { "reachable" } else { "NOT reachable" };
            println!("  {:<15} {state} ({}ms)", show(&c["target"]), show(&c["latency_ms"]));
        }
        println!("\nChecking DNS resolution (not just configured -- actually tested)...");
        if dns_servers.is_empty() {
            println!("  No DNS servers were found to test (see the ! line under DNS above).");
        } else {
            dns_resolution = probes::dns_resolution(&dns_servers);
            for s in dns_resolution["servers_tested"].as_array().into_iter().flatten() {
                match s["error"].as_str() {
                    None => println!("  {:<15} working ({}ms)", show(&s["server"]), s["latency_ms"]),
                    Some(e) => println!("  {:<15} NOT working ({e})", show(&s["server"])),
                }
            }
            if internet["reachable"] == true && dns_resolution["any_working"] == false {
                println!(
                    "  Internet is reachable but no configured DNS server is resolving names -- this looks like a \
                     DNS problem, not a general connectivity problem."
                );
            }
        }
    }

    let mut internet_trace = json!({"target": null, "hops": [], "errors": []});
    if !skip.traceroute {
        println!("\nTracing route to the internet...");
        internet_trace = probes::internet_traceroute(os);
        print_errors(&internet_trace);
        println!(
            "  {} hop(s) to {}",
            internet_trace["hops"].as_array().map_or(0, Vec::len),
            show(&internet_trace["target"])
        );
    }

    let mut pmtu = json!({"target": null, "sizes_tested": [], "blackhole_suspected": null, "note": null, "errors": []});
    if !skip.pmtu {
        println!("\nChecking for a PMTU blackhole...");
        pmtu = probes::pmtu_blackhole(os);
        print_errors(&pmtu);
        if pmtu["blackhole_suspected"] == true {
            println!("  ! possible PMTU blackhole suspected (see pmtu_check.note in the results)");
        }
    }

    let mut portal = json!({"portal_detected": false, "status_code": null, "error": null});
    if !skip.captive_portal {
        println!("\nChecking for a captive portal...");
        portal = probes::captive_portal(&proxy);
        match (portal["error"].as_str(), portal["portal_detected"] == true) {
            (Some(e), _) => println!("  ! {e}"),
            (None, true) => println!("  ! captive portal suspected (status {})", portal["status_code"]),
            (None, false) => println!("  No captive portal detected."),
        }
    }

    let mut throughput = json!({"mbps": null, "bytes_received": 0, "elapsed_s": null, "error": null});
    if !skip.throughput {
        println!("\nMeasuring download throughput...");
        throughput = probes::throughput(&proxy);
        match throughput["error"].as_str() {
            Some(e) => println!("  ! {e}"),
            None => println!(
                "  {} Mbps ({} bytes in {}s)",
                throughput["mbps"], throughput["bytes_received"], throughput["elapsed_s"]
            ),
        }
    }

    let mut nat =
        json!({"public_ip": null, "public_port": null, "server": null, "nat_type_guess": null, "error": null});
    if !skip.nat_type {
        println!("\nDiscovering public address via STUN...");
        nat = probes::nat_type();
        match nat["error"].as_str() {
            Some(e) => println!("  ! {e}"),
            None => println!(
                "  Public address: {}:{} (nat_type_guess={})",
                show(&nat["public_ip"]),
                nat["public_port"],
                show(&nat["nat_type_guess"])
            ),
        }
    }

    stage("firewall");
    let (mut rules, mut firewall_errors) = (vec![], vec![]);
    if !skip.firewall {
        println!("\nChecking local firewall rules for DNS/HTTP/HTTPS/DHCP/ICMP blocks...");
        (rules, firewall_errors) = shown(firewall::blocking_rules(os));
        for r in &rules {
            let port = r.port.map(|p| format!(" (port {p})")).unwrap_or_default();
            let what = if r.service == "ALL" { "ALL traffic" } else { &r.service };
            println!("  ! {} blocks {what}{port}", r.name);
        }
        if rules.is_empty() && firewall_errors.is_empty() {
            println!("  No rules blocking DNS/HTTP/HTTPS/DHCP/ICMP found.");
        }
    }

    stage("router");
    let (mut router, mut router_errors) = (json!({}), vec![]);
    let (mut upnp, mut upnp_errors) = (vec![], vec![]);
    if !skip.upnp {
        println!("\nChecking router via UPnP (no credentials needed)...");
        (router, router_errors) = shown(lan::upnp_gateway(router_ip));
        for (label, key) in [
            ("External IP", "external_ip"),
            ("Connection", "connection_status"),
            ("Uptime (s)", "uptime_seconds"),
            ("Bytes sent", "total_bytes_sent"),
            ("Bytes received", "total_bytes_received"),
        ] {
            if let Some(v) = router[key].as_str() {
                println!("  {label}: {v}");
            }
        }
        for note in router["notes"].as_array().into_iter().flatten() {
            println!("  ! {}", show(note));
        }
        println!("\nDiscovering other UPnP/SSDP devices on the LAN...");
        (upnp, upnp_errors) = shown(lan::upnp_devices());
        for d in &upnp {
            println!("  {:<15} {} ({})", show(&d["ip"]), show(&d["friendly_name"]), show(&d["manufacturer"]));
        }
    }
    let mut recognised = Value::Null;
    if let (Some(ip), false) = (router_ip, skip.upnp || skip.router) {
        println!("\nRecognising the router (no password needed)...");
        recognised = router::identify(ip, &json!(upnp));
        let sure = if recognised["certain"] == true { "" } else { " (not certain)" };
        println!("  {} {}{sure}", show(&recognised["brand"]), show(&recognised["model"]));
    }

    println!("\nReading IPv6 status...");
    let (ipv6, ipv6_errors) = shown(system::ipv6_status(os, !offline, &extra));
    println!("  Stack type: {}", show(&ipv6["stack_type"]));
    println!("Checking clock sync status...");
    let (clock, clock_errors) = shown(system::clock_sync(os));
    println!("Dumping DNS cache (best-effort)...");
    let (dns_cache, dns_cache_errors) = shown(system::dns_cache(os));

    // Same keys, same order as v0.15.0. New keys go at the end. In two parts,
    // because json! has a size limit.
    let mut results = json!({
        "local_ip": local_ip,
        "ip_assignment_mode": ip_mode,
        "ip_assignment_errors": ip_mode_errors,
        "subnet": net.to_string(),
        "gateway": gateway,
        "gateway_latency": latency,
        "dns_servers": dns_servers,
        "dns_scan_errors": dns_errors,
        "interfaces": interfaces,
        "interface_scan_errors": interface_errors,
        "interface_network_config": net_config,
        "interface_network_config_errors": net_config_errors,
        "wifi_radio_state": radio,
        "wifi_radio_errors": radio_errors,
        "pool_usage": pool,
        "devices": devices,
        "wifi_networks": networks,
        "wifi_scan_errors": wifi_errors,
        "channel_recommendation": advice,
        "internet": internet,
        "dns_resolution": dns_resolution,
        "firewall_rules": rules,
        "firewall_scan_errors": firewall_errors,
        "upnp_gateway": router,
        "upnp_errors": router_errors,
    });
    let more = json!({
        "gateway_traceroute": gateway_trace,
        "gateway_traceroute_errors": gateway_trace_errors,
        "interface_link_info": link_info,
        "interface_link_info_errors": link_info_errors,
        "dhcp_leases": leases,
        "dhcp_lease_errors": lease_errors,
        "dns_suffix_search_list": suffixes,
        "dns_suffix_search_list_errors": suffix_errors,
        "vpn_interfaces": vpn,
        "driver_info": drivers,
        "driver_info_errors": driver_errors,
        "routing_table": routes,
        "routing_table_errors": route_errors,
        "wifi_connection": connection,
        "wifi_connection_errors": connection_errors,
        "wifi_power_save": power_save,
        "wifi_power_save_errors": power_save_errors,
        "hosts_file": hosts,
        "hosts_file_errors": hosts_errors,
        "system_proxy_config": proxy,
        "system_proxy_config_errors": proxy_errors,
        "arp_table": arp.iter().map(|(ip, mac)| (ip.to_string(), json!(mac))).collect::<serde_json::Map<_, _>>(),
        "duplicate_ip": duplicates,
        "rogue_dhcp_servers": dhcp,
        "rogue_dhcp_servers_errors": dhcp_errors,
        "mdns_devices": mdns,
        "mdns_errors": mdns_errors,
        "internet_traceroute": internet_trace,
        "pmtu_check": pmtu,
        "captive_portal": portal,
        "throughput": throughput,
        "nat_type": nat,
        "upnp_devices": upnp,
        "upnp_devices_errors": upnp_errors,
        "ipv6_status": ipv6,
        "ipv6_status_errors": ipv6_errors,
        "clock_drift": clock,
        "clock_drift_errors": clock_errors,
        "dns_cache": dns_cache,
        "dns_cache_errors": dns_cache_errors,
        "router": recognised,
    });
    if let (Value::Object(results), Value::Object(more)) = (&mut results, more) {
        results.extend(more);
    }
    results
}

fn print_errors(result: &Value) {
    for e in result["errors"].as_array().into_iter().flatten() {
        println!("  ! {}", show(e));
    }
}

/// Small helpers shared by every discovery module: which OS we're on,
/// running OS tools with a timeout, and regex/number shortcuts.
pub mod util {
    use std::io::Read;
    use std::path::PathBuf;
    use std::process::{Command, Stdio};
    use std::sync::mpsc::{Receiver, channel};
    use std::sync::{Arc, Mutex};
    use std::time::{Duration, Instant};

    /// The operating system whose tools we should talk to. Passed around as a
    /// value (not `#[cfg]`) so every parser compiles, and can be tested, on any
    /// machine.
    #[derive(Clone, Copy, PartialEq, Eq, Debug)]
    #[allow(clippy::enum_variant_names)] // MacOs ends in "Os".
    pub enum Os {
        Windows,
        Linux,
        MacOs,
        /// The phone app. Android has no tools to ask: what it tells comes from
        /// the app's own calls, see `phone`. Nothing here takes the Linux way.
        Android,
    }

    impl Os {
        pub fn current() -> Os {
            if cfg!(windows) {
                Os::Windows
            } else if cfg!(target_os = "macos") {
                Os::MacOs
            } else if cfg!(target_os = "android") {
                Os::Android
            } else {
                Os::Linux
            }
        }
    }

    /// What a check says that an app on a phone isn't allowed to do.
    pub const NOT_ON_A_PHONE: &str = "not available on a phone";

    /// Problems worth telling the user about. Nothing in A1 fails silently: a
    /// check that couldn't run says why.
    pub type Errors = Vec<String>;

    /// A regex compiled once and reused.
    macro_rules! re {
        ($pattern:expr) => {{
            static RE: std::sync::LazyLock<regex::Regex> =
                std::sync::LazyLock::new(|| regex::Regex::new($pattern).expect("valid regex"));
            &*RE
        }};
    }
    pub(crate) use re;

    /// First capture group of the first match.
    pub fn cap(re: &regex::Regex, text: &str) -> Option<String> {
        Some(re.captures(text)?.get(1)?.as_str().to_string())
    }

    /// Like `cap`, but only for a whole IPv4 address. A tool that was cut off can
    /// leave "192.".
    pub fn cap_ip(re: &regex::Regex, text: &str) -> Option<String> {
        cap_num::<std::net::Ipv4Addr>(re, text).map(|ip| ip.to_string())
    }

    pub fn cap_num<T: std::str::FromStr>(re: &regex::Regex, text: &str) -> Option<T> {
        cap(re, text)?.parse().ok()
    }

    /// Rounds the way Python's round(x, n) does, so both versions export the
    /// same numbers.
    pub fn round_to(x: f64, places: usize) -> f64 {
        format!("{x:.places$}").parse().unwrap_or(x)
    }

    /// Forgiving integer parse: "72%", " -42.00 " and "7" all work.
    pub fn to_int(value: &str) -> Option<i64> {
        let f: f64 = value.trim().trim_end_matches('%').trim().parse().ok()?;
        f.is_finite().then_some(f as i64)
    }

    /// The text after the first ':' on a line, trimmed.
    pub fn after_colon(line: &str) -> &str {
        line.split_once(':').map_or("", |(_, v)| v.trim())
    }

    pub struct Output {
        pub ok: bool,
        pub stdout: String,
        pub stderr: String,
    }

    impl Output {
        /// What the tool said went wrong: stderr, or stdout if stderr is empty.
        pub fn message(&self) -> String {
            let text = if self.stderr.is_empty() { &self.stdout } else { &self.stderr };
            text.trim().to_string()
        }
    }

    pub enum CmdError {
        NotFound,
        /// Carries whatever the tool had printed before it was stopped.
        TimedOut {
            partial: String,
        },
        Other(String),
    }

    impl CmdError {
        /// `label` is the command as shown to the user.
        pub fn describe(&self, label: &str) -> String {
            match self {
                CmdError::NotFound => format!("{label} not found"),
                CmdError::TimedOut { .. } => format!("{label} timed out"),
                CmdError::Other(e) => format!("{label} could not be run: {e}"),
            }
        }
    }

    /// Windows' own folder of tools. Asked from Windows itself, because anyone
    /// can change the SystemRoot variable.
    #[cfg(windows)]
    pub fn system_folder() -> PathBuf {
        use std::os::windows::ffi::OsStringExt;
        use windows_sys::Win32::System::SystemInformation::GetSystemDirectoryW;
        let mut buf = [0u16; 260];
        // SAFETY: gets a valid buffer and its real length.
        let len = unsafe { GetSystemDirectoryW(buf.as_mut_ptr(), buf.len() as u32) } as usize;
        match buf.get(..len) {
            Some(path) if len > 0 => std::ffi::OsString::from_wide(path).into(),
            _ => r"C:\Windows\System32".into(),
        }
    }

    #[cfg(not(windows))]
    pub fn system_folder() -> PathBuf {
        r"C:\Windows\System32".into()
    }

    /// A tool to run, or None if it isn't installed. The app has admin rights,
    /// so a tool may only come from the system's own folders. In PATH or next to
    /// the app, somebody else could have put a program with the same name.
    #[cfg(windows)]
    fn tool(name: &str) -> Option<Command> {
        let folder = if name == "wmic" { system_folder().join("wbem") } else { system_folder() };
        let path = folder.join(format!("{name}.exe"));
        path.is_file().then(|| Command::new(path))
    }

    /// Android keeps apps away from every network tool but this one.
    #[cfg(target_os = "android")]
    fn tool(name: &str) -> Option<Command> {
        (name == "ping").then(|| Command::new("/system/bin/ping"))
    }

    #[cfg(all(unix, not(target_os = "android")))]
    fn tool(name: &str) -> Option<Command> {
        unsafe extern "C" {
            safe fn geteuid() -> u32;
        }
        // The tests put pretend tools in PATH. What customers get is built
        // without either of these, so there it can't be switched on.
        const FOR_TESTS: bool = cfg!(any(debug_assertions, feature = "self-test"));
        let mut command = Command::new(name);
        if !FOR_TESTS && geteuid() == 0 {
            command.env("PATH", "/usr/sbin:/usr/bin:/sbin:/bin");
        }
        Some(command)
    }

    /// Runs an OS tool, capturing its output, and stops it after `timeout_secs`.
    /// Every program that any engine starts goes through here.
    pub fn run(argv: &[&str], timeout_secs: f64) -> Result<Output, CmdError> {
        let mut command = tool(argv[0]).ok_or(CmdError::NotFound)?;
        no_window(&mut command);
        let mut child = command
            .args(&argv[1..])
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .map_err(|e| match e.kind() {
                std::io::ErrorKind::NotFound => CmdError::NotFound,
                _ => CmdError::Other(e.to_string()),
            })?;

        // Read both pipes on their own threads, so a chatty tool can't block on
        // a full pipe while we wait for it to exit.
        let stdout = drain(child.stdout.take().expect("piped"));
        let stderr = drain(child.stderr.take().expect("piped"));

        let deadline = Instant::now() + Duration::from_secs_f64(timeout_secs);
        let mut pause = Duration::from_millis(1);
        let status = loop {
            match child.try_wait() {
                Ok(Some(status)) => break status,
                Ok(None) if Instant::now() >= deadline => {
                    let _ = child.kill();
                    let _ = child.wait();
                    // A grandchild may still hold the pipe open, so don't join
                    // the reader here -- take what has arrived so far.
                    std::thread::sleep(Duration::from_millis(50));
                    let partial = decode(&stdout.0.lock().unwrap());
                    return Err(CmdError::TimedOut { partial });
                }
                Ok(None) => {
                    std::thread::sleep(pause);
                    pause = (pause * 2).min(Duration::from_millis(20));
                }
                Err(e) => return Err(CmdError::Other(e.to_string())),
            }
        };
        // A helper that the tool left running can keep the pipes open, so this
        // has the same time limit. What the tool itself printed has arrived.
        let until = deadline.max(Instant::now() + Duration::from_millis(200));
        let finish = |(buf, closed): Drain| {
            let _ = closed.recv_timeout(until.saturating_duration_since(Instant::now()));
            decode(&buf.lock().unwrap())
        };
        Ok(Output { ok: status.success(), stdout: finish(stdout), stderr: finish(stderr) })
    }

    /// Without this, Windows opens a black window for every tool that a program
    /// with no console runs. With a console the tool has to share it, because
    /// `decode_raw` relies on both using the same code page.
    #[cfg(windows)]
    fn no_window(command: &mut Command) {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        // SAFETY: takes nothing and only returns a number.
        if unsafe { windows_sys::Win32::System::Console::GetConsoleOutputCP() } == 0 {
            command.creation_flags(CREATE_NO_WINDOW);
        }
    }

    #[cfg(not(windows))]
    fn no_window(_: &mut Command) {}

    /// What was read so far, and a channel that ends with the pipe.
    type Drain = (Arc<Mutex<Vec<u8>>>, Receiver<()>);

    fn drain(mut pipe: impl Read + Send + 'static) -> Drain {
        let buf = Arc::new(Mutex::new(Vec::new()));
        let sink = buf.clone();
        let (open, closed) = channel();
        std::thread::spawn(move || {
            let _open: std::sync::mpsc::Sender<()> = open;
            let mut chunk = [0u8; 8192];
            while let Ok(n) = pipe.read(&mut chunk) {
                if n == 0 {
                    break;
                }
                sink.lock().unwrap().extend_from_slice(&chunk[..n]);
            }
        });
        (buf, closed)
    }

    /// Runs a tool and returns its stdout, or records why it couldn't and
    /// returns None. `label` names the command in messages; `missing` is the
    /// message to use when the tool isn't installed.
    pub fn run_or_report(
        argv: &[&str],
        timeout: f64,
        label: &str,
        missing: &str,
        errors: &mut Errors,
    ) -> Option<String> {
        match run(argv, timeout) {
            Ok(out) if out.ok => Some(out.stdout),
            Ok(out) => {
                errors.push(format!("{label} failed: {}", out.message()));
                None
            }
            Err(CmdError::NotFound) => {
                errors.push(missing.to_string());
                None
            }
            Err(e) => {
                errors.push(e.describe(label));
                None
            }
        }
    }

    /// stdout if the tool ran and succeeded, otherwise None with no message --
    /// only for optional extras whose absence is normal.
    pub fn run_quiet(argv: &[&str], timeout: f64) -> Option<String> {
        run(argv, timeout).ok().filter(|o| o.ok).map(|o| o.stdout)
    }

    fn decode(bytes: &[u8]) -> String {
        decode_raw(bytes).replace("\r\n", "\n").replace('\r', "\n")
    }

    #[cfg(not(windows))]
    fn decode_raw(bytes: &[u8]) -> String {
        String::from_utf8_lossy(bytes).replace('\u{FFFD}', "")
    }

    /// Windows console tools print in the console's code page, not UTF-8, so
    /// an Arabic adapter or Wi-Fi name has to be converted from that.
    #[cfg(windows)]
    fn decode_raw(bytes: &[u8]) -> String {
        use windows_sys::Win32::Globalization::{GetOEMCP, MultiByteToWideChar};
        use windows_sys::Win32::System::Console::GetConsoleOutputCP;
        if bytes.is_ascii() {
            return String::from_utf8_lossy(bytes).into_owned();
        }
        let len = i32::try_from(bytes.len()).unwrap_or(i32::MAX);
        // SAFETY: both calls get a valid pointer/length pair for `bytes`, and
        // `wide` is allocated to exactly the size the first call asked for.
        unsafe {
            let page = match GetConsoleOutputCP() {
                0 => GetOEMCP(),
                cp => cp,
            };
            let needed = MultiByteToWideChar(page, 0, bytes.as_ptr(), len, std::ptr::null_mut(), 0);
            if needed <= 0 {
                return String::from_utf8_lossy(bytes).into_owned();
            }
            let mut wide = vec![0u16; needed as usize];
            MultiByteToWideChar(page, 0, bytes.as_ptr(), len, wide.as_mut_ptr(), needed);
            String::from_utf16_lossy(&wide)
        }
    }

    /// Runs `work` over `items` on up to `workers` threads, keeping the order.
    pub fn parallel_map<T: Sync, R: Send>(items: &[T], workers: usize, work: impl Fn(&T) -> R + Sync) -> Vec<R> {
        let next = std::sync::atomic::AtomicUsize::new(0);
        let done: Mutex<Vec<(usize, R)>> = Mutex::new(Vec::with_capacity(items.len()));
        std::thread::scope(|scope| {
            for _ in 0..workers.min(items.len()) {
                scope.spawn(|| {
                    loop {
                        let i = next.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                        let Some(item) = items.get(i) else { break };
                        let result = work(item);
                        done.lock().unwrap().push((i, result));
                    }
                });
            }
        });
        let mut done = done.into_inner().unwrap();
        done.sort_by_key(|(i, _)| *i);
        done.into_iter().map(|(_, r)| r).collect()
    }

    pub fn random_bytes<const N: usize>() -> [u8; N] {
        let mut buf = [0u8; N];
        getrandom::fill(&mut buf).expect("the OS random source is available");
        buf
    }

    /// Broken input for the tests. The same seed always gives the same input, so
    /// a failure can be repeated.
    #[cfg(test)]
    pub mod broken {
        pub struct Random(pub u64);

        impl Random {
            /// A number below `limit` (xorshift).
            pub fn below(&mut self, limit: usize) -> usize {
                self.0 ^= self.0 << 13;
                self.0 ^= self.0 >> 7;
                self.0 ^= self.0 << 17;
                (self.0 >> 16) as usize % limit.max(1)
            }

            pub fn bytes(&mut self, len: usize) -> Vec<u8> {
                (0..len).map(|_| self.below(256) as u8).collect()
            }

            /// `good` with a few things wrong: cut off, flipped, doubled, taken out or put in.
            pub fn damage(&mut self, good: &[u8]) -> Vec<u8> {
                const ODD: [&[u8]; 12] = [
                    b":",
                    b"\n",
                    b"\0",
                    b"\xff\xfe",
                    b"99999999999999999999999",
                    b"-1",
                    b"\xe2\x80\xae",
                    b" : \n : ",
                    b"\xc0\x0c",
                    b"\xff\xff\xff\xff",
                    "\u{634}\u{628}\u{643}\u{629}".as_bytes(),
                    b"NaN inf 1e999",
                ];
                let mut data = good.to_vec();
                for _ in 0..=self.below(4) {
                    let at = self.below(data.len() + 1);
                    let end = (at + self.below(40)).min(data.len());
                    match self.below(5) {
                        0 => data.truncate(at),
                        1 if at < data.len() => data[at] = self.below(256) as u8,
                        2 => drop(data.drain(at..end)),
                        3 => {
                            let piece = data[at..end].to_vec();
                            data.splice(at..at, piece);
                        }
                        _ => drop(data.splice(at..at, ODD[self.below(ODD.len())].iter().copied())),
                    }
                }
                data
            }

            /// Gives `test` many damaged versions of each text.
            pub fn texts(&mut self, rounds: usize, good: &[&str], test: impl Fn(&str)) {
                for text in good {
                    test(text);
                    for _ in 0..rounds {
                        test(&String::from_utf8_lossy(&self.damage(text.as_bytes())));
                    }
                }
            }
        }
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        /// Some tools leave a helper running that keeps their output open.
        #[test]
        #[cfg(unix)]
        fn a_tool_that_leaves_a_helper_behind_is_not_waited_for() {
            let start = Instant::now();
            let out = run(&["sh", "-c", "sleep 3 & echo hello"], 1.0).ok().unwrap();
            assert!(out.ok && out.stdout.contains("hello"));
            let took = start.elapsed().as_secs_f64();
            assert!(took < 2.0, "waited {took:.1} s for a helper, with a time limit of 1 s");
        }

        #[test]
        fn only_whole_addresses() {
            let re = re!(r"via (\d[\d.]+)");
            for (text, ip) in
                [("via 192.168.1.1 dev", Some("192.168.1.1")), ("via 192.", None), ("via 1.2.3.999", None)]
            {
                assert_eq!(cap_ip(re, text).as_deref(), ip, "{text}");
            }
        }

        #[test]
        fn a_missing_tool_is_not_installed() {
            assert!(matches!(run(&["no-such-tool-here"], 1.0), Err(CmdError::NotFound)));
        }

        /// A program next to the app or in PATH must not be taken for a tool.
        #[test]
        #[cfg(windows)]
        fn windows_tools_come_from_the_system_folder() {
            assert!(system_folder().join("ipconfig.exe").is_file());
            assert!(run(&["ipconfig"], 20.0).is_ok_and(|o| o.ok));
            // In PATH on every Windows, but not in System32.
            assert!(matches!(run(&["explorer"], 1.0), Err(CmdError::NotFound)));
        }

        #[test]
        fn numbers_that_make_no_sense() {
            for (text, number) in [("", None), ("NaN", None), ("inf", None), ("1e999", None), (" -42.0 ", Some(-42))] {
                assert_eq!(to_int(text), number, "{text:?}");
            }
            assert_eq!(to_int("99999999999999999999999"), Some(i64::MAX));
            assert!(round_to(f64::NAN, 1).is_nan() && round_to(f64::INFINITY, 1).is_infinite());
        }
    }
}

/// This machine's own addressing: IP, subnet, gateway, DNS servers,
/// static/DHCP mode, and per-interface configuration.
pub mod local {
    use super::util::*;
    use serde::Serialize;
    use serde_json::{Map, Value, json};
    use std::collections::BTreeSet;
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

        /// The addresses to ping. A /16 has 65 thousand, which would take longer
        /// than a check may, so a network larger than a /20 is only searched
        /// around this computer and its router.
        pub fn sweep_hosts(&self, local_ip: Ipv4Addr, gateway: Option<Ipv4Addr>) -> Vec<Ipv4Addr> {
            if local_ip.is_loopback() || local_ip.is_link_local() {
                return vec![];
            }
            if self.prefix >= 20 {
                return self.hosts();
            }
            let around = [Some(local_ip), gateway].into_iter().flatten().flat_map(|ip| Net::containing(ip, 24).hosts());
            around.filter(|ip| self.is_host(*ip)).collect::<BTreeSet<_>>().into_iter().collect()
        }

        /// What to say if `sweep_hosts` leaves something out.
        pub fn unsearched(&self, local_ip: Ipv4Addr) -> Option<&'static str> {
            if local_ip.is_loopback() {
                None
            } else if local_ip.is_link_local() {
                Some(
                    "This computer gave itself an address because no router gave it one, so the network wasn't \
                     searched. Only devices it already knew are listed.",
                )
            } else {
                (self.prefix < 20).then_some(
                    "This network is very large, so only the part around this computer and its router was searched. \
                     There can be more devices than the ones listed.",
                )
            }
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
            Os::Android => None,
        }
    }

    fn interface_for_ip(os: Os, ip: Ipv4Addr) -> Option<String> {
        match os {
            Os::Windows | Os::Android => None,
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
            Os::Linux => cap_ip(re!(r"default via (\d[\d.]+)"), &run_quiet(&["ip", "route", "show", "default"], 10.0)?),
            Os::MacOs => cap_ip(re!(r"gateway:\s*(\d[\d.]+)"), &run_quiet(&["route", "-n", "get", "default"], 10.0)?),
            Os::Android => None,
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
        if os == Os::Android {
            return (servers, vec![NOT_ON_A_PHONE.into()]);
        }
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
                    servers
                        .extend(re!(r"nameserver\[\d+\]\s*:\s*([\d.]+)").captures_iter(&out).map(|c| c[1].to_string()));
                    if servers.is_empty() {
                        errors.push("scutil --dns ran but no nameserver entries were found".into());
                    }
                }
            }
        }
        let mut unique = Vec::new();
        for s in servers {
            let is_address = s.split('%').next().is_some_and(|ip| ip.parse::<IpAddr>().is_ok());
            if is_address && !unique.contains(&s) {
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
            servers.extend(cap_ip(re!(r":\s*([\d.]+)\s*$"), line));
            return true;
        }
        let address = line.split('%').next().unwrap_or("").parse::<IpAddr>();
        if in_block && matches!(address, Ok(IpAddr::V4(_))) {
            servers.push(line.to_string());
        }
        in_block && address.is_ok()
    }

    fn ipconfig_all(errors: &mut Errors) -> Option<String> {
        run_or_report(
            &["ipconfig", "/all"],
            10.0,
            "ipconfig /all",
            "ipconfig not found (unexpected on Windows)",
            errors,
        )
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
        if os == Os::Android {
            errors.push(NOT_ON_A_PHONE.into());
            return None;
        }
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
                    let Some(ip) = cap_ip(re!(r"IP address:\s*(\d[\d.]*)"), &info) else { continue };
                    let entry = NetConfig {
                        // Only shows DNS typed in by hand, not DHCP-provided.
                        dns_servers: ask("-getdnsservers")
                            .lines()
                            .map(str::trim)
                            .filter(|l| l.parse::<Ipv4Addr>().is_ok())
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
                        subnet_mask: cap_ip(re!(r"Subnet mask:\s*(\d[\d.]*)"), &info),
                        gateway: cap_ip(re!(r"Router:\s*(\d[\d.]*)"), &info),
                        connection_name: Some(service.clone()),
                    };
                    config.insert(device, json!(entry));
                }
                if config.is_empty() {
                    errors.push("networksetup ran but no active hardware ports were found".into());
                }
            }
            Os::Android => errors.push(NOT_ON_A_PHONE.into()),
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
            } else if let Some(ip) = cap_ip(re!(r"IPv4 Address[.\s]*:\s*([\d.]+)"), line) {
                entry.ip_address = Some(ip);
            } else if let Some(mask) = cap_ip(re!(r"Subnet Mask[.\s]*:\s*([\d.]+)"), line) {
                entry.subnet_mask = Some(mask);
            } else if in_gateway_block {
                entry.gateway = cap_ip(re!(r"Default Gateway[.\s]*:\s*([\d.]+)\s*$"), line);
            }
        }
        adapters.into_iter().map(|(name, cfg)| (name, json!(cfg))).collect()
    }

    /// Interfaces NetworkManager reports as connected.
    pub fn nmcli_connected_devices(missing: &str, errors: &mut Errors) -> Option<Vec<String>> {
        let out =
            run_or_report(&["nmcli", "-t", "-f", "DEVICE,STATE", "device"], 10.0, "nmcli device", missing, errors)?;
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
                if let Some(dns) = cap_ip(re!(r"^IP4\.DNS\[\d+\]:\s*([\d.]+)\s*$"), line) {
                    entry.dns_servers.push(dns);
                } else if let Some(ip) = cap_ip(re!(r"^IP4\.ADDRESS\[\d+\]:([\d.]+)/\d+"), line) {
                    entry.ip_address = Some(ip);
                    let prefix = cap_num(re!(r"/(\d+)"), line).unwrap_or(24);
                    let mask = Net::mask(prefix.min(32));
                    entry.subnet_mask = Some(Ipv4Addr::from(mask).to_string());
                } else if let Some(gw) = cap_ip(re!(r"^IP4\.GATEWAY:\s*([\d.]+)\s*$"), line) {
                    entry.gateway = Some(gw);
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
        use super::super::util::broken::Random;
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

        #[test]
        fn large_and_useless_networks_are_not_searched_whole() {
            let ip = |text: &str| text.parse::<Ipv4Addr>().unwrap();
            let sweep = |me: &str, prefix, router: Option<&str>| {
                Net::containing(ip(me), prefix).sweep_hosts(ip(me), router.map(ip))
            };
            assert_eq!(sweep("192.168.1.5", 24, None).len(), 254);
            assert_eq!(sweep("10.5.0.1", 20, Some("10.5.0.2")).len(), 4094);
            assert_eq!(sweep("10.5.0.1", 16, Some("10.5.0.2")).len(), 254);
            let two = sweep("10.5.7.1", 8, Some("10.9.0.1"));
            assert!(two.len() == 508 && two.contains(&ip("10.9.0.1")) && two.contains(&ip("10.5.7.254")));
            // A router outside the network, as with some VPNs.
            assert_eq!(sweep("10.5.7.1", 16, Some("172.16.0.1")).len(), 254);
            assert!(sweep("169.254.7.1", 16, None).is_empty() && sweep("127.0.0.1", 8, None).is_empty());
            let note = |me: &str, prefix| Net::containing(ip(me), prefix).unsearched(ip(me));
            assert!(note("10.5.0.1", 16).is_some() && note("169.254.7.1", 16).is_some());
            assert!(note("10.5.0.1", 20).is_none() && note("127.0.0.1", 8).is_none());
        }

        #[test]
        fn damaged_ipconfig_output() {
            let good = include_str!("tests/a1/fixtures/windows/ipconfig _all.txt");
            let ip = Ipv4Addr::new(192, 168, 1, 5);
            Random(1).texts(400, &[good], |text| {
                for (name, config) in parse_windows_network_config(text) {
                    assert!(!name.is_empty() && config["dns_servers"].is_array(), "{text}");
                }
                for block in unindented_blocks(text) {
                    // The router must never be anything but an address.
                    let gateway = windows_gateway(&block);
                    assert!(gateway.is_none_or(|g| g.parse::<Ipv4Addr>().is_ok()), "{text}");
                    mentions_ip(&block, ip);
                }
                block_with_ip(text, ip);
            });
        }
    }
}

/// Network adapters: on/off state, link speed, VPN detection, drivers.
pub mod interfaces {
    use super::local::{macos_hardware_ports, unindented_blocks};
    use super::util::*;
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
            Os::Android => {
                errors.push(NOT_ON_A_PHONE.into());
                vec![]
            }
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
            Os::Android => return json!([]),
        };
        interfaces
            .iter()
            .filter(|i| pattern.is_match(&i.name))
            .map(|i| json!({"name": i.name, "type": i.kind}))
            .collect()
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
                            "wmic ran but no enabled NICs were parsed -- output may not match the expected format"
                                .into(),
                        );
                    }
                }
            }
            Os::Android => errors.push(NOT_ON_A_PHONE.into()),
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
                if let Some(out) =
                    run_or_report(&argv, 20.0, "wmic path win32_pnpsigneddriver", WMIC_MISSING, &mut errors)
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
            Os::Android => errors.push(NOT_ON_A_PHONE.into()),
        }
        (Value::Object(data), errors)
    }
}

/// Wi-Fi: radio on/off, nearby networks, channel advice, current link.
pub mod wifi {
    use super::util::*;
    use serde_json::{Map, Value, json};

    const NETSH_MISSING: &str = "netsh not found (unexpected on Windows)";
    const NEEDS_ROOT: &str = "Wi-Fi scanning on Linux usually needs root -- try running with sudo.";

    fn windows_wlan_interfaces(errors: &mut Errors) -> Option<String> {
        run_or_report(
            &["netsh", "wlan", "show", "interfaces"],
            10.0,
            "netsh wlan show interfaces",
            NETSH_MISSING,
            errors,
        )
    }

    /// Whether the Wi-Fi radio is switched off, by a physical switch
    /// ("hardware") or by Airplane Mode / an Fn key ("software"). macOS has no
    /// such state, so both stay empty there without an error.
    pub fn radio_state(os: Os) -> (Value, Errors) {
        let mut errors = Errors::new();
        let (mut hardware, mut software) = (None::<String>, None::<String>);
        match os {
            Os::Windows => {
                if let Some(out) = windows_wlan_interfaces(&mut errors) {
                    hardware = cap(re!(r"Hardware\s+(On|Off)"), &out).map(|s| s.to_lowercase());
                    software = cap(re!(r"Software\s+(On|Off)"), &out).map(|s| s.to_lowercase());
                    if hardware.is_none() && software.is_none() {
                        let snippet: Vec<&str> = out.lines().take(12).collect();
                        errors.push(format!(
                            "netsh wlan show interfaces ran but no \"Radio status\" was found -- output format may not \
                         match what this code expects. First lines:\n{}",
                            snippet.join("\n")
                        ));
                    }
                }
            }
            Os::Linux => {
                let missing = "rfkill not installed (install util-linux's rfkill, or try `nmcli radio wifi`)";
                if let Some(out) = run_or_report(&["rfkill", "list"], 10.0, "rfkill list", missing, &mut errors) {
                    let mut in_wifi = false;
                    for line in out.lines() {
                        let lower = line.to_lowercase();
                        let state = || Some(if lower.contains("yes") { "off" } else { "on" }.to_string());
                        if re!(r"^\d+:\s").is_match(line) {
                            in_wifi = ["wlan", "wireless", "wifi"].iter().any(|w| lower.contains(w));
                        } else if in_wifi && line.contains("Soft blocked") {
                            software = state();
                        } else if in_wifi && line.contains("Hard blocked") {
                            hardware = state();
                        }
                    }
                    if hardware.is_none() && software.is_none() {
                        errors.push("rfkill list ran but found no Wi-Fi radio entry".into());
                    }
                }
            }
            Os::MacOs => {}
            Os::Android => errors.push(NOT_ON_A_PHONE.into()),
        }
        (json!({"hardware": hardware, "software": software}), errors)
    }

    pub(super) fn freq_to_channel(freq: &str) -> Option<i64> {
        let f = to_int(freq)?;
        match f {
            2484 => Some(14),
            2412..=2472 => Some((f - 2412) / 5 + 1),
            5000..=5895 => Some((f - 5000) / 5),
            5955..=7115 => Some((f - 5950) / 5),
            _ => None,
        }
    }

    /// Nearby Wi-Fi networks. macOS can only report the connected one.
    pub fn scan_networks(os: Os) -> (Vec<Value>, Errors) {
        let mut errors = Errors::new();
        let networks = match os {
            Os::Windows => scan_windows(&mut errors),
            // nmcli first (no root needed), then the older tools.
            Os::Linux => [scan_nmcli, scan_iw, scan_iwlist]
                .iter()
                .map(|scan| scan(&mut errors))
                .find(|found| !found.is_empty())
                .unwrap_or_default(),
            Os::MacOs => scan_macos(&mut errors),
            Os::Android => {
                errors.push(NOT_ON_A_PHONE.into());
                vec![]
            }
        };
        (networks, errors)
    }

    fn scan_windows(errors: &mut Errors) -> Vec<Value> {
        let argv = ["netsh", "wlan", "show", "networks", "mode=bssid"];
        let Some(out) = run_or_report(&argv, 20.0, "netsh", NETSH_MISSING, errors) else {
            if errors.last().is_some_and(|e| e.to_lowercase().contains("powered down")) {
                errors.push(
                    "The Wi-Fi adapter is turned off -- check the physical Wi-Fi switch/function key, Airplane mode, \
                 or enable the adapter in Windows network adapter settings. (See the interface status list above \
                 -- Wi-Fi should show as DOWN there too.)"
                        .into(),
                );
            }
            return vec![];
        };
        if out.trim().is_empty() {
            errors.push("netsh returned no output -- is Wi-Fi turned on?".into());
        }
        let mut networks: Vec<Value> = Vec::new();
        for line in out.lines().map(str::trim) {
            if line.starts_with("SSID") {
                networks.push(json!({"ssid": after_colon(line), "channel": null, "signal": null}));
                continue;
            }
            let Some(current) = networks.last_mut() else { continue };
            if line.starts_with("Signal") {
                current["signal"] = json!(to_int(after_colon(line)));
            } else if line.starts_with("Authentication") {
                current["security"] = json!(after_colon(line));
            } else if re!(r"^Channel\s*:").is_match(line) {
                // Exact label: Windows 11 also prints "Channel Utilization".
                current["channel"] = json!(to_int(after_colon(line)));
            }
        }
        networks
    }

    /// Splits nmcli's terse output on ':' while honouring its "\:" escapes.
    fn split_nmcli(line: &str) -> Vec<String> {
        let mut parts = vec![String::new()];
        let mut chars = line.chars().peekable();
        while let Some(c) = chars.next() {
            match c {
                '\\' if chars.peek() == Some(&':') => {
                    chars.next();
                    parts.last_mut().unwrap().push(':');
                }
                ':' => parts.push(String::new()),
                _ => parts.last_mut().unwrap().push(c),
            }
        }
        parts
    }

    fn scan_nmcli(errors: &mut Errors) -> Vec<Value> {
        let argv = ["nmcli", "-t", "-f", "SSID,SIGNAL,CHAN,SECURITY", "dev", "wifi", "list", "--rescan", "yes"];
        let Some(out) = run_or_report(&argv, 20.0, "nmcli", "nmcli not installed", errors) else { return vec![] };
        out.lines()
            .map(split_nmcli)
            .filter(|p| p.len() >= 4 && !p[0].is_empty())
            .map(|p| {
                let security = if p[3].is_empty() { "Open" } else { &p[3] };
                json!({"ssid": p[0], "signal": to_int(&p[1]), "channel": to_int(&p[2]), "security": security})
            })
            .collect()
    }

    /// The first Wi-Fi interface `iw` knows about.
    pub fn iw_interface(errors: &mut Errors) -> Option<String> {
        let out = run_or_report(&["iw", "dev"], 10.0, "iw dev", "iw not installed", errors)?;
        let name = cap(re!(r"Interface (\S+)"), &out);
        if name.is_none() {
            errors.push("iw dev found no wireless interface".into());
        }
        name
    }

    fn scan_iw(errors: &mut Errors) -> Vec<Value> {
        let Some(iface) = iw_interface(errors) else { return vec![] };
        let label = format!("iw dev {iface} scan");
        let Some(out) = run_or_report(&["iw", "dev", &iface, "scan"], 25.0, &label, "iw not installed", errors) else {
            let last = errors.last().map(|e| e.to_lowercase()).unwrap_or_default();
            if last.contains("not permitted") || last.contains("denied") {
                errors.push(NEEDS_ROOT.into());
            }
            return vec![];
        };
        if out.trim().is_empty() {
            errors.push(format!("{label} returned no output"));
        }
        let mut networks: Vec<Value> = Vec::new();
        for raw in out.lines() {
            if raw.starts_with("BSS ") {
                networks.push(json!({
                    "ssid": null, "channel": null, "signal": null, "security": "Open", "wps_enabled": false,
                }));
                continue;
            }
            let Some(current) = networks.last_mut() else { continue };
            let line = raw.trim();
            if line.starts_with("freq:") {
                current["channel"] = json!(freq_to_channel(after_colon(line)));
            } else if line.starts_with("signal:") {
                current["signal"] = json!(to_int(&after_colon(line).replace("dBm", "")));
            } else if line.starts_with("SSID:") {
                current["ssid"] = json!(Some(after_colon(line)).filter(|s| !s.is_empty()).unwrap_or("(hidden)"));
            } else if line.starts_with("RSN:") || line.starts_with("WPA:") {
                current["security"] = json!("WPA/WPA2");
            } else if line.starts_with("WPS:") {
                current["wps_enabled"] = json!(true);
            }
        }
        networks
    }

    fn scan_iwlist(errors: &mut Errors) -> Vec<Value> {
        let missing = "iwlist not installed (install wireless-tools, or use NetworkManager for nmcli)";
        let Some(out) = run_or_report(&["iwlist", "scan"], 25.0, "iwlist scan", missing, errors) else {
            if errors.last().is_some_and(|e| e.to_lowercase().contains("not permitted")) {
                errors.push(NEEDS_ROOT.into());
            }
            return vec![];
        };
        let mut networks: Vec<Value> = Vec::new();
        for line in out.lines().map(str::trim) {
            if line.starts_with("Cell") {
                networks.push(json!({"ssid": null, "channel": null, "signal": null, "security": "Open"}));
                continue;
            }
            let Some(current) = networks.last_mut() else { continue };
            if line.starts_with("ESSID") {
                let ssid = after_colon(line).trim_matches('"');
                current["ssid"] = json!(if ssid.is_empty() { "(hidden)" } else { ssid });
            } else if line.contains("Signal level") {
                if let Some(s) = cap_num::<i64>(re!(r"Signal level[=:](-?\d+)"), line) {
                    current["signal"] = json!(s);
                }
            } else if line.starts_with("Channel:") {
                current["channel"] = json!(to_int(after_colon(line)));
            } else if line.contains("Encryption key:on") {
                current["security"] = json!("WEP/WPA");
            }
        }
        networks
    }

    fn scan_macos(errors: &mut Errors) -> Vec<Value> {
        let argv = ["networksetup", "-listallhardwareports"];
        let missing = "networksetup not found (unexpected on macOS)";
        let Some(ports) = run_or_report(&argv, 10.0, "networksetup -listallhardwareports", missing, errors) else {
            return vec![];
        };
        let iface = cap(re!(r"Hardware Port: Wi-Fi\nDevice: (\w+)"), &ports).unwrap_or_else(|| "en0".into());
        let argv = ["networksetup", "-getairportnetwork", &iface];
        let Some(out) = run_or_report(&argv, 10.0, "networksetup", missing, errors) else { return vec![] };
        match cap(re!(r"Current Wi-Fi Network:\s*(.+)"), &out) {
            Some(ssid) => vec![json!({
                "ssid": ssid.trim(), "channel": null, "signal": null,
                "note": "current network only -- Apple removed the nearby-scan tool (airport) from recent macOS \
                         versions, this is a platform limit",
            })],
            None => {
                errors.push("Not currently connected to Wi-Fi (macOS can only report the connected network)".into());
                vec![]
            }
        }
    }

    /// How much a network disturbs its neighbours, 0 to 1. Readings are dBm
    /// (negative) or a percentage, depending on the tool. Unknown counts as 0.5.
    fn signal_weight(signal: Option<i64>) -> f64 {
        match signal {
            None => 0.5,
            Some(s) if s < 0 => ((s as f64 + 90.0) / 60.0).clamp(0.0, 1.0),
            Some(s) => (s as f64 / 100.0).clamp(0.0, 1.0),
        }
    }

    /// The least crowded channel per band. 2.4GHz only ever suggests 1, 6 or
    /// 11, the three that don't overlap; a network in between counts partly
    /// against both neighbours.
    pub fn suggest_channel(networks: &[Value]) -> Value {
        let seen: Vec<(i64, f64)> = networks
            .iter()
            .filter_map(|n| Some((n["channel"].as_i64()?, signal_weight(n["signal"].as_i64()))))
            .collect();
        let mut advice = Map::new();
        let mut advise = |band: &str, scores: Vec<(i64, f64)>| {
            let best = scores.iter().fold(scores[0], |best, s| if s.1 < best.1 { *s } else { best }).0;
            let by_channel: Map<String, Value> = scores.iter().map(|(c, s)| (c.to_string(), json!(s))).collect();
            advice.insert(band.into(), json!({"recommended_channel": best, "congestion_by_channel": by_channel}));
        };

        if seen.iter().any(|(c, _)| (1..=14).contains(c)) {
            let score = |channel: i64| {
                let near = seen.iter().filter(|(c, _)| (1..=14).contains(c));
                near.map(|(c, w)| (5 - (c - channel).abs()).max(0) as f64 / 5.0 * w).sum::<f64>()
            };
            advise("2.4ghz", [1, 6, 11].map(|c| (c, round_to(score(c), 2))).to_vec());
        }
        if seen.iter().any(|(c, _)| *c >= 36) {
            // Channels that never need radar detection, always safe to suggest.
            let mut scores = [36, 40, 44, 48, 149, 153, 157, 161].map(|c| (c, 0.0)).to_vec();
            for (channel, weight) in seen.iter().filter(|(c, _)| *c >= 36) {
                match scores.iter_mut().find(|(c, _)| c == channel) {
                    Some(s) => s.1 = round_to(s.1 + weight, 2),
                    None => scores.push((*channel, round_to(*weight, 2))),
                }
            }
            advise("5ghz", scores);
        }
        Value::Object(advice)
    }

    /// Speed, signal and noise of the Wi-Fi network we're connected to.
    pub fn connection_details(os: Os) -> (Value, Errors) {
        let mut errors = Errors::new();
        let mut data = json!({
            "ssid": null, "signal_percent": null, "signal_dbm": null, "noise_dbm": null,
            "rx_rate_mbps": null, "tx_rate_mbps": null, "radio_type": null, "channel": null,
        });
        let text = |re, t: &str| json!(cap(re, t).map(|s| s.trim().to_string()));
        let int = |re, t: &str| json!(cap_num::<i64>(re, t));
        let float = |re, t: &str| json!(cap_num::<f64>(re, t));
        match os {
            Os::Windows => {
                let Some(out) = windows_wlan_interfaces(&mut errors) else { return (data, errors) };
                data["ssid"] = text(re!(r"(?m)^[ \t]*SSID[ \t]*:[ \t]*(.+)$"), &out);
                data["signal_percent"] = int(re!(r"Signal\s*:\s*(\d+)%"), &out);
                data["rx_rate_mbps"] = float(re!(r"Receive rate \(Mbps\)\s*:\s*([\d.]+)"), &out);
                data["tx_rate_mbps"] = float(re!(r"Transmit rate \(Mbps\)\s*:\s*([\d.]+)"), &out);
                data["radio_type"] = text(re!(r"Radio type\s*:\s*(.+)"), &out);
                data["channel"] = int(re!(r"(?m)^\s*Channel\s*:\s*(\d+)"), &out);
                if data["ssid"].is_null() {
                    errors.push(
                    "netsh wlan show interfaces ran but no SSID was parsed -- likely not currently connected to Wi-Fi"
                        .into(),
                );
                }
            }
            Os::Linux => {
                let Some(iface) = iw_interface(&mut errors) else { return (data, errors) };
                let label = format!("iw dev {iface} link");
                let argv = ["iw", "dev", &iface, "link"];
                let Some(out) = run_or_report(&argv, 10.0, &label, "iw not installed", &mut errors) else {
                    return (data, errors);
                };
                if out.contains("Not connected") {
                    errors.push("iw dev link reports not currently connected to Wi-Fi".into());
                    return (data, errors);
                }
                data["ssid"] = text(re!(r"SSID:\s*(.+)"), &out);
                data["signal_dbm"] = int(re!(r"signal:\s*(-?\d+)\s*dBm"), &out);
                data["rx_rate_mbps"] = float(re!(r"rx bitrate:\s*([\d.]+)"), &out);
                data["tx_rate_mbps"] = float(re!(r"tx bitrate:\s*([\d.]+)"), &out);
                data["channel"] = json!(cap(re!(r"freq:\s*(\d+)"), &out).and_then(|f| freq_to_channel(&f)));
                // Many drivers don't report noise; it then just stays empty.
                if let Some(survey) = run_quiet(&["iw", "dev", &iface, "survey", "dump"], 10.0) {
                    data["noise_dbm"] = int(re!(r"(?s)in use.*?noise:\s*(-?\d+)\s*dBm"), &survey);
                }
            }
            Os::MacOs => {
                let argv = ["system_profiler", "SPAirPortDataType"];
                let missing = "system_profiler not found (unexpected on macOS)";
                let label = "system_profiler SPAirPortDataType";
                let Some(out) = run_or_report(&argv, 15.0, label, missing, &mut errors) else { return (data, errors) };
                let block = re!(r"(?s)Current Network Information:\s*\n\s*(.+?):\s*\n(.*?)(?:\n\S|\z)");
                let Some(c) = block.captures(&out) else {
                    errors.push(
                        "system_profiler ran but no 'Current Network Information' block was found -- likely not \
                     currently connected to Wi-Fi"
                            .into(),
                    );
                    return (data, errors);
                };
                data["ssid"] = json!(c[1].trim());
                let block = &c[2];
                data["radio_type"] = text(re!(r"PHY Mode:\s*(\S+)"), block);
                data["signal_dbm"] = int(re!(r"Signal / Noise:\s*(-?\d+)\s*dBm\s*/\s*-?\d+\s*dBm"), block);
                data["noise_dbm"] = int(re!(r"Signal / Noise:\s*-?\d+\s*dBm\s*/\s*(-?\d+)\s*dBm"), block);
                data["tx_rate_mbps"] = float(re!(r"(?:Tx|Transmit) Rate:\s*([\d.]+)"), block);
                data["channel"] = int(re!(r"Channel:\s*(\d+)"), block);
            }
            Os::Android => errors.push(NOT_ON_A_PHONE.into()),
        }
        (data, errors)
    }

    /// Wi-Fi power saving, "on" or "off". Linux only: neither Windows nor macOS
    /// exposes it per adapter through a clean tool.
    pub fn power_save() -> (Option<String>, Errors) {
        let mut errors = Errors::new();
        let Some(iface) = iw_interface(&mut errors) else { return (None, errors) };
        let label = format!("iw dev {iface} get power_save");
        let argv = ["iw", "dev", &iface, "get", "power_save"];
        let Some(out) = run_or_report(&argv, 10.0, &label, "iw not installed", &mut errors) else {
            return (None, errors);
        };
        let state = cap(re!(r"Power save:\s*(\w+)"), &out).map(|s| s.to_lowercase());
        if state.is_none() {
            errors.push("iw dev get power_save ran but no 'Power save' line was found".into());
        }
        (state, errors)
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        #[test]
        fn nmcli_escapes() {
            assert_eq!(split_nmcli(r"My\:Net:70:6:WPA2"), ["My:Net", "70", "6", "WPA2"]);
        }

        #[test]
        fn channel_advice() {
            let nets = [json!({"channel": 1, "signal": 90}), json!({"channel": 3, "signal": -42})];
            let advice = suggest_channel(&nets);
            assert_eq!(advice["2.4ghz"]["recommended_channel"], 11);
            assert!(advice.get("5ghz").is_none());
            assert_eq!(suggest_channel(&[json!({"channel": null})]), json!({}));
        }

        #[test]
        fn frequencies() {
            assert_eq!(freq_to_channel("2437"), Some(6));
            assert_eq!(freq_to_channel("5180.0"), Some(36));
            assert_eq!(freq_to_channel("5955"), Some(1));
            assert_eq!(freq_to_channel("900"), None);
        }

        #[test]
        fn odd_channels_and_escapes() {
            let nets: Vec<Value> = [i64::MIN, -1, 0, 1, 14, 15, 35, 36, i64::MAX]
                .iter()
                .flat_map(|c| [i64::MIN, 0, i64::MAX].map(|s| json!({"channel": c, "signal": s})))
                .collect();
            let advice = suggest_channel(&nets);
            assert!([1, 6, 11].iter().any(|c| advice["2.4ghz"]["recommended_channel"] == *c));
            for odd in [r"", r"\\", r"\\:", r":::", r"\:\:\:", "شبكة\\:1:2:3"] {
                assert!(!split_nmcli(odd).is_empty());
            }
            assert_eq!(freq_to_channel("1e300"), None);
        }
    }
}

/// Devices on the local network: ARP, vendor, UPnP, mDNS and DHCP servers.
pub mod lan {
    use super::probes::dns_query;
    use super::util::*;
    use roxmltree::{Document, Node, ParsingOptions};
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
        if os == Os::Android {
            return BTreeMap::new(); // Closed for apps, so no MAC addresses on a phone.
        }
        // Without -n, macOS looks up a name for every entry, which can take
        // minutes after sweeping a large network. Windows never does.
        let flag = if os == Os::MacOs { "-an" } else { "-a" };
        parse_arp_a(&run_quiet(&["arp", flag], 30.0).unwrap_or_default())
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
        LazyLock::new(|| OUI.lines().filter_map(|l| l.split_once('\t')).collect());

    #[cfg(not(target_os = "android"))]
    const OUI: &str = include_str!("data/oui.txt");
    /// Android hides every MAC address, so there it would be 1.7 MB of nothing.
    #[cfg(target_os = "android")]
    const OUI: &str = "";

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

    /// The device's name according to the OS resolver, which has no time limit
    /// of its own: with DNS down it can take half a minute per device.
    pub fn hostname(ip: Ipv4Addr) -> Option<String> {
        let (send, receive) = std::sync::mpsc::channel();
        std::thread::spawn(move || send.send(dns_lookup::lookup_addr(&IpAddr::V4(ip))));
        let name = receive.recv_timeout(Duration::from_secs(5)).ok()?.ok()?;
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

    /// Collects datagrams until `window` has passed, or until there are so many
    /// that somebody must be flooding the network.
    fn listen(socket: &UdpSocket, window: Duration) -> Vec<(Vec<u8>, SocketAddr)> {
        let deadline = Instant::now() + window;
        let mut received = Vec::new();
        let mut bytes = 0;
        let mut buf = vec![0u8; 9000];
        while received.len() < 1000
            && bytes < 2_000_000
            && let Some(left) = deadline.checked_duration_since(Instant::now()).filter(|d| !d.is_zero())
        {
            // Windows refuses a zero timeout, so keep it at a millisecond.
            if socket.set_read_timeout(Some(left.max(Duration::from_millis(1)))).is_err() {
                break;
            }
            match socket.recv_from(&mut buf) {
                Ok((len, from)) => {
                    bytes += len;
                    received.push((buf[..len].to_vec(), from));
                }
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

    /// For one whole UPnP check, however many devices answer.
    const UPNP_TIME: Duration = Duration::from_secs(15);

    /// Only in the app for our tests on an emulator, and only while the door for them is open
    /// (`close_wifi_of_emulator` in phone.rs): the emulator's router is asked at its address too.
    #[cfg(feature = "test-server")]
    pub static ASKS_EMULATORS_ROUTER: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

    /// Asks the LAN "who speaks UPnP?" and returns who answered, with the address
    /// of its description.
    fn ssdp_locations(target: &str) -> Vec<(Ipv4Addr, String)> {
        let request = format!(
            "M-SEARCH * HTTP/1.1\r\nHOST: 239.255.255.250:1900\r\nMAN: \"ssdp:discover\"\r\nMX: 2\r\nST: {target}\r\n\r\n"
        );
        let Ok(socket) = UdpSocket::bind("0.0.0.0:0") else { return vec![] };
        if socket.send_to(request.as_bytes(), "239.255.255.250:1900").is_err() {
            return vec![];
        }
        #[cfg(feature = "test-server")]
        if ASKS_EMULATORS_ROUTER.load(std::sync::atomic::Ordering::SeqCst) {
            let _ = socket.send_to(request.as_bytes(), "10.0.2.2:1900");
        }
        read_ssdp(&listen(&socket, LAN_TIMEOUT))
    }

    /// Anyone on the network can answer, so a device may only point to itself:
    /// otherwise it could have this computer open any address it likes. At most
    /// 32 answers count, 2 from each device.
    fn read_ssdp(packets: &[(Vec<u8>, SocketAddr)]) -> Vec<(Ipv4Addr, String)> {
        let mut locations: Vec<(Ipv4Addr, String)> = Vec::new();
        for (data, from) in packets {
            let text = String::from_utf8_lossy(data);
            let Some(url) = cap(re!(r"(?im)^LOCATION:\s*(\S+)"), &text) else { continue };
            let Some(ip) = lan_host(&url).filter(|ip| IpAddr::V4(*ip) == from.ip()) else { continue };
            let from_it = locations.iter().filter(|(other, _)| *other == ip);
            if locations.len() < 32 && from_it.clone().count() < 2 && !from_it.clone().any(|(_, known)| *known == url) {
                locations.push((ip, url));
            }
        }
        locations
    }

    /// The device in an address like "http://192.168.1.1:5000/desc.xml". None if
    /// it's anything but plain HTTP to an IPv4 address, which is all UPnP uses.
    fn lan_host(url: &str) -> Option<Ipv4Addr> {
        let uri: ureq::http::Uri = url.parse().ok()?;
        (uri.scheme_str() == Some("http")).then_some(())?;
        uri.host()?.parse().ok()
    }

    /// For devices on the LAN, so never through a proxy, and never on to another
    /// address. None if the time is up.
    fn lan_agent(until: Instant) -> Option<ureq::Agent> {
        let left = until.checked_duration_since(Instant::now())?.min(LAN_TIMEOUT);
        let config = ureq::Agent::config_builder().timeout_global(Some(left)).max_redirects(0).proxy(None);
        Some(config.build().new_agent())
    }

    /// A reply's text. Real ones are a few KB.
    fn short_text(mut reply: ureq::http::Response<ureq::Body>) -> Option<String> {
        reply.body_mut().with_config().limit(128 * 1024).lossy_utf8(true).read_to_string().ok()
    }

    fn fetch_text(url: &str, until: Instant) -> Option<String> {
        short_text(lan_agent(until)?.get(url).call().ok()?)
    }

    /// Reads XML from a device. A small file with thousands of namespaces would
    /// take gigabytes of memory, so one that's nothing like a real one is refused.
    fn parse_xml(text: &str) -> Option<Document<'_>> {
        if text.matches("xmlns").count() > 100 {
            return None;
        }
        Document::parse_with_options(text, ParsingOptions { nodes_limit: 5000, ..Default::default() }).ok()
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
    /// of `wanted`, however deeply it's nested. It has to be on the same device.
    fn find_service(doc: &Document, base: &str, wanted: &[&str]) -> Option<(String, String)> {
        doc.descendants().filter(|n| n.has_tag_name((UPNP_NS, "service"))).find_map(|service| {
            let kind = child_text(service, "serviceType")?;
            if !wanted.iter().any(|w| kind.contains(w)) {
                return None;
            }
            let control = child_text(service, "controlURL").filter(|c| !c.is_empty())?;
            let url =
                if control.contains("://") { control } else { format!("{base}/{}", control.trim_start_matches('/')) };
            (lan_host(&url)? == lan_host(base)?).then_some((url, kind))
        })
    }

    /// Calls a UPnP action and returns the values in its reply by name.
    fn soap_call(service: &(String, String), action: &str, until: Instant) -> Option<BTreeMap<String, String>> {
        let (url, kind) = service;
        let body = format!(
            "<?xml version=\"1.0\"?><s:Envelope xmlns:s=\"http://schemas.xmlsoap.org/soap/envelope/\" \
         s:encodingStyle=\"http://schemas.xmlsoap.org/soap/encoding/\"><s:Body>\
         <u:{action} xmlns:u=\"{kind}\"></u:{action}></s:Body></s:Envelope>"
        );
        let reply = lan_agent(until)?
            .post(url)
            .header("Content-Type", "text/xml; charset=\"utf-8\"")
            .header("SOAPAction", format!("\"{kind}#{action}\""))
            .send(body)
            .ok()?;
        let reply = short_text(reply)?;
        let doc = parse_xml(&reply)?;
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
    pub fn upnp_gateway(router: Option<Ipv4Addr>) -> (Value, Errors) {
        let mut errors = Errors::new();
        let info = query_gateway(router, &mut errors).unwrap_or_default();
        (Value::Object(info), errors)
    }

    fn query_gateway(router: Option<Ipv4Addr>, errors: &mut Errors) -> Option<Map<String, Value>> {
        let until = Instant::now() + UPNP_TIME;
        let mut locations = ssdp_locations("urn:schemas-upnp-org:device:InternetGatewayDevice:1");
        if locations.is_empty() {
            errors.push(
                "No UPnP Internet Gateway Device responded to SSDP discovery (some routers have UPnP turned off by \
             default)"
                    .into(),
            );
            return None;
        }
        // Another device could make up a story about the internet connection. A
        // router with several addresses can also end up here, so it's no alarm.
        locations.retain(|(ip, _)| router.is_none_or(|r| r == *ip));
        if locations.is_empty() {
            errors.push("Only devices other than the router answered over UPnP, so they weren't asked".into());
            return None;
        }
        let described = locations.iter().find_map(|(_, url)| {
            let xml = fetch_text(url, until)?;
            parse_xml(&xml)?;
            Some((base_url(url)?, xml))
        });
        let Some((base, xml)) = described else {
            errors.push(format!(
                "Found {} UPnP device(s) but couldn't fetch/parse their description XML",
                locations.len()
            ));
            return None;
        };
        let doc = parse_xml(&xml)?;
        let Some(wan) = find_service(&doc, &base, &["WANIPConnection", "WANPPPConnection"]) else {
            errors.push("No WANIPConnection/WANPPPConnection service found in the UPnP device description".into());
            return None;
        };
        let mut info = Map::new();
        info.insert("control_url".into(), json!(wan.0));
        info.insert("service_type".into(), json!(wan.1));

        match soap_call(&wan, "GetExternalIPAddress", until).and_then(|r| r.get("NewExternalIPAddress").cloned()) {
            Some(ip) => drop(info.insert("external_ip".into(), json!(ip))),
            None => errors.push("GetExternalIPAddress did not return a usable response".into()),
        }
        match soap_call(&wan, "GetStatusInfo", until) {
            Some(status) if !status.is_empty() => {
                info.insert("connection_status".into(), json!(status.get("NewConnectionStatus")));
                info.insert("uptime_seconds".into(), json!(status.get("NewUptime")));
                info.insert("last_connection_error".into(), json!(status.get("NewLastConnectionError")));
            }
            _ => errors.push("GetStatusInfo did not return a usable response".into()),
        }
        // A bonus not every router offers, so its absence isn't an error.
        if let Some(traffic) = find_service(&doc, &base, &["WANCommonInterfaceConfig"]) {
            read_internet_side(&traffic, until, &mut info);
        }
        let notes = sanity_notes(&info);
        info.insert("notes".into(), json!(notes));
        Some(info)
    }

    /// The router's internet side: its wire, the kind of line, and the traffic.
    fn read_internet_side(service: &(String, String), until: Instant, info: &mut Map<String, Value>) {
        for (action, fields) in [
            ("GetTotalBytesSent", &[("NewTotalBytesSent", "total_bytes_sent")][..]),
            ("GetTotalBytesReceived", &[("NewTotalBytesReceived", "total_bytes_received")]),
            // Last, so that a slow router doesn't lose its traffic numbers over it.
            (
                "GetCommonLinkProperties",
                &[("NewPhysicalLinkStatus", "link_status"), ("NewWANAccessType", "access_type")],
            ),
        ] {
            let reply = soap_call(service, action, until).unwrap_or_default();
            for (field, key) in fields {
                if let Some(value) = reply.get(*field) {
                    info.insert((*key).into(), json!(value));
                }
            }
        }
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
            IpAddr::V6(ip) => {
                ip.is_loopback() || ip.is_unspecified() || ip.is_unique_local() || ip.is_unicast_link_local()
            }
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

    /// Names that come with the free programs in cheap routers. Thousands of routers have them, so they tell nothing.
    fn is_everyones(udn: &str) -> bool {
        const SHIPPED: [&str; 4] = [
            "12342409-1234-1234-5678-ee1234cc5678",
            "fc4ec57e-b051-11db-88f8-0060085db3f6",
            "75802409-bccb-40e7-8e6c-fa095ecce13e",
            "00000000-0000-0000-0000-000000000000",
        ];
        let udn = udn.trim().to_lowercase();
        SHIPPED.contains(&udn.strip_prefix("uuid:").unwrap_or(&udn))
    }

    /// The first 16 hex digits of the SHA-256.
    fn short_hash(text: &str) -> String {
        use sha2::{Digest, Sha256};
        Sha256::digest(text).iter().take(8).map(|b| format!("{b:02x}")).collect()
    }

    /// Every UPnP device on the LAN: TVs, printers, media boxes, routers.
    pub fn upnp_devices() -> (Vec<Value>, Errors) {
        let until = Instant::now() + UPNP_TIME;
        let locations = ssdp_locations("ssdp:all");
        if locations.is_empty() {
            return (vec![], vec!["No SSDP devices responded (some routers/devices have UPnP off by default)".into()]);
        }
        let describe = |(ip, url): &(Ipv4Addr, String)| -> Option<Value> {
            let xml = fetch_text(url, until)?;
            let doc = parse_xml(&xml)?;
            let device = doc.root_element().children().find(|c| c.has_tag_name((UPNP_NS, "device")));
            let field = |name| device.and_then(|d| child_text(d, name));
            Some(json!({
                "location": url,
                "ip": ip,
                "device_type": field("deviceType"),
                "friendly_name": field("friendlyName"),
                "manufacturer": field("manufacturer"),
                "model_name": field("modelName").map(|name| super::router::clean(&name)),
                "model_number": field("modelNumber").map(|number| super::router::clean(&number)),
                // The name itself can hold the hardware address.
                "udn_hash": field("UDN").filter(|udn| !is_everyones(udn)).map(|udn| short_hash(&udn)),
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
        let mut size = 0;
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
            // Longer names than this don't exist.
            size += 1 + len;
            if size > 255 {
                break;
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

    /// Far more than a real device has. Without a limit, one that keeps making up
    /// names could fill the memory and the report.
    const MOST_NAMES: usize = 50;

    fn add_name(names: &mut BTreeSet<String>, name: String) {
        if names.len() < MOST_NAMES && !name.is_empty() {
            names.insert(name);
        }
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
                    add_name(&mut found.names, format!("A:{}.{}.{}.{}", value[0], value[1], value[2], value[3]));
                }
                12 => add_name(&mut found.services, dns_name(data, start).0),
                16 => {
                    let mut rest = value;
                    while found.txt.len() < MOST_NAMES
                        && let Some((&len, tail)) = rest.split_first()
                    {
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
                33 => add_name(&mut found.names, name),
                _ => {}
            }
            pos = start + len;
        }
        Some(())
    }

    /// Devices announcing themselves over mDNS (Bonjour): printers, Apple and
    /// Google devices, many smart-home gadgets.
    ///
    /// `from` is this device's address on the network to ask. Unspecified lets
    /// the system choose, but a phone would choose mobile data if it prefers that.
    pub fn mdns_devices(from: Ipv4Addr) -> (Vec<Value>, Errors) {
        const GROUP: Ipv4Addr = Ipv4Addr::new(224, 0, 0, 251);
        let mut errors = Errors::new();
        let socket = match shared_udp_socket(5353) {
            Ok(s) => s,
            Err(e) => return (vec![], vec![format!("could not bind UDP port 5353 for mDNS discovery: {e}")]),
        };
        // Without turning loopback off we'd hear our own question and report
        // this machine as a device.
        let joined = socket.join_multicast_v4(&GROUP, &from).and_then(|()| socket.set_multicast_loop_v4(false));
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
                let error = format!(
                    "received an mDNS response from {} but couldn't parse its records (malformed/truncated packet) -- \
                 reporting the IP only",
                    from.ip()
                );
                if !errors.contains(&error) {
                    errors.push(error);
                }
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
        use super::super::util::broken::Random;
        use super::*;

        #[test]
        fn arp_formats() {
            let windows = "Interface: 192.168.1.5 --- 0xc\n  Internet Address      Physical Address      Type\n  \
                       192.168.1.1           c8-3a-35-11-22-33     dynamic\n";
            let mac = "? (192.168.1.1) at c8:3a:35:1:2:33 on en0 ifscope [ethernet]\n? (192.168.1.9) at (incomplete) on en0\n";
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

        /// Anyone on the network can send these packets.
        #[test]
        fn hostile_packets() {
            let mut random = Random(2);
            let sender = IpAddr::from([192, 168, 1, 1]);
            let mut offer = dhcp_discover(7);
            offer[0] = 2;
            offer.truncate(240);
            offer.extend([53, 1, 2, 54, 4, 10, 0, 0, 1, 255]);
            let mdns = b"\0\0\x84\0\0\x01\0\x02\0\0\0\0\x04_ipp\x04_tcp\x05local\0\0\x0c\0\x01\xc0\x0c\0\x0c\0\x01\0\0\0\x3c\0\x0a\
                \x07Printer\xc0\x0c\xc0\x0c\0\x10\0\x01\0\0\0\x3c\0\x06\x05ty=HP";
            for round in 0..3000 {
                let noise = random.below(600);
                let noise = random.bytes(noise);
                for packet in [noise, random.damage(mdns)] {
                    let mut found = MdnsAnswers::default();
                    assert_eq!(read_mdns(&packet, &mut found).is_some(), packet.len() >= 12);
                    for at in [0, 12, packet.len(), packet.len() + 1, usize::MAX / 2] {
                        assert!(dns_name(&packet, at).0.len() <= 128 * 192 * 3);
                    }
                }
                let packet = random.damage(&offer);
                let server = dhcp_offer_server(&packet, 7, sender);
                assert!(round > 0 || server.is_none() || server.unwrap().is_ipv4());
            }
            // Names that point at themselves, at each other, and past the end.
            for loops in [&b"\xc0\x00"[..], b"\xc0\x02\xc0\x00", b"\x01a\xc0\x00", b"\xff\xff", b"\xc0", b"\x3f"] {
                assert!(dns_name(loops, 0).0.len() < 1000);
            }
            // Many records that each follow a long loop must not take long.
            let mut packet = vec![0, 0, 0x84, 0, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 63];
            packet.extend([b'a'; 63]);
            packet.extend([0xc0, 12]);
            while packet.len() < 9000 {
                packet.extend([0xc0, 12, 0, 12, 0, 1, 0, 0, 0, 1, 0, 2, 0xc0, 12]);
            }
            let start = Instant::now();
            read_mdns(&packet, &mut MdnsAnswers::default());
            assert!(start.elapsed() < Duration::from_secs(5));
        }

        #[test]
        fn malformed_upnp_descriptions() {
            let good = format!(
                "<?xml version=\"1.0\"?><root xmlns=\"{UPNP_NS}\"><device><friendlyName>Ro&amp;uter</friendlyName>\
                 <serviceList><service><serviceType>urn:schemas-upnp-org:service:WANIPConnection:1</serviceType>\
                 <controlURL>/ctl/IPConn</controlURL></service></serviceList></device></root>"
            );
            let read = |xml: &str| -> Option<(String, String)> {
                let doc = parse_xml(xml)?;
                find_service(&doc, "http://192.168.1.1", &["WANIPConnection"])
            };
            assert_eq!(read(&good).unwrap().0, "http://192.168.1.1/ctl/IPConn");
            Random(3).texts(2000, &[&good], |xml| drop(read(xml)));
            let empty = good.replace("/ctl/IPConn", "");
            assert_eq!(read(&empty), None, "a service without an address can't be asked");
            // Entities that grow without end ("billion laughs").
            let bomb = "<!DOCTYPE x [<!ENTITY a \"aaaaaaaaaa\"><!ENTITY b \"&a;&a;&a;&a;&a;&a;&a;&a;&a;&a;\"><!ENTITY c \
                        \"&b;&b;&b;&b;&b;&b;&b;&b;&b;&b;\"><!ENTITY d \"&d;&c;&c;&c;\">]>";
            assert_eq!(read(&good.replace("<?xml version=\"1.0\"?>", bomb).replace("&amp;", "&d;")), None);
            for url in ["", "http://", "192.168.1.1", "http://[::1", "\u{202E}", "http://a b/"] {
                assert_eq!(base_url(url), None, "{url:?}");
            }
        }

        /// 1.4 MB of this took 3 GB of memory.
        #[test]
        fn xml_made_to_waste_memory_is_refused() {
            let start = Instant::now();
            let names: String = (0..3000).map(|i| format!("<a xmlns:n{i}=\"u\">")).collect();
            assert!(parse_xml(&format!("{names}{}", "</a>".repeat(3000))).is_none());
            assert!(parse_xml(&format!("<r>{}</r>", "<a/>".repeat(6000))).is_none());
            assert!(parse_xml(&format!("<r>{}</r>", "<a/>".repeat(4000))).is_some());
            assert!(parse_xml(&format!("{}{}", "<a>".repeat(4000), "</a>".repeat(4000))).is_some());
            assert!(start.elapsed() < Duration::from_secs(2));
        }

        #[test]
        fn a_upnp_device_can_only_point_to_itself() {
            let answer = |from: [u8; 4], url: &str| {
                let text = format!("HTTP/1.1 200 OK\r\nLocation: {url}\r\nST: x\r\n\r\n");
                (text.into_bytes(), SocketAddr::from((from, 1900)))
            };
            let router = [192, 168, 1, 1];
            for (url, fine) in [
                ("http://192.168.1.1:5000/desc.xml", true),
                ("http://192.168.1.2/desc.xml", false),
                ("https://192.168.1.1/desc.xml", false),
                ("http://router.lan/desc.xml", false),
                ("http://192.168.1.1@192.168.1.2/", false),
                ("http://127.0.0.1/", false),
                ("file:///etc/passwd", false),
                ("/desc.xml", false),
            ] {
                assert_eq!(read_ssdp(&[answer(router, url)]).len(), usize::from(fine), "{url}");
            }
            let mut packets: Vec<_> = (0..9).map(|i| answer(router, &format!("http://192.168.1.1/{i}"))).collect();
            packets.insert(0, packets[0].clone());
            assert_eq!(read_ssdp(&packets).iter().map(|l| &l.1[19..]).collect::<Vec<_>>(), ["0", "1"]);
            packets.extend((0..99).map(|i| answer([10, 0, 0, i], &format!("http://10.0.0.{i}/"))));
            assert_eq!(read_ssdp(&packets).len(), 32);

            for (control, fine) in [
                ("/ctl", true),
                ("ctl", true),
                ("//10.0.0.9/ctl", true), // stays on the router: http://192.168.1.1/10.0.0.9/ctl
                ("http://192.168.1.1:80/ctl", true),
                ("http://10.0.0.9/ctl", false),
                ("https://192.168.1.1/ctl", false),
                ("http://example.com/ctl", false),
            ] {
                let xml = format!(
                    "<root xmlns=\"{UPNP_NS}\"><service><serviceType>WANIPConnection</serviceType>\
                     <controlURL>{control}</controlURL></service></root>"
                );
                let service = find_service(&parse_xml(&xml).unwrap(), "http://192.168.1.1:5000", &["WANIPConnection"]);
                assert_eq!(service.is_some(), fine, "{control}");
                assert!(service.is_none_or(|(url, _)| lan_host(&url) == Some(router.into())));
            }
        }

        /// What answers in the place of the test page while there's no internet.
        #[test]
        fn who_shows_the_page_in_between() {
            use super::super::probes::is_answered_by;
            use std::io::{Read, Write};
            let router = Ipv4Addr::new(127, 0, 0, 9);
            let (to, page) = (
                |to: &str| format!("HTTP/1.1 302 Found\r\nLocation: {to}\r\n"),
                |text: &str| {
                    format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{text}", text.len())
                },
            );
            for (answer, by_router) in [
                (to("http://127.0.0.9/error.html"), true),
                (to("http://127.0.0.9:8080/?wan=off"), true),
                (to("http://10.5.50.1/login"), false),
                (to("https://pay.company.example/renew?from=127.0.0.9"), false),
                (to("/index.html"), false),
                (page("<script>window.location.href = 'http://127.0.0.9/main.html';</script>"), true),
                (page("<script>top.location.replace(\"http://127.0.0.9/\")</script>"), true),
                (page("<meta http-equiv=refresh content='0; URL=http://127.0.0.9/noInternet.htm'>"), true),
                (page("<form action=http://127.0.0.9/login>Your room number</form>"), false),
                (page("<a href='http://127.0.0.9/'>here</a>"), false),
                (page("<title>TP-LINK</title> Check your cable"), true),
                ("nonsense".into(), false),
            ] {
                let server = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
                let at = format!("http://{}/generate_204", server.local_addr().unwrap());
                let said = answer.clone();
                let it = std::thread::spawn(move || {
                    let (mut stream, _) = server.accept().unwrap();
                    let _ = stream.read(&mut [0; 2000]);
                    let end =
                        if said.contains("\r\n\r\n") { "" } else { "Content-Length: 0\r\nConnection: close\r\n\r\n" };
                    let _ = stream.write_all(format!("{said}{end}").as_bytes());
                });
                assert_eq!(is_answered_by(router, 80, "TP-Link", &at), by_router, "{answer}");
                it.join().unwrap();
            }
            // The router gives its own address for every name.
            assert!(is_answered_by(Ipv4Addr::LOCALHOST, 80, "", "http://localhost/generate_204"));
        }

        /// Routers that say it, that say something odd, that refuse, and that
        /// talk nonsense.
        #[test]
        fn what_the_router_says_about_its_internet_side() {
            use std::io::{Read, Write};
            let server = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            let base = format!("http://{}", server.local_addr().unwrap());
            let questions = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
            let heard = questions.clone();
            std::thread::spawn(move || {
                for stream in server.incoming() {
                    let mut stream = stream.unwrap();
                    stream.set_read_timeout(Some(Duration::from_millis(300))).unwrap();
                    let (mut asked, mut buf) = (String::new(), [0; 2000]);
                    while !asked.contains("</s:Envelope>") {
                        match stream.read(&mut buf) {
                            Ok(len) if len > 0 => asked.push_str(&String::from_utf8_lossy(&buf[..len])),
                            _ => break,
                        }
                    }
                    let link = |status: &str| {
                        format!(
                            "<R><NewWANAccessType> Ethernet </NewWANAccessType><NewPhysicalLinkStatus>{status}\
                             </NewPhysicalLinkStatus></R>"
                        )
                    };
                    let about_the_link = asked.contains("GetCommonLinkProperties");
                    heard.lock().unwrap().push(about_the_link);
                    let (code, body) = match asked.split(' ').nth(1).unwrap_or("") {
                        _ if !about_the_link => ("200 OK", "<R><NewTotalBytesSent>7</NewTotalBytesSent></R>".into()),
                        "/up" => ("200 OK", link(" Up\n")),
                        "/odd" => ("200 OK", link("Perhaps")),
                        "/empty" => ("200 OK", link(" ")),
                        "/nonsense" => ("200 OK", "<R><New".into()),
                        _ => ("500 Internal Server Error", "<R/>".into()),
                    };
                    let head =
                        format!("HTTP/1.1 {code}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n", body.len());
                    let _ = stream.write_all((head + &body).as_bytes());
                }
            });
            for (page, link, access) in [
                ("up", json!("Up"), json!("Ethernet")),
                ("odd", json!("Perhaps"), json!("Ethernet")),
                ("empty", json!(null), json!("Ethernet")),
                ("nonsense", json!(null), json!(null)),
                ("refuses", json!(null), json!(null)),
            ] {
                let mut info = Map::new();
                read_internet_side(&(format!("{base}/{page}"), "x".into()), Instant::now() + UPNP_TIME, &mut info);
                let info = Value::Object(info);
                assert_eq!((&info["link_status"], &info["access_type"]), (&link, &access), "{page}");
                assert_eq!(info["total_bytes_sent"], "7", "{page}: the rest is still asked");
                assert!(link != json!(null) || info.get("link_status").is_none(), "missing, not null");
            }
            // A slow router runs out of time at the end, and that must not be the traffic.
            assert_eq!(questions.lock().unwrap()[..3], [false, false, true]);
        }

        #[test]
        fn a_device_that_redirects_or_never_stops_talking() {
            use std::io::{Read, Write};
            let server = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            let base = format!("http://{}", server.local_addr().unwrap());
            std::thread::spawn(move || {
                for stream in server.incoming() {
                    let mut stream = stream.unwrap();
                    let mut buf = [0; 2000];
                    let len = stream.read(&mut buf).unwrap();
                    let page = String::from_utf8_lossy(&buf[..len]).split(' ').nth(1).unwrap_or("").to_string();
                    let reply = match page.as_str() {
                        "/redirect" => "HTTP/1.1 302 Found\r\nLocation: /good\r\nContent-Length: 0\r\n\r\n".into(),
                        "/large" => format!("HTTP/1.1 200 OK\r\n\r\n{}", "x".repeat(200_000)),
                        _ => "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok".into(),
                    };
                    let _ = stream.write_all(reply.as_bytes());
                }
            });
            let until = Instant::now() + UPNP_TIME;
            assert_eq!(fetch_text(&format!("{base}/good"), until).as_deref(), Some("ok"));
            assert_eq!(fetch_text(&format!("{base}/redirect"), until).as_deref(), Some(""), "not followed");
            assert_eq!(fetch_text(&format!("{base}/large"), until), None);
            assert_eq!(fetch_text(&format!("{base}/good"), Instant::now() - Duration::from_millis(1)), None);
        }

        #[test]
        fn a_flood_ends_the_listening() {
            let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
            let to = socket.local_addr().unwrap();
            let stop = std::sync::atomic::AtomicBool::new(false);
            // Checked after the flood has been stopped, or a failure would never end.
            let (count, took) = std::thread::scope(|scope| {
                scope.spawn(|| {
                    let sender = UdpSocket::bind("127.0.0.1:0").unwrap();
                    while !stop.load(std::sync::atomic::Ordering::Relaxed) {
                        let _ = sender.send_to(&[0; 20], to);
                    }
                });
                let start = Instant::now();
                let count = listen(&socket, Duration::from_secs(30)).len();
                stop.store(true, std::sync::atomic::Ordering::Relaxed);
                (count, start.elapsed())
            });
            assert_eq!(count, 1000);
            assert!(took < Duration::from_secs(20), "{took:?}");
        }

        #[test]
        fn a_device_with_endless_names() {
            let mut found = MdnsAnswers::default();
            for i in 0..200u8 {
                let mut packet = vec![0, 0, 0x84, 0, 0, 0, 0, 3, 0, 0, 0, 0];
                packet.extend([0, 0, 1, 0, 1, 0, 0, 0, 9, 0, 4, 10, 0, 0, i]);
                packet.extend([0, 0, 12, 0, 1, 0, 0, 0, 9, 0, 3, 1, i, 0]);
                packet.extend([0, 0, 16, 0, 1, 0, 0, 0, 9, 0, 5, 4, b'a', b'0' + i % 10, b'a' + i / 10, b'=']);
                read_mdns(&packet, &mut found).unwrap();
            }
            assert_eq!((found.names.len(), found.services.len(), found.txt.len()), (50, 50, 50));
            let long: Vec<u8> = (0..20).flat_map(|_| [&[30u8][..], &[b'x'; 30]].concat()).collect();
            assert!(dns_name(&long, 0).0.len() <= 255);
        }

        #[test]
        fn damaged_arp_output() {
            let windows = include_str!("tests/a1/fixtures/windows/arp -a.txt");
            let mac = include_str!("tests/a1/fixtures/macos/arp -an.txt");
            Random(4).texts(400, &[windows, mac], |text| {
                for mac in parse_arp_a(text).values() {
                    assert!(mac.len() == 17 && !vendor(Some(mac)).is_empty(), "{mac} from {text}");
                }
            });
            for mac in ["", ":", "C8", "ZZ:ZZ:ZZ:ZZ:ZZ:ZZ", "\u{634}\u{628}\u{643}\u{629}\u{634}\u{628}\u{643}"] {
                assert_eq!(vendor(Some(mac)), "Unknown");
            }
        }

        #[test]
        fn nonsense_from_the_router_makes_sane_notes() {
            for uptime in ["", "-5", "1e9", "99999999999999999999999", "18446744073709551615", " 5 "] {
                for ip in ["", "0.0.0.0", "::", "fe80::1", "not an address", "\u{202E}1.1.1.1"] {
                    let info = json!({"external_ip": ip, "uptime_seconds": uptime, "total_bytes_sent": null});
                    assert!(sanity_notes(info.as_object().unwrap()).iter().all(|n| !n.contains("NaN")));
                }
            }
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
}

/// Active checks: ping, ports, traceroute, and the seven deliberate
/// internet tests. Those seven are tests, not dependencies -- everything
/// else in A1 works with no internet at all.
pub mod probes {
    use super::{icmp, util::*};
    use chrono::{DateTime, FixedOffset};
    use serde::Serialize;
    use serde_json::{Value, json};
    use std::collections::HashSet;
    use std::io::Read;
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, TcpStream, ToSocketAddrs, UdpSocket};
    use std::time::{Duration, Instant};

    const INTERNET_TARGETS: [&str; 2] = ["1.1.1.1:443", "8.8.8.8:443"];
    const TRACE_TARGET: &str = "1.1.1.1";
    const USER_AGENT: &str = "network_discovery-A1";

    /// What answered a ping, and after how many milliseconds if that's known.
    struct Pong(Option<f64>);

    pub fn answers_ping(os: Os, ip: &str) -> bool {
        ping_once(os, ip).is_some()
    }

    /// One ping through the OS tool, which needs no admin rights. None if the
    /// target itself didn't answer.
    fn ping_once(os: Os, ip: &str) -> Option<Pong> {
        let argv = match os {
            Os::Windows => ["ping", "-n", "1", "-w", "1000", ip],
            // -W is milliseconds on macOS, seconds on Linux.
            Os::MacOs => ["ping", "-c", "1", "-W", "1000", ip],
            Os::Linux => ["ping", "-c", "1", "-W", "1", ip],
            Os::Android => {
                // Our own ping stays on the network being checked. The tool
                // would leave through whichever one the phone prefers.
                if let Ok(answer) = icmp::echo(ip.parse().ok()?, Duration::from_secs(1)) {
                    return answer.map(|time| Pong(Some(round_to(time.as_secs_f64() * 1000.0, 1))));
                }
                ["ping", "-c", "1", "-W", "1", ip]
            }
        };
        let out = run_quiet(&argv, 3.0)?;
        // Windows also reports success for "Destination host unreachable";
        // only a real reply carries a TTL.
        let answered = os != Os::Windows || out.contains("TTL=");
        answered.then(|| Pong(cap_num(re!(r"(?i)time[=<]\s*([\d.]+)\s*ms"), &out)))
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
        latency_of(gateway, &(0..COUNT).map(|_| ping_once(os, gateway)).collect::<Vec<_>>())
    }

    /// The same for a phone. Its Wi-Fi dozes between packets and wakes up late,
    /// so the first two pings only wake it, and some lost ones are asked again.
    pub fn phone_latency(router: &str) -> Value {
        let ping = || {
            std::thread::sleep(Duration::from_millis(100));
            ping_once(Os::Android, router)
        };
        let awake: Vec<_> = (0..2).map(|_| ping()).collect();
        let mut pings: Vec<_> = (0..2).map(|_| ping()).collect();
        if awake.iter().chain(&pings).all(Option::is_none) {
            return latency_of(router, &pings); // Four in a row: it doesn't answer.
        }
        pings.extend((0..8).map(|_| ping()));
        let lost = |pings: &[Option<Pong>]| pings.iter().filter(|p| p.is_none()).count();
        if lost(&pings) * 5 >= pings.len() {
            pings.extend((0..20).map(|_| ping()));
        }
        latency_of(router, &pings)
    }

    /// Twenty pings that say how good the phone's Wi-Fi is, after two that only wake it.
    pub fn wifi_latency(router: &str) -> Value {
        let ping = |_| {
            std::thread::sleep(Duration::from_millis(100));
            ping_once(Os::Android, router)
        };
        let awake: Vec<_> = (0..2).map(ping).collect();
        let pings: Vec<_> = (0..20).map(ping).take(if awake.iter().all(Option::is_none) { 4 } else { 20 }).collect();
        latency_of(router, &pings)
    }

    fn latency_of(gateway: &str, pings: &[Option<Pong>]) -> Value {
        let rtts: Vec<f64> = pings.iter().flatten().filter_map(|p| p.0).collect();
        let received = pings.iter().flatten().count();
        let mean = |v: &[f64]| (!v.is_empty()).then(|| round_to(v.iter().sum::<f64>() / v.len() as f64, 1));
        let steps: Vec<f64> = rtts.windows(2).map(|w| (w[1] - w[0]).abs()).collect();
        json!({
            "target": gateway,
            "sent": pings.len(),
            "received": received,
            "loss_percent": round_to((pings.len() - received) as f64 / pings.len() as f64 * 100.0, 1),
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
            Os::Android => return (vec![], vec![NOT_ON_A_PHONE.into()]),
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
                Os::Linux | Os::Android => vec!["ping", "-M", "do", "-s", &s, "-c", "1", TRACE_TARGET],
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
    pub fn proxy_for(scheme: &str, config: &Value) -> Option<String> {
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
        // Asking Android for its certificates needs a Java part of its own. The
        // bundled ones are only used for the one download test.
        let roots = if cfg!(target_os = "android") { RootCerts::WebPki } else { RootCerts::PlatformVerifier };
        ureq::Agent::config_builder()
            .timeout_global(Some(timeout))
            .proxy(proxy.and_then(|p| ureq::Proxy::new(&p).ok()))
            .user_agent(USER_AGENT)
            .http_status_as_error(false)
            .max_redirects(0)
            .max_redirects_will_error(false)
            .tls_config(TlsConfig::builder().root_certs(roots).build())
            .build()
            .new_agent()
    }

    /// What internet test 5 asks for.
    pub const TEST_PAGE: &str = "http://connectivitycheck.gstatic.com/generate_204";

    /// Whether the router itself answers in the place of `page`: its own address or one address is given
    /// for every name, or the answer leads to it or names its `maker`. Asks nobody else.
    pub fn is_answered_by(router: Ipv4Addr, port: u16, maker: &str, page: &str) -> bool {
        let is_its = |host: &str| {
            let host = host.trim_matches(['[', ']']);
            if let Ok(ip) = host.parse::<Ipv4Addr>() {
                return ip == router;
            }
            // Its own name, such as tendawifi.com or tplinkwifi.net: only the router itself gives its address for it.
            let all = (host, port).to_socket_addrs();
            all.is_ok_and(|mut all| all.any(|a| a.ip() == IpAddr::V4(router)))
        };
        let address = |host: &str| Some((host, 80).to_socket_addrs().ok()?.next()?.ip());
        let host_of = |url: &str| re!(r"(?i)^https?://([^/:?#]+)").captures(url).map(|c| c[1].to_string());
        let host = host_of(page).unwrap_or_default();
        let everywhere_the_same =
            host.parse::<Ipv4Addr>().is_err() && address(&host).is_some_and(|its| address("example.com") == Some(its));
        if is_its(&host) || everywhere_the_same {
            return true;
        }
        let Ok(mut resp) = http_agent(Duration::from_secs(5), None).get(page).call() else { return false };
        if let Some(host) = resp.headers().get("location").and_then(|to| host_of(to.to_str().ok()?)) {
            return is_its(&host);
        }
        let mut body = Vec::new();
        let _ = resp.body_mut().as_reader().take(16 * 1024).read_to_end(&mut body);
        let body = String::from_utf8_lossy(&body);
        let plain = |text: &str| text.to_lowercase().replace([' ', '-', '_'], "");
        if !maker.is_empty() && plain(&body).contains(&plain(maker)) {
            return true;
        }
        // A page that only sends the browser on. A link somewhere in a real sign-in page says nothing.
        let sends = re!(
            r#"(?i)(?:location(?:\.href)?\s*=\s*|location\.(?:replace|assign)\(\s*|url\s*=\s*)["']?(https?://[^"'\s>;)]+)"#
        );
        sends.captures_iter(&body).take(4).filter_map(|c| host_of(&c[1])).any(|host| is_its(&host))
    }

    /// Internet test 5: is a login page intercepting traffic? This address
    /// normally answers 204 with nothing in it. Plain HTTP on purpose, since
    /// that's what portals intercept. A redirect is itself the answer, so it
    /// isn't followed.
    pub fn captive_portal(proxy_config: &Value) -> Value {
        portal_and_time(proxy_config).0
    }

    /// The same, and what time it is according to that server. Only from an
    /// answer that is certainly its own and new.
    pub fn portal_and_time(proxy_config: &Value) -> (Value, Option<DateTime<FixedOffset>>) {
        let agent = http_agent(Duration::from_secs(5), proxy_for("http", proxy_config));
        match agent.get(TEST_PAGE).call() {
            Ok(mut resp) => {
                let status = resp.status().as_u16();
                let mut body = Vec::new();
                let _ = resp.body_mut().as_reader().take(2048).read_to_end(&mut body);
                let portal = status != 204 || !body.is_empty();
                let genuine = !portal && !resp.headers().contains_key("age");
                let date = resp.headers().get("date").filter(|_| genuine).and_then(|d| d.to_str().ok());
                let time = date.and_then(|d| DateTime::parse_from_rfc2822(d).ok());
                (json!({"portal_detected": portal, "status_code": status, "error": null}), time)
            }
            Err(e) => {
                let error = format!("request failed: {e}");
                (json!({"portal_detected": false, "status_code": null, "error": error}), None)
            }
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

    /// The start of a download is slow, and says nothing about the line.
    const WARM: Duration = Duration::from_millis(1500);
    const LENGTH: Duration = Duration::from_secs(5);
    /// So much is loaded at most, in bytes.
    const MOST: u64 = 90_000_000;

    /// The same test for the comparison with what the person pays for: one short download is over before the line is
    /// at its full speed. Several at once for a few seconds aren't. It loads up to `MOST`, only on a Wi-Fi that costs nothing.
    pub fn full_throughput(proxy_config: &Value, plan: u32) -> Value {
        let agent = http_agent(Duration::from_secs(15), proxy_for("https", proxy_config));
        let open = || -> Result<Box<dyn std::io::Read>, String> {
            let url = "https://speed.cloudflare.com/__down?bytes=25000000";
            let resp = agent.get(url).call().map_err(|e| format!("request failed: {e}"))?;
            if !resp.status().is_success() {
                return Err(format!("request failed: HTTP {}", resp.status()));
            }
            Ok(Box::new(resp.into_body().into_reader()))
        };
        let mut told = measure(&open, WARM, LENGTH, MOST);
        if told["mbps"].is_null() {
            told = throughput(proxy_config); // Maybe the line is so slow that only the small one gets through.
        }
        told["plan_mbps"] = json!(plan);
        told
    }

    /// Loads from `open` over four connections, and counts only what comes after the start.
    fn measure(
        open: &(dyn Fn() -> Result<Box<dyn std::io::Read>, String> + Sync),
        warm: Duration,
        length: Duration,
        most: u64,
    ) -> Value {
        use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
        let (loaded, over, error) = (AtomicU64::new(0), AtomicBool::new(false), std::sync::Mutex::new(None));
        let count = || loaded.load(Ordering::Relaxed);
        let began = Instant::now();
        let (mut from, mut to) = ((0, began), (0, began));
        std::thread::scope(|s| {
            for _ in 0..4 {
                s.spawn(|| {
                    let mut part = vec![0; 32 * 1024];
                    while !over.load(Ordering::Relaxed) {
                        let mut body = match open() {
                            Ok(body) => body,
                            Err(e) => {
                                *error.lock().unwrap_or_else(|p| p.into_inner()) = Some(e);
                                return;
                            }
                        };
                        while !over.load(Ordering::Relaxed) {
                            match body.read(&mut part) {
                                Ok(0) | Err(_) => break,
                                Ok(n) => loaded.fetch_add(n as u64, Ordering::Relaxed),
                            };
                        }
                    }
                });
            }
            let wait = |until: Instant| {
                while Instant::now() < until && count() < most {
                    std::thread::sleep(Duration::from_millis(20));
                }
            };
            wait(began + warm);
            from = (count(), Instant::now());
            wait(began + warm + length);
            to = (count(), Instant::now());
            over.store(true, Ordering::Relaxed);
        });
        let (bytes, seconds) = (to.0 - from.0, (to.1 - from.1).as_secs_f64());
        let known = bytes > 0 && seconds > 0.3;
        let error = error.into_inner().unwrap_or_else(|p| p.into_inner());
        json!({
            "mbps": known.then(|| round_to(bytes as f64 * 8.0 / seconds / 1e6, 2)),
            "bytes_received": to.0,
            "elapsed_s": round_to(seconds, 3),
            "error": (!known).then(|| error.unwrap_or_else(|| "nothing came".into())),
            "full": known,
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
        use super::super::util::broken::Random;
        use super::*;

        /// Four lines that each bring 1 MB a second, after a start that brings nothing.
        #[test]
        fn the_long_download_counts_only_after_its_start() {
            struct Line(Instant, u64);
            impl std::io::Read for Line {
                fn read(&mut self, to: &mut [u8]) -> std::io::Result<usize> {
                    std::thread::sleep(Duration::from_millis(5));
                    let due = (self.0.elapsed().as_secs_f64() - 0.2).max(0.0) * 1e6;
                    let n = (due as u64 - self.1).min(to.len() as u64);
                    self.1 += n;
                    Ok(if n == 0 { to.len().min(1) } else { n as usize })
                }
            }
            let (warm, length) = (Duration::from_millis(300), Duration::from_millis(700));
            let line = || Ok(Box::new(Line(Instant::now(), 0)) as Box<dyn std::io::Read>);
            let told = measure(&line, warm, length, u64::MAX);
            let mbps = told["mbps"].as_f64().unwrap();
            assert!((22.0..42.0).contains(&mbps) && told["full"] == true && told["error"].is_null(), "{told}");
            // It doesn't load more than it may, and says so if nothing comes.
            let few = measure(&line, warm, Duration::from_secs(20), 1_500_000);
            assert!(few["bytes_received"].as_u64().unwrap() < 2_200_000, "{few}");
            let none = measure(&|| Err("request failed: no way".into()), warm, length, u64::MAX);
            assert_eq!((&none["mbps"], &none["full"]), (&Value::Null, &json!(false)));
            assert_eq!(none["error"], "request failed: no way");
        }

        fn hop(hop: u32, ip: Option<&str>, rtts: &[f64]) -> Hop {
            Hop { hop, ip: ip.map(str::to_string), rtts_ms: rtts.to_vec() }
        }

        #[test]
        fn trace_formats() {
            let unix = "traceroute to 1.1.1.1 (1.1.1.1), 15 hops max\n 1  192.0.2.1  0.177 ms  0.138 ms\n 2  * * *\n";
            assert_eq!(
                parse_trace("traceroute", unix),
                [hop(1, Some("192.0.2.1"), &[0.177, 0.138]), hop(2, None, &[])]
            );
            let windows =
                "  1    <1 ms     1 ms     2 ms  192.168.1.1 \n  2     *        *        *     Request timed out.\n";
            assert_eq!(
                parse_trace("tracert", windows),
                [hop(1, Some("192.168.1.1"), &[1.0, 1.0, 2.0]), hop(2, None, &[])]
            );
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
            assert_eq!(suspect_blackhole(&[]), None);
        }

        #[test]
        fn hostile_replies() {
            let mut random = Random(5);
            let (_, id) = stun_request();
            let mut stun = vec![0x01, 0x01, 0, 24, 0x21, 0x12, 0xA4, 0x42];
            stun.extend(id);
            stun.extend([0x80, 0x22, 0, 5, b'x', b'y', b'z', b'x', b'y', 0, 0, 0]);
            stun.extend([0x00, 0x20, 0, 8, 0, 1, 1, 2, 3, 4, 5, 6]);
            assert!(stun_reply(&stun, &id).is_some());
            let dns = [0xAB, 0xCD, 0x81, 0x80, 0, 1, 0, 2, 0, 0, 0, 0];
            for _ in 0..3000 {
                let mut packet = random.damage(&stun);
                stun_reply(&packet, &id);
                // Past the header check, with every length possible.
                packet.resize(20 + random.below(40), 0xFF);
                packet[..20].copy_from_slice(&stun[..20]);
                packet[2..4].copy_from_slice(&[0xFF, 0xFF]);
                stun_reply(&packet, &id);
                let packet = random.damage(&dns);
                assert!(dns_reply(&packet, 0xABCD).is_none() || packet.len() >= 12);
                assert_eq!(dns_reply(&packet[..packet.len().min(11)], 0xABCD), None);
            }
            // An error, or a question sent back, is not a working DNS server.
            assert_eq!(dns_reply(&[0xAB, 0xCD, 0x81, 0x83, 0, 1, 0, 0, 0, 0, 0, 0], 0xABCD), Some((3, 0)));
        }

        #[test]
        fn damaged_traces_and_proxies() {
            let good = [
                include_str!("tests/a1/fixtures/linux/traceroute -n -m 15 192.168.1.1.txt"),
                " 1?: [LOCALHOST]  pmtu 1500\n 1:  192.0.2.1   0.177ms \n 2:  no reply\n",
                "  1    <1 ms     1 ms     2 ms  192.168.1.1 \n  2     *        *        *     Request timed out.\n",
            ];
            Random(6).texts(400, &good, |text| {
                for tool in ["traceroute", "tracert", "tracepath"] {
                    assert!(parse_trace(tool, text).iter().all(|h| h.ip.is_some() || h.rtts_ms.is_empty()));
                }
            });
            for server in ["", ";", "=", "http=", "http=;https=", "://", "a b", "\u{202E}:1", "http=http://x:1"] {
                let config = json!({"proxy_enabled": true, "proxy_server": server});
                for scheme in ["http", "https"] {
                    http_agent(Duration::from_secs(1), proxy_for(scheme, &config));
                }
            }
            for odd in [json!(null), json!([]), json!("x"), json!({"proxy_enabled": 1, "http_proxy": 5})] {
                assert_eq!(proxy_for("http", &odd), None);
            }
        }
    }
}

/// Operating-system settings that affect the network: routes, leases,
/// hosts file, proxy, DNS cache, IPv6 and clock.
pub mod system {
    use super::interfaces::Interface;
    use super::local::{macos_hardware_ports, nmcli_connected_devices, unindented_blocks, windows_adapter_header};
    use super::util::*;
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
            } else if let Some(v) =
                cap(re!(r"Default Gateway[.\s]*:\s*([0-9a-fA-F]*:[0-9a-fA-F:]*:[0-9a-fA-F:]*)"), line)
            {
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
            Os::Android => errors.push(NOT_ON_A_PHONE.into()),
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
                    let lines =
                        text.lines().map(str::trim).filter(|l| l.starts_with("search") || l.starts_with("domain"));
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
            Os::Android => errors.push(NOT_ON_A_PHONE.into()),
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
                    errors
                        .push("netsh ran but no routes were parsed -- output may not match the expected format".into());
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
            Os::Android => errors.push(NOT_ON_A_PHONE.into()),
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
            format!(r"{}\drivers\etc\hosts", system_folder().display())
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
                // What follows another "#" is a remark.
                let mut words = trimmed.trim_start_matches('#').split('#').next()?.split_whitespace();
                let ip = words.next()?;
                // A zone ("fe80::1%lo0") is valid here but not part of the IP.
                ip.split('%').next()?.parse::<IpAddr>().ok()?;
                let hostnames: Vec<String> = words.map(str::to_string).collect();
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
            Os::Android => errors.push(NOT_ON_A_PHONE.into()),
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
            Os::Android => errors.push(NOT_ON_A_PHONE.into()),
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
                if let Some(out) = run_or_report(&argv, 10.0, "ip -6 addr show", "`ip` command not found", &mut errors)
                {
                    for block in unindented_blocks(&out) {
                        let Some(name) = cap(re!(r"^\d+:\s+([^:@]+)[:@]"), &block).filter(|n| n != "lo") else {
                            continue;
                        };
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
                    for c in
                        re!(r"(?m)^IP6\.DNS\[\d+\]:(.+)$").captures_iter(&run_quiet(&argv, 10.0).unwrap_or_default())
                    {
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
            Os::Android => errors.push(NOT_ON_A_PHONE.into()),
        }
        let has_ipv6 = interfaces.values().any(|i| i["addresses"].as_array().is_some_and(|a| !a.is_empty()));
        let stack = match (has_ipv6, ipv4_present) {
            (true, true) => "dual_stack",
            (true, false) => "ipv6_only",
            (false, true) => "ipv4_only",
            (false, false) => "unknown",
        };
        let data =
            json!({"interfaces": interfaces, "default_gateway": gateway, "dns_servers": dns, "stack_type": stack});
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
                    synchronized =
                        cap(re!(r"(?i)Network Time:\s*(On|Off)"), &out).map(|s| s.eq_ignore_ascii_case("on"));
                    if synchronized.is_none() {
                        errors.push(format!("{label} ran but no Network Time on/off line was found"));
                        // It reports "needs administrator access" as a success.
                        if out.to_lowercase().contains("administrator") {
                            errors.push("systemsetup usually needs root to read this -- try running with sudo.".into());
                        }
                    }
                }
            }
            Os::Android => errors.push(NOT_ON_A_PHONE.into()),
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
        use super::super::util::broken::Random;
        use super::*;

        #[test]
        fn hosts_lines() {
            let text =
                "127.0.0.1 localhost\r\n\r\n# just a comment\r\n#0.0.0.0 ads.example # old\r\n::1 ip6-localhost\r\n";
            let entries = parse_hosts(text);
            assert_eq!(entries.len(), 3);
            assert!(entries[0].active && !entries[1].active);
            assert_eq!(entries[1].hostnames, ["ads.example"]);
            assert_eq!(entries[1].line_raw, "#0.0.0.0 ads.example # old");
        }

        /// What's written after a "#" is a remark, not a name.
        #[test]
        fn a_remark_in_the_hosts_file_is_not_a_name() {
            let entries = parse_hosts("10.0.0.5 intranet # moved here from example.com\n10.0.0.6 a#b\n");
            assert_eq!(entries[0].hostnames, ["intranet"]);
            assert_eq!(entries[1].hostnames, ["a"]);
            // A line that's switched off still counts as one, as before.
            let off = parse_hosts("## 1.2.3.4 name # why\n# 1.2.3.4 # name\n");
            assert!(off.len() == 1 && !off[0].active && off[0].hostnames == ["name"]);
        }

        #[test]
        fn damaged_system_output() {
            let hosts = "127.0.0.1 localhost\r\n#0.0.0.0 ads.example # old\n::1 ip6 \u{634}\nfe80::1%lo0 x\n";
            let ipconfig = include_str!("tests/a1/fixtures/windows/ipconfig _all.txt");
            let cache = include_str!("tests/a1/fixtures/windows/ipconfig _displaydns.txt");
            Random(7).texts(400, &[hosts, ipconfig, cache], |text| {
                assert!(parse_hosts(text).iter().all(|e| !e.hostnames.is_empty() && text.contains(&e.line_raw)));
                assert!(parse_ipconfig_extra(text).adapters.iter().all(|(name, _)| !name.is_empty()), "{text}");
                assert!(parse_dns_cache(text).iter().all(|e| e["name"].is_string()));
            });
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
}

/// Local firewall rules that could explain a connectivity problem. A1 only
/// gathers them; deciding whether one is to blame is A2's job.
pub mod firewall {
    use super::util::*;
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
            Os::Android => {
                errors.push(NOT_ON_A_PHONE.into());
                vec![]
            }
        };
        (rules, errors)
    }

    fn windows_rules(errors: &mut Errors) -> Vec<Rule> {
        let argv = ["netsh", "advfirewall", "firewall", "show", "rule", "name=all", "verbose"];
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
            errors.push(
                "netsh advfirewall ran but no rules were parsed -- output may not match the expected format".into(),
            );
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
        let any = |k: &str| matches!(get(k).as_str(), "" | "any");
        // A rule limited to certain remote addresses doesn't block everything.
        let every_address = any("RemoteIP");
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
        // A rule for one program or Windows service ("Program" and "Service" are
        // only in the verbose list) doesn't cut off the whole computer. Nor does
        // one that blocks certain websites. Reporting them would have A4 switch
        // off a rule somebody wants. DHCP is itself a Windows service, though.
        let one_program = !(any("Program") && any("Service")) && service != "DHCP";
        let some_sites = !every_address && matches!(service, "HTTP" | "HTTPS");
        if one_program || some_sites {
            return None;
        }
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

    /// Whether a Linux rule only stops some traffic, such as that of one address,
    /// adapter or program. A rule like that doesn't explain an outage. `usual`
    /// matches the conditions that don't narrow a rule in a way that matters;
    /// anything left over does.
    fn is_narrow(conditions: &str, usual: &regex::Regex) -> bool {
        !usual.replace_all(conditions, "").trim().is_empty()
    }

    /// The curated service for a single port on a Linux/macOS rule line.
    fn single_port(re: &regex::Regex, line: &str, protocol: &str) -> Option<(u16, &'static str)> {
        service_for(&cap(re, line)?, protocol)
    }

    /// None means "couldn't read the rules" (so try nft); an empty list means
    /// "read them, nothing relevant".
    fn iptables_rules(errors: &mut Errors) -> Option<Vec<Rule>> {
        let Some(out) =
            run_or_report(&["iptables", "-L", "-n", "-v"], 10.0, "iptables -L", "iptables not installed", errors)
        else {
            let last = errors.last().map(|e| e.to_lowercase()).unwrap_or_default();
            if last.contains("permission denied") || last.contains("not running") {
                errors.push("Reading iptables rules usually needs root -- try running with sudo.".into());
            }
            return None;
        };
        Some(parse_iptables(&out))
    }

    fn parse_iptables(out: &str) -> Vec<Rule> {
        let direction = |chain: &str| match chain {
            "INPUT" => "in".to_string(),
            "OUTPUT" => "out".to_string(),
            "FORWARD" => "forward".to_string(),
            // Docker's own chains only see traffic to its containers.
            docker if docker.starts_with("DOCKER") => "forward".to_string(),
            // The chains of ufw, Ubuntu's firewall.
            ufw if ufw.starts_with("ufw") && ufw.contains("input") => "in".to_string(),
            ufw if ufw.starts_with("ufw") && ufw.contains("forward") => "forward".to_string(),
            other => other.to_string(),
        };
        let mut rules = Vec::new();
        let mut chain = String::new();
        // Which columns there are depends on the version and options.
        let mut columns = vec!["target", "prot", "opt", "source", "destination"];
        for line in out.lines() {
            if let Some(c) = re!(r"^Chain (\S+)(?:\s*\(policy (\w+))?").captures(line) {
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
            let words: Vec<&str> = line.split_whitespace().collect();
            if words.contains(&"destination") && words.contains(&"target") {
                columns = words;
                continue;
            }
            let column = |name: &str| words.get(columns.iter().position(|c| *c == name)?).copied();
            let (Some(target @ ("DROP" | "REJECT")), Some(protocol)) = (column("target"), column("prot")) else {
                continue;
            };
            let everyone = |name| matches!(column(name), Some("0.0.0.0/0" | "::/0" | "anywhere"));
            let any_adapter = |name| matches!(column(name), None | Some("*" | "any"));
            let conditions = words.get(columns.len()..).unwrap_or_default().join(" ");
            let conditions = re!(r"/\*.*?\*/").replace_all(&conditions, "");
            // The states and flags here are those of a new connection.
            let usual = re!(concat!(
                r"\b(?:reject-with \S+|dpt:\d+|spt:6[78]|(?:ct)?state \S*\bNEW\b\S*|flags:0x17/0x02",
                r"|icmp-?type (?:8|255)(?: code 0)?|tcp|udp|icmp)\b"
            ));
            let every_packet = column("opt") == Some("--") && !is_narrow(&conditions, usual);
            if !(everyone("source")
                && everyone("destination")
                && any_adapter("in")
                && any_adapter("out")
                && every_packet)
            {
                continue;
            }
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
                _ => match single_port(re!(r"dpt:(\d+)"), &conditions, protocol) {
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
        rules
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
        let Some(out) =
            run_or_report(&["nft", "list", "ruleset"], 10.0, "nft list ruleset", "nft not installed", errors)
        else {
            if errors.last().is_some_and(|e| e.to_lowercase().contains("permission denied")) {
                errors.push("Reading nftables rules usually needs root -- try running with sudo.".into());
            }
            return None;
        };
        Some(parse_nft(&out))
    }

    fn parse_nft(out: &str) -> Vec<Rule> {
        // What the present chain filters, if it says so.
        let mut hook: Option<String> = None;
        let mut rules = Vec::new();
        for full in out.lines().map(str::trim) {
            let line = &*re!(r#"comment "[^"]*""#).replace_all(full, "");
            if line.starts_with("chain ") {
                hook = None;
            }
            hook = cap(re!(r"\bhook (\w+)"), line).or(hook);
            let Some(action) = cap(re!(r"(?i)\b(drop|reject)\b"), line) else { continue };
            let usual = re!(concat!(
                r"(?i)\btype \w+ hook \w+ priority [^;]+;|\bpolicy drop;|\bcounter(?: packets \d+ bytes \d+)?",
                r#"|\blog(?: prefix "[^"]*"| (?:level|flags|group) \w+)*|\breject(?: with .*)?|\bdrop\b"#,
                r"|\b(?:tcp|udp|th) dport \d+|\btcp flags syn / \S+|\bct state (?:\{[^}]*\bnew\b[^}]*\}|\S*\bnew\b\S*)",
                r"|\bmeta (?:l4proto|nfproto) [\w-]+|\bip protocol [\w-]+|\bicmp(?:v6|x)? type echo-request|# handle \d+"
            ));
            let icmp = re!(r"(?i)\bicmpx?(v6)?\b").is_match(line);
            let Some((protocol, port, service)) = classify_line(line, icmp, re!(r"dport\s+(\d+)")) else { continue };
            if is_narrow(line, usual) {
                continue;
            }
            let has_drop = re!(r"(?i)\bdrop\b").is_match(line);
            rules.push(Rule {
                name: full.to_string(),
                direction: hook.as_deref().map(|h| match h {
                    "input" | "prerouting" | "ingress" => "in".into(),
                    "output" | "postrouting" => "out".into(),
                    other => other.to_string(),
                }),
                protocol,
                port,
                service: service.into(),
                action: if has_drop { "drop".into() } else { action.to_lowercase() },
            });
        }
        rules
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
                windows(&[("Direction", "Out"), ("Protocol", "UDP"), ("LocalPort", "Any"), ("RemotePort", "53")])
                    .unwrap();
            assert_eq!((rule.port, rule.service.as_str()), (Some(53), "DNS"));
        }

        #[test]
        fn windows_blanket_needs_every_address() {
            let any = windows(&[("Direction", "Out"), ("Protocol", "Any"), ("RemoteIP", "Any")]).unwrap();
            assert_eq!(any.service, "ALL");
            assert_eq!(windows(&[("Direction", "Out"), ("Protocol", "Any"), ("RemoteIP", "203.0.113.9/32")]), None);
            assert_eq!(windows(&[("Direction", "In"), ("Protocol", "Any")]), None);
        }

        /// The present way and the older one, without packet counts.
        #[test]
        fn narrow_iptables_rules_are_left_out() {
            let list = |rule: &str| {
                parse_iptables(&format!(
                    "Chain OUTPUT (policy ACCEPT 0 packets, 0 bytes)\n pkts bytes target     prot opt in     out     \
                     source               destination         \n    0     0 {rule}\n"
                ))
            };
            for (rule, service) in [
                ("DROP 0 -- * * 0.0.0.0/0 0.0.0.0/0", Some("ALL")),
                ("DROP all -- * * 0.0.0.0/0 0.0.0.0/0 /* limit: 10.0.0.1 */", Some("ALL")),
                ("REJECT 6 -- * * 0.0.0.0/0 0.0.0.0/0 ctstate NEW tcp dpt:443 reject-with tcp-reset", Some("HTTPS")),
                ("DROP 6 -- * * 0.0.0.0/0 0.0.0.0/0 tcp dpt:443 flags:0x17/0x02", Some("HTTPS")),
                ("DROP 17 -- * * 0.0.0.0/0 0.0.0.0/0 udp spt:68 dpt:67", Some("DHCP (server)")),
                ("DROP 17 -- * * 0.0.0.0/0 0.0.0.0/0 udp dpt:53 /* no dpt:443 */", Some("DNS")),
                ("DROP 1 -- * * 0.0.0.0/0 0.0.0.0/0 icmptype 8", Some("ICMP")),
                ("DROP 1 -- * * 0.0.0.0/0 0.0.0.0/0 icmptype 13", None),
                ("DROP 0 -- * docker0 0.0.0.0/0 0.0.0.0/0", None),
                ("DROP 0 -- eth1 * 0.0.0.0/0 0.0.0.0/0", None),
                ("DROP 0 -- * * 10.0.0.0/8 0.0.0.0/0", None),
                ("DROP 0 -- * * 0.0.0.0/0 !10.0.0.1", None),
                ("DROP 0 -f * * 0.0.0.0/0 0.0.0.0/0", None),
                ("DROP 0 -- * * 0.0.0.0/0 0.0.0.0/0 ctstate INVALID", None),
                ("DROP 0 -- * * 0.0.0.0/0 0.0.0.0/0 state INVALID", None),
                ("DROP 6 -- * * 0.0.0.0/0 0.0.0.0/0 tcp dpt:443 owner UID match 1000", None),
                ("DROP 6 -- * * 0.0.0.0/0 0.0.0.0/0 tcp dpt:443 limit: avg 5/min burst 5", None),
                ("DROP 17 -- * * 0.0.0.0/0 0.0.0.0/0 udp spt:5353 dpt:53", None),
                ("DROP 0 --", None),
            ] {
                let found = list(rule);
                assert_eq!(found.first().map(|r| r.service.as_str()), service, "{rule}");
            }
            let blocked = parse_iptables("Chain OUTPUT (policy DROP 3 packets, 200 bytes)\n");
            assert_eq!(blocked[0].name, "OUTPUT chain default policy: DROP");
            let older = "Chain OUTPUT (policy ACCEPT)\ntarget     prot opt source               destination\n";
            assert_eq!(parse_iptables(&format!("{older}DROP all -- 0.0.0.0/0 0.0.0.0/0\n")).len(), 1);
            assert_eq!(parse_iptables(&format!("{older}DROP all -- 0.0.0.0/0 10.9.9.9\n")).len(), 0);
        }

        #[test]
        fn narrow_nft_rules_are_left_out() {
            let list = |rule: &str| {
                parse_nft(&format!(
                    "table ip filter {{\n\tchain OUTPUT {{\n\t\ttype filter hook output priority filter; policy \
                     accept;\n\t\t{rule}\n\t}}\n}}\n"
                ))
            };
            for (rule, service) in [
                ("drop", Some("ALL")),
                ("counter packets 5 bytes 300 drop comment \"limit 10.0.0.1\" # handle 4", Some("ALL")),
                ("ip protocol tcp ct state new tcp dport 443 counter packets 0 bytes 0 reject", Some("HTTPS")),
                ("tcp flags syn / fin,syn,rst,ack tcp dport 443 counter packets 0 bytes 0 drop", Some("HTTPS")),
                ("meta l4proto udp udp dport 53 log prefix \"no dns\" drop", Some("DNS")),
                ("ip protocol icmp icmp type echo-request counter packets 0 bytes 0 drop", Some("ICMP")),
                ("ct state { invalid, new } reject with icmpx type admin-prohibited", Some("ICMP")),
                ("accept comment \"don't drop\"", None),
                ("ip daddr 10.9.9.9 drop", None),
                ("ip daddr != 10.0.0.1 counter packets 0 bytes 0 drop", None),
                ("ct state invalid counter packets 0 bytes 0 drop", None),
                ("ct state vmap { invalid : drop, established : accept }", None),
                ("oifname \"lo\" udp dport 53 counter packets 0 bytes 0 drop", None),
                ("tcp dport 443 skuid 1000 counter packets 0 bytes 0 drop", None),
                ("tcp dport 443 limit rate 5/minute burst 5 packets counter packets 0 bytes 0 drop", None),
            ] {
                let found = list(rule);
                assert_eq!(found.first().map(|r| r.service.as_str()), service, "{rule}");
                assert!(found.iter().all(|r| r.direction.as_deref() == Some("out")), "{rule}");
            }
            // The usual setup of a computer that lets nothing in.
            let policy =
                parse_nft("chain input {\ntype filter hook input priority 0; policy drop;\n}\nchain x {\ndrop\n}");
            let directions: Vec<_> = policy.iter().map(|r| (r.service.as_str(), r.direction.as_deref())).collect();
            assert_eq!(directions, [("ALL", Some("in")), ("ALL", None)]);
        }

        #[test]
        fn odd_port_lists_and_lines() {
            for field in ["-", "1-", "-53", "60-50", "53-53-53", ",,", "99999", "0-70000", "\u{663}"] {
                assert!(!port_matches(field, 53), "{field}");
            }
            assert!(port_matches(" 1 - 65535 ,x", 53));
            let re = re!(r"dport\s+(\d+)");
            for line in ["", "udp", "udp dport 99999999999", "tcp dport", "\u{634}"] {
                classify_line(line, false, re);
            }
            assert_eq!(windows_rule(&HashMap::new()), None);
        }
    }
}

/// Ping without the ping tool: Linux and Android let every program send one
/// through a socket made for it. Fails where the system doesn't.
pub mod icmp {
    use super::util::random_bytes;
    use socket2::{Domain, Protocol, Socket, Type};
    use std::collections::HashSet;
    use std::io::{ErrorKind, Result};
    use std::net::{IpAddr, Ipv4Addr, UdpSocket};
    use std::time::{Duration, Instant};

    /// The time between two addresses.
    pub(super) const PACE: Duration = Duration::from_millis(6);
    const WORKERS: usize = 4;

    struct Pinger {
        socket: UdpSocket,
        /// Comes back in each answer, so another program's don't count.
        token: [u8; 8],
    }

    impl Pinger {
        fn new() -> Result<Pinger> {
            let socket = Socket::new(Domain::IPV4, Type::DGRAM, Some(Protocol::ICMPV4))?;
            Ok(Pinger { socket: socket.into(), token: random_bytes() })
        }

        /// The system fills in the checksum and the sender's number.
        fn send(&self, ip: Ipv4Addr, number: u16) {
            let mut packet = vec![8, 0, 0, 0, 0, 0];
            packet.extend(number.to_be_bytes());
            packet.extend(self.token);
            // One that can't be sent gets no answer, which says enough.
            let _ = self.socket.send_to(&packet, (ip, 0));
        }

        /// The next answer: from whom, and to which number.
        fn next(&self, until: Instant) -> Option<(Ipv4Addr, u16)> {
            let mut buf = [0u8; 256];
            loop {
                let left = until.checked_duration_since(Instant::now()).filter(|l| !l.is_zero())?;
                self.socket.set_read_timeout(Some(left)).ok()?;
                match self.socket.recv_from(&mut buf) {
                    Ok((len, from)) => {
                        if let (Some(number), IpAddr::V4(ip)) = (read_reply(&buf[..len], &self.token), from.ip()) {
                            return Some((ip, number));
                        }
                    }
                    Err(e) if [ErrorKind::WouldBlock, ErrorKind::TimedOut].contains(&e.kind()) => return None,
                    Err(_) => std::thread::sleep(Duration::from_millis(5)),
                }
            }
        }
    }

    pub(super) fn read_reply(packet: &[u8], token: &[u8; 8]) -> Option<u16> {
        let is_reply = packet.first() == Some(&0) && packet.get(1) == Some(&0) && packet.get(8..16) == Some(token);
        is_reply.then(|| u16::from_be_bytes([packet[6], packet[7]]))
    }

    /// How long the answer took. None if there was none in time.
    pub fn echo(ip: Ipv4Addr, limit: Duration) -> Result<Option<Duration>> {
        let pinger = Pinger::new()?;
        let start = Instant::now();
        pinger.send(ip, 1);
        while let Some((from, _)) = pinger.next(start + limit) {
            if from == ip {
                return Ok(Some(start.elapsed()));
            }
        }
        Ok(None)
    }

    /// Who answers. Each one that doesn't is asked twice. In small groups: a
    /// phone has little room for addresses it's still looking for. And not all at
    /// once: `phone::knock` needs to hear which addresses nobody has, and the
    /// system only says that about 1000 times a second.
    pub fn sweep(hosts: &[Ipv4Addr], limit: Duration) -> Result<HashSet<Ipv4Addr>> {
        Pinger::new()?;
        let groups: Vec<&[Ipv4Addr]> = hosts.chunks(64).collect();
        let found = super::util::parallel_map(&groups, WORKERS, |group| {
            let mut found = HashSet::new();
            let Ok(pinger) = Pinger::new() else { return found };
            for round in 0..2 {
                for ip in group.iter().filter(|ip| !found.contains(*ip)).copied().collect::<Vec<_>>() {
                    pinger.send(ip, round);
                    std::thread::sleep(PACE * WORKERS as u32);
                }
                let until = Instant::now() + limit;
                while found.len() < group.len()
                    && let Some((from, _)) = pinger.next(until)
                {
                    if group.contains(&from) {
                        found.insert(from);
                    }
                }
            }
            found
        });
        Ok(found.into_iter().flatten().collect())
    }
}

/// Collecting on a phone. Android keeps most of what the other modules read
/// away from apps, but its own calls tell a lot: the app's Java part collects
/// those as "facts", and this turns them, with the network tests that do work,
/// into a scan with the same keys as `run_discovery`. What a phone can't tell
/// stays empty, so the rules for it stay silent.
pub mod phone {
    use super::local::Net;
    use super::util::*;
    use super::{Skip, icmp, lan, local, probes, router, wifi};
    use chrono::{DateTime, FixedOffset, Utc};
    use serde_json::{Value, json};
    use socket2::{Domain, Socket, Type};
    use std::collections::BTreeSet;
    use std::io::ErrorKind;
    use std::net::{Ipv4Addr, SocketAddr, TcpStream, ToSocketAddrs};
    use std::sync::mpsc::channel;
    use std::time::{Duration, Instant};

    /// Names of A1's own tests, so looking them up is no new question to anyone.
    const TEST_NAMES: [&str; 2] = ["example.com", "connectivitycheck.gstatic.com"];
    /// A clock this many seconds off makes safe websites refuse to open.
    const CLOCK_LIMIT: i64 = 300;
    /// Most routers need 1 to 2 minutes to start, and somebody who just plugged
    /// theirs in has already spent some of that.
    const PATIENCE: Duration = Duration::from_secs(90);
    const PAUSE: Duration = Duration::from_secs(3);

    /// The whole scan. `facts` is what the app's Java part read.
    pub fn run(facts: &Value, skip: Skip, stage: &dyn Fn(&'static str)) -> Value {
        stage("computer");
        let mut scan = from_facts(facts);
        let ip_of = |v: &Value| v.as_str().and_then(|ip| ip.parse::<Ipv4Addr>().ok());
        let (ip, router) = (ip_of(&scan["local_ip"]), ip_of(&scan["gateway"]));
        if let Some(router) = router {
            scan["gateway_latency"] = latency(router);
            if scan["gateway_latency"]["answers_tcp"] == false {
                scan["gateway_latency"]["present"] = json!(knock(&[router])[0] != Presence::Nobody);
                let held_back = is_held_back(router);
                scan["gateway_latency"]["held_back"] = json!(held_back);
                if !skip.wait
                    && !skip.internet
                    && !held_back
                    && may_be_starting(facts)
                    && !internet_works(facts, &scan["system_proxy_config"])
                {
                    let answers = || probes::answers_ping(Os::Android, &router.to_string()) || answers_tcp(router);
                    let (answers, waited) = wait_for(answers, PATIENCE, PAUSE, stage);
                    if answers {
                        scan["gateway_latency"] = latency(router);
                    } else {
                        // In 90 seconds a person can also have changed a setting.
                        scan["gateway_latency"]["held_back"] = json!(is_held_back(router));
                    }
                    scan["gateway_latency"]["waited_s"] = json!(waited);
                }
            }
        }

        stage("devices");
        if let (Some(ip), false) = (ip.filter(|_| is_at_home(facts)), skip.devices) {
            let net = net(facts, ip);
            let ((mdns, mdns_errors), (upnp, upnp_errors), found) = std::thread::scope(|s| {
                let mdns = s.spawn(|| if skip.mdns { Default::default() } else { lan::mdns_devices(ip) });
                let upnp = s.spawn(|| if skip.upnp { Default::default() } else { lan::upnp_devices() });
                let found = find_devices(&net.sweep_hosts(ip, router));
                (mdns.join().unwrap_or_default(), upnp.join().unwrap_or_default(), found)
            });
            let named = mdns.iter().chain(&upnp).filter_map(|d| ip_of(&d["ip"]));
            let all: BTreeSet<Ipv4Addr> =
                found.into_iter().chain(named).chain([ip]).filter(|i| net.is_host(*i)).collect();
            let devices = describe(&all.into_iter().collect::<Vec<_>>(), router, skip.ports);
            scan["pool_usage"] = local::pool_usage(net, devices.len());
            scan["devices"] = json!(devices);
            (scan["mdns_devices"], scan["mdns_errors"]) = (json!(mdns), json!(mdns_errors));
            (scan["upnp_devices"], scan["upnp_devices_errors"]) = (json!(upnp), json!(upnp_errors));
        }

        stage("wifi"); // Android already looked while it collected the facts.
        stage("internet");
        if skip.internet {
            scan["internet"]["reachable"] = Value::Null;
        } else if facts["checked"].as_str().is_some_and(|c| c != "none") {
            let servers: Vec<String> = serde_json::from_value(scan["dns_servers"].clone()).unwrap_or_default();
            let proxy = scan["system_proxy_config"].clone();
            let (internet, names, by_system, (mut portal, time)) = std::thread::scope(|s| {
                let names = s.spawn(|| probes::dns_resolution(&servers));
                let by_system = s.spawn(system_finds_names);
                let answer = s.spawn(|| probes::portal_and_time(&proxy));
                let internet = probes::internet_reachability();
                let answer = answer.join().unwrap_or((scan["captive_portal"].clone(), None));
                (internet, names.join().unwrap_or_default(), by_system.join().unwrap_or_default(), answer)
            });
            scan["internet"] = internet;
            judge_portal(facts, &mut portal, &mut scan["internet"]);
            scan["captive_portal"] = portal;
            scan["clock_drift"] = clock_drift(time);
            scan["dns_resolution"] = json!({
                "servers_tested": names["servers_tested"], "any_working": by_system, "raw_working": names["any_working"],
            });
            if scan["internet"]["reachable"] == true {
                // On paid data the phone's owner would pay for this one.
                if !skip.throughput && facts["metered"] == false {
                    scan["throughput"] = match skip.plan {
                        Some(plan) => probes::full_throughput(&proxy, plan),
                        None => probes::throughput(&proxy),
                    };
                }
                // The ping tool always takes the way the phone prefers.
                if !skip.pmtu && is_at_home(facts) && facts["default"] == facts["checked"] {
                    scan["pmtu_check"] = probes::pmtu_blackhole(Os::Android);
                }
            }
        }

        stage("router");
        if router.is_some() && !skip.upnp {
            let (told, errors) = lan::upnp_gateway(router);
            (scan["upnp_gateway"], scan["upnp_errors"]) = (told, json!(errors));
            scan["front_box"] = front_box(&scan["upnp_gateway"], router, 80);
        }
        // Also in a short check, but a silent one isn't asked.
        let awake = scan["gateway_latency"]["answers_tcp"] == true;
        if let (Some(ip), false) = (router.filter(|_| awake), skip.router) {
            scan["router"] = router::identify(ip, &scan["upnp_devices"]);
            if scan["captive_portal"]["portal_detected"] == true
                && is_home_router(&scan["router"])
                && probes::is_answered_by(
                    ip,
                    80,
                    scan["router"]["maker"].as_str().unwrap_or_default(),
                    probes::TEST_PAGE,
                )
            {
                is_its_own_page(&mut scan);
            }
        }
        scan
    }

    /// Whether this router shows a page of its own while it has no internet, and never a sign-in like in a café.
    /// One of MikroTik's does both, so there the page stays what it looks like.
    pub(super) fn is_home_router(router: &Value) -> bool {
        router["maker"].as_str().is_some_and(|maker| maker != "MikroTik" && maker != "Ubiquiti")
    }

    /// Tenda, TP-Link and others answer in the place of every website while their cable is out (Ammar's own did,
    /// 2027-01-02). Android and our test take that for a sign-in page.
    pub(super) fn is_its_own_page(scan: &mut Value) {
        scan["captive_portal"]["portal_detected"] = json!(false);
        scan["captive_portal"]["router_page"] = json!(true);
    }

    /// A short look at who is on the phone's Wi-Fi now: only what `facts` says and the devices, without a word to
    /// the internet. For an app that is on the screen and has nothing else to do.
    pub fn glance(facts: &Value) -> Value {
        let mut scan = from_facts(facts);
        let ip_of = |v: &Value| v.as_str().and_then(|ip| ip.parse::<Ipv4Addr>().ok());
        let (ip, router) = (ip_of(&scan["local_ip"]), ip_of(&scan["gateway"]));
        if let Some(ip) = ip.filter(|_| is_at_home(facts)) {
            let net = net(facts, ip);
            let (mdns, found) = std::thread::scope(|s| {
                let mdns = s.spawn(|| lan::mdns_devices(ip).0);
                let found = find_devices(&net.sweep_hosts(ip, router));
                (mdns.join().unwrap_or_default(), found)
            });
            let named = mdns.iter().filter_map(|d| ip_of(&d["ip"]));
            let all: BTreeSet<Ipv4Addr> = found.into_iter().chain(named).filter(|i| net.is_host(*i)).collect();
            scan["devices"] = json!(describe(&all.into_iter().collect::<Vec<_>>(), router, true));
            scan["mdns_devices"] = json!(mdns);
        }
        scan
    }

    /// The box that the router gets its internet from, if it has a private address there: a fibre box or a
    /// second router. `{"ip", "router"}`, both null if it isn't found. It's only looked for where such a box
    /// at home is: an internet company uses the other private addresses for its own network too.
    pub(super) fn front_box(told: &Value, router: Option<Ipv4Addr>, port: u16) -> Value {
        let outside = told["external_ip"].as_str().and_then(|ip| ip.trim().parse::<Ipv4Addr>().ok());
        let Some(outside) = outside.filter(|ip| ip.is_private()) else { return Value::Null };
        let [a, b, c, own] = outside.octets();
        let here = router.is_some_and(|r| r.octets()[..3] == [a, b, c]);
        let maybe = [1, 254].into_iter().filter(|last| *last != own).map(|last| Ipv4Addr::from([a, b, c, last]));
        let found = if (a, b) == (192, 168) && !here { maybe.into_iter().find(|ip| answers_tcp(*ip)) } else { None };
        json!({"ip": found, "router": found.map(|ip| router::identify_at(ip, port))})
    }

    fn latency(router: Ipv4Addr) -> Value {
        let mut latency = probes::phone_latency(&router.to_string());
        latency["answers_tcp"] = json!(latency["received"] != 0 || answers_tcp(router));
        latency
    }

    /// Whether the phone itself refuses to send anything of this app, as its firewall
    /// or an always-on VPN do. Some makers have a firewall of their own that Android
    /// doesn't tell about. A silent router is no reason to refuse.
    fn is_held_back(router: Ipv4Addr) -> bool {
        // An empty packet to the port that is there for throwing things away.
        let sent = std::net::UdpSocket::bind("0.0.0.0:0").and_then(|socket| socket.send_to(&[], (router, 9)));
        sent.is_err_and(|e| e.kind() == ErrorKind::PermissionDenied)
    }

    fn internet_works(facts: &Value, proxy: &Value) -> bool {
        // The second test is the one that `judge_portal` believes too.
        probes::internet_reachability()["reachable"] == true
            || facts["validated"] != false && probes::portal_and_time(proxy).0["status_code"] == 204
    }

    /// Whether waiting for a silent router can change anything: not if Android waits
    /// for somebody to sign in or blocks this app, or has nobody to ask. That it's
    /// content says nothing: it notices a frozen router only after minutes.
    pub(super) fn may_be_starting(facts: &Value) -> bool {
        is_at_home(facts)
            && facts["captive"] != true
            && facts["blocked"] != true
            && (facts["default"] != "none" || facts["blocked"] == false)
            && facts["link"]["fixed_address"] != true
    }

    /// Asks again and again until there's an answer or no patience left. Returns
    /// whether there was one, and the seconds it took. `stage` hears "starting" in
    /// every round, which is also how the scan can be stopped.
    pub(super) fn wait_for(
        answers: impl Fn() -> bool,
        patience: Duration,
        pause: Duration,
        stage: &dyn Fn(&'static str),
    ) -> (bool, u64) {
        let start = Instant::now();
        loop {
            stage("starting");
            std::thread::sleep(pause);
            let answers = answers();
            if answers || start.elapsed() >= patience {
                // At least 1, because 0 would mean that nobody waited.
                return (answers, start.elapsed().as_secs().max(1));
            }
        }
    }

    /// Whether there's a router to look at. Behind a VPN it can't be seen.
    fn is_at_home(facts: &Value) -> bool {
        facts["vpn"] != true && (facts["checked"] == "wifi" || facts["checked"] == "cable")
    }

    fn net(facts: &Value, ip: Ipv4Addr) -> Net {
        let prefix = facts["link"]["prefix"].as_u64().and_then(|p| u8::try_from(p).ok());
        Net::containing(ip, prefix.filter(|p| *p <= 32).unwrap_or(24))
    }

    /// The scan as far as Android itself tells, with nothing tested yet.
    pub fn from_facts(facts: &Value) -> Value {
        let link = &facts["link"];
        let connected = facts["checked"].as_str().is_some_and(|c| c != "none");
        let address = |key: &str| link[key].as_str().and_then(|ip| ip.parse::<Ipv4Addr>().ok()).filter(|_| connected);
        let ip = address("address");
        let servers = link["dns"].as_array().into_iter().flatten().filter(|s| connected && s.is_string());
        let connection = wifi_connection(&facts["wifi"], facts["checked"] == "wifi");
        let networks = nearby(facts);
        // Its own network isn't in the way of itself.
        let own = |n: &Value| n["ssid"] == connection["ssid"] && n["channel"] == connection["channel"];
        // The channels of the newest band have the same numbers as those of the others.
        let others: Vec<Value> =
            networks.iter().filter(|n| !own(n) && n["band"] != "6 GHz" && !n["band"].is_null()).cloned().collect();
        let proxy = match text(&link["proxy"]).filter(|_| connected) {
            Some(server) => json!({"proxy_enabled": true, "proxy_server": server}),
            None => json!({"proxy_enabled": false}),
        };
        let mut phone = facts.clone();
        if let Some(phone) = phone.as_object_mut() {
            phone.shift_remove("networks");
            if let Some(wifi) = phone.get_mut("wifi").and_then(Value::as_object_mut) {
                wifi.shift_remove("ssid");
            }
        }
        json!({
            "local_ip": ip,
            "ip_assignment_mode": match link["fixed_address"].as_bool() {
                Some(true) => "static",
                Some(false) => "dhcp",
                None => "unknown",
            },
            "subnet": ip.map(|ip| net(facts, ip).to_string()),
            "gateway": address("gateway").filter(|_| is_at_home(facts)),
            "gateway_latency": probes::gateway_latency(Os::Android, None),
            "dns_servers": servers.collect::<Vec<_>>(),
            "interfaces": [],
            "interface_network_config": {},
            "wifi_radio_state": {
                "hardware": null, "software": facts["wifi_on"].as_bool().map(|on| if on { "on" } else { "off" }),
            },
            "pool_usage": {},
            "devices": [],
            "wifi_networks": networks,
            "channel_recommendation": wifi::suggest_channel(&others),
            "internet": {"reachable": false, "checks": []},
            "dns_resolution": {"servers_tested": [], "any_working": null, "raw_working": null},
            "firewall_rules": [],
            "upnp_gateway": {},
            "front_box": null,
            "upnp_errors": [],
            "vpn_interfaces": if facts["vpn"] == true { json!([{"name": "VPN"}]) } else { json!([]) },
            "routing_table": [],
            "wifi_connection": connection,
            "hosts_file": [],
            "system_proxy_config": proxy,
            "arp_table": {},
            "mdns_devices": [],
            "mdns_errors": [],
            "pmtu_check": {"sizes_tested": [], "blackhole_suspected": null},
            "captive_portal": {"portal_detected": facts["captive"] == true, "status_code": null, "error": null},
            "throughput": {"mbps": null, "bytes_received": 0, "elapsed_s": null, "error": null},
            "upnp_devices": [],
            "upnp_devices_errors": [],
            "clock_drift": clock_drift(None),
            "phone": phone,
            "router": null,
        })
    }

    fn text(v: &Value) -> Option<&str> {
        v.as_str().filter(|s| !s.is_empty())
    }

    /// Whether the router accepts or refuses a connection. Both are an answer,
    /// also from one that ignores pings.
    fn answers_tcp(router: Ipv4Addr) -> bool {
        let answers = parallel_map(&[53u16, 80, 443], 3, |port| {
            let to = SocketAddr::from((router, *port));
            match TcpStream::connect_timeout(&to, Duration::from_millis(1500)) {
                Ok(_) => true,
                Err(e) => e.kind() == ErrorKind::ConnectionRefused,
            }
        });
        answers.contains(&true)
    }

    /// Whether the phone's own way of finding websites works. That's what every
    /// app on it uses, also with Private DNS.
    fn system_finds_names() -> bool {
        let (send, receive) = channel();
        for name in TEST_NAMES {
            let send = send.clone();
            std::thread::spawn(move || send.send((name, 80).to_socket_addrs().is_ok_and(|mut a| a.next().is_some())));
        }
        drop(send);
        let end = Instant::now() + Duration::from_secs(6);
        while let Ok(found) = receive.recv_timeout(end.saturating_duration_since(Instant::now())) {
            if found {
                return true;
            }
        }
        false
    }

    /// Android looks for sign-in pages too, and two opinions are better than one.
    /// Our test counts as proof that the internet works, unless Android doubts it
    /// too, but not alone as proof of a portal: some providers answer in the test
    /// site's place.
    pub(super) fn judge_portal(facts: &Value, portal: &mut Value, internet: &mut Value) {
        let (ours, reached) = (portal["portal_detected"] == true, internet["reachable"] == true);
        let doubtful = facts["validated"] == true && reached;
        // Somebody may have signed in just now, and Android hasn't looked again.
        let through = portal["status_code"] == 204 && reached;
        portal["portal_detected"] = json!(facts["captive"] == true && !through || ours && !doubtful);
        if portal["status_code"] == 204 && !ours && facts["validated"] != false {
            internet["reachable"] = json!(true);
        }
    }

    /// Android's last word on the network that was checked. Only one that it
    /// trusts can say what time it is: the answer isn't protected, so anybody in
    /// between could change it.
    pub fn settle(scan: &mut Value, facts: &Value) {
        for key in ["validated", "captive"] {
            scan["phone"][key] = facts[key].clone();
        }
        // Blocked for a part of the check is enough to make its silence worthless.
        if facts["blocked"] == true || scan["phone"]["blocked"].is_null() {
            scan["phone"]["blocked"] = facts["blocked"].clone();
        }
        if facts["validated"] != true {
            scan["clock_drift"] = clock_drift(None);
        }
    }

    /// How far off the phone's clock is from the time in the test page's answer.
    pub(super) fn clock_drift(right: Option<DateTime<FixedOffset>>) -> Value {
        drift_at(Utc::now(), right)
    }

    /// Nobody has to be asked about a clock that stands before the day on which this app was made. A day
    /// less: the computer that made it may be a little wrong too.
    fn drift_at(now: DateTime<Utc>, right: Option<DateTime<FixedOffset>>) -> Value {
        let offset = right.map(|right| now.signed_duration_since(right).num_seconds());
        let built = env!("BUILT_AT").parse::<i64>().unwrap_or_default();
        let too_early = (now.timestamp() < built - 24 * 3600).then_some(false);
        json!({"synchronized": offset.map(|o| o.abs() <= CLOCK_LIMIT).or(too_early), "offset_seconds": offset})
    }

    pub fn band(mhz: i64) -> Option<&'static str> {
        match mhz {
            2400..=2500 => Some("2.4 GHz"),
            4900..=5900 => Some("5 GHz"),
            5925..=7125 => Some("6 GHz"),
            _ => None,
        }
    }

    /// Android says -127 when it doesn't know.
    pub fn signal(wifi: &Value) -> Option<i64> {
        wifi["rssi"].as_i64().filter(|s| (-120..0).contains(s))
    }

    fn wifi_connection(wifi: &Value, used: bool) -> Value {
        if !used || !wifi.is_object() {
            return json!({"ssid": null, "signal_dbm": null, "noise_dbm": null});
        }
        let mhz = wifi["frequency"].as_i64();
        json!({
            "ssid": text(&wifi["ssid"]).filter(|s| *s != "<unknown ssid>"),
            "signal_percent": null, "signal_dbm": signal(wifi), "noise_dbm": null,
            "rx_rate_mbps": wifi["rx_mbps"], "tx_rate_mbps": wifi["link_mbps"], "radio_type": wifi["standard"],
            "channel": mhz.and_then(|f| wifi::freq_to_channel(&f.to_string())), "band": mhz.and_then(band),
        })
    }

    fn nearby(facts: &Value) -> Vec<Value> {
        let networks = facts["networks"].as_array().into_iter().flatten();
        networks
            .map(|n| {
                let has = |what: &str| n["capabilities"].as_str().is_some_and(|c| c.contains(what));
                let kinds = [("SAE", "WPA3"), ("WPA2", "WPA2"), ("RSN", "WPA2"), ("WPA", "WPA"), ("WEP", "WEP")];
                let security = kinds.iter().find(|(word, _)| has(word)).map_or("Open", |(_, name)| name);
                json!({
                    "ssid": text(&n["ssid"]).unwrap_or("(hidden)"),
                    "channel": n["frequency"].as_i64().and_then(|f| wifi::freq_to_channel(&f.to_string())),
                    "signal": signal(n), "security": security, "wps_enabled": has("WPS"),
                    "band": n["frequency"].as_i64().and_then(band),
                })
            })
            .collect()
    }

    /// What one connection attempt says about an address.
    #[derive(Clone, Copy, PartialEq, Debug)]
    pub(super) enum Presence {
        /// It accepted or refused.
        Answers,
        /// Somebody has this address, but lets no message through.
        Silent,
        Nobody,
    }

    /// The devices, without the list of hardware addresses that a computer has:
    /// by ping, and by trying to connect. The phone first has to find who owns an
    /// address, and says so if nobody does.
    pub fn find_devices(hosts: &[Ipv4Addr]) -> Vec<Ipv4Addr> {
        let (alive, tried) = std::thread::scope(|s| {
            let alive = s.spawn(|| match icmp::sweep(hosts, Duration::from_secs(1)) {
                Ok(alive) => alive,
                Err(_) => probes::ping_sweep(Os::Android, hosts),
            });
            // On a larger network this would take too long.
            let small = hosts.len() <= 510;
            let tried: Vec<Presence> = if small { hosts.chunks(256).flat_map(knock).collect() } else { vec![] };
            (alive.join().unwrap_or_default(), tried)
        });
        let tried: Vec<(Ipv4Addr, Presence)> = hosts.iter().copied().zip(tried).collect();
        // A busy phone can miss that nobody has an address, so these get a second
        // look. A device that isn't there would make people suspicious of nothing.
        let silent = hidden(&tried.iter().filter(|(ip, _)| !alive.contains(ip)).copied().collect::<Vec<_>>());
        let sure = knock(&silent);
        let silent = silent.into_iter().zip(sure).filter(|(_, p)| *p != Presence::Nobody).map(|(ip, _)| ip);
        let answered = tried.iter().filter(|(_, p)| *p == Presence::Answers).map(|(ip, _)| *ip);
        alive.iter().copied().chain(answered).chain(silent).collect::<BTreeSet<_>>().into_iter().collect()
    }

    /// The silent ones, unless that's nearly everybody: then something answers
    /// for all addresses, also for those nobody has.
    pub(super) fn hidden(unanswered: &[(Ipv4Addr, Presence)]) -> Vec<Ipv4Addr> {
        let silent = unanswered.iter().filter(|(_, p)| *p == Presence::Silent).map(|(ip, _)| *ip);
        let absent = unanswered.iter().filter(|(_, p)| *p == Presence::Nobody).count();
        let silent: Vec<_> = silent.collect();
        if silent.len() > 8 && silent.len() > absent * 9 { vec![] } else { silent }
    }

    /// Starts a connection to each, and watches what becomes of them. After 3
    /// seconds the system knows that nobody has an address.
    fn knock(hosts: &[Ipv4Addr]) -> Vec<Presence> {
        const LIMIT: Duration = Duration::from_millis(3600);
        let mut found = vec![Presence::Nobody; hosts.len()];
        let mut waiting = Vec::new();
        for (i, ip) in hosts.iter().enumerate() {
            let start = || -> std::io::Result<Socket> {
                let socket = Socket::new(Domain::IPV4, Type::STREAM, None)?;
                socket.set_nonblocking(true)?;
                match socket.connect(&SocketAddr::from((*ip, 80)).into()) {
                    Err(e) if !is_pending(&e) => Err(e),
                    _ => Ok(socket),
                }
            };
            match start() {
                Ok(socket) => waiting.push((i, socket)),
                Err(e) if e.kind() == ErrorKind::ConnectionRefused => found[i] = Presence::Answers,
                Err(_) => {}
            }
            std::thread::sleep(icmp::PACE);
        }
        let end = Instant::now() + LIMIT;
        while !waiting.is_empty() && Instant::now() < end {
            std::thread::sleep(Duration::from_millis(50));
            waiting.retain(|(i, socket)| match socket.take_error() {
                Ok(None) if socket.peer_addr().is_ok() => {
                    found[*i] = Presence::Answers;
                    false
                }
                Ok(None) => true,
                Ok(Some(e)) | Err(e) => {
                    if e.kind() == ErrorKind::ConnectionRefused {
                        found[*i] = Presence::Answers;
                    }
                    false
                }
            });
        }
        waiting.iter().for_each(|(i, _)| found[*i] = Presence::Silent);
        found
    }

    fn is_pending(e: &std::io::Error) -> bool {
        // "In progress" has no name of its own in Rust's list.
        #[cfg(unix)]
        const IN_PROGRESS: i32 = if cfg!(target_os = "macos") { 36 } else { 115 };
        #[cfg(windows)]
        const IN_PROGRESS: i32 = 10035;
        e.kind() == ErrorKind::WouldBlock || e.raw_os_error() == Some(IN_PROGRESS)
    }

    fn describe(ips: &[Ipv4Addr], router: Option<Ipv4Addr>, no_ports: bool) -> Vec<Value> {
        let names_until = Instant::now() + Duration::from_secs(20);
        parallel_map(ips, 32, |ip| {
            let ports = if no_ports { vec![] } else { probes::open_ports(*ip) };
            json!({
                "ip": ip, "mac": null, "vendor": null,
                "hostname": if Instant::now() < names_until { lan::hostname(*ip) } else { None },
                "open_ports": ports, "role_guess": lan::guess_role(router == Some(*ip), &ports),
            })
        })
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        #[test]
        fn only_our_own_answers_count() {
            let token = [1, 2, 3, 4, 5, 6, 7, 8];
            let mut reply = vec![0, 0, 9, 9, 1, 1, 0x12, 0x34];
            reply.extend(token);
            assert_eq!(icmp::read_reply(&reply, &token), Some(0x1234));
            for cut in 0..reply.len() {
                assert_eq!(icmp::read_reply(&reply[..cut], &token), None);
            }
            assert_eq!(icmp::read_reply(&reply, &[0; 8]), None);
            reply[0] = 8; // Our own question.
            assert_eq!(icmp::read_reply(&reply, &token), None);
            reply[0] = 3; // "Can't be reached", from somebody else.
            assert_eq!(icmp::read_reply(&reply, &token), None);
        }

        #[test]
        fn a_router_that_answers_for_everybody_hides_nobody() {
            let ip = |n: u8| Ipv4Addr::new(10, 0, 0, n);
            let mix = |silent: u8, absent: u8| {
                let silent = (0..silent).map(|n| (ip(n), Presence::Silent));
                silent.chain((100..100 + absent).map(|n| (ip(n), Presence::Nobody))).collect::<Vec<_>>()
            };
            assert_eq!(hidden(&mix(3, 90)).len(), 3);
            assert_eq!(hidden(&mix(95, 5)).len(), 0);
            assert_eq!(hidden(&mix(40, 60)).len(), 40);
            assert_eq!(hidden(&mix(2, 0)).len(), 2, "a tiny network where everybody is there");
        }

        #[test]
        fn a_router_gets_time_to_start_but_not_forever() {
            let tries = std::cell::Cell::new(0);
            let stages = std::cell::Cell::new(0);
            let stage = |name: &'static str| {
                assert_eq!(name, "starting");
                stages.set(stages.get() + 1);
            };
            let third = || {
                tries.set(tries.get() + 1);
                tries.get() == 3
            };
            let (short, none) = (Duration::from_millis(60), Duration::ZERO);
            assert_eq!(wait_for(third, Duration::from_secs(9), none, &stage), (true, 1));
            assert_eq!((tries.get(), stages.get()), (3, 3));
            assert_eq!(wait_for(|| false, short, short / 3, &stage), (false, 1));
            // At least one more try, and no more than fit in. A busy computer sleeps longer than it's told to.
            assert!((4..=7).contains(&stages.get()), "{}", stages.get());
        }

        #[test]
        fn nobody_waits_without_a_reason() {
            let facts = |more: Value| {
                let mut facts = json!({
                    "checked": "wifi", "default": "wifi", "validated": false, "captive": false, "vpn": false,
                    "link": {"fixed_address": false},
                });
                facts.as_object_mut().unwrap().extend(more.as_object().unwrap().clone());
                facts
            };
            assert!(may_be_starting(&facts(json!({}))));
            assert!(may_be_starting(&facts(json!({"validated": null, "default": "mobile", "link": {}}))));
            // Android is content for minutes after a router has frozen.
            assert!(may_be_starting(&facts(json!({"validated": true, "blocked": false}))));
            assert!(may_be_starting(&facts(json!({"validated": true, "blocked": null}))));
            assert!(may_be_starting(&facts(json!({"default": "none", "blocked": false}))));
            for more in [
                json!({"checked": "mobile"}),
                json!({"vpn": true}),
                json!({"blocked": true}),
                json!({"captive": true}),
                json!({"default": "none"}),
                json!({"default": "none", "blocked": true}),
                json!({"link": {"fixed_address": true}}),
            ] {
                assert!(!may_be_starting(&facts(more.clone())), "{more}");
            }
        }

        /// A silent router, and nobody there at all. 127.x addresses always answer,
        /// so this takes one from a range that is kept for examples.
        #[test]
        fn a_short_look_never_waits() {
            let facts = json!({
                "checked": "wifi", "default": "wifi", "validated": false, "captive": false, "vpn": false,
                "link": {"address": "192.0.2.5", "prefix": 24, "gateway": "192.0.2.1"},
            });
            for skip in [
                Skip { wait: true, internet: true, upnp: true, devices: true, ..Default::default() },
                Skip { internet: true, upnp: true, devices: true, ..Default::default() },
            ] {
                let stages = std::cell::RefCell::new(vec![]);
                let scan = run(&facts, skip, &|s| stages.borrow_mut().push(s));
                assert!(!stages.borrow().contains(&"starting"));
                let latency = &scan["gateway_latency"];
                assert!(latency.get("waited_s").is_none());
                // A network that answers for everybody would make this a router that's there.
                assert!(latency["answers_tcp"] == true || latency["present"].is_boolean(), "{latency}");
            }
        }

        #[test]
        fn who_is_there() {
            // Every 127.x address is this computer, which refuses or accepts.
            let hosts = [Ipv4Addr::LOCALHOST, Ipv4Addr::new(127, 0, 0, 9)];
            if cfg!(target_os = "linux") {
                assert_eq!(knock(&hosts), [Presence::Answers, Presence::Answers]);
            }
        }

        #[test]
        fn the_portal_needs_more_than_our_own_test() {
            let judge = |validated: Value, captive: bool, status: u16, tcp: bool| {
                let mut portal = json!({"portal_detected": status != 204, "status_code": status});
                let mut internet = json!({"reachable": tcp});
                judge_portal(&json!({"validated": validated, "captive": captive}), &mut portal, &mut internet);
                (portal["portal_detected"] == true, internet["reachable"] == true)
            };
            assert_eq!(judge(json!(false), true, 302, false), (true, false));
            assert_eq!(judge(json!(false), true, 204, true), (false, true), "signed in just now");
            assert_eq!(judge(json!(false), false, 200, true), (true, true));
            assert_eq!(judge(json!(true), false, 200, true), (false, true), "the provider changes the answer");
            assert_eq!(judge(json!(true), false, 302, false), (true, false), "the time paid for is over");
            assert_eq!(judge(Value::Null, false, 204, false), (false, true), "1.1.1.1 is blocked, the rest works");
            assert_eq!(judge(json!(true), false, 204, false), (false, true));
            assert_eq!(judge(json!(false), false, 204, false), (false, false), "anybody could send this answer");
        }

        #[test]
        fn a_box_in_front_of_the_router() {
            let at = |ip: &str| front_box(&json!({"external_ip": ip}), Some(Ipv4Addr::new(192, 168, 0, 1)), 80);
            let unseen = json!({"ip": null, "router": null});
            for (outside, found) in [
                ("93.184.216.34", &Value::Null),
                ("100.64.3.2", &Value::Null), // That's the company's own.
                ("0.0.0.0", &Value::Null),
                ("", &Value::Null),
                ("10.20.30.40", &unseen), // Maybe the company's: it isn't asked.
                ("192.168.0.7", &unseen), // The phone can't tell it from its own network.
            ] {
                assert_eq!(&at(outside), found, "{outside}");
            }
            assert!(front_box(&json!({}), None, 80).is_null());
        }

        #[test]
        fn only_a_network_that_android_trusts_tells_the_time() {
            for (validated, verdict) in
                [(json!(true), json!(false)), (json!(false), json!(null)), (json!(null), json!(null))]
            {
                let wrong = clock_drift(Some((Utc::now() - chrono::Duration::hours(2)).into()));
                let mut scan = json!({"phone": {"validated": true, "blocked": false}, "clock_drift": wrong});
                settle(&mut scan, &json!({"validated": validated, "captive": false}));
                assert_eq!((&scan["clock_drift"]["synchronized"], &scan["phone"]["validated"]), (&verdict, &validated));
                assert_eq!(scan["clock_drift"]["offset_seconds"].is_null(), verdict.is_null());
            }
        }

        /// A silence while the app was blocked says nothing, even if that was over at the end.
        #[test]
        fn blocked_for_a_part_of_the_check_is_blocked() {
            for (before, after, verdict) in [
                (json!(false), json!(false), json!(false)),
                (json!(false), json!(true), json!(true)),
                (json!(true), json!(false), json!(true)),
                (json!(true), json!(null), json!(true)),
                (json!(null), json!(false), json!(false)),
                (json!(null), json!(null), json!(null)),
            ] {
                let mut scan = json!({"phone": {"blocked": before}});
                settle(&mut scan, &json!({"validated": true, "blocked": after}));
                assert_eq!(scan["phone"]["blocked"], verdict, "{before} {after}");
            }
        }

        /// What a real firewall does is tried on the emulators.
        #[test]
        fn a_silent_router_does_not_hold_the_app_back() {
            for router in [Ipv4Addr::LOCALHOST, Ipv4Addr::new(192, 0, 2, 1)] {
                assert!(!is_held_back(router), "{router}");
            }
        }

        #[test]
        fn five_minutes_are_wrong() {
            let at = |seconds| clock_drift(Some((Utc::now() - chrono::Duration::seconds(seconds)).into()));
            assert_eq!(at(0)["synchronized"], true);
            assert_eq!(at(290)["synchronized"], true);
            assert_eq!((&at(7200)["synchronized"], &at(-7200)["synchronized"]), (&json!(false), &json!(false)));
            assert!(clock_drift(None)["synchronized"].is_null());
            let on = |day: &str| drift_at(format!("{day}T12:00:00Z").parse().unwrap(), None)["synchronized"].clone();
            assert_eq!((on("2010-01-01"), on("2024-12-31")), (json!(false), json!(false)), "without any internet");
            assert!(on("2999-01-01").is_null(), "that could be true one day");
        }

        /// Everything that needs no network, from what a phone really says.
        #[test]
        fn facts_become_a_scan() {
            let facts = json!({
                "checked": "none", "default": "none", "wifi_on": false, "airplane": false, "vpn": false,
                "wifi": {"ssid": "Secret", "rssi": -127, "frequency": 5180},
                "networks": [{"ssid": "Shop", "frequency": 2437, "rssi": -58, "capabilities": "[WPA2-PSK-CCMP][ESS][WPS]"},
                             {"ssid": "", "frequency": 5955, "rssi": -80, "capabilities": "[ESS]"}],
            });
            let stages = std::cell::RefCell::new(vec![]);
            let scan = run(&facts, Skip::default(), &|s| stages.borrow_mut().push(s));
            assert_eq!(*stages.borrow(), ["computer", "devices", "wifi", "internet", "router"]);
            assert_eq!(scan["internet"]["reachable"], false);
            assert_eq!(scan["wifi_radio_state"]["software"], "off");
            assert_eq!(
                scan["wifi_networks"][0],
                json!({"ssid": "Shop", "channel": 6, "signal": -58, "security": "WPA2", "wps_enabled": true, "band": "2.4 GHz"})
            );
            assert_eq!(scan["wifi_networks"][1]["ssid"], "(hidden)");
            assert!(
                scan["gateway"].is_null()
                    && scan["local_ip"].is_null()
                    && scan["dns_resolution"]["any_working"].is_null()
            );
            assert!(scan["phone"]["networks"].is_null() && !scan["phone"].to_string().contains("Secret"));
            let connected = wifi_connection(&facts["wifi"], true);
            assert_eq!((&connected["band"], &connected["channel"]), (&json!("5 GHz"), &json!(36)));
            assert!(connected["signal_dbm"].is_null(), "-127 means unknown");
            for odd in [json!(null), json!([]), json!({"checked": 5, "link": "x", "networks": {"a": 1}, "wifi": []})] {
                run(&odd, Skip::default(), &|_| {});
            }
        }

        /// Run by tests/phone/find_devices.sh, in a small network of its own.
        #[test]
        #[ignore = "needs the network that the script builds"]
        fn finds_the_devices_of_the_script() {
            let net = |text: &str| Net::containing(text.parse().unwrap(), 24).hosts();
            let start = Instant::now();
            let found = find_devices(&net("10.9.0.1"));
            let expected: Vec<Ipv4Addr> = (1..=5).map(|n| Ipv4Addr::new(10, 9, 0, n)).collect();
            assert_eq!(found, expected, "took {:?}", start.elapsed());
            assert!(start.elapsed() < Duration::from_secs(11), "{:?}", start.elapsed());
            assert!(answers_tcp(Ipv4Addr::new(10, 9, 0, 2)) && !answers_tcp(Ipv4Addr::new(10, 9, 0, 77)));
            // Here one device answers for every address.
            let proxied = find_devices(&net("10.8.0.1"));
            assert!(proxied.len() <= 2, "{proxied:?}");
            let latency = probes::phone_latency("10.9.0.2");
            assert_eq!((&latency["sent"], &latency["loss_percent"]), (&json!(10), &json!(0.0)), "{latency}");
            assert_eq!(probes::phone_latency("10.9.0.77")["loss_percent"], 100.0);
        }
    }
}

// ---- The program: options and printing ----

/// Offline network discovery (Module A1)
#[derive(Parser)]
#[command(name = "a1_discovery", version = VERSION)]
struct Args {
    /// Export results as JSON: to a file if a path is given, otherwise to the screen
    #[arg(long, value_name = "PATH", num_args = 0..=1, default_missing_value = "-")]
    json: Option<String>,
    /// Skip port probing (faster)
    #[arg(long)]
    no_ports: bool,
    /// Skip Wi-Fi network scanning (faster)
    #[arg(long)]
    no_wifi: bool,
    /// Skip the internet reachability and DNS resolution checks
    #[arg(long)]
    no_internet: bool,
    /// Skip the UPnP router query and device discovery (LAN only)
    #[arg(long)]
    no_upnp: bool,
    /// Skip the local firewall rule scan (needs root on Linux/macOS)
    #[arg(long)]
    no_firewall: bool,
    /// Skip the rogue DHCP server probe (LAN broadcast, needs root/admin)
    #[arg(long)]
    no_dhcp_probe: bool,
    /// Skip mDNS/Bonjour device discovery (LAN multicast)
    #[arg(long)]
    no_mdns: bool,
    /// Skip the traceroute to the internet (the gateway one always runs)
    #[arg(long)]
    no_traceroute: bool,
    /// Skip the PMTU blackhole check
    #[arg(long)]
    no_pmtu: bool,
    /// Skip the captive portal check
    #[arg(long)]
    no_captive_portal: bool,
    /// Skip the download speed measurement
    #[arg(long)]
    no_throughput: bool,
    /// Skip the public address / NAT type check
    #[arg(long)]
    no_nat_type: bool,
    /// Only find out which router this is, without a password, and print it to send to us
    #[arg(long)]
    router_check: bool,
    /// Also save this scan in the encrypted local cache (A6)
    #[arg(long)]
    cache: bool,
    /// Cache database path
    #[arg(long, value_name = "PATH", default_value = DEFAULT_DB)]
    cache_db: PathBuf,
    /// Cache key file path
    #[arg(long, value_name = "PATH", default_value = DEFAULT_KEY)]
    cache_key: PathBuf,
}

/// The router check alone, without a scan. Nothing is saved.
fn router_check(os: Os) -> ExitCode {
    let gateway = local::default_gateway(os, local::local_ip_and_subnet(os).0);
    let Some(ip) = gateway.and_then(|ip| ip.parse().ok()) else {
        eprintln!("No router was found. Connect this computer to the router first.");
        return ExitCode::FAILURE;
    };
    let scan = json!({"router": router::identify(ip, &json!(lan::upnp_devices().0))});
    println!("{}", router::check_text(&scan, &format!("a1_discovery {VERSION}"), None).unwrap_or_default());
    ExitCode::SUCCESS
}

fn main() -> ExitCode {
    let args = Args::parse();
    if args.router_check {
        return router_check(Os::current());
    }
    let results = run_discovery(
        Os::current(),
        Skip {
            devices: false,
            ports: args.no_ports,
            wifi: args.no_wifi,
            internet: args.no_internet,
            upnp: args.no_upnp,
            firewall: args.no_firewall,
            dhcp_probe: args.no_dhcp_probe,
            mdns: args.no_mdns,
            traceroute: args.no_traceroute,
            pmtu: args.no_pmtu,
            captive_portal: args.no_captive_portal,
            throughput: args.no_throughput,
            plan: None,
            nat_type: args.no_nat_type,
            wait: false,
            router: args.no_upnp,
        },
        &|_| {},
    );
    let text = to_ascii_json(&results);
    let mut saved = true;

    match args.json.as_deref() {
        None => {}
        Some("-") => println!("\n{text}"),
        Some(path) => match std::fs::write(path, &text) {
            Ok(()) => println!("\nWrote JSON results to {path}"),
            Err(e) => {
                eprintln!("\n! --json: could not write {path}: {e}");
                saved = false;
            }
        },
    }
    if args.cache {
        let source = format!("a1_discovery v{VERSION} (Rust)");
        match Cache::open(&args.cache_db, &args.cache_key).and_then(|c| c.write_scan(&results, Some(&source))) {
            Ok(id) => println!("\nCached scan as A6 scan id {id} ({})", args.cache_db.display()),
            Err(e) => {
                eprintln!("\n! --cache: {e} -- scan not cached (the scan itself still ran fine).");
                saved = false;
            }
        }
    }
    if saved { ExitCode::SUCCESS } else { ExitCode::FAILURE }
}
