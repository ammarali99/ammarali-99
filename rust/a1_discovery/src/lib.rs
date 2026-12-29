//! Module A1: offline network discovery.
//!
//! A Rust port of `network_discovery_v0.15.0.py`. The JSON it produces has
//! the same keys in the same order, so A2 reads either version's export.
//! It finds and reports; deciding what's wrong is A2's job.
//!
//! VERSION: 0.16.0
//!
//! CHANGELOG
//! 0.16.0 -- First Rust version. Everything v0.15.0 did, plus fixes for
//!           problems found while porting. They're listed in rust/README.md.

#![recursion_limit = "512"]

pub mod cache;
pub mod firewall;
pub mod interfaces;
pub mod lan;
pub mod local;
pub mod probes;
pub mod system;
pub mod util;
pub mod wifi;

use serde_json::{Value, json};
use std::collections::BTreeSet;
use util::{Errors, Os};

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
    pub nat_type: bool,
}

fn warn(errors: &Errors) {
    for e in errors {
        println!("  ! {e}");
    }
}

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
/// results in the shape A2 and A6 expect.
pub fn run_discovery(os: Os, skip: Skip) -> Value {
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

    println!("\nPinging subnet (this can take a bit)...");
    let arp_before = lan::arp_table(os);
    // With no network at all the only address left is this machine's own
    // 127.x one, where every address "answers". Nothing real to find there.
    let offline = local_ip.is_loopback();
    if offline {
        println!("  ! This machine isn't connected to any network, so there are no devices to look for.");
    }
    let alive = if offline { Default::default() } else { probes::ping_sweep(os, &net.hosts()) };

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
    let devices: Vec<Value> = util::parallel_map(&ips, 32, |ip| {
        let mac = arp.get(ip).map(String::as_str);
        let ports = if skip.ports { vec![] } else { probes::open_ports(*ip) };
        let is_gateway = gateway.as_deref() == Some(&ip.to_string());
        json!({
            "ip": ip,
            "mac": mac,
            "vendor": lan::vendor(mac),
            "hostname": lan::hostname(*ip),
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
    let pool = local::pool_usage(net, devices.len());
    println!(
        "\nIP pool usage: {}/{} ({}%) -- across the scanned subnet, not necessarily the router's actual DHCP range",
        pool["used"], pool["total_usable"], pool["percent_used"]
    );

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
        shown(lan::mdns_devices())
    };
    for d in &mdns {
        println!("  {:<15} services={}", show(&d["ip"]), d["services"]);
    }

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

    let (mut router, mut router_errors) = (json!({}), vec![]);
    let (mut upnp, mut upnp_errors) = (vec![], vec![]);
    if !skip.upnp {
        println!("\nChecking router via UPnP (no credentials needed)...");
        (router, router_errors) = shown(lan::upnp_gateway());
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

    println!("\nReading IPv6 status...");
    let (ipv6, ipv6_errors) = shown(system::ipv6_status(os, !offline, &extra));
    println!("  Stack type: {}", show(&ipv6["stack_type"]));
    println!("Checking clock sync status...");
    let (clock, clock_errors) = shown(system::clock_sync(os));
    println!("Dumping DNS cache (best-effort)...");
    let (dns_cache, dns_cache_errors) = shown(system::dns_cache(os));

    // Same keys, same order as v0.15.0. New keys go at the end.
    json!({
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
    })
}

fn print_errors(result: &Value) {
    for e in result["errors"].as_array().into_iter().flatten() {
        println!("  ! {}", show(e));
    }
}

/// Indented JSON using only ASCII characters, as Python writes it. Python
/// on Windows doesn't assume files are UTF-8, so a raw Arabic Wi-Fi name
/// would reach A2 garbled; an escaped one can't.
pub fn to_ascii_json(value: &Value) -> String {
    let text = serde_json::to_string_pretty(value).expect("a JSON value always serializes");
    let mut out = String::with_capacity(text.len());
    for c in text.chars() {
        if c.is_ascii() {
            out.push(c);
        } else {
            for unit in c.encode_utf16(&mut [0; 2]) {
                out.push_str(&format!("\\u{unit:04x}"));
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn json_is_ascii_and_round_trips() {
        let value = json!({"ssid": "شبكة 📶", "x": 1.0});
        let text = to_ascii_json(&value);
        assert!(text.is_ascii());
        assert_eq!(serde_json::from_str::<Value>(&text).unwrap(), value);
    }
}
