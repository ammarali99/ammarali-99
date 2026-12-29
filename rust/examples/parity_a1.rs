//! Test helper for tests/a1/compare.py: runs the checks that read OS
//! tools as if on the named system, and prints the results as JSON.
//! Usage: parity_a1 windows|linux|macos <local-ip> <gateway>

#[path = "../a1_discovery.rs"]
mod a1_discovery;
use a1_discovery::a6_cache::to_ascii_json;
use a1_discovery::{firewall, interfaces, lan, local, probes, system, util::Os, wifi};
use serde_json::json;

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let os = match args[1].as_str() {
        "windows" => Os::Windows,
        "macos" => Os::MacOs,
        _ => Os::Linux,
    };
    let ip = args[2].parse().expect("an IPv4 address");
    let gateway = Some(args[3].as_str());
    let (interfaces, interface_errors) = interfaces::interface_status(os);
    let (extra, extra_errors) = system::ipconfig_extra(os);
    let (networks, network_errors) = wifi::scan_networks(os);
    let advice = wifi::suggest_channel(&networks);
    // Not a check of its own in Python, so it's compared through the subnet.
    let result = json!({
        "gateway": local::default_gateway(os, ip),
        "dns_servers": local::dns_servers(os),
        "ip_assignment_mode": local::ip_assignment_mode(os, ip),
        "network_config": local::interface_network_config(os),
        "vpn": interfaces::vpn_adapters(os, &interfaces),
        "link_info": interfaces::link_info(os, &interfaces),
        "driver_info": interfaces::driver_info(os, &interfaces),
        "dhcp_leases": system::dhcp_leases(os, &extra, &interfaces),
        "dns_suffixes": system::dns_suffixes(os, &extra),
        "ipv6": system::ipv6_status(os, true, &extra),
        "interfaces": (interfaces, interface_errors),
        "extra_errors": extra_errors,
        "routes": system::routing_table(os),
        "clock": system::clock_sync(os),
        "dns_cache": system::dns_cache(os),
        "radio": wifi::radio_state(os),
        "wifi_link": wifi::connection_details(os),
        "wifi_networks": (networks, network_errors),
        "channel_advice": advice,
        "power_save": if os == Os::Linux { json!(wifi::power_save()) } else { json!(null) },
        "firewall": firewall::blocking_rules(os),
        "latency": probes::gateway_latency(os, gateway),
        "trace": probes::traceroute(os, gateway),
        "pmtu": probes::pmtu_blackhole(os),
        "arp": lan::arp_table(os),
    });
    println!("{}", to_ascii_json(&result));
}
