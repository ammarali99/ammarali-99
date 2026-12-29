use a1_discovery::{Skip, run_discovery, to_ascii_json, util::Os};
use a6_cache::{Cache, DEFAULT_DB, DEFAULT_KEY};
use clap::Parser;
use std::path::PathBuf;
use std::process::ExitCode;

/// Offline network discovery (Module A1)
#[derive(Parser)]
#[command(version)]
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

fn main() -> ExitCode {
    let args = Args::parse();
    let results = run_discovery(
        Os::current(),
        Skip {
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
            nat_type: args.no_nat_type,
        },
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
        let source = concat!("a1_discovery v", env!("CARGO_PKG_VERSION"), " (Rust)");
        match Cache::open(&args.cache_db, &args.cache_key).and_then(|c| c.write_scan(&results, Some(source))) {
            Ok(id) => println!("\nCached scan as A6 scan id {id} ({})", args.cache_db.display()),
            Err(e) => {
                eprintln!("\n! --cache: {e} -- scan not cached (the scan itself still ran fine).");
                saved = false;
            }
        }
    }
    if saved { ExitCode::SUCCESS } else { ExitCode::FAILURE }
}
