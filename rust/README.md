# Rust version

The app is being moved from Python to Rust one module at a time, so customers get a single program with nothing to
install. A1 (Discovery) is done. A2, A4 and A6 are still the Python files in the folder above, and they work with
the Rust A1 unchanged.

| Module | Rust | Notes |
|---|---|---|
| A1 Discovery | `a1_discovery` v0.16.0 | Everything `network_discovery_v0.15.0.py` does |
| A2, A4, A6 | not yet | Use the Python versions |

## Use

    cargo build --release
    target/release/a1_discovery --json scan.json     # then: python a2_rule_engine_v0.9.0.py --input scan.json
    target/release/a1_discovery --cache              # then: python a2_rule_engine_v0.9.0.py --cache

The options are the same as the Python version's; `--help` lists them. On Windows, put `a1_discovery.exe` next to
`run_scan_rust.bat` and double-click that. Some checks need Administrator or root, as before.

## What changed from the Python version

The JSON has the same keys in the same order. These are problems found in the Python version while porting it, fixed
only in Rust:

**Windows**
- The subnet mask and DHCP/static mode came from the first adapter listed, even if it was unplugged or virtual.
- The gateway was missed when the router also has an IPv6 address.
- On Windows 11, a "Channel Utilization" line wiped out each network's Wi-Fi channel, so the channel advice was wrong.
- Outbound firewall rules were checked by local port, so a rule blocking DNS (remote port 53) went unnoticed.
- A rule blocking one address was reported as blocking everything.
- The profile's default outbound setting wasn't found in the "Firewall Policy" line current Windows prints.
- "Destination host unreachable" could count as a ping reply, and the broadcast address as a device.

**macOS**
- No network adapters were found at all, and ping waited 1 millisecond instead of 1 second.
- Some MAC addresses in the ARP table were skipped, and manual IP settings weren't recognised.

**Linux**
- `192.168.1.5` could match another adapter's `192.168.1.50`.

**All systems**
- The NAT check used two separate sockets, which get different ports behind any router, so nearly every
  router looked "symmetric".
- A captive portal that redirects to its login page is now detected from the redirect itself.
- A slow traceroute keeps the hops it found instead of losing them all.
- With no network connected, the machine no longer "finds" 254 devices that are all itself.

Devices are also checked for names and open ports at the same time instead of one by one.

`interface_network_config` DNS lists are deliberately read exactly as the Python version reads them, even where that
could be better: A4 compares the two and would treat any difference as a change to roll back. Improve both when A4 is
ported.

## Tests

    cargo test
    cargo build --example parity && python3 a1_discovery/tests/parity/compare.py     # Linux or macOS
    python a1_discovery/tests/parity/compare_live.py target/release/a1_discovery     # any system

`compare.py` gives both versions the same recorded tool output for all three systems and fails on any difference not
listed in it. `compare_live.py` runs both on the machine you're on.

## Known gaps

- **English Windows only.** The Windows checks read tool output such as "Subnet Mask", which other languages
  translate. Same as the Python version.
- `wmic` (link speed, drivers) is missing from newer Windows 11 versions; those two checks then say so.
- A firewall rule that blocks a single program can still be reported as blocking everything.
- Large networks (a /16) take a very long time to sweep.
- The vendor table is still the small one, and SNMP isn't built.

## Dependencies

Python's standard library covered most of this; Rust's is smaller, so A1 uses a few common libraries. All are compiled
into the program, so there is still nothing to install: `clap` (options), `serde`/`serde_json` (JSON), `regex`,
`roxmltree` (UPnP replies), `ureq` (HTTP), `socket2` and `dns-lookup` (network sockets and names), `mac_address`,
`getrandom`, and `rusqlite` with `fernet` (the encrypted cache, same format as A6).
