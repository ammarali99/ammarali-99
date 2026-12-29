//! Wi-Fi: radio on/off, nearby networks, channel advice, current link.

use crate::util::*;
use serde_json::{Map, Value, json};

const NETSH_MISSING: &str = "netsh not found (unexpected on Windows)";
const NEEDS_ROOT: &str = "Wi-Fi scanning on Linux usually needs root -- try running with sudo.";

fn windows_wlan_interfaces(errors: &mut Errors) -> Option<String> {
    run_or_report(&["netsh", "wlan", "show", "interfaces"], 10.0, "netsh wlan show interfaces", NETSH_MISSING, errors)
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
    }
    (json!({"hardware": hardware, "software": software}), errors)
}

fn freq_to_channel(freq: &str) -> Option<i64> {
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
    let seen: Vec<(i64, f64)> =
        networks.iter().filter_map(|n| Some((n["channel"].as_i64()?, signal_weight(n["signal"].as_i64())))).collect();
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
}
