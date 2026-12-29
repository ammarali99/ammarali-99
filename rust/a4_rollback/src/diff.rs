//! Finds which settings differ between a saved scan and the computer now.

use a1_discovery::util::{Errors, Os};
use a1_discovery::{interfaces, local, system, wifi};
use serde::Serialize;
use serde_json::{Value, json};

/// One setting that isn't what it was. Stored in A6 in this shape.
#[derive(Serialize, Debug, Clone)]
pub struct Difference {
    pub category: &'static str,
    pub target: String,
    pub baseline: Value,
    pub current: Value,
    pub revertible: bool,
    /// Why it can't be put back.
    pub note: Option<String>,
    /// The name macOS and Linux tools use for the adapter's settings.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub connection_name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub action: Option<&'static str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
}

impl Difference {
    fn new(category: &'static str, target: &str, baseline: Value, current: Value) -> Difference {
        Difference {
            category,
            target: target.into(),
            baseline,
            current,
            revertible: true,
            note: None,
            connection_name: None,
            action: None,
            message: None,
        }
    }

    fn not_revertible(mut self, why: impl Into<String>) -> Difference {
        self.revertible = false;
        self.note = Some(why.into());
        self
    }
}

/// The settings A4 can compare, as A1 reads them right now.
pub struct Live {
    interfaces: Value,
    network: Value,
    radio: Value,
    hosts: Value,
    proxy: Value,
    power_save: Value,
    /// (section, why it couldn't be read)
    unreadable: Vec<(&'static str, String)>,
}

impl Live {
    pub fn read(os: Os) -> Live {
        let mut unreadable = Vec::new();
        let mut section = |name, (value, errors): (Value, Errors)| {
            // Messages next to real data are only remarks.
            let empty = match &value {
                Value::Null => true,
                Value::Array(a) => a.is_empty(),
                Value::Object(o) => o.values().all(Value::is_null),
                _ => false,
            };
            if empty && !errors.is_empty() {
                unreadable.push((name, errors.join("; ")));
            }
            value
        };
        let as_json = |(list, errors)| (json!(list), errors);
        let hosts = system::hosts_file(os);
        Live {
            interfaces: section("network adapters", {
                let (list, errors) = interfaces::interface_status(os);
                (json!(list), errors)
            }),
            network: section("adapter addresses and DNS", local::interface_network_config(os)),
            radio: section("Wi-Fi radio", wifi::radio_state(os)),
            hosts: section("hosts file", (json!(hosts.0), hosts.1)),
            proxy: section("system proxy", system::proxy_config(os)),
            power_save: if os == Os::Linux {
                section("Wi-Fi power saving", as_json(wifi::power_save()))
            } else {
                Value::Null
            },
            unreadable,
        }
    }

    fn problem(&self, section: &str) -> Option<&str> {
        self.unreadable.iter().find(|(name, _)| *name == section).map(|(_, why)| why.as_str())
    }

    /// Whether settings of this category could be read.
    pub fn can_read(&self, category: &str) -> bool {
        let section = match category {
            "interface_admin_state" | "interface_mtu" => "network adapters",
            "interface_dns" | "interface_ip_mode" => "adapter addresses and DNS",
            "wifi_radio" => "Wi-Fi radio",
            "hosts_file_entries" => "hosts file",
            "system_proxy_config" => "system proxy",
            _ => "Wi-Fi power saving",
        };
        self.problem(section).is_none()
    }
}

fn items(v: &Value) -> &[Value] {
    v.as_array().map_or(&[], Vec::as_slice)
}

fn sorted_text(v: &Value) -> Vec<&str> {
    let mut list: Vec<&str> = items(v).iter().filter_map(Value::as_str).collect();
    list.sort_unstable();
    list
}

/// Returns the differences, and what couldn't be compared because it can't be
/// read now. The latter must be shown: silence would look like "no change".
pub fn differences(os: Os, baseline: &Value, live: &Live) -> (Vec<Difference>, Vec<String>) {
    let mut out = Vec::new();
    adapters(baseline, live, &mut out);
    addresses(os, baseline, live, &mut out);
    let on_off = |v: &Value| matches!(v.as_str(), Some("on" | "off"));

    let (was, now) = (&baseline["wifi_radio_state"]["software"], &live.radio["software"]);
    if on_off(was) && on_off(now) && was != now {
        out.push(Difference::new("wifi_radio", "wifi", was.clone(), now.clone()));
    }
    hosts(baseline, live, &mut out);
    proxy(os, baseline, live, &mut out);

    let (was, now) = (&baseline["wifi_power_save"], &live.power_save);
    if on_off(was) && on_off(now) && was != now {
        out.push(Difference::new("wifi_power_management", "wifi", was.clone(), now.clone()));
    }

    let had = |key: &str| match &baseline[key] {
        Value::Array(a) => !a.is_empty(),
        Value::Object(o) => o.values().any(|v| !v.is_null()),
        other => !other.is_null(),
    };
    let not_compared = [
        ("network adapters", "interfaces"),
        ("adapter addresses and DNS", "interface_network_config"),
        ("Wi-Fi radio", "wifi_radio_state"),
        ("hosts file", "hosts_file"),
        ("system proxy", "system_proxy_config"),
        ("Wi-Fi power saving", "wifi_power_save"),
    ]
    .into_iter()
    .filter(|(_, key)| had(key))
    .filter_map(|(section, _)| Some(format!("{section}: {}", live.problem(section)?)))
    .collect();
    (out, not_compared)
}

fn adapters(baseline: &Value, live: &Live, out: &mut Vec<Difference>) {
    if live.problem("network adapters").is_some() {
        return;
    }
    for was in items(&baseline["interfaces"]) {
        let Some(name) = was["name"].as_str() else { continue };
        let Some(now) = items(&live.interfaces).iter().find(|i| i["name"] == name) else {
            out.push(
                Difference::new("interface_missing", name, was.clone(), Value::Null)
                    .not_revertible(format!("{name} was in the baseline scan but isn't found on this machine now.")),
            );
            continue;
        };
        for (category, key) in [("interface_admin_state", "admin_enabled"), ("interface_mtu", "mtu")] {
            if !was[key].is_null() && !now[key].is_null() && was[key] != now[key] {
                out.push(Difference::new(category, name, was[key].clone(), now[key].clone()));
            }
        }
    }
}

fn addresses(os: Os, baseline: &Value, live: &Live, out: &mut Vec<Difference>) {
    for (name, was) in baseline["interface_network_config"].as_object().into_iter().flatten() {
        // Not listed now usually means switched off, which is reported above.
        let Some(now) = live.network.get(name) else { continue };
        let connection = now["connection_name"].as_str().map(str::to_string);
        let no_connection = (os == Os::Linux && connection.is_none())
            .then_some("no nmcli connection name for this interface -- can't revert");
        let mut add = |mut d: Difference, problem: Option<&str>| {
            d.connection_name = connection.clone();
            out.push(match problem {
                Some(why) => d.not_revertible(why),
                None => d,
            });
        };

        if sorted_text(&was["dns_servers"]) != sorted_text(&now["dns_servers"]) {
            let servers = |v: &Value| json!(items(&v["dns_servers"]));
            add(Difference::new("interface_dns", name, servers(was), servers(now)), no_connection);
        }

        let address = |v: &Value| {
            json!({
                "mode": v["ip_assignment_mode"], "ip_address": v["ip_address"],
                "subnet_mask": v["subnet_mask"], "gateway": v["gateway"],
            })
        };
        let (was, now) = (address(was), address(now));
        // An address given by DHCP changes on its own; a fixed one doesn't.
        let changed = match was["mode"].as_str() {
            Some("dhcp") => now["mode"] != "dhcp",
            Some("static") => was != now,
            _ => false,
        };
        if changed {
            let complete = ["ip_address", "subnet_mask", "gateway"].iter().all(|k| was[*k].is_string());
            let incomplete = (was["mode"] == "static" && !complete)
                .then_some("baseline static config is incomplete -- can't revert to it");
            add(Difference::new("interface_ip_mode", name, was, now), incomplete.or(no_connection));
        }
    }
}

/// Only lines added since the baseline. Lines that were removed aren't put
/// back: removing one is more likely a repair than a fault.
fn hosts(baseline: &Value, live: &Live, out: &mut Vec<Difference>) {
    let key = |e: &Value| (e["ip"].clone(), sorted_text(&e["hostnames"]).join(" "));
    let active = |list| items(list).iter().filter(|e| e["active"] == true);
    let known: Vec<_> = active(&baseline["hosts_file"]).map(key).collect();
    for entry in active(&live.hosts).filter(|e| !known.contains(&key(e))) {
        let names: Vec<&str> = items(&entry["hostnames"]).iter().filter_map(Value::as_str).collect();
        out.push(Difference::new("hosts_file_entries", &names.join(", "), Value::Null, entry.clone()));
    }
}

fn proxy(os: Os, baseline: &Value, live: &Live, out: &mut Vec<Difference>) {
    let was = &baseline["system_proxy_config"];
    let now = &live.proxy;
    if !was.is_object() || live.problem("system proxy").is_some() {
        return;
    }
    let same = match os {
        Os::Windows => ["proxy_enabled", "proxy_server"].iter().all(|k| was[*k] == now[*k]),
        Os::Linux => ["http_proxy", "https_proxy"].iter().all(|k| was[*k] == now[*k]),
        // macOS leaves settings out when they're off.
        Os::MacOs => ["HTTP", "HTTPS"].iter().all(|kind| {
            let field = |v: &Value, f| v[format!("{kind}{f}")].clone();
            let on = |v| field(v, "Enable") == "1";
            on(was) == on(now) && (!on(was) || ["Proxy", "Port"].iter().all(|f| field(was, f) == field(now, f)))
        }),
    };
    if same {
        return;
    }
    let d = Difference::new("system_proxy_config", "system_proxy", was.clone(), now.clone());
    out.push(match os {
        Os::Linux => d.not_revertible(
            "Linux has no clean way to revert http_proxy/https_proxy -- those are environment variables of \
             already-running processes, which can't be changed from outside them. Reported for visibility, not \
             auto-reverted.",
        ),
        Os::MacOs if ["HTTPEnable", "HTTPSEnable"].iter().any(|k| was[*k] == "1") => d.not_revertible(
            "A proxy was on in the baseline scan. This app can turn a Mac's proxy off, but not set one up again.",
        ),
        _ => d,
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    fn live() -> Live {
        Live {
            interfaces: json!([{"name": "Wi-Fi", "admin_enabled": true, "connected": true, "mtu": 1500}]),
            network: json!({"Wi-Fi": {
                "dns_servers": ["8.8.8.8", "1.1.1.1"], "ip_assignment_mode": "static", "ip_address": "192.168.1.9",
                "subnet_mask": "255.255.255.0", "gateway": "192.168.1.1", "connection_name": "Shop"}}),
            radio: json!({"hardware": "on", "software": "on"}),
            hosts: json!([{"ip": "127.0.0.1", "hostnames": ["b", "a"], "active": true, "line_raw": "127.0.0.1 b a"}]),
            proxy: json!({"proxy_enabled": false, "proxy_server": null}),
            power_save: Value::Null,
            unreadable: vec![],
        }
    }

    fn baseline() -> Value {
        let l = live();
        json!({
            "interfaces": l.interfaces, "interface_network_config": l.network, "wifi_radio_state": l.radio,
            "hosts_file": l.hosts, "system_proxy_config": l.proxy, "wifi_power_save": null,
        })
    }

    fn found(os: Os, scan: &Value, live: &Live) -> Vec<(&'static str, bool)> {
        differences(os, scan, live).0.iter().map(|d| (d.category, d.revertible)).collect()
    }

    #[test]
    fn same_settings_in_another_order_are_not_a_change() {
        let mut scan = baseline();
        scan["interface_network_config"]["Wi-Fi"]["dns_servers"] = json!(["1.1.1.1", "8.8.8.8"]);
        scan["hosts_file"][0]["hostnames"] = json!(["a", "b"]);
        assert_eq!(found(Os::Windows, &scan, &live()), []);
    }

    #[test]
    fn fixed_address_changes_count_but_dhcp_ones_do_not() {
        let mut scan = baseline();
        scan["interface_network_config"]["Wi-Fi"]["ip_address"] = json!("192.168.1.5");
        assert_eq!(found(Os::Windows, &scan, &live()), [("interface_ip_mode", true)]);
        scan["interface_network_config"]["Wi-Fi"]["gateway"] = Value::Null;
        assert_eq!(found(Os::Windows, &scan, &live()), [("interface_ip_mode", false)]);

        scan["interface_network_config"]["Wi-Fi"]["ip_assignment_mode"] = json!("dhcp");
        let mut now = live();
        now.network["Wi-Fi"]["ip_assignment_mode"] = json!("dhcp");
        assert_eq!(found(Os::Windows, &scan, &now), []);
    }

    #[test]
    fn unreadable_settings_are_reported_not_guessed() {
        let mut now = live();
        now.interfaces = json!([]);
        now.unreadable = vec![("network adapters", "netsh failed".into())];
        let (found, not_compared) = differences(Os::Windows, &baseline(), &now);
        assert!(found.is_empty(), "adapters must not be called missing: {found:?}");
        assert_eq!(not_compared, ["network adapters: netsh failed"]);
        assert!(!now.can_read("interface_mtu") && now.can_read("interface_dns"));
    }

    #[test]
    fn mac_proxy_that_is_off_equals_one_never_set() {
        let mut scan = baseline();
        scan["system_proxy_config"] = json!({"ExceptionsList": "x"});
        let mut now = live();
        now.proxy = json!({"HTTPEnable": "0", "HTTPSEnable": "0"});
        assert_eq!(found(Os::MacOs, &scan, &now), []);
        now.proxy = json!({"HTTPEnable": "1", "HTTPProxy": "10.0.0.1", "HTTPPort": "80"});
        assert_eq!(found(Os::MacOs, &scan, &now), [("system_proxy_config", true)]);
    }
}
