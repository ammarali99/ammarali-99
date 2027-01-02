//! The internet company: its name, from the address that the home has on the internet.
//!
//! Part of A1, which loads this file. It asks nobody: everything comes from the table in
//! data/isp.json. tests/isp/make_isp.py makes that from RIPE's list of who holds which
//! range, and from tests/isp/names.json, where a person wrote down under which name the
//! holder is known, and the page that proves it.
//!
//! The company that carries a range often isn't the one that people know and pay, so the
//! table goes by the holder, and holds only ranges where both fit. Many people pay a
//! reseller in their neighbourhood, whom no table knows: that's why the app asks, and
//! the person's word always wins.
//!
//! VERSION: 0.1.0
//!
//! CHANGELOG
//! 0.1.0 -- The table, the longest range that fits, and names that a person types.
//! 0.0.1 -- Only the place for it: what the rest of the app calls.

use serde::Deserialize;
use std::net::Ipv4Addr;
use std::sync::LazyLock;

pub const VERSION: &str = "0.1.0";

/// A company as people know it, and not as the owner of a range is written.
#[derive(Debug, PartialEq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Company {
    /// A fixed word, such as "earthlink".
    pub id: String,
    pub en: String,
    pub ar: String,
}

/// data/isp.json.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct File {
    format: u32,
    /// The day, and what it was made from. For people.
    #[allow(dead_code)]
    made: String,
    #[allow(dead_code)]
    sources: Vec<serde_json::Value>,
    names: Vec<Company>,
    ranges: Vec<(String, String)>,
}

struct Table {
    names: Vec<Company>,
    /// First address, length, and place in `names`. The longest ranges come first.
    ranges: Vec<(u32, u32, usize)>,
}

static TABLE: LazyLock<Table> =
    LazyLock::new(|| Table::read(include_str!("data/isp.json")).expect("a test reads the app's own table"));
const LONGEST_NAME: usize = 40;

impl Table {
    fn read(json: &str) -> Result<Table, String> {
        let file: File = serde_json::from_str(json).map_err(|e| format!("this isn't a table: {e}"))?;
        if file.format != 1 {
            return Err(format!("the table has format {}", file.format));
        }
        for (i, name) in file.names.iter().enumerate() {
            let word = !name.id.is_empty() && name.id.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit());
            let fine = [&name.en, &name.ar].iter().all(|text| clean_name(text).as_ref() == Some(text));
            if !word || !fine || file.names[..i].iter().any(|other| other.id == name.id) {
                return Err(format!("the name {:?} is wrong or there twice", name.id));
            }
        }
        let mut ranges = Vec::new();
        for (range, id) in &file.ranges {
            let parts = range.split_once('/').and_then(|(ip, n)| Some((ip.parse().ok()?, n.parse().ok()?)));
            let Some((ip, length)) = parts.filter(|(_, n)| (8..=32).contains(n)) else {
                return Err(format!("{range} isn't a range"));
            };
            let (first, last) = (u32::from(ip), u32::from(ip) | !mask(length));
            if first & mask(length) != first || !is_public(ip) || !is_public(Ipv4Addr::from(last)) {
                return Err(format!("{range} isn't a public range"));
            }
            let name = file.names.iter().position(|name| name.id == *id).ok_or(format!("{id:?} has no name"))?;
            ranges.push((first, length, name));
        }
        ranges.sort_by_key(|&(first, length, _)| (std::cmp::Reverse(length), first));
        match ranges.windows(2).find(|two| (two[0].0, two[0].1) == (two[1].0, two[1].1)) {
            Some(two) => Err(format!("{}/{} is there twice", Ipv4Addr::from(two[0].0), two[0].1)),
            None => Ok(Table { names: file.names, ranges }),
        }
    }

    fn name_of(&self, address: Ipv4Addr) -> Option<&Company> {
        let address = Some(address).filter(|ip| is_public(*ip)).map(u32::from)?;
        let (_, _, name) = self.ranges.iter().find(|(first, length, _)| address & mask(*length) == *first)?;
        Some(&self.names[*name])
    }
}

/// The bits of an address that a range of this length has in common.
fn mask(length: u32) -> u32 {
    u32::MAX << (32 - length)
}

/// Whether the whole internet can see this address. Not so behind the big routers of a
/// company that lets many homes share one (100.64.0.0/10).
pub fn is_public(ip: Ipv4Addr) -> bool {
    let [a, b, ..] = ip.octets();
    let shared = a == 100 && b & 0xC0 == 64;
    !(ip.is_private()
        || ip.is_loopback()
        || ip.is_link_local()
        || shared
        || a == 0
        || a >= 224
        || ip.is_documentation())
}

/// All companies of the table, for a person to choose from.
pub fn companies() -> &'static [Company] {
    &TABLE.names
}

/// The company with this fixed word.
pub fn company(id: &str) -> Option<&'static Company> {
    TABLE.names.iter().find(|name| name.id == id)
}

/// Whose address this is. None: it isn't a public one, or the table doesn't know it.
pub fn name_of(address: Ipv4Addr) -> Option<&'static Company> {
    TABLE.name_of(address)
}

/// A name that a person typed, safe to show and to send. None if nothing is left of it.
pub fn clean_name(text: &str) -> Option<String> {
    let hidden = |c: char| {
        matches!(c, '\u{AD}' | '\u{61C}' | '\u{180E}' | '\u{200B}'..='\u{200F}' | '\u{2028}'..='\u{202E}'
            | '\u{2060}'..='\u{206F}' | '\u{FE00}'..='\u{FE0F}' | '\u{FEFF}' | '\u{FFF0}'..='\u{FFFF}' | '\u{E0000}'..)
    };
    let spaced = text.chars().map(|c| if c.is_control() { ' ' } else { c }).filter(|c| !hidden(*c)).collect::<String>();
    let words = spaced.split_whitespace().collect::<Vec<_>>().join(" ");
    let short: String = words.chars().take(LONGEST_NAME).collect();
    Some(short.trim_end().to_string()).filter(|name| name.chars().any(char::is_alphanumeric))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ip(text: &str) -> Ipv4Addr {
        text.parse().unwrap()
    }

    fn table(ranges: &str) -> Result<Table, String> {
        Table::read(&format!(
            r#"{{"format":1,"made":"","sources":[],"names":[{{"id":"a","en":"A","ar":"أ"}},{{"id":"b","en":"B","ar":"ب"}}],
                "ranges":{ranges}}}"#
        ))
    }

    #[test]
    fn the_longest_range_wins_and_ends_where_it_should() {
        let table = table(r#"[["37.236.0.0/14","a"],["37.237.61.0/24","b"],["8.8.8.8/32","b"]]"#).unwrap();
        for (address, id) in [
            ("37.235.255.255", None),
            ("37.236.0.0", Some("a")),
            ("37.237.60.255", Some("a")),
            ("37.237.61.0", Some("b")),
            ("37.237.61.255", Some("b")),
            ("37.237.62.0", Some("a")),
            ("37.239.255.255", Some("a")),
            ("37.240.0.0", None),
            ("8.8.8.8", Some("b")),
            ("8.8.8.9", None),
        ] {
            assert_eq!(table.name_of(ip(address)).map(|c| c.id.as_str()), id, "{address}");
        }
    }

    #[test]
    fn a_table_with_a_mistake_is_refused() {
        for ranges in [
            r#"[["37.236.0.1/14","a"]]"#,
            r#"[["37.236.0.0/33","a"]]"#,
            r#"[["37.236.0.0/0","a"]]"#,
            r#"[["37.236.0.0","a"]]"#,
            r#"[["10.0.0.0/8","a"]]"#,
            r#"[["100.64.0.0/10","a"]]"#,
            r#"[["37.236.0.0/14","c"]]"#,
            r#"[["37.236.0.0/14","a"],["37.236.0.0/14","b"]]"#,
        ] {
            assert!(table(ranges).is_err(), "{ranges}");
        }
        assert!(Table::read("{}").is_err());
    }

    #[test]
    fn addresses_that_arent_on_the_internet_have_no_name() {
        for address in [
            "192.168.1.1",
            "10.0.0.1",
            "172.16.0.1",
            "100.64.0.1",
            "100.127.255.255",
            "127.0.0.1",
            "169.254.1.1",
            "0.0.0.0",
            "224.0.0.1",
            "255.255.255.255",
        ] {
            assert!(!is_public(ip(address)) && name_of(ip(address)).is_none(), "{address}");
        }
        assert!(is_public(ip("100.63.255.255")) && is_public(ip("100.128.0.0")));
    }

    #[test]
    fn the_apps_own_table_can_be_read() {
        // The network that carries this range is another company, and calls it by its own name.
        assert_eq!(name_of(ip("37.236.0.1")).map(|c| c.id.as_str()), Some("earthlink"));
        assert!(companies().len() > 5 && companies().iter().all(|c| company(&c.id) == Some(c)));
        assert_eq!(name_of(ip("8.8.8.8")), None);
    }

    #[test]
    fn a_typed_name_is_made_safe() {
        let long = "ا".repeat(60);
        for (typed, clean) in [
            ("  My   Net\n", Some("My Net")),
            ("شركة\u{202E} الحي\u{200F}", Some("شركة الحي")),
            ("a\0b", Some("a b")),
            ("\u{2068}\u{2069}", None),
            (" -- ", None),
            ("", None),
            (&long, Some(&long[..80])),
        ] {
            assert_eq!(clean_name(typed).as_deref(), clean, "{typed:?}");
        }
    }
}
