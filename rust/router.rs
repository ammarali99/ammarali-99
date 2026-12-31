//! The router: recognising it without a password, and restarting it with one.
//!
//! A1 (`a1_discovery.rs`) loads this file and uses the first half, `identify`. The
//! second half is the driver that A3 uses for a restart. It isn't built yet:
//! `restart` refuses, and no family is `ready`, so `supported` is always false and
//! nobody gets a button.
//!
//! Recognising asks the router's own page a few questions that need no login, and
//! only these:
//!
//!   GET   /, /login.html, /index.html, and one page of its own that the front
//!         page leads to
//!   POST  the three questions in `KEYS`, with which a TP-Link router tells its
//!         public key before somebody logs in
//!
//! Nothing here logs in, changes anything, or sends anything like a password. It
//! talks to the router's private address on port 80 and to nothing else.
//!
//! "certain" is about the brand: two signs that don't depend on each other, and
//! none against it. The family says how a router of that brand is spoken to.
//!
//! The questions come from notes, not from real routers. What's a guess is
//! marked with "Guess".
//!
//! VERSION: 0.2.0
//!
//! CHANGELOG
//! 0.2.0 -- In the making: restarting the router. So far what A1, A3 and the manager
//!          use of it, the list of families, and `kind` and `id` in the result.
//! 0.1.0 -- First version: Tenda (AC, N/F) and three TP-Link families, and the
//!          "router check", a short text that testers can send.

use super::util::{cap, parallel_map, re};
use serde_json::{Value, json};
use std::collections::BTreeSet;
use std::io::Read;
use std::net::Ipv4Addr;
use std::time::{Duration, Instant};

pub const VERSION: &str = "0.2.0";

/// For everything together. A frozen router must not hold up a check.
const TIME: Duration = Duration::from_secs(8);
/// For one question.
const PATIENCE: Duration = Duration::from_secs(3);
/// Cheap routers fall over when many ask at once.
const AT_ONCE: usize = 2;
/// Of a longer reply only the beginning is read.
const LONGEST_REPLY: u64 = 128 * 1024;
const LONGEST_TEXT: usize = 60;

const LOGIN_PAGE: &str = "/login.html";
const INDEX_PAGE: &str = "/index.html";

/// A kind of router that is spoken to in one way.
pub struct Family {
    pub name: &'static str,
    /// Whether its owner may have another user name than "admin".
    pub asks_name: bool,
    /// Whether the app may restart such a router. The one place to switch that on.
    pub ready: bool,
}

/// All of them. Everything that depends on the family reads this list.
pub const FAMILIES: [Family; 11] = [
    Family { name: "tenda_ac", asks_name: false, ready: false },
    Family { name: "tenda_n", asks_name: false, ready: false },
    Family { name: "tenda_n_old", asks_name: false, ready: false },
    Family { name: "tenda_stok", asks_name: false, ready: false },
    Family { name: "tplink_rpm", asks_name: true, ready: false },
    Family { name: "tplink_cgi", asks_name: true, ready: false },
    Family { name: "tplink_gdpr", asks_name: true, ready: false },
    Family { name: "tplink_luci", asks_name: false, ready: false },
    Family { name: "tplink_c80", asks_name: false, ready: false },
    Family { name: "tplink_mr", asks_name: true, ready: false },
    Family { name: "tplink_deco", asks_name: false, ready: false },
];

/// The variants within a family: how a password is packed, or which login it has.
pub const KINDS: [&str; 5] = ["raw", "pkcs1", "classic", "plain", "sg"];

/// The family of `scan["router"]`, if it's one we know.
fn family_of(router: &Value) -> Option<&'static Family> {
    FAMILIES.iter().find(|family| router["family"] == family.name)
}

/// A question to which a TP-Link family answers with its public key.
struct Key {
    family: &'static str,
    path: &'static str,
    body: &'static str,
    is_answer: fn(&str) -> bool,
}

const KEYS: [Key; 3] = [
    // Archer C50 v4, WR841N v14, MR.
    Key { family: "tplink_gdpr", path: "/cgi/getParm", body: "", is_answer: is_gdpr },
    // Archer C6, C7, AX.
    Key {
        family: "tplink_luci",
        path: "/cgi-bin/luci/;stok=/login?form=keys&operation=read",
        body: "",
        is_answer: is_luci,
    },
    // Archer C80, C24, WR844N. Guess: the exact address.
    Key { family: "tplink_c80", path: "/?code=2&asyn=1", body: "0|1,0,0", is_answer: is_c80 },
];

/// `var ee="10001"; var nn="<hex>"; var seq="123";`
fn is_gdpr(text: &str) -> bool {
    re!(r#"\bee\s*=\s*"[0-9A-Fa-f]{1,8}""#).is_match(text)
        && re!(r#"\bnn\s*=\s*"[0-9A-Fa-f]{128,1024}""#).is_match(text)
        && re!(r#"\bseq\s*=\s*"\d{1,20}""#).is_match(text)
}

/// `{"data": {"password": ["<hex>", "010001"]}}`
fn is_luci(text: &str) -> bool {
    let answer: Value = serde_json::from_str(text).unwrap_or_default();
    let hex = |v: &Value, least: usize| {
        v.as_str().is_some_and(|s| s.len() >= least && s.bytes().all(|b| b.is_ascii_hexdigit()))
    };
    let key = &answer["data"]["password"];
    key.as_array().is_some_and(|parts| parts.len() == 2) && hex(&key[0], 256) && hex(&key[1], 1)
}

fn is_c80(text: &str) -> bool {
    text.starts_with("00000")
}

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug)]
enum Brand {
    Tenda,
    TpLink,
}

impl Brand {
    const ALL: [Brand; 2] = [Brand::Tenda, Brand::TpLink];

    fn name(self) -> &'static str {
        match self {
            Brand::Tenda => "Tenda",
            Brand::TpLink => "TP-Link",
        }
    }

    fn is_named_in(self, text: &str) -> bool {
        match self {
            Brand::Tenda => re!(r"(?i)\btenda").is_match(text),
            Brand::TpLink => re!(r"(?i)\btp[-_ ]?link").is_match(text),
        }
    }

    /// Its model in a longer text, like "Tenda AC10 Router".
    fn model_in(self, text: &str) -> Option<String> {
        // "AC1200" and "N300" are speeds that also stand on the box.
        const SPEEDS: [&str; 10] =
            ["N150", "N300", "N600", "AC750", "AC1200", "AC1300", "AC1750", "AC1900", "AC2100", "AC2600"];
        let models = match self {
            Brand::Tenda => {
                re!(r"\b(?:AC|RX|TX|FH|F|N|W)\d{1,4}(?:[A-Z]{1,3}| Pro)?(?:\s?[vV]\d{1,2}(?:\.\d{1,2})?)?\b")
            }
            Brand::TpLink => {
                re!(
                    r"\b(?:Archer [A-Z]{1,3}\d{1,4}[A-Z]{0,3}|TL-[A-Z]{1,4}\d{2,5}[A-Z]{0,3}|Deco [A-Z]{1,2}\d{1,3})(?:\s?[vV]\d{1,2}(?:\.\d{1,2})?)?\b"
                )
            }
        };
        models.find_iter(text).map(|m| m.as_str()).find(|m| !SPEEDS.contains(m)).map(String::from)
    }
}

/// Where a sign comes from. Two signs from the same place count once.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug)]
enum Source {
    /// The router's own description over UPnP.
    Upnp,
    /// A name on its page.
    Page,
    /// Something only this brand's login does.
    Login,
}

/// Whether some other maker is named, which speaks against both brands.
fn names_another_maker(text: &str) -> bool {
    re!(r"(?i)\b(?:huawei|zte|d-?link|netgear|asus|mikrotik|cisco|linksys|xiaomi|ubiquiti|mercusys|totolink|fiberhome|nokia|zyxel|edimax|netis|alcatel|sagemcom)")
        .is_match(text)
}

/// Text from the router, safe to show: no control characters, nothing that turns
/// the direction of the letters or can't be seen, one line, and short.
pub fn clean(text: &str) -> String {
    let hidden = |c: char| {
        matches!(c, '\u{AD}' | '\u{61C}' | '\u{180E}' | '\u{200B}'..='\u{200F}' | '\u{2028}'..='\u{202E}' |
                    '\u{2060}'..='\u{206F}' | '\u{FE00}'..='\u{FE0F}' | '\u{FEFF}' | '\u{FFF0}'..='\u{FFFF}' |
                    '\u{E0000}'..='\u{E0FFF}')
    };
    // Far more than is shown: what's taken out below doesn't count.
    let kept = text.chars().take(2000).filter(|c| !hidden(*c)).map(|c| if c.is_control() { ' ' } else { c });
    let line = kept.collect::<String>().split_whitespace().collect::<Vec<_>>().join(" ");
    line.chars().take(LONGEST_TEXT).collect::<String>().trim_end().to_string()
}

/// A maker's or model's name, or nothing if it isn't one. Some routers put their
/// serial number or hardware address there, and those must not be passed on.
fn harmless(text: &str) -> Option<String> {
    let text = clean(text);
    let plain = |c: char| c.is_ascii_alphanumeric() || " ._/()+,&'-".contains(c);
    let private = re!(
        r"(?i)(?:[0-9a-f]{2}[:. _-]){5}[0-9a-f]{2}|[0-9a-f]{12}|\d{7}|\d+\.\d+\.\d+\.\d+|[0-9a-f]{4}-[0-9a-f]{4}|[0-9a-f]{4}\.[0-9a-f]{4}\.|uuid|\bs/?n\b|serial"
    );
    (text.chars().any(char::is_alphanumeric) && text.chars().all(plain) && !private.is_match(&text)).then_some(text)
}

/// "V15.03.05.19_multi" or "1.0.14 Build 20200820 Rel.4231n", if a page says that
/// it's the firmware. Guess: that pages say it before the login, and in these words.
fn firmware_in(page: &str) -> Option<String> {
    let version = cap(
        re!(
            r#"(?i)(?:firmware|software)[ _-]?(?:version|ver)\b(?:<[^<>]{0,80}>|[\s"':=]){1,8}(v?\d{1,4}(?:\.\d{1,4}){1,4}(?:_[a-z0-9]{1,12})?(?: build \d{6,8})?(?: rel\.?\s?\w{1,8})?)"#
        ),
        page,
    )?;
    Some(clean(&version))
}

/// The same shape again, for what was saved.
fn is_firmware(text: &str) -> bool {
    re!(r"(?i)^v?\d{1,4}(\.\d{1,4}){1,4}(_[a-z0-9]{1,12})?( build \d{6,8})?( rel\.?\s?\w{1,8})?$").is_match(text)
}

struct Reply {
    status: u16,
    /// Where it sends us instead.
    location: Option<String>,
    /// What an old router says when it asks for a password.
    realm: String,
    text: String,
}

impl Reply {
    /// The words that can name the router. Not from an error page.
    fn words(&self) -> String {
        match self.status {
            200 => format!("{}\n{}", self.realm, self.text),
            401 => self.realm.clone(),
            _ => String::new(),
        }
    }

    fn title(&self) -> String {
        let title = cap(re!(r"(?is)<title[^<>]{0,80}>([^<]{0,300})"), &self.words()).unwrap_or_default();
        format!("{} {title}", self.realm)
    }
}

/// The router's own page.
struct Site {
    ip: Ipv4Addr,
    port: u16,
    until: Instant,
}

impl Site {
    /// Asks one thing. None if there's no answer in time.
    fn ask(&self, path: &str, body: Option<&str>) -> Option<Reply> {
        let left = self.until.checked_duration_since(Instant::now()).filter(|l| !l.is_zero())?;
        let agent = ureq::Agent::config_builder()
            .timeout_global(Some(left.min(PATIENCE)))
            .proxy(None)
            .max_redirects(0)
            .max_redirects_will_error(false)
            .http_status_as_error(false)
            .build()
            .new_agent();
        // Written as a browser does: without the usual port.
        let port = if self.port == 80 { String::new() } else { format!(":{}", self.port) };
        let base = format!("http://{}{port}", self.ip);
        let url = format!("{base}{path}");
        let mut reply = match body {
            None => agent.get(&url).call(),
            Some(body) => agent.post(&url).header("Referer", format!("{base}/")).send(body),
        }
        .ok()?;
        let header = |name: &str| reply.headers().get(name).map(|v| String::from_utf8_lossy(v.as_bytes()).into_owned());
        let (status, location) = (reply.status().as_u16(), header("location"));
        let realm = header("www-authenticate").unwrap_or_default();
        let mut text = Vec::new();
        // If it stops in the middle, the beginning still tells something.
        let _ = reply.body_mut().as_reader().take(LONGEST_REPLY).read_to_end(&mut text);
        let location = location.filter(|_| (300..400).contains(&status));
        Some(Reply { status, location, realm, text: String::from_utf8_lossy(&text).into_owned() })
    }

    /// The path of a page that the front page sends us to, if it's an ordinary
    /// page of the same router. Everything else could make us do something.
    fn own_page(&self, location: &str) -> Option<String> {
        let path = if location.contains("//") {
            let uri: ureq::http::Uri = location.parse().ok()?;
            let here = uri.host()?.parse() == Ok(self.ip) && uri.port_u16().unwrap_or(80) == self.port;
            let plain = uri.scheme_str() == Some("http") && !uri.authority()?.as_str().contains('@');
            (here && plain).then(|| uri.path().to_string())?
        } else {
            let path = location.split(['?', '#']).next().unwrap_or_default();
            if path.starts_with('/') { path.to_string() } else { format!("/{path}") }
        };
        re!(r"^(?:/[A-Za-z0-9_-]{1,40}){0,4}/[A-Za-z0-9_-]{1,40}\.(?:html?|asp)$").is_match(&path).then_some(path)
    }
}

/// What kind of router this is. `upnp` is the list that `upnp_devices` returns.
pub fn identify(gateway: Ipv4Addr, upnp: &Value) -> Value {
    if !gateway.is_private() {
        // Then it isn't somebody's own router.
        let why = vec!["the address isn't a private one, so it wasn't asked".into()];
        return result(None, None, None, None, false, why, None);
    }
    look(Site { ip: gateway, port: 80, until: Instant::now() + TIME }, upnp)
}

/// Which router of this model it is: the number that A1 made from its UPnP name. Only
/// from the part of it that is a router; TVs and boxes behind it have names too.
fn id_in(its: &[&Value]) -> Option<String> {
    let router = its.iter().find(|d| d["device_type"].as_str().is_some_and(|t| t.contains("InternetGateway")))?;
    router["udn_hash"].as_str().filter(|id| re!(r"^[0-9a-f]{16}$").is_match(id)).map(String::from)
}

fn result(
    brand: Option<Brand>,
    model: Option<String>,
    firmware: Option<String>,
    family: Option<&str>,
    certain: bool,
    evidence: Vec<String>,
    id: Option<String>,
) -> Value {
    // Nothing tells the kinds apart yet.
    let kind: Option<&str> = None;
    let ready = FAMILIES.iter().any(|f| Some(f.name) == family && f.ready);
    json!({
        "brand": brand.map(Brand::name),
        "model": model,
        "firmware": firmware,
        "family": family,
        "kind": kind,
        "certain": certain,
        "evidence": evidence,
        "supported": certain && ready,
        "id": id,
    })
}

fn look(site: Site, upnp: &Value) -> Value {
    let mut signs: BTreeSet<(Brand, Source)> = BTreeSet::new();
    let mut evidence: Vec<String> = Vec::new();
    let mut families: BTreeSet<&'static str> = BTreeSet::new();
    let mut another = false;

    // ---- What it says over UPnP ----
    let ip = site.ip.to_string();
    let its: Vec<&Value> = upnp.as_array().into_iter().flatten().filter(|d| d["ip"] == ip.as_str()).take(4).collect();
    let field = |d: &Value, key: &str| d[key].as_str().map(clean).unwrap_or_default();
    let mut makers = BTreeSet::new();
    for device in &its {
        let maker = field(device, "manufacturer");
        let names = format!("{maker} {}", field(device, "model_name"));
        for brand in Brand::ALL.into_iter().filter(|b| b.is_named_in(&names)) {
            signs.insert((brand, Source::Upnp));
        }
        another |= names_another_maker(&names);
        makers.extend(harmless(&maker));
    }
    evidence.extend(makers.iter().map(|maker| format!("UPnP says the maker is {maker}")));

    // ---- Its pages ----
    let mut pages: Vec<Reply> = Vec::new();
    match site.ask("/", None) {
        None => evidence.push("the router's page didn't answer".into()),
        Some(front) => {
            let next = front.location.as_deref().map(|to| site.own_page(to));
            match &next {
                Some(Some(path)) => evidence.push(format!("the front page leads to {}", clean(path))),
                Some(None) => evidence.push("the front page leads somewhere else, which wasn't opened".into()),
                None => {}
            }
            // Guess: only the AC models have this page.
            let main_page = matches!(&next, Some(Some(path)) if path == "/main.html");
            let empty = front.status != 200 || front.text.trim().is_empty();
            let mut paths = vec![LOGIN_PAGE.to_string()];
            match next.flatten() {
                Some(path) if path != LOGIN_PAGE => paths.push(path),
                Some(_) => {}
                None if empty => paths.push(INDEX_PAGE.into()),
                None => {}
            }
            pages.push(front);
            pages.extend(parallel_map(&paths, AT_ONCE, |path| site.ask(path, None)).into_iter().flatten());

            let words: Vec<String> = pages.iter().map(Reply::words).collect();
            for brand in Brand::ALL.into_iter().filter(|b| words.iter().any(|w| b.is_named_in(w))) {
                signs.insert((brand, Source::Page));
                evidence.push(format!("its page names {}", brand.name()));
            }
            if pages.iter().any(|p| names_another_maker(&p.title())) {
                another = true;
                evidence.push("its page's title names another maker".into());
            }
            // Guess: that the page itself holds this address, and not only its scripts.
            if words.iter().any(|w| re!(r#"["'/]login/Auth\b"#).is_match(w)) {
                signs.insert((Brand::Tenda, Source::Login));
                families.insert("tenda_ac");
                evidence.push("its page logs in as a Tenda AC does".into());
            } else if main_page && signs.iter().any(|(brand, _)| *brand == Brand::Tenda) {
                families.insert("tenda_ac");
            }

            // ---- TP-Link's questions, not for a router that is something else ----
            let named = |brand| signs.iter().any(|(b, _)| *b == brand);
            if named(Brand::TpLink) || !named(Brand::Tenda) && !another {
                let ask = |key: &Key| {
                    let reply = site.ask(key.path, Some(key.body));
                    reply.is_some_and(|r| r.status == 200 && (key.is_answer)(r.text.trim_start())).then_some(key.family)
                };
                let mut answered = parallel_map(&KEYS[..2], AT_ONCE, ask);
                if answered.iter().all(Option::is_none) {
                    answered.push(ask(&KEYS[2]));
                }
                for family in answered.into_iter().flatten() {
                    signs.insert((Brand::TpLink, Source::Login));
                    families.insert(family);
                    evidence.push(format!("it told its public key as {family} does"));
                }
            }
        }
    }

    // ---- The verdict ----
    let brands: BTreeSet<Brand> = signs.iter().map(|(brand, _)| *brand).collect();
    let firmware = pages.iter().find_map(|page| firmware_in(&page.words()));
    if brands.len() > 1 || another && !brands.is_empty() || families.len() > 1 {
        evidence.push("the signs contradict each other".into());
        return result(None, None, firmware, None, false, evidence, None);
    }
    let brand = brands.first().copied();
    let described = ["model_name", "model_number", "friendly_name"];
    let described = described.iter().flat_map(|key| its.iter().map(|d| field(d, key)));
    let titles = pages.iter().map(|page| clean(&page.title()));
    let model = brand.and_then(|b| described.chain(titles).find_map(|text| b.model_in(&text))).or_else(|| {
        // A model that isn't written in a known way, only from the field meant for it.
        let named = its.iter().filter_map(|d| harmless(&field(d, "model_name")));
        named.into_iter().find(|m| brand.is_none_or(|b| !m.eq_ignore_ascii_case(b.name())))
    });
    if brand == Some(Brand::Tenda) {
        // Guess: that the model's letters tell the family.
        match model.as_deref() {
            Some(m) if re!(r"^AC\d").is_match(m) => drop(families.insert("tenda_ac")),
            Some(m) if re!(r"^(?:N|FH?)\d").is_match(m) => drop(families.insert("tenda_n")),
            _ => {}
        }
    }
    let family = if families.len() == 1 { families.first().copied() } else { None };
    if families.len() > 1 {
        evidence.push("the model and the page belong to different families".into());
    }
    let certain = signs.len() >= 2 && families.len() <= 1;
    result(brand, model, firmware, family, certain, evidence, id_in(&its))
}

// ---- Restarting it ----

/// What the person typed, or saved. Only for the router it belongs to.
#[derive(Clone)]
pub struct Login {
    pub username: String,
    pub password: String,
}

/// So that neither ends up in a message by accident.
impl std::fmt::Debug for Login {
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        f.write_str("Login(hidden)")
    }
}

/// Why a restart didn't happen. The words are stored in A6 and have texts in A5.
#[derive(Clone, Copy, PartialEq, Debug)]
pub enum Trouble {
    /// Nothing came back, before anything was sent that counts.
    NoAnswer,
    WrongPassword,
    /// Too many wrong passwords, so the router takes none at all for a while.
    Locked,
    /// Somebody else is signed in.
    Busy,
    /// The router has no password yet.
    NoPassword,
    /// It answered in a way that this family doesn't.
    NotUnderstood,
    /// We were in, and it said no to the restart.
    Refused,
    /// `signed_in` said no, so nothing was restarted.
    Stopped,
}

impl Trouble {
    pub const ALL: [Trouble; 8] = [
        Trouble::NoAnswer,
        Trouble::WrongPassword,
        Trouble::Locked,
        Trouble::Busy,
        Trouble::NoPassword,
        Trouble::NotUnderstood,
        Trouble::Refused,
        Trouble::Stopped,
    ];

    pub fn name(self) -> &'static str {
        match self {
            Trouble::NoAnswer => "no_answer",
            Trouble::WrongPassword => "wrong_password",
            Trouble::Locked => "locked",
            Trouble::Busy => "busy",
            Trouble::NoPassword => "no_password",
            Trouble::NotUnderstood => "not_understood",
            Trouble::Refused => "refused",
            Trouble::Stopped => "stopped",
        }
    }

    /// Back from the word in A6.
    pub fn from_name(name: &str) -> Option<Trouble> {
        Trouble::ALL.into_iter().find(|t| t.name() == name)
    }
}

/// One login and one restart, never a second try. `router` is `scan["router"]`.
/// `signed_in` is called after the router let us in and right before the restart is
/// asked for. If it says no, the app signs out, nothing is restarted, and the result
/// is `Stopped`. Ok means that the request was written completely, whatever came back
/// except a clear no (`Refused`).
///
/// Not built yet: it sends nothing.
pub fn restart(
    _gateway: Ipv4Addr,
    _router: &Value,
    _login: &Login,
    _signed_in: &dyn Fn() -> bool,
) -> Result<(), Trouble> {
    Err(Trouble::NotUnderstood)
}

/// Whether the same router answers again: only the questions of `identify` for this
/// one family, and 3 seconds. Not built yet: it asks nothing.
pub fn answers(_gateway: Ipv4Addr, _router: &Value) -> bool {
    false
}

/// Which router this is, for the saved password and the limits:
/// "192.168.1.1|tplink_gdpr|TL-WR840N|<id>", with "-" for what isn't known.
pub fn key(gateway: &str, router: &Value) -> String {
    let part = |text: Option<&str>| match text.map(|t| clean(t).replace('|', " ")) {
        Some(text) if !text.is_empty() => text,
        _ => "-".into(),
    };
    let model = router["model"].as_str().and_then(harmless);
    let parts = [Some(gateway), router["family"].as_str(), model.as_deref(), router["id"].as_str()];
    parts.map(part).join("|")
}

/// Whether two keys mean the same router. Its id may be missing in one of them: a
/// short check doesn't ask for it.
pub fn is_same(a: &str, b: &str) -> bool {
    let (a, b): (Vec<&str>, Vec<&str>) = (a.split('|').collect(), b.split('|').collect());
    a.len() == 4 && b.len() == 4 && a[..3] == b[..3] && (a[3] == b[3] || a[3] == "-" || b[3] == "-")
}

/// Whether the person has to be asked for the user name too.
pub fn asks_name(router: &Value) -> bool {
    family_of(router).is_some_and(|family| family.asks_name)
}

/// "TP-Link TL-WR840N", for the page. Empty if nothing is known.
pub fn name(router: &Value) -> String {
    let brand = Brand::ALL.into_iter().map(Brand::name).find(|name| router["brand"] == *name);
    let model = router["model"].as_str().and_then(harmless);
    [brand.map(String::from), model].into_iter().flatten().collect::<Vec<_>>().join(" ")
}

// ---- The router check ----

/// What a tester sends: only what's needed to teach the app this router. Read
/// from `scan["router"]` alone, so no name, address or number of the network can
/// get into it. None if there was no router. `app` is the app's name and version, and
/// `last` is why the last restart of this router didn't happen.
pub fn check_text(scan: &Value, app: &str, last: Option<Trouble>) -> Option<String> {
    let router = scan["router"].as_object()?;
    let text = |key: &str| router.get(key).and_then(Value::as_str);
    let brand = text("brand").filter(|b| Brand::ALL.iter().any(|known| known.name() == *b));
    let model = text("model").and_then(harmless);
    let firmware = text("firmware").map(clean).filter(|f| is_firmware(f));
    let family = family_of(&scan["router"]).map(|family| family.name);
    let kind = text("kind").filter(|k| KINDS.contains(k));
    let yes = |key: &str| if router.get(key).is_some_and(|v| *v == true) { "yes" } else { "no" };
    let mut lines = vec![
        "Router check".to_string(),
        format!("Brand: {}", brand.unwrap_or("unknown")),
        format!("Model: {}", model.as_deref().unwrap_or("unknown")),
        format!("Firmware: {}", firmware.as_deref().unwrap_or("not shown without a password")),
        format!("Family: {}", family.unwrap_or("unknown")),
        format!("Kind: {}", kind.unwrap_or("unknown")),
        format!("Certain: {}", yes("certain")),
        format!("App can restart it: {}", yes("supported")),
    ];
    lines.extend(last.map(|trouble| format!("Last try: {}", trouble.name())));
    lines.push("Signs:".into());
    let evidence = router.get("evidence").and_then(Value::as_array).into_iter().flatten();
    let evidence: Vec<String> = evidence.take(12).filter_map(|e| harmless(e.as_str()?)).collect();
    lines.extend(evidence.iter().map(|e| format!("- {e}")));
    if evidence.is_empty() {
        lines.push("- none".into());
    }
    lines.push(format!("App: {}", clean(app)));
    Some(lines.join("\n"))
}

/// The same for the app's page. Null if there was no router.
pub fn for_page(scan: &Value, app: &str, last: Option<Trouble>) -> Value {
    let Some(text) = check_text(scan, app, last) else { return Value::Null };
    let router = &scan["router"];
    let brand = Brand::ALL.into_iter().map(Brand::name).find(|name| router["brand"] == *name);
    let model = router["model"].as_str().and_then(harmless);
    json!({"brand": brand, "model": model, "certain": router["certain"] == true,
           "supported": router["supported"] == true, "text": text})
}

#[cfg(test)]
mod tests {
    use super::super::util::broken::Random;
    use super::*;
    use std::io::Write;
    use std::net::{TcpListener, TcpStream};
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::{Arc, Mutex};

    /// How a pretend router answers one question: everything after the request.
    type Answer = Arc<dyn Fn(&str, &mut TcpStream) + Send + Sync>;

    struct Pretend {
        port: u16,
        /// "GET /", or "POST /path body".
        asked: Arc<Mutex<Vec<String>>>,
        most_at_once: Arc<AtomicUsize>,
    }

    impl Pretend {
        fn new(answer: impl Fn(&str, &mut TcpStream) + Send + Sync + 'static) -> Pretend {
            let server = TcpListener::bind("127.0.0.1:0").unwrap();
            let port = server.local_addr().unwrap().port();
            let (asked, most_at_once) = (Arc::new(Mutex::new(vec![])), Arc::new(AtomicUsize::new(0)));
            let (log, most, answer) = (asked.clone(), most_at_once.clone(), Arc::new(answer) as Answer);
            let now = Arc::new(AtomicUsize::new(0));
            std::thread::spawn(move || {
                for stream in server.incoming() {
                    let (mut stream, log, most, answer, now) =
                        (stream.unwrap(), log.clone(), most.clone(), answer.clone(), now.clone());
                    std::thread::spawn(move || {
                        most.fetch_max(now.fetch_add(1, Ordering::SeqCst) + 1, Ordering::SeqCst);
                        if let Some((question, whole)) = read_request(&mut stream) {
                            check_request(&question, &whole, port);
                            log.lock().unwrap().push(question.clone());
                            answer(&question, &mut stream);
                        }
                        now.fetch_sub(1, Ordering::SeqCst);
                    });
                }
            });
            Pretend { port, asked, most_at_once }
        }

        /// One that has these pages, and says 404 to everything else.
        fn with(pages: &[(&'static str, String)]) -> Pretend {
            let pages = pages.to_vec();
            Pretend::new(move |question, stream| {
                let page = pages.iter().find(|(name, _)| *name == question).map(|(_, reply)| reply.clone());
                let _ = stream.write_all(page.unwrap_or_else(|| http("404 Not Found", "", "none")).as_bytes());
            })
        }

        fn look(&self, upnp: Value) -> Value {
            let site = Site { ip: Ipv4Addr::LOCALHOST, port: self.port, until: Instant::now() + TIME };
            let found = look(site, &upnp);
            self.only_allowed_questions();
            assert_eq!(found["supported"], false);
            let keys: Vec<&String> = found.as_object().unwrap().keys().collect();
            assert_eq!(
                keys,
                ["brand", "model", "firmware", "family", "kind", "certain", "evidence", "supported", "id"]
            );
            found
        }

        fn asked(&self) -> Vec<String> {
            self.asked.lock().unwrap().clone()
        }

        fn only_allowed_questions(&self) {
            // Written out here again on purpose: a new question has to be added in both places.
            const ALLOWED: [&str; 9] = [
                "GET /",
                "GET /login.html",
                "GET /index.html",
                "GET /main.html",
                "GET /webpages/login.html",
                "POST /cgi/getParm",
                "POST /cgi-bin/luci/;stok=/login?form=keys&operation=read",
                "POST /?code=2&asyn=1 0|1,0,0",
                "GET /login.asp",
            ];
            let asked = self.asked();
            for question in &asked {
                assert!(ALLOWED.contains(&question.as_str()), "{question}");
            }
            assert!(asked.iter().collect::<BTreeSet<_>>().len() == asked.len(), "asked twice: {asked:?}");
            assert!(asked.len() <= 6, "{asked:?}");
            assert!(self.most_at_once.load(Ordering::SeqCst) <= AT_ONCE);
        }
    }

    fn read_request(stream: &mut TcpStream) -> Option<(String, String)> {
        let mut all = Vec::new();
        let mut buf = [0; 2000];
        loop {
            let len = stream.read(&mut buf).ok().filter(|len| *len > 0)?;
            all.extend_from_slice(&buf[..len]);
            let text = String::from_utf8_lossy(&all).into_owned();
            let Some((head, body)) = text.split_once("\r\n\r\n") else { continue };
            let length = cap(re!(r"(?i)content-length: (\d+)"), head).map_or(0, |l| l.parse().unwrap());
            if body.len() >= length {
                let what = head.split(" HTTP/").next().unwrap();
                return Some((format!("{what} {body}").trim_end().to_string(), text));
            }
        }
    }

    /// Nothing that looks like a login, and the headers the TP-Link question needs.
    fn check_request(question: &str, whole: &str, port: u16) {
        let lower = whole.to_lowercase();
        for word in ["authorization", "cookie", "password", "username", "admin"] {
            assert!(!lower.contains(word), "{whole}");
        }
        assert!(lower.contains(&format!("host: 127.0.0.1:{port}\r\n")), "{whole}");
        if question.starts_with("POST") {
            assert!(lower.contains(&format!("referer: http://127.0.0.1:{port}/\r\n")), "{whole}");
        }
    }

    fn http(status: &str, headers: &str, body: &str) -> String {
        format!("HTTP/1.1 {status}\r\n{headers}Content-Length: {}\r\n\r\n{body}", body.len())
    }
    fn ok(body: &str) -> String {
        http("200 OK", "", body)
    }
    fn to(address: &str) -> String {
        http("302 Found", &format!("Location: {address}\r\n"), "")
    }
    fn upnp(maker: &str, model: &str) -> Value {
        json!([{"ip": "127.0.0.1", "manufacturer": maker, "model_name": model, "model_number": "1.0", "friendly_name": "R"},
               {"ip": "127.0.0.9", "manufacturer": "TP-Link and Tenda", "model_name": "Archer C6"}])
    }
    fn short(found: &Value) -> (Option<&str>, Option<&str>, Option<&str>, bool) {
        let text = |key: &str| found[key].as_str();
        (text("brand"), text("model"), text("family"), found["certain"] == true)
    }

    const GDPR: &str = "POST /cgi/getParm";
    const LUCI: &str = "POST /cgi-bin/luci/;stok=/login?form=keys&operation=read";
    const C80: &str = "POST /?code=2&asyn=1 0|1,0,0";

    fn gdpr() -> String {
        ok(&format!(
            "[cgi]0\nvar ee=\"010001\";\nvar nn=\"{}\";\nvar seq=\"812345\";\n$.ret=0;\n[error]0",
            "A1".repeat(64)
        ))
    }
    fn luci() -> String {
        ok(&json!({"success": true, "data": {"password": ["B2".repeat(128), "010001"], "mode": "router"}}).to_string())
    }

    #[test]
    fn each_family() {
        let tenda_login = "<title>Tenda Web Master</title><script>$.post(\"/login/Auth\", d)</script>";
        for (pages, upnp, expected) in [
            // By its pages alone.
            (
                vec![("GET /", to("/login.html")), ("GET /login.html", ok(tenda_login))],
                json!([]),
                (Some("Tenda"), None, Some("tenda_ac"), true),
            ),
            (
                vec![("GET /", to("main.html?x=1")), ("GET /main.html", ok("<title>Tenda</title>"))],
                upnp("Tenda", "AC10U"),
                (Some("Tenda"), Some("AC10U"), Some("tenda_ac"), true),
            ),
            (
                vec![("GET /", ok("<title>Tenda | Login</title>"))],
                upnp("Shenzhen Tenda Technology Co., Ltd.", "Tenda N301"),
                (Some("Tenda"), Some("N301"), Some("tenda_n"), true),
            ),
            (
                vec![("GET /", ok("<title>TP-Link Archer C50 v4</title>")), (GDPR, gdpr())],
                json!([]),
                (Some("TP-Link"), Some("Archer C50 v4"), Some("tplink_gdpr"), true),
            ),
            (
                vec![("GET /", ok("<title>Opening...</title>")), (LUCI, luci())],
                upnp("TP-Link", "Archer AX23"),
                (Some("TP-Link"), Some("Archer AX23"), Some("tplink_luci"), true),
            ),
            (
                vec![("GET /", ok("tplinkwifi.net TL-WR844N")), (C80, ok("00000\r\n010001\r\nAB\r\n"))],
                json!([]),
                (Some("TP-Link"), None, Some("tplink_c80"), true),
            ),
            // One sign alone is never enough.
            (vec![("GET /", ok("hi")), (LUCI, luci())], json!([]), (Some("TP-Link"), None, Some("tplink_luci"), false)),
            (vec![("GET /", ok("<title>Tenda</title>"))], json!([]), (Some("Tenda"), None, None, false)),
            (vec![], upnp("Tenda", "AC10"), (Some("Tenda"), Some("AC10"), Some("tenda_ac"), false)),
        ] {
            let router = Pretend::with(&pages);
            let found = router.look(upnp);
            assert_eq!(short(&found), expected, "{found}");
            if expected.0 == Some("Tenda") {
                assert!(
                    !router.asked().iter().any(|q| q.starts_with("POST")),
                    "a Tenda isn't asked TP-Link's questions"
                );
            }
        }
    }

    #[test]
    fn contradictions_and_unknown_routers_are_never_certain() {
        let both = "<title>Tenda</title> TP-Link";
        for (pages, upnp, model) in [
            (vec![("GET /", ok(both))], json!([]), None),
            (vec![("GET /", ok("<title>TP-Link</title>")), (LUCI, luci())], upnp("Tenda", "AC10"), None),
            (vec![("GET /", ok("<title>Mercusys</title>")), (LUCI, luci())], upnp("TP-Link", "Archer C6"), None),
            (vec![("GET /", ok("TP-Link")), (LUCI, luci()), (GDPR, gdpr())], json!([]), None),
            (vec![("GET /", ok("<title>Welcome</title>"))], json!([]), None),
            (
                vec![("GET /", ok("<title>HG8245H</title>"))],
                upnp("Huawei Technologies Co., Ltd", "HG8245H"),
                Some("HG8245H"),
            ),
            // An error page of something in between doesn't speak for the router.
            (vec![("GET /", http("502 Bad Gateway", "", "Tenda /login/Auth"))], json!([]), None),
        ] {
            let router = Pretend::with(&pages);
            let found = router.look(upnp);
            assert_eq!(short(&found), (None, model, None, false), "{found}");
            assert!(check_text(&json!({"router": found}), "x", None).unwrap().contains("Brand: unknown"));
        }
        // Two families of one brand.
        let pages = [("GET /", ok("<title>Tenda</title>'/login/Auth'"))];
        let found = Pretend::with(&pages).look(upnp("Tenda", "F3"));
        assert_eq!(short(&found), (Some("Tenda"), Some("F3"), None, false));
    }

    #[test]
    fn only_a_private_address_is_asked() {
        for ip in ["8.8.8.8", "127.0.0.1", "169.254.1.1", "100.64.0.1", "0.0.0.0", "224.0.0.1"] {
            let found = identify(ip.parse().unwrap(), &json!([{"ip": ip, "manufacturer": "Tenda"}]));
            assert!(
                found["brand"].is_null() && found["evidence"][0].as_str().unwrap().contains("wasn't asked"),
                "{ip}"
            );
        }
    }

    #[test]
    fn a_redirect_never_leads_away() {
        let other = Pretend::with(&[("GET /", ok("Tenda")), ("GET /login.html", ok("Tenda '/login/Auth'"))]);
        for address in [
            format!("http://127.0.0.1:{}/login.html", other.port),
            format!("//127.0.0.1:{}/login.html", other.port),
            format!("http://localhost:{}/login.html", other.port),
            "http://example.com/login.html".into(),
            "https://127.0.0.1/login.html".into(),
            // Only pages: an address on the router itself could do something.
            "/goform/SysToolReboot".into(),
            "/cgi-bin/reboot.cgi".into(),
            "/../x.html".into(),
            "javascript:alert(1)".into(),
            "\u{FFFD}".into(),
        ] {
            let router = Pretend::with(&[("GET /", to(&address))]);
            let found = router.look(json!([]));
            assert_eq!(short(&found), (None, None, None, false), "{address}");
            assert!(found["evidence"][0].as_str().unwrap().contains("wasn't opened"), "{address}: {found}");
        }
        assert!(other.asked().is_empty());

        let site = Site { ip: Ipv4Addr::new(192, 168, 0, 1), port: 80, until: Instant::now() };
        for (address, path) in [
            ("http://192.168.0.1/login.asp", Some("/login.asp")),
            ("http://192.168.0.1:80/webpages/login.html?t=1#x", Some("/webpages/login.html")),
            ("http://192.168.0.1:8080/login.html", None),
            ("http://192.168.0.1@10.0.0.1/login.html", None),
            ("http://admin@192.168.0.1/login.html", None),
            ("http://192.168.0.10/login.html", None),
            ("login.html", Some("/login.html")),
            ("", None),
            ("/", None),
        ] {
            assert_eq!(site.own_page(address).as_deref(), path, "{address}");
        }

        // One step only, also in a circle.
        let router = Pretend::with(&[
            ("GET /", to("/webpages/login.html")),
            ("GET /webpages/login.html", to("/webpages/login.html")),
            ("GET /login.html", to("/")),
        ]);
        router.look(json!([]));
        assert_eq!(router.asked().iter().filter(|q| q.starts_with("GET")).count(), 3);
    }

    #[test]
    fn a_reply_that_never_ends_is_cut_off() {
        let title = "HTTP/1.1 200 OK\r\n\r\n<title>Tenda</title>";
        let endless = Pretend::new(move |_, stream| {
            let _ = stream.write_all(title.as_bytes());
            while stream.write_all(&[b' '; 8192]).is_ok() {}
        });
        // Each byte comes in time, the whole never does.
        let slow = Pretend::new(move |_, stream| {
            let _ = stream.write_all(title.as_bytes());
            while stream.write_all(b" ").is_ok() {
                std::thread::sleep(Duration::from_millis(100));
            }
        });
        let silent = Pretend::new(|_, stream| drop(stream.read(&mut [0; 10])));
        let endless_headers = Pretend::new(|_, stream| {
            let _ = stream.write_all(b"HTTP/1.1 200 OK\r\n");
            while stream.write_all(b"X-A: aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\r\n").is_ok() {}
        });
        std::thread::scope(|s| {
            for (router, brand) in
                [(&endless, Some("Tenda")), (&slow, Some("Tenda")), (&silent, None), (&endless_headers, None)]
            {
                s.spawn(move || {
                    let start = Instant::now();
                    let found = router.look(json!([]));
                    assert!(start.elapsed() < TIME + Duration::from_secs(1), "{:?}", start.elapsed());
                    assert_eq!(short(&found), (brand, None, None, false));
                });
            }
        });
        assert_eq!(silent.asked(), ["GET /"], "one that says nothing isn't asked more");
        // What comes after the limit isn't read.
        let long = ok(&format!("{}<title>Tenda</title>", " ".repeat(LONGEST_REPLY as usize)));
        assert_eq!(short(&Pretend::with(&[("GET /", long)]).look(json!([]))).0, None);
    }

    #[test]
    fn hostile_texts() {
        assert_eq!(clean("  A\u{202E}B\u{0}C\n\tD\u{200B}\u{2066} \u{7F}E "), "AB C D E");
        assert_eq!(clean(&"\u{1F600}".repeat(5000)).chars().count(), LONGEST_TEXT);
        for (text, kept) in [
            ("HG8245H", true),
            ("Shenzhen Tenda Technology Co., Ltd.", true),
            ("Router C8:3A:35:11:22:33", false),
            ("Router c83a35112233", false),
            ("SN 12345", false),
            ("2150123456", false),
            ("uuid:1", false),
            ("192.168.1.1", false),
            ("<img src=x>", false),
            ("شبكة", false),
            ("", false),
            ("...", false),
        ] {
            assert_eq!(harmless(text).is_some(), kept, "{text}");
        }
        let nasty = "\u{202E}<script>alert(1)</script>\n\u{0}C8:3A:35:11:22:33";
        let router = Pretend::with(&[("GET /", ok(&format!("<title>Tenda {nasty}</title>")))]);
        let found = router.look(upnp(nasty, nasty));
        assert_eq!(short(&found), (Some("Tenda"), None, None, false));
        let shown = found.to_string();
        assert!(!shown.contains("script") && !shown.contains("C8:3A") && !shown.contains('\u{202E}'), "{shown}");

        // Any damage to the answers: no crash, and nothing long or unprintable.
        let page = format!("<title>TP-Link Archer C6 v2</title>Firmware Version: </b>1.0.14 Build 20200820{}", gdpr());
        let test = |text: &str| {
            let _ = (is_gdpr(text), is_luci(text), is_c80(text), names_another_maker(text));
            for brand in Brand::ALL {
                assert!(brand.model_in(text).is_none_or(|m| m.len() < 30));
            }
            assert!(firmware_in(text).is_none_or(|f| f.chars().count() <= LONGEST_TEXT && !f.contains('\n')), "{text}");
            assert!(harmless(text).is_none_or(|t| t.is_ascii()));
        };
        Random(5).texts(500, &[&page, &luci()], test);
        assert!(!is_luci(&"[".repeat(100_000)), "deep nesting");
    }

    #[test]
    fn firmware_and_models() {
        for (page, firmware) in [
            ("Firmware Version: V15.03.05.19_multi<br>", Some("V15.03.05.19_multi")),
            (
                "<b>Firmware Version:</b> <i>1.0.14 Build 20200820 Rel.4231n</i>",
                Some("1.0.14 Build 20200820 Rel.4231n"),
            ),
            ("softwareVersion = \"5.07.68\"", Some("5.07.68")),
            ("Firmware Version: none. 1.2.3", None),
            ("jquery 1.2.3", None),
        ] {
            assert_eq!(firmware_in(page).as_deref(), firmware, "{page}");
            assert!(firmware.is_none_or(is_firmware));
        }
        for (text, model) in
            [("Tenda N300 Router F3", Some("F3")), ("AC1200 AC10 V1.0", Some("AC10 V1.0")), ("AC1200", None)]
        {
            assert_eq!(Brand::Tenda.model_in(text).as_deref(), model);
        }
        let text = "TP-LINK Wireless N Router TL-WR841N";
        assert_eq!(Brand::TpLink.model_in(text).as_deref(), Some("TL-WR841N"));
        // An old router that asks for the password at once.
        let old = http("401 Unauthorized", &format!("WWW-Authenticate: Basic realm=\"{text}\"\r\n"), "");
        let found = Pretend::with(&[("GET /", old)]).look(json!([]));
        assert_eq!(short(&found), (Some("TP-Link"), Some("TL-WR841N"), None, false));
    }

    /// Whatever else the scan knows stays out of the text, and so does whatever
    /// got into the wrong field.
    #[test]
    fn the_router_check_gives_nothing_away() {
        let secrets = [
            "Bayt Umm Ali",
            "C8:3A:35:11:22:33",
            "c83a35112233",
            "SN2150123456",
            "uuid:aa-bb",
            "5.62.1.9",
            "192.168.1.1",
            "hunter2",
        ];
        let [name, mac, bare, serial, udn, public, gateway, password] = secrets;
        let mut scan = json!({
            "gateway": gateway, "wifi_connection": {"ssid": name}, "arp_table": {gateway: mac},
            "upnp_gateway": {"external_ip": public},
            "upnp_devices": [{"ip": gateway, "friendly_name": name, "location": "http://192.168.1.1:1900/x", "udn": udn}],
            "router": {"brand": "Tenda", "model": "AC10", "firmware": "V15.03.05.19", "family": "tenda_ac", "certain": true,
                       "evidence": ["UPnP says the maker is Tenda", "the router's page didn't answer"], "supported": false,
                       "udn": udn, "password": password},
        });
        let text = check_text(&scan, "Network App 0.1.2", None).unwrap();
        assert_eq!(
            text,
            "Router check\nBrand: Tenda\nModel: AC10\nFirmware: V15.03.05.19\nFamily: tenda_ac\n\
             Kind: unknown\nCertain: yes\nApp can restart it: no\nSigns:\n\
             - UPnP says the maker is Tenda\n- the router's page didn't answer\nApp: Network App 0.1.2"
        );
        for secret in secrets {
            assert!(!text.contains(secret), "{secret}");
        }
        let after = check_text(&scan, "Network App 0.1.2", Some(Trouble::WrongPassword)).unwrap();
        assert!(after.contains("App can restart it: no\nLast try: wrong_password\nSigns:\n"), "{after}");
        for wrong in [mac, bare, serial, udn, gateway, "<b>x</b>"] {
            scan["router"]["evidence"] = json!([wrong]);
            for key in ["brand", "model", "family", "kind", "certain", "supported", "id"] {
                scan["router"][key] = json!(wrong);
            }
            let page = for_page(&scan, "x", None);
            assert!(!page.to_string().contains(wrong), "{page}");
            assert!(page["text"].as_str().unwrap().contains("Model: unknown"));
        }
        for none in [json!({}), json!({"router": null}), json!({"router": 3})] {
            assert_eq!(check_text(&none, "x", None), None);
            assert!(for_page(&none, "x", Some(Trouble::Busy)).is_null());
        }
    }

    /// Until a family is ready, no router gets a button.
    #[test]
    fn nothing_is_restarted_yet() {
        assert!(!FAMILIES.iter().any(|family| family.ready));
        let login = Login { username: "admin".into(), password: "geheim".into() };
        let router = json!({"family": "tenda_ac", "supported": true});
        let called = || panic!("nobody signed in");
        assert_eq!(restart(Ipv4Addr::new(192, 168, 0, 1), &router, &login, &called), Err(Trouble::NotUnderstood));
        assert!(!format!("{login:?}").contains("geheim") && !format!("{login:?}").contains("admin"));
        for trouble in Trouble::ALL {
            assert_eq!(Trouble::from_name(trouble.name()), Some(trouble));
        }
        assert_eq!(Trouble::from_name("x"), None);
    }

    #[test]
    fn which_router_it_is() {
        let router =
            json!({"brand": "TP-Link", "family": "tplink_gdpr", "model": "TL-WR840N", "id": "0123456789abcdef"});
        let known = key("192.168.1.1", &router);
        assert_eq!(known, "192.168.1.1|tplink_gdpr|TL-WR840N|0123456789abcdef");
        assert!(name(&router) == "TP-Link TL-WR840N" && asks_name(&router));
        let with = |change: &str, value: Value| {
            let mut other = router.clone();
            other[change] = value;
            key("192.168.1.1", &other)
        };
        assert!(is_same(&known, &known) && is_same(&known, &with("id", Value::Null)));
        for other in
            [with("id", json!("f")), with("model", Value::Null), with("model", json!("a|b")), key("10.0.0.1", &router)]
        {
            assert!(other.matches('|').count() == 3 && !is_same(&known, &other) && !is_same(&other, &known), "{other}");
        }
        assert!(!is_same("", "") && name(&Value::Null).is_empty() && !asks_name(&Value::Null));
        assert_eq!(key("192.168.1.1", &Value::Null), "192.168.1.1|-|-|-");

        // Its own number, not that of something behind it.
        let device = |kind: &str, id: &str| json!({"ip": "127.0.0.1", "device_type": kind, "udn_hash": id});
        let (tv, gateway) =
            (device("MediaRenderer:1", "aaaaaaaaaaaaaaaa"), device("InternetGatewayDevice:1", "0123456789abcdef"));
        assert_eq!(Pretend::with(&[]).look(json!([tv, gateway]))["id"], "0123456789abcdef");
        assert!(Pretend::with(&[]).look(json!([tv, device("InternetGatewayDevice:1", "uuid:1")]))["id"].is_null());
    }

    /// The libraries do what the routers' own pages do. The numbers were made with Python.
    #[test]
    fn the_libraries_give_the_right_numbers() {
        use aes::cipher::{BlockEncryptMut, KeyIvInit, block_padding::Pkcs7};
        use base64::prelude::{BASE64_STANDARD, Engine as _};
        use md5::{Digest, Md5};
        use rsa::{BoxedUint, Pkcs1v15Encrypt, PublicKey, hazmat::rsa_encrypt};
        let hex = |bytes: &[u8]| bytes.iter().map(|b| format!("{b:02x}")).collect::<String>();

        assert_eq!(hex(&Md5::digest("Pass word&1")), "69b8794267256ac4d65eb4763d3ab4f6");

        let (key, iv) = (b"1234567890123456", b"6543210987654321");
        let text = "8\r\n[/cgi/login#0,0,0,0,0,0#0,0,0,0,0,0]0,2\r\nusername=admin\r\npassword=Pass word&1\r\n";
        let sealed =
            cbc::Encryptor::<aes::Aes128>::new(key.into(), iv.into()).encrypt_padded_vec_mut::<Pkcs7>(text.as_bytes());
        let data = BASE64_STANDARD.encode(sealed);
        assert_eq!(
            data,
            "Tru8GjiSH2393ZoTxfxporhfuewzCY4fFelOVR13N47qW9Kt5Mj2XcHwAfLyykeHxzgWBx6bFAI8j+zfMwb0f6ba6gOBQuCENgpexgNgXN6N\
             AInTKvU9xd4d4Mnq/msH"
        );

        // A key this short is no protection, but it's the one that these routers have.
        let modulus = "a23f00000000000000000000000000000000000000000000d147ada79281158282000000000000000000000000000000121fa000a3\
                       723ae06f3b35835b36a24f";
        let modulus = BoxedUint::from_str_radix_vartime(modulus, 16).unwrap();
        let public = PublicKey::new_with_size_limits(modulus, BoxedUint::from(65537u32), 512..=4096).unwrap();
        let sign = "key=1234567890123456&iv=6543210987654321&h=736993881a98eaf38f027e4a055a5723&s=300123584";
        assert_eq!(300_123_456 + data.len(), 300_123_584);
        let mut raw = String::new();
        for piece in sign.as_bytes().chunks(64) {
            let mut block = [0; 64];
            block[..piece.len()].copy_from_slice(piece);
            let number = rsa_encrypt(&public, &BoxedUint::from_be_slice_vartime(&block)).unwrap();
            raw += &format!("{:0>128}", hex(&number.to_be_bytes_trimmed_vartime()));
        }
        assert_eq!(
            raw,
            "a0bf4736c9f69816b59b96bde7a3aaa26083cdb3c433f958a7b32e1bfea24b8c7e5fa2bc74d96a76d03e1eff20410b287b6dcc601f9d0a19\
             26993b5c16641bc0075fe91af4e33aa63dd0a494953e59d604c74e31a23e3d6cf4a5357e3b52c4f30dd52c0f5893733b60869139ba2bbd07\
             96a41c9538cc5bf21345f7bf18f709d5"
        );
        // Another number each time.
        let mut random = getrandom_04::rand_core::UnwrapErr(getrandom_04::SysRng);
        let mut packed = || public.encrypt(&mut random, Pkcs1v15Encrypt, &sign.as_bytes()[..53]).unwrap();
        let (one, two) = (packed(), packed());
        assert!(one.len() == 64 && one != two);
        // For the newest kind of login.
        let sealed = public.encrypt(&mut random, rsa::Oaep::<sha1::Sha1>::new(), &sign.as_bytes()[..22]).unwrap();
        assert_eq!(sealed.len(), 64);
        let mut code = <hmac::Hmac<sha2::Sha256> as hmac::Mac>::new_from_slice(b"key").unwrap();
        hmac::Mac::update(&mut code, b"The quick brown fox jumps over the lazy dog");
        assert_eq!(
            hex(&hmac::Mac::finalize(code).into_bytes()),
            "f7bc83f430538424b13298e6aa6fb143ef4d59a14946175997479dbc2d1a3cd8"
        );
        // A senseless key from a router is an error and no crash.
        for (n, e) in [(0u32, 3u32), (1, 3), (4, 3), (15, 0)] {
            assert!(PublicKey::new_with_size_limits(BoxedUint::from(n), BoxedUint::from(e), 512..=4096).is_err());
        }
    }
}
