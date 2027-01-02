//! The router: recognising it without a password, and restarting it with one.
//!
//! A1 (`a1_discovery.rs`) loads this file and uses the first half, `identify`. The
//! second half is the driver that A3 uses: `restart` signs in once and restarts once.
//!
//! Everything goes to the router's private address on port 80 and to nothing else. It
//! follows no redirect, uses no proxy and looks up no name. The addresses it may ask
//! are only those in this file, and a test holds the list.
//!
//! Recognising asks a few questions that need no login. It changes nothing and sends
//! nothing like a password:
//!
//!   GET   /, /login.html, /index.html, and one page of its own that the front
//!         page leads to
//!   GET   a Tenda: how its login works. A TP-Link: one script of its login page
//!   POST  the questions with which a TP-Link router tells its public key, its
//!         certificate and its model before somebody logs in
//!
//! "certain" is about the brand: two signs that don't depend on each other, and none
//! against it. "supported" needs more: exactly one family, a kind that can be told
//! apart from the others, and nothing about the model that speaks against it. In doubt
//! a router isn't supported, and the customer gets the steps.
//!
//! A restart is one login, a proof that we're in, `signed_in`, and one request. Nothing
//! is ever tried twice, also not another family. What a router answers never gets into
//! an error or a message: only a word of `Trouble` comes out.
//!
//! Three more things are done after such a login, each signing out again:
//!
//!   look_inside  reads how the line is, as fixed words. Never asks for a page or a line
//!                with a password in it if there's another way, and drops the rest
//!   reconnect    ends the line and starts it. Only the start is tried twice, and then the
//!                restart, because a line may not be left off. Changes no setting
//!   set_dns      changes the DNS that the router hands out, and nothing else: reads all of
//!                the DHCP server's settings, sends them back with the new DNS, reads again
//!
//! Left out, because how they're told is only a guess: reconnecting a Tenda or a Deco, and
//! the DNS of tenda_n, tenda_stok, tplink_c80, tplink_mr and tplink_deco.
//!
//! How these routers are spoken to comes from notes, not from real routers. What's a
//! guess is marked with "Guess".
//!
//! VERSION: 0.7.0
//!
//! CHANGELOG
//! 0.8.0 -- Turns WPS off and the DHCP server on, and back, where the family's way is known. Reads the settings for
//!          the phone's backup, and recognises the box in front of the router.
//! 0.7.0 -- What was loaded about a model (`data/packs`) counts before the built-in list. Names every router
//!          of a network that says it's one, not only the one that the phone uses.
//! 0.6.0 -- Another Wi-Fi channel for four families, and back. The look inside also tells a missing SIM
//!          card, the same addresses on both sides, a Wi-Fi that sleeps at set hours and a list of devices.
//!          Only tried with pretend routers.
//! 0.5.0 -- Signs in to look how the line is, to reconnect it, and to change the DNS that the
//!          router hands out and put it back. Only tried with pretend routers.
//! 0.4.0 -- `facts` says what the makers' manuals say about a model: what it is, its lights
//!          and how long it takes to start (`data/routers.json`). Knows the makers VSOL,
//!          C-Data, Linksys and Cudy, how 17 makers write their models, and a model that
//!          stands only in the title of the router's page.
//! 0.3.0 -- Says who made the router also if it isn't a Tenda or TP-Link (`maker`), in a
//!          few fixed words. `for_case` says what a finished fault may tell about a router:
//!          only known words, never a text that it sent.
//! 0.2.1 -- An old TP-Link that wants the password readably gets it only if its model
//!          is known. `is_surely` tells which router a saved password belongs to.
//! 0.2.0 -- Restarts the router: eleven families, seven of TP-Link and four of Tenda.
//!          Its own small HTTP client, because old routers are particular about how
//!          they're asked. Recognising tells the kinds of login apart (`kind`), and
//!          which router of a model it is (`id`).
//! 0.1.0 -- First version: Tenda (AC, N/F) and three TP-Link families, and the
//!          "router check", a short text that testers can send.

use super::util::{cap, parallel_map, re};
use aes::cipher::{BlockDecryptMut, BlockEncryptMut, KeyIvInit, block_padding::Pkcs7};
use base64::prelude::{BASE64_STANDARD, Engine as _};
use regex::Regex;
use rsa::{BoxedUint, Oaep, Pkcs1v15Encrypt, PublicKey, traits::PublicKeyParts};
use serde_json::{Value, json};
use std::collections::BTreeSet;
use std::io::{Read, Write};
use std::net::{Ipv4Addr, SocketAddr, TcpStream};
use std::rc::Rc;
use std::sync::{LazyLock, PoisonError, RwLock};
use std::time::{Duration, Instant};

pub const VERSION: &str = "0.8.0";

/// For recognising it. A frozen router must not hold up a check.
const TIME: Duration = Duration::from_secs(10);
/// For one question before the login.
const PATIENCE: Duration = Duration::from_secs(3);
/// For a whole restart, and for one request in it. An old router needs a while to think.
const RESTART_TIME: Duration = Duration::from_secs(20);
const RESTART_PATIENCE: Duration = Duration::from_secs(if cfg!(test) { 3 } else { 5 });
/// A reply that doesn't say how long it is has ended when nothing more comes.
const QUIET: Duration = Duration::from_millis(1500);
/// Cheap routers fall over when many ask at once.
const AT_ONCE: usize = 2;
/// Of a longer reply only the beginning is read.
const LONGEST_REPLY: usize = 256 * 1024;
const LONGEST_HEAD: usize = 16 * 1024;
const LONGEST_TEXT: usize = 60;
/// Of a name or password. Routers take less.
const LONGEST_WORD: usize = 64;

const FORM: &str = "application/x-www-form-urlencoded";
const FORM_UTF8: &str = "application/x-www-form-urlencoded; charset=UTF-8";
const JSON: &str = "application/json";
const PLAIN: &str = "text/plain";

// ---- Families ----

/// A kind of router that is spoken to in one way.
pub struct Family {
    pub name: &'static str,
    /// Whether its owner may have another user name than "admin".
    pub asks_name: bool,
    /// Whether the app may restart such a router. The one place to switch that off.
    pub ready: bool,
}

/// All of them. Everything that depends on the family reads this list.
pub const FAMILIES: [Family; 11] = [
    Family { name: "tenda_ac", asks_name: false, ready: true },
    Family { name: "tenda_n", asks_name: false, ready: true },
    Family { name: "tenda_n_old", asks_name: false, ready: true },
    Family { name: "tenda_stok", asks_name: false, ready: true },
    Family { name: "tplink_rpm", asks_name: true, ready: true },
    Family { name: "tplink_cgi", asks_name: true, ready: true },
    Family { name: "tplink_gdpr", asks_name: true, ready: true },
    Family { name: "tplink_luci", asks_name: false, ready: true },
    Family { name: "tplink_c80", asks_name: false, ready: true },
    Family { name: "tplink_mr", asks_name: true, ready: true },
    Family { name: "tplink_deco", asks_name: false, ready: true },
];

/// The variants within a family: how a password is packed, or which login it has.
pub const KINDS: [&str; 5] = ["raw", "pkcs1", "classic", "plain", "sg"];

/// The family of `scan["router"]`, if it's one we know.
fn family_of(router: &Value) -> Option<&'static Family> {
    FAMILIES.iter().find(|family| router["family"] == family.name)
}

/// Whether that is a model as TP-Link writes them.
fn is_known(model: &str) -> bool {
    Brand::TpLink.model_in(model).as_deref() == Some(model)
}

/// What speaks for or against a model, once the router has answered as this family
/// does. Some models look the same until a login fails, and those aren't tried.
fn fits(family: &str, kind: Option<&str>, model: Option<&str>, firmware: Option<&str>) -> bool {
    // "Wireless Router" is no model.
    let model = model.filter(|m| m.contains(|c: char| c.is_ascii_digit()));
    let is = |models: &regex::Regex| model.is_some_and(|m| models.is_match(m));
    // One that is written in another way than usual isn't an unknown one.
    let unknown = model.is_none();
    let known = model.is_some_and(is_known);
    // Not sold as routers here, or with a login of their own.
    if is(re!(r"^(?:TD-|TL-R\d)")) {
        return false;
    }
    // Newer logins that can't be told apart, also from the older ones.
    let odd = is(re!(r"^Archer (?:MR|VR|NX|NE|EX|HX|VX|XC|XGB)\d|^TL-MR\d"));
    match family {
        "tenda_ac" => unknown || is(re!(r"^AC\d|^RX3\b")),
        "tenda_n" => unknown || is(re!(r"^N30[01]\b|^FH?\d")),
        "tenda_n_old" => {
            is(re!(r"^(?:N301|F3)\b")) && firmware.is_some_and(|f| re!(r"^[vV]?(?:11\.|12\.01\.)").is_match(f))
        }
        "tenda_stok" => unknown || is(re!(r"^[RT]X\d")),
        // These send the password readably, or lock after a few wrong tries, so the
        // model has to be known.
        "tplink_cgi" | "tplink_gdpr" => known && !odd && !is(re!(r"^Deco")),
        "tplink_luci" => known && !odd && !is(re!(r"^Deco|^Archer (?:C1200|C5400X|AX72)\b")),
        "tplink_mr" => model.is_some_and(|m| kind.is_some() && kind == mobile_kind(m, false)),
        "tplink_deco" => is(re!(r"^Deco (?:M4|M5|M9|P7|X20|X50|X55|X60|X90|XE75)\b")),
        // Most take an md5. One that wants it readably is refused at the login, unless its
        // model is known.
        "tplink_rpm" => !odd,
        "tplink_c80" => true,
        _ => false,
    }
}

/// Which of the two logins a TP-Link router with a SIM card has. The newest have a
/// third one. Where the version decides, it has to be known.
fn mobile_kind(model: &str, user_setting: bool) -> Option<&'static str> {
    let version = |models: &regex::Regex| models.is_match(model);
    if version(re!(r"^Archer MR200 [vV]2(?:\.|$)|^TL-MR6400 [vV]7(?:\.|$)|^Archer VR400 [vV]2(?:\.|$)")) {
        return Some("pkcs1");
    }
    let first = version(re!(
        r"^Archer MR200 [vV][56](?:\.|$)|^Archer MR600 [vV][123](?:\.|$)|^TL-MR6400 [vV]5(?:\.|$)|^Archer MR(?:400|550)\b|^TL-MR(?:100|105|110|150)\b"
    ));
    (first && !user_setting).then_some("raw")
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
        let models = pattern_of(self.name())?;
        models.find_iter(text).map(|m| m.as_str()).find(|m| !SPEEDS.contains(m)).map(String::from)
    }
}

/// How each maker writes its models. A7 has the same list for the server, and a test in
/// manager.rs compares them. Only groups of letters that exist, so that a serial number that
/// stands in place of the model gets into no case.
pub const MODELS: [(&str, &str); 17] = [
    (
        "Tenda",
        r"(?:(?:AC|RX|TX|FH|F|N|W)\d{1,4}(?:[DEGLMRSU]| Pro)?|HG\d{1,2}[Cc]?|[45]G\d{2,3}(?: Pro)?)(?:\s?[vV]\d{1,2}(?:\.\d)?)?",
    ),
    (
        "TP-Link",
        r"(?:Archer (?:A|AX|AXE|BE|C|D|GE|GX|MR|NX|VR|XR)\d{1,4}(?:HP|[UXv])?|TL-(?:ER|MR|R|W|WA|WDR|WPA|WR|XDR)\d{3,4}(?:AC|HP|N|ND|RE|VPN|X)?|Deco (?:BE|E|HX|M|P|PX|S|W|X|XE)\d{1,3}|T[DX]-W?\d{4}(?:B|N|ND)?|X[CNXZ]\d{3}(?:-G\d{1,2})?v?)(?:\s?[vV]\d{1,2}(?:\.\d)?)?",
    ),
    ("Mercusys", r"(?:MW|AC|MR|MF)\d{2,4}(?:BE|G|HP|R|RE|X)?"),
    (
        "Huawei",
        r"(?:(?:HG|HS|EG|DG)\d{3,4}(?:[A-Za-z]\d?)?(?:-\d{1,2}T?)?|WS\d{3,4}|AX\d|B\d{3}[a-z]?(?:-\d{2,3})?|K\d{3}[a-z]?)",
    ),
    ("ZTE", r"(?:(?:ZXHN )?[FH]\d{3,4}(?:[A-Z]|V\d)?|MF\d{3}[A-Z]?)"),
    ("FiberHome", r"(?:AN55\d{2}-\d{2}(?:-?[A-Z]{1,2}\d?)?|HG6\d{3}[A-Z]?\d?)"),
    ("Nokia", r"(?:G|XS)-\d{3,4}[A-Z]{1,2}-[A-Z]"),
    ("VSOL", r"(?:V28\d{2}[A-Z]{0,3}(?:-RGW)?|HG\d{3,4}[A-Z]{0,3})"),
    ("C-Data", r"FD\d{3,4}[A-Z]{0,3}\d?(?:-[GX])?(?:-(?:F|FA|R)\d{2,3}S?)?"),
    ("D-Link", r"(?:DIR|DWR|DSL)-X?\d{3,4}[A-Z]{0,2}"),
    (
        "MikroTik",
        r"(?:hAP(?: (?:lite|mini|ac lite|ac2|ac3|ac|ax lite|ax2|ax3))?|RB\d{3,4}(?:Ui)?-(?:5ac)?2[Hn]n?D|L41G-2axD)",
    ),
    ("Xiaomi", r"(?:R\d[A-Z]{0,2}|R[A-D]\d{2}|AX\d{4}T?)"),
    ("ASUS", r"(?:RT|TUF|GT)-(?:AC|AX|BE|N)\d{1,5}[A-Z]{0,2}"),
    ("TOTOLINK", r"(?:A|LR|N|T|X)\d{1,4}[A-Z]{0,2}"),
    ("Netis", r"(?:DL|MW|N|NC|NX|WF)\d{1,4}[A-Z]{0,2}"),
    ("Linksys", r"(?:E|EA|LN|MR|MX|WRT)\d{3,4}[A-Z]{0,2}"),
    ("Cudy", r"(?:AC|LT|M|P|TR|WR|X)\d{1,4}[A-Z]?"),
];

/// "AC1200" and "N300" are speeds that also stand on the box.
const SPEEDS: [&str; 10] =
    ["N150", "N300", "N600", "AC750", "AC1200", "AC1300", "AC1750", "AC1900", "AC2100", "AC2600"];

/// Finds the models of this maker in a text.
fn pattern_of(maker: &str) -> Option<&'static Regex> {
    static PATTERNS: LazyLock<[Option<Regex>; MODELS.len()]> =
        LazyLock::new(|| MODELS.map(|(_, models)| Regex::new(&format!(r"\b(?:{models})\b")).ok()));
    PATTERNS[MODELS.iter().position(|(name, _)| *name == maker)?].as_ref()
}

/// One test at a time changes what is loaded.
#[cfg(test)]
pub static LOADING: std::sync::Mutex<()> = std::sync::Mutex::new(());

/// Every maker that `for_case` can name, for the test that A7 knows them too.
#[cfg(test)]
pub fn makers() -> Vec<&'static str> {
    Brand::ALL.into_iter().map(Brand::name).chain(MAKERS.map(|(name, _)| name)).chain([OTHER]).collect()
}

/// The makers that a case can name besides Tenda and TP-Link, and how each is written.
const MAKERS: [(&str, &str); 17] = [
    ("Mercusys", "mercusys"),
    ("Huawei", "huawei"),
    ("ZTE", "zte"),
    ("FiberHome", "fiberhome"),
    ("Nokia", "nokia"),
    ("D-Link", "d-link"),
    ("D-Link", "dlink"),
    ("MikroTik", "mikrotik"),
    ("Xiaomi", "xiaomi"),
    ("ASUS", "asus"),
    ("TOTOLINK", "totolink"),
    ("Netis", "netis"),
    ("VSOL", "vsol"),
    ("VSOL", "v-sol"),
    ("C-Data", "c-data"),
    ("Linksys", "linksys"),
    ("Cudy", "cudy"),
];
/// Some other maker that is known.
const OTHER: &str = "other";

/// Which other maker a text names, if any.
fn maker_in(text: &str) -> Option<&'static str> {
    if !names_another_maker(text) {
        return None;
    }
    let small = text.to_lowercase();
    let its = MAKERS
        .iter()
        .find(|(_, written)| small.match_indices(written).any(|(at, _)| !small[..at].ends_with(char::is_alphanumeric)));
    Some(its.map_or(OTHER, |(name, _)| *name))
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
    re!(r"(?i)\b(?:huawei|zte|d-?link|netgear|asus|mikrotik|cisco|linksys|xiaomi|ubiquiti|mercusys|totolink|fiberhome|nokia|zyxel|edimax|netis|alcatel|sagemcom|v-?sol|c-data|cudy)")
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

// ---- The client ----

/// Not a library: old routers want the header names written as browsers do, answer
/// "chunked" without being it or without any header at all, and remember a visitor by
/// the connection. And it has to be known whether a request left.
struct Client {
    ip: Ipv4Addr,
    port: u16,
    until: Instant,
    patience: Duration,
    /// Kept for the next request, if the last reply was read to its end.
    stream: Option<TcpStream>,
}

/// No reply. `sent`: whether the request had been written completely.
#[derive(Debug)]
struct Lost {
    sent: bool,
}

#[derive(Debug, Default)]
struct Reply {
    /// 0 for a text without any header.
    status: u16,
    headers: Vec<(String, String)>,
    text: String,
    /// Whether all of it arrived.
    whole: bool,
}

impl Reply {
    fn header(&self, name: &str) -> Option<&str> {
        self.headers.iter().find(|(n, _)| n.eq_ignore_ascii_case(name)).map(|(_, value)| value.as_str())
    }

    /// Where it sends us instead.
    fn location(&self) -> Option<&str> {
        self.header("Location").filter(|_| (300..400).contains(&self.status))
    }

    /// "name=value" of the first cookie whose name fits, to send it back.
    fn cookie(&self, fits: impl Fn(&str) -> bool) -> Option<String> {
        let set = self.headers.iter().filter(|(name, _)| name.eq_ignore_ascii_case("Set-Cookie"));
        let mut cookies = set.filter_map(|(_, value)| value.split(';').next()?.trim().split_once('='));
        let (name, value) = cookies.find(|(name, value)| fits(name) && !["", "deleted"].contains(value))?;
        let cookie = format!("{name}={value}");
        (cookie.len() <= 1024 && cookie.bytes().all(|b| (b' '..=b'~').contains(&b))).then_some(cookie)
    }

    fn json(&self) -> Value {
        serde_json::from_str(self.text.trim()).unwrap_or_default()
    }

    /// The words that can name the router. Not from an error page.
    fn words(&self) -> String {
        match self.status {
            200 => format!("{}\n{}", self.realm(), self.text),
            401 => self.realm().into(),
            _ => String::new(),
        }
    }

    /// What an old router says when it asks for a password.
    fn realm(&self) -> &str {
        self.header("WWW-Authenticate").unwrap_or_default()
    }

    fn title(&self) -> String {
        let title = cap(re!(r"(?is)<title[^<>]{0,80}>([^<]{0,300})"), &self.words()).unwrap_or_default();
        format!("{} {title}", self.realm())
    }
}

impl Client {
    fn new(ip: Ipv4Addr, port: u16, until: Instant, patience: Duration) -> Client {
        Client { ip, port, until, patience, stream: None }
    }

    /// Written as a browser does: without the usual port.
    fn host(&self) -> String {
        if self.port == 80 { self.ip.to_string() } else { format!("{}:{}", self.ip, self.port) }
    }

    /// One request and its reply. With `body` it's a POST. A redirect is only reported.
    fn send(&mut self, path: &str, headers: &[(&str, &str)], body: Option<&str>) -> Result<Reply, Lost> {
        const NOT_SENT: Lost = Lost { sent: false };
        // Nothing that a router told may become a line of its own.
        let in_line = |text: &str| !text.chars().any(char::is_control);
        if !path.starts_with('/')
            || !path.bytes().all(|b| b.is_ascii_graphic())
            || !headers.iter().all(|h| in_line(h.1))
        {
            return Err(NOT_SENT);
        }
        let method = if body.is_some() { "POST" } else { "GET" };
        let mut request = format!(
            "{method} {path} HTTP/1.1\r\nHost: {}\r\nUser-Agent: Mozilla/5.0\r\nConnection: keep-alive\r\n",
            self.host()
        );
        for (name, value) in headers {
            request += &format!("{name}: {value}\r\n");
        }
        if let Some(body) = body {
            request += &format!("Content-Length: {}\r\n", body.len());
        }
        request += "\r\n";
        request += body.unwrap_or_default();

        let end = self.until.min(Instant::now() + self.patience);
        let kept = self.stream.take().filter(is_open);
        let mut stream = match kept {
            Some(stream) => stream,
            None => {
                let address = SocketAddr::from((self.ip, self.port));
                TcpStream::connect_timeout(&address, left(end).ok_or(NOT_SENT)?).map_err(|_| NOT_SENT)?
            }
        };
        let _ = stream.set_nodelay(true);
        let _ = stream.set_write_timeout(Some(left(end).ok_or(NOT_SENT)?));
        // A request that got stuck halfway can't be carried out: its end is missing.
        stream.write_all(request.as_bytes()).map_err(|_| NOT_SENT)?;
        let (reply, reusable) = read_reply(&mut stream, end).ok_or(Lost { sent: true })?;
        self.stream = reusable.then_some(stream);
        Ok(reply)
    }
}

fn left(end: Instant) -> Option<Duration> {
    end.checked_duration_since(Instant::now()).filter(|left| !left.is_zero())
}

/// Whether the router still holds a kept connection, and has said nothing on its own.
fn is_open(stream: &TcpStream) -> bool {
    let quiet = stream.set_nonblocking(true).is_ok()
        && stream.peek(&mut [0]).is_err_and(|e| e.kind() == std::io::ErrorKind::WouldBlock);
    quiet && stream.set_nonblocking(false).is_ok()
}

/// What comes from the router, until `end`.
struct Incoming<'a> {
    stream: &'a mut TcpStream,
    end: Instant,
    raw: Vec<u8>,
}

impl Incoming<'_> {
    /// False once nothing more comes, for whatever reason.
    fn more(&mut self, patience: Duration) -> bool {
        let Some(left) = left(self.end) else { return false };
        let _ = self.stream.set_read_timeout(Some(left.min(patience)));
        let mut piece = [0; 8192];
        let len = self.stream.read(&mut piece).unwrap_or(0);
        self.raw.extend_from_slice(&piece[..len]);
        len > 0
    }

    /// Everything until the other side is quiet. Returns whether that was all.
    fn rest(&mut self) -> bool {
        while self.raw.len() <= LONGEST_REPLY && self.more(QUIET) {}
        let whole = self.raw.len() <= LONGEST_REPLY && left(self.end).is_some();
        self.raw.truncate(LONGEST_REPLY);
        whole
    }
}

/// The reply, and whether the connection can be used again. None if there was none.
fn read_reply(stream: &mut TcpStream, end: Instant) -> Option<(Reply, bool)> {
    let lossy = |raw: &[u8]| String::from_utf8_lossy(raw).into_owned();
    let mut from = Incoming { stream, end, raw: Vec::new() };
    let head = loop {
        let raw = &from.raw;
        if !b"HTTP/".starts_with(&raw[..raw.len().min(5)]) {
            let whole = from.rest();
            return Some((Reply { text: lossy(&from.raw), whole, ..Default::default() }, false));
        }
        match raw.windows(4).position(|w| w == b"\r\n\r\n") {
            Some(at) if at <= LONGEST_HEAD => break at,
            None if raw.len() <= LONGEST_HEAD => {
                if !from.more(RESTART_PATIENCE) {
                    return None;
                }
            }
            _ => return None,
        }
    };
    let body = from.raw.split_off(head + 4);
    let head = lossy(&std::mem::replace(&mut from.raw, body));
    let mut lines = head.split('\n');
    let status = lines.next()?;
    let headers = lines.filter_map(|line| line.trim().split_once(':'));
    let headers = headers.map(|(name, value)| (name.trim().to_string(), value.trim().to_string())).collect();
    let mut reply = Reply { status: status.split(' ').nth(1)?.trim().parse().ok()?, headers, ..Default::default() };
    let says = |name: &str, word: &str| reply.header(name).is_some_and(|v| v.to_ascii_lowercase().contains(word));
    let stays = !says("Connection", "close") && (status.starts_with("HTTP/1.1") || says("Connection", "keep-alive"));

    let mut ended = false; // Where the reply itself says that it ends.
    if matches!(reply.status, 100..200 | 204 | 304) {
        (reply.whole, ended) = (true, from.raw.is_empty());
        from.raw.clear();
    } else if says("Transfer-Encoding", "chunked") {
        loop {
            let (text, state) = unpack(&from.raw);
            let patience = match state {
                Chunks::More => RESTART_PATIENCE,
                Chunks::Done { clean: false } => QUIET,
                _ => Duration::ZERO,
            };
            if !patience.is_zero() && from.raw.len() <= LONGEST_REPLY && from.more(patience) {
                continue;
            }
            if state == Chunks::Plain {
                reply.whole = from.rest();
                from.raw = unpack(&from.raw).0;
            } else {
                reply.whole = matches!(state, Chunks::Done { .. });
                ended = state == Chunks::Done { clean: true };
                from.raw = text;
            }
            break;
        }
    } else if let Some(len) = reply.header("Content-Length").and_then(|len| len.parse::<usize>().ok()) {
        while from.raw.len() < len.min(LONGEST_REPLY) && from.more(RESTART_PATIENCE) {}
        reply.whole = from.raw.len() >= len && len <= LONGEST_REPLY;
        ended = from.raw.len() == len;
        from.raw.truncate(len.min(LONGEST_REPLY));
    } else {
        reply.whole = from.rest();
    }
    reply.text = lossy(&from.raw);
    Some((reply, ended && stays))
}

#[derive(PartialEq, Clone, Copy, Debug)]
enum Chunks {
    /// `clean`: with the empty line after the last one, and nothing else.
    Done {
        clean: bool,
    },
    More,
    /// They say "chunked" and send the text as it is.
    Plain,
}

/// Puts the pieces of a chunked reply together, as far as they came.
fn unpack(mut raw: &[u8]) -> (Vec<u8>, Chunks) {
    let mut text = Vec::new();
    loop {
        let line = raw.split(|b| *b == b'\n').next().unwrap_or_default();
        let size = String::from_utf8_lossy(&line[..line.len().min(20)]).into_owned();
        let size = size.split(';').next().unwrap_or_default().trim_end_matches('\r');
        let is_size = size.len() <= 8 && size.bytes().all(|b| b.is_ascii_hexdigit());
        let ends = line.len() < raw.len();
        if !is_size || ends && size.is_empty() {
            text.extend_from_slice(raw);
            return (text, Chunks::Plain);
        }
        if !ends {
            return (text, Chunks::More);
        }
        let size = usize::from_str_radix(size, 16).unwrap_or(usize::MAX);
        raw = &raw[line.len() + 1..];
        if size == 0 {
            return (text, Chunks::Done { clean: raw == b"\r\n" });
        }
        text.extend_from_slice(&raw[..size.min(raw.len())]);
        if raw.len() < size.saturating_add(2) {
            return (text, Chunks::More);
        }
        raw = &raw[size..];
        raw = raw.strip_prefix(b"\r\n").unwrap_or(raw);
    }
}

// ---- Recognising it ----

/// How a login works, asked of a Tenda.
const TOKEN_N: &str = "/goform/getstok";
const TOKEN_AX: &str = "/goform/stokCfg?rand=0.5";
const HOME_INFO: &str = "/goform/getHomePageInfo?modules=loginAuth";
/// The public keys and what goes with them, asked of a TP-Link.
const PARAMETERS: &str = "/cgi/getParm";
const SCRIPT: &str = "/js/tpEncrypt.js";
const LUCI_KEY: &str = "/cgi-bin/luci/;stok=/login?form=keys&operation=read";
const LUCI_AUTH: &str = "/cgi-bin/luci/;stok=/login?form=auth&operation=read";
const LUCI_CONFIG: &str = "/cgi-bin/luci/;stok=/device_config?form=config";
const C80_READ: &str = "/?code=2&asyn=1";
const C80_NAME: &str = "0|1,0,0";

const LOGIN_PAGE: &str = "/login.html";
const INDEX_PAGE: &str = "/index.html";

/// `ee="010001"; nn="<hex>"; seq="123";`, as a script.
struct Parameters {
    ee: String,
    nn: String,
    seq: u64,
    /// A newer login that looks the same otherwise.
    user_setting: bool,
}

fn parameters_in(text: &str) -> Option<Parameters> {
    Some(Parameters {
        ee: cap(re!(r#"\bee\s*=\s*"([0-9A-Fa-f]{1,8})""#), text)?,
        nn: cap(re!(r#"\bnn\s*=\s*"([0-9A-Fa-f]{128,1024})""#), text)?,
        seq: cap(re!(r#"\bseq\s*=\s*"(\d{1,18})""#), text)?.parse().ok()?,
        user_setting: text.contains("userSetting"),
    })
}

/// A public key as `[modulus, exponent]` in hex.
fn key_in(value: &Value) -> Option<(&str, &str)> {
    let [n, e] = value.as_array()?.as_slice() else { return None };
    let hex = |v: &'_ Value| v.as_str().is_some_and(|s| s.bytes().all(|b| b.is_ascii_hexdigit()));
    let (n, e) = (Some(n).filter(|v| hex(v))?.as_str()?, Some(e).filter(|v| hex(v))?.as_str()?);
    ((128..=1024).contains(&n.len()) && (1..=8).contains(&e.len())).then_some((n, e))
}

/// Where the answers of the newer TP-Link routers have their content: Deco differs.
fn luci_content(answer: &Value) -> Option<(&'static str, &Value)> {
    if answer["data"].is_object() {
        return Some(("tplink_luci", &answer["data"]));
    }
    (answer["result"].is_object() && !answer["error_code"].is_null()).then(|| ("tplink_deco", &answer["result"]))
}

/// How a newer TP-Link router packs the password, from what it says before the login.
fn luci_kind(password_key: usize, auth: Option<&Value>, config: Option<&Value>) -> Option<&'static str> {
    let certificates = config.map(|c| c["data"]["certification"].to_string()).unwrap_or_default();
    if ["SG CLS L1 STAGE2", "EU CE RED"].iter().any(|name| certificates.contains(name)) {
        return Some("sg");
    }
    let auth_key = auth.and_then(luci_content).and_then(|(_, content)| key_in(&content["key"])).map(|(n, _)| n.len());
    match (password_key, auth_key) {
        // Newer, but without saying so.
        (_, Some(128)) => None,
        (512.., _) => Some("plain"),
        (256, Some(_)) => Some("classic"),
        _ => None,
    }
}

/// The model in the readable answer of an Archer C80 and its relatives.
fn c80_model(text: &str) -> Option<String> {
    let name = cap(re!(r"(?m)^\s*modelName\s+(.{1,60})$"), text)?;
    Brand::TpLink.model_in(&clean(&name))
}

/// The router's own page.
struct Site {
    ip: Ipv4Addr,
    port: u16,
    until: Instant,
}

impl Site {
    /// Asks one thing, with a body as POST. None if there's no answer in time.
    fn ask(&self, path: &str, body: Option<(&str, &str)>) -> Option<Reply> {
        #[cfg(test)]
        let _asking = tests::Asking::new(self.port);
        let mut client = Client::new(self.ip, self.port, self.until, PATIENCE);
        let referer = format!("http://{}/", client.host());
        let headers = body.map(|(kind, _)| [("Referer", referer.as_str()), ("Content-Type", kind)]);
        let headers = headers.as_ref().map_or(&[][..], |headers| headers);
        // If it stops in the middle, the beginning still tells something.
        client.send(path, headers, body.map(|(_, text)| text)).ok()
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

/// What a router answered to the questions for one family.
#[derive(Default)]
struct Found {
    family: &'static str,
    kind: Option<&'static str>,
    /// Whether everything that has to be known about the login is.
    enough: bool,
    model: Option<String>,
    firmware: Option<String>,
}

/// Asks a Tenda which login it has. `ac`: its page looks like that of an AC model.
fn ask_tenda(site: &Site, ac: bool) -> Vec<Found> {
    let answers = parallel_map(&[TOKEN_N, TOKEN_AX], AT_ONCE, |path| site.ask(path, None));
    let json: Vec<Value> = answers.iter().map(|reply| reply.as_ref().map(Reply::json).unwrap_or_default()).collect();
    let mut found = Vec::new();
    if json[0]["random"].is_string() {
        found.push(Found { family: "tenda_n", enough: true, ..Default::default() });
    }
    if !json[1]["stokCfg"].is_null() {
        found.push(Found { family: "tenda_stok", enough: true, ..Default::default() });
    }
    if !found.is_empty() {
        return found;
    }
    let home = site.ask(HOME_INFO, None);
    if home.as_ref().is_some_and(|reply| !reply.json()["loginAuth"].is_null()) {
        let firmware = home.and_then(|reply| firmware_in(&reply.text));
        found.push(Found { family: "tenda_n_old", enough: true, firmware, ..Default::default() });
    } else if ac {
        // Silence is no "no".
        let enough = home.is_some() && answers.iter().all(Option::is_some);
        found.push(Found { family: "tenda_ac", enough, ..Default::default() });
    }
    found
}

/// Asks a TP-Link which login it has. `words` are those of its pages, and `model` is
/// what's known of the model.
fn ask_tplink(site: &Site, words: &[String], model: Option<&str>) -> Vec<Found> {
    let page_has = |name: &str| words.iter().any(|w| w.contains(name));
    let (old, middle) = (page_has("/userRpm/LoginRpm.htm"), page_has("oid_str.js"));
    if old && !middle {
        return vec![Found { family: "tplink_rpm", enough: true, ..Default::default() }];
    }
    let parameters = || site.ask(PARAMETERS, Some((PLAIN, "")));
    if middle {
        let Some(reply) = parameters() else { return vec![] };
        let script = site.ask(SCRIPT, None);
        let is_there = script.as_ref().is_some_and(|reply| reply.status == 200);
        let Some(told) = parameters_in(&reply.text).filter(|_| reply.status == 200) else {
            // Without a key in any form, and without what the later ones pack the password
            // with, it's the oldest of this group.
            let enough = !old && !re!(r"\bnn\b").is_match(&reply.text) && script.is_some() && !is_there;
            return vec![Found { family: "tplink_cgi", enough, ..Default::default() }];
        };
        let enough = !old && told.nn.len() == 128;
        if model.is_some_and(|m| re!(r"\bMR\d|^TL-MR\d").is_match(m)) || told.user_setting {
            let kind = model.and_then(|m| mobile_kind(m, told.user_setting));
            return vec![Found { family: "tplink_mr", kind, enough: enough && kind.is_some(), ..Default::default() }];
        }
        let script = script.filter(|reply| is_there && reply.whole).map(|reply| reply.text).unwrap_or_default();
        let ways: BTreeSet<String> =
            re!(r"\b512\s*,\s*([01])\s*\)").captures_iter(&script).map(|c| c[1].to_string()).collect();
        let kind = match ways.iter().map(String::as_str).collect::<Vec<_>>()[..] {
            ["0"] => Some("raw"),
            ["1"] => Some("pkcs1"),
            _ => None,
        };
        return vec![Found { family: "tplink_gdpr", kind, enough: enough && kind.is_some(), ..Default::default() }];
    }

    let mut found = Vec::new();
    let answers =
        parallel_map(
            &[true, false],
            AT_ONCE,
            |luci| {
                if *luci { site.ask(LUCI_KEY, Some((FORM, ""))) } else { parameters() }
            },
        );
    let answers: Vec<Reply> = answers.into_iter().map(|reply| reply.unwrap_or_default()).collect();
    if answers[1].status == 200 && parameters_in(&answers[1].text).is_some() {
        // Without the page that belongs to it.
        found.push(Found { family: "tplink_gdpr", ..Default::default() });
    }
    let keys = answers[0].json();
    let key = luci_content(&keys).filter(|_| answers[0].status == 200);
    if let Some((family, (key, _))) = key.and_then(|(family, content)| Some((family, key_in(&content["password"])?))) {
        let more = [(LUCI_AUTH, ""), (LUCI_CONFIG, "operation=read")];
        let more = parallel_map(&more, AT_ONCE, |(path, body)| site.ask(path, Some((FORM, body))));
        let json: Vec<Option<Value>> = more.iter().map(|reply| reply.as_ref().map(Reply::json)).collect();
        let kind = luci_kind(key.len(), json[0].as_ref(), json[1].as_ref());
        // One that kept silent about its certificate could be the newer kind.
        let enough = json.iter().all(Option::is_some)
            && if family == "tplink_deco" { kind == Some("classic") } else { kind.is_some() };
        found.push(Found { family, kind, enough, ..Default::default() });
    }
    if found.is_empty()
        && let Some(reply) = site.ask(C80_READ, Some((PLAIN, C80_NAME)))
        && reply.status == 200
        && reply.text.trim_start().starts_with("00000")
    {
        let model = c80_model(&reply.text);
        found.push(Found { family: "tplink_c80", enough: model.is_some(), model, ..Default::default() });
    }
    found
}

/// What kind of router this is. `upnp` is the list that `upnp_devices` returns.
///
/// `{"brand", "maker", "model", "firmware", "family", "kind", "certain", "evidence", "supported", "id"}`:
/// `family` is one of `FAMILIES`, `kind` one of `KINDS`, and `id` the number that A1 made
/// from its UPnP name. Each of them can be null.
pub fn identify(gateway: Ipv4Addr, upnp: &Value) -> Value {
    if !gateway.is_private() {
        // Then it isn't somebody's own router.
        let why = vec!["the address isn't a private one, so it wasn't asked".into()];
        return Seen { evidence: why, ..Default::default() }.to_json();
    }
    look(Site { ip: gateway, port: 80, until: Instant::now() + TIME }, upnp)
}

/// The same for a box in front of the router. UPnP doesn't reach that far.
pub fn identify_at(ip: Ipv4Addr, port: u16) -> Value {
    look(Site { ip, port, until: Instant::now() + TIME }, &Value::Null)
}

/// Which router of this model it is: the number that A1 made from its UPnP name. Only
/// from the part of it that is a router; TVs and boxes behind it have names too.
fn id_in(its: &[&Value]) -> Option<String> {
    let router = its.iter().find(|d| d["device_type"].as_str().is_some_and(|t| t.contains("InternetGateway")))?;
    router["udn_hash"].as_str().filter(|id| re!(r"^[0-9a-f]{16}$").is_match(id)).map(String::from)
}

#[derive(Default)]
struct Seen {
    brand: Option<Brand>,
    maker: Option<&'static str>,
    model: Option<String>,
    firmware: Option<String>,
    family: Option<&'static str>,
    kind: Option<&'static str>,
    certain: bool,
    evidence: Vec<String>,
    supported: bool,
    id: Option<String>,
}

impl Seen {
    fn to_json(&self) -> Value {
        json!({
            "brand": self.brand.map(Brand::name),
            "maker": self.brand.map(Brand::name).or(self.maker),
            "model": self.model,
            "firmware": self.firmware,
            "family": self.family,
            "kind": self.kind,
            "certain": self.certain,
            "evidence": self.evidence,
            "supported": self.supported,
            "id": self.id,
        })
    }
}

fn look(site: Site, upnp: &Value) -> Value {
    let mut signs: BTreeSet<(Brand, Source)> = BTreeSet::new();
    let mut evidence: Vec<String> = Vec::new();
    let mut others: BTreeSet<&str> = BTreeSet::new();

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
        others.extend(maker_in(&names));
        makers.extend(harmless(&maker));
    }
    evidence.extend(makers.iter().map(|maker| format!("UPnP says the maker is {maker}")));
    let described = ["model_name", "model_number", "friendly_name"];
    let mut texts: Vec<String> = described.iter().flat_map(|key| its.iter().map(|d| field(d, key))).collect();

    // ---- Its pages ----
    let mut pages: Vec<Reply> = Vec::new();
    let mut found: Vec<Found> = Vec::new();
    let named = |signs: &BTreeSet<(Brand, Source)>, brand| signs.iter().any(|(b, _)| *b == brand);
    match site.ask("/", None) {
        None => evidence.push("the router's page didn't answer".into()),
        Some(front) => {
            let next = front.location().map(|to| site.own_page(to));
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
            let titles: Vec<&str> = pages.iter().filter_map(|page| maker_in(&page.title())).collect();
            if !titles.is_empty() {
                others.extend(titles);
                evidence.push("its page's title names another maker".into());
            }
            texts.extend(pages.iter().map(|page| clean(&page.title())));
            // Guess: that the page itself holds this address, and not only its scripts.
            let tenda_login = words.iter().any(|w| re!(r#"["'/]login/Auth\b"#).is_match(w));
            if tenda_login {
                signs.insert((Brand::Tenda, Source::Login));
                evidence.push("its page logs in as a Tenda does".into());
            }

            // ---- The questions of its brand, not for a router that is something else ----
            let (tenda, tplink) = (named(&signs, Brand::Tenda), named(&signs, Brand::TpLink));
            if tplink || !tenda && others.is_empty() {
                let model = texts.iter().find_map(|text| Brand::TpLink.model_in(text));
                found = ask_tplink(&site, &words, model.as_deref());
                for one in &found {
                    signs.insert((Brand::TpLink, Source::Login));
                    evidence.push(match one.family {
                        "tplink_rpm" | "tplink_cgi" => format!("its page is made as {} does", one.family),
                        family => format!("it told its public key as {family} does"),
                    });
                }
            } else if tenda && others.is_empty() {
                found = ask_tenda(&site, tenda_login || main_page);
                for one in found.iter().filter(|one| one.family != "tenda_ac") {
                    signs.insert((Brand::Tenda, Source::Login));
                    evidence.push(format!("it answered as {} does", one.family));
                }
            }
        }
    }

    // ---- The verdict ----
    let brands: BTreeSet<Brand> = signs.iter().map(|(brand, _)| *brand).collect();
    let told = pages.iter().find_map(|page| firmware_in(&page.words()));
    let told = told.or_else(|| found.iter().find_map(|one| one.firmware.clone()));
    let numbers = its.iter().map(|d| field(d, "model_number"));
    let firmware = told
        .clone()
        .or_else(|| numbers.into_iter().find(|n| re!(r"^[vV]?\d+(?:\.\d+){3}").is_match(n) && is_firmware(n)));
    if brands.len() > 1 || !others.is_empty() && !brands.is_empty() || found.len() > 1 {
        evidence.push("the signs contradict each other".into());
        return Seen { firmware, evidence, ..Default::default() }.to_json();
    }
    let brand = brands.first().copied();
    let found = found.pop().unwrap_or_default();
    let known = found.model.or_else(|| brand.and_then(|b| texts.iter().find_map(|text| b.model_in(text))));
    let model = known.clone().or_else(|| {
        // A model that isn't written in a known way, only from the field meant for it.
        let named = its.iter().filter_map(|d| harmless(&field(d, "model_name")));
        named.into_iter().find(|m| brand.is_none_or(|b| !m.eq_ignore_ascii_case(b.name())))
    });
    let mut family = Some(found.family).filter(|family| !family.is_empty());
    let mut odd = false;
    if brand == Some(Brand::Tenda) {
        // Guess: that the model's letters tell the family.
        let of_model: &[&str] = match known.as_deref() {
            Some(m) if re!(r"^AC\d").is_match(m) => &["tenda_ac"],
            Some(m) if re!(r"^(?:N|FH?)\d").is_match(m) => &["tenda_n", "tenda_n_old"],
            _ => &[],
        };
        match family {
            Some(its) => odd = !of_model.is_empty() && !of_model.contains(&its),
            None => family = of_model.first().copied(),
        }
    }
    if odd {
        evidence.push("the model and the page belong to different families".into());
        family = None;
    }
    let certain = signs.len() >= 2 && !odd;
    let kind = found.kind.filter(|_| family.is_some());
    let ready = FAMILIES.iter().any(|f| Some(f.name) == family && f.ready);
    let fits = family.is_some_and(|f| fits(f, kind, model.as_deref(), firmware.as_deref()));
    let supported = certain && ready && found.enough && fits;
    if family.is_some() && !supported {
        evidence.push("not enough is known to sign in".into());
    }
    let mut maker = others.first().copied().filter(|_| others.len() == 1);
    let mut model = model;
    if brand.is_none() && model.is_none() {
        let mut titles = pages.iter().map(|page| clean(&page.title()));
        if let Some(models) = maker.and_then(pattern_of) {
            let in_title = |title: String| {
                let named = models.find_iter(&title).map(|m| m.as_str()).find(|m| !SPEEDS.contains(m));
                named.map(String::from)
            };
            model = titles.find_map(in_title);
        } else if let Some((its, named)) = titles.find_map(|title| listed(&title)).filter(|_| others.is_empty()) {
            evidence.push(format!("its page's title is a model of {its}"));
            (maker, model) = (Some(its), Some(named.to_string()));
        }
    }
    Seen { brand, maker, model, firmware, family, kind, certain, evidence, supported, id: id_in(&its) }.to_json()
}

// ---- Packing a password as the router's own page does ----

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn md5_hex(text: &str) -> String {
    use md5::Digest;
    hex(&md5::Md5::digest(text))
}

fn sha256_hex(text: &str) -> String {
    use sha2::Digest;
    hex(&sha2::Sha256::digest(text))
}

/// Percent-encoded, except letters, digits and `kept`.
fn percent(text: &str, kept: &str) -> String {
    let plain = |b: u8| b.is_ascii_alphanumeric() || kept.as_bytes().contains(&b);
    text.bytes().map(|b| if plain(b) { char::from(b).to_string() } else { format!("%{b:02X}") }).collect()
}

/// A number that some routers write as text.
fn number(value: &Value) -> Option<u64> {
    value.as_u64().or_else(|| value.as_str()?.trim().parse().ok())
}

/// The key that both sides use for one login: AES-128, with digits as the page has them.
struct Lock {
    key: String,
    iv: String,
}

impl Lock {
    fn new() -> Lock {
        let digits = || {
            let all = std::iter::repeat_with(super::util::random_bytes::<32>).flatten();
            // From 250 on the digits wouldn't be equally likely.
            all.filter(|b| *b < 250).take(16).map(|b| char::from(b'0' + b % 10)).collect()
        };
        Lock { key: digits(), iv: digits() }
    }

    fn close(&self, text: &str) -> Option<String> {
        let cipher = cbc::Encryptor::<aes::Aes128>::new_from_slices(self.key.as_bytes(), self.iv.as_bytes()).ok()?;
        Some(BASE64_STANDARD.encode(cipher.encrypt_padded_vec_mut::<Pkcs7>(text.as_bytes())))
    }

    fn open(&self, sealed: &str) -> Option<String> {
        let sealed: String = sealed.split_whitespace().collect();
        let sealed = BASE64_STANDARD.decode(sealed).ok()?;
        let cipher = cbc::Decryptor::<aes::Aes128>::new_from_slices(self.key.as_bytes(), self.iv.as_bytes()).ok()?;
        let text = cipher.decrypt_padded_vec_mut::<Pkcs7>(&sealed).ok()?;
        Some(String::from_utf8_lossy(&text).into_owned())
    }
}

#[derive(Clone, Copy, PartialEq)]
enum Padding {
    /// Nothing but zeros at the end. Weak, but it's what these routers do.
    Raw,
    Pkcs1,
    Oaep,
}

/// The router's public key.
struct Key {
    key: PublicKey,
    padding: Padding,
}

impl Key {
    /// None if it's a senseless one.
    fn new((modulus, exponent): (&str, &str), padding: Padding) -> Option<Key> {
        let number = |hex: &str| BoxedUint::from_str_radix_vartime(hex, 16).ok();
        let key = PublicKey::new_with_size_limits(number(modulus)?, number(exponent)?, 512..=4096).ok()?;
        Some(Key { key, padding })
    }

    /// One piece, which has to fit, as hex of the key's own length.
    fn seal(&self, text: &[u8]) -> Option<String> {
        let mut random = getrandom_04::rand_core::UnwrapErr(getrandom_04::SysRng);
        let size = self.key.size();
        let sealed = match self.padding {
            Padding::Raw => {
                let mut block = vec![0; size];
                block.get_mut(..text.len())?.copy_from_slice(text);
                let block = BoxedUint::from_be_slice_vartime(&block);
                rsa::hazmat::rsa_encrypt(&self.key, &block).ok()?.to_be_bytes_trimmed_vartime().to_vec()
            }
            Padding::Pkcs1 => self.key.encrypt(&mut random, Pkcs1v15Encrypt, text).ok()?,
            Padding::Oaep => self.key.encrypt(&mut random, Oaep::<sha1::Sha1>::new(), text).ok()?,
        };
        Some(format!("{:0>1$}", hex(&sealed), size * 2))
    }

    /// Any length, in pieces as long as the page makes them.
    fn sign(&self, text: &str) -> Option<String> {
        let size = self.key.size();
        let piece = match self.padding {
            Padding::Raw => size,
            Padding::Pkcs1 => size.checked_sub(11)?.min(53),
            Padding::Oaep => size.checked_sub(42)?.min(53),
        };
        text.as_bytes().chunks(piece.max(1)).map(|piece| self.seal(piece)).collect()
    }
}

// ---- Talking to it ----

/// One request, written down before it's needed.
struct Request {
    path: String,
    /// Which of its pages it seems to come from.
    from: String,
    /// The kind of text, and the text. With it, it's a POST.
    body: Option<(&'static str, String)>,
}

fn get(path: impl Into<String>) -> Request {
    Request { path: path.into(), from: "/".into(), body: None }
}

fn post(path: impl Into<String>, kind: &'static str, body: impl Into<String>) -> Request {
    Request { path: path.into(), from: "/".into(), body: Some((kind, body.into())) }
}

impl Request {
    fn from(self, page: &str) -> Request {
        Request { from: page.into(), ..self }
    }
}

struct Talk {
    client: Client,
    /// Sent with every request once there is one.
    cookie: String,
    token: String,
}

impl Talk {
    fn send(&mut self, request: &Request) -> Result<Reply, Lost> {
        let referer = format!("http://{}{}", self.client.host(), request.from);
        let mut headers = vec![("Referer", referer.as_str())];
        headers.extend([("Cookie", &*self.cookie), ("TokenID", &*self.token)].into_iter().filter(|h| !h.1.is_empty()));
        headers.extend(request.body.as_ref().map(|(kind, _)| ("Content-Type", *kind)));
        self.client.send(&request.path, &headers, request.body.as_ref().map(|(_, text)| text.as_str()))
    }

    /// For everything before the restart: half a reply is none.
    fn ask(&mut self, request: &Request) -> Result<Reply, Trouble> {
        self.send(request).ok().filter(|reply| reply.whole).ok_or(Trouble::NoAnswer)
    }

    /// Signs out, so that the owner can get in. Many routers let in only one at a time.
    fn leave(&mut self, logout: Option<&Request>) {
        if let Some(logout) = logout {
            self.client.until = self.client.until.max(Instant::now() + PATIENCE);
            let _ = self.send(logout);
        }
    }

    /// Signs out if this went wrong.
    fn or_leave<T>(&mut self, logout: Option<&Request>, result: Result<T, Trouble>) -> Result<T, Trouble> {
        if result.is_err() {
            self.leave(logout);
        }
        result
    }
}

/// How a router is spoken to once we're in, for everything besides the restart.
enum Way {
    /// Readable text, with the cookie alone.
    Plain,
    /// The word in the address, and the lock.
    Stok(String, Rc<Lock>),
    /// Below this address.
    Rpm(String),
    Cgi,
    Gdpr(Rc<Sealer>),
    LuciPlain(String),
    Luci(Rc<LuciSealer>, String),
    C80(C80),
}

/// What each request of a C80 is packed with.
struct C80 {
    token: String,
    lock: Rc<Lock>,
    key: Key,
    secret: String,
    seq: u64,
    /// This one wants readable text.
    readable: bool,
}

/// We're in, and this is what comes next.
struct Session {
    way: Way,
    restart: Request,
    logout: Option<Request>,
    /// Whether the reply to the restart is a clear no.
    says_no: Box<dyn Fn(&str) -> bool>,
}

type Opened = Result<Session, Trouble>;

/// What can't be anything but a wrong password, and what can't be understood.
const WRONG: Opened = Err(Trouble::WrongPassword);
const ODD: Trouble = Trouble::NotUnderstood;

/// The one login of a restart. Every family says for itself what proves that we're in.
/// `known` says that its model is known, see `is_known`.
fn open(family: &str, kind: Option<&str>, known: bool, talk: &mut Talk, user: &str, password: &str) -> Opened {
    match (family, kind) {
        ("tenda_ac", None) => tenda_ac(talk, password),
        ("tenda_n", None) => tenda_n(talk, password),
        ("tenda_n_old", None) => tenda_n_old(talk, password),
        ("tenda_stok", None) => tenda_stok(talk, password),
        ("tplink_rpm", None) => tplink_rpm(talk, user, password, known),
        ("tplink_cgi", None) => tplink_cgi(talk, user, password),
        ("tplink_gdpr", Some("raw")) => tplink_gdpr(talk, user, password, Padding::Raw),
        ("tplink_gdpr", Some("pkcs1")) => tplink_gdpr(talk, user, password, Padding::Pkcs1),
        ("tplink_mr", Some("raw")) => tplink_mr(talk, user, password),
        ("tplink_mr", Some("pkcs1")) => tplink_mr_readable(talk, user, password),
        ("tplink_luci", Some("plain")) => tplink_luci_plain(talk, password),
        ("tplink_luci", Some("classic")) => tplink_luci(talk, password, Luci::Classic),
        ("tplink_luci", Some("sg")) => tplink_luci(talk, password, Luci::Sg),
        ("tplink_deco", Some("classic")) => tplink_luci(talk, password, Luci::Deco),
        ("tplink_c80", None) => tplink_c80(talk, password),
        _ => Err(ODD),
    }
}

// ---- Tenda ----

fn tenda_ac(talk: &mut Talk, password: &str) -> Opened {
    let login = format!("username=admin&password={}", md5_hex(password));
    let reply = talk.ask(&post("/login/Auth", FORM_UTF8, login))?;
    let back = reply.location().map(|to| to.contains("login"));
    match (back, reply.cookie(|name| name == "password")) {
        (Some(false), Some(cookie)) => talk.cookie = cookie,
        (Some(true), None) => return WRONG,
        (None, None) if reply.text.trim() == "1" => return WRONG,
        _ => return Err(ODD),
    }
    let status = talk.ask(&get("/goform/GetRouterStatus"))?.json();
    if !["wanInfo", "lanMAC", "curVersion"].iter().any(|key| !status[*key].is_null()) {
        return Err(ODD);
    }
    // Some ignore an empty text.
    let restart = post("/goform/SysToolReboot", FORM_UTF8, "action=0");
    Ok(Session { way: Way::Plain, restart, logout: None, says_no: Box::new(|_| false) })
}

fn tenda_n(talk: &mut Talk, password: &str) -> Opened {
    let told = talk.ask(&get(TOKEN_N).from(LOGIN_PAGE))?.json();
    let random = told["random"].as_str().filter(|random| (1..=128).contains(&random.len())).ok_or(ODD)?;
    let packed = md5_hex(&(BASE64_STANDARD.encode(password) + random));
    tenda_n_login(talk, &packed)
}

fn tenda_n_old(talk: &mut Talk, password: &str) -> Opened {
    talk.cookie = "bLanguage=en".into();
    let told = talk.ask(&get(HOME_INFO).from(LOGIN_PAGE))?.json();
    let auth = &told["loginAuth"];
    if auth.is_null() {
        return Err(ODD);
    }
    let has_password = if auth["hasLoginPwd"].is_null() { &told["hasLoginPwd"] } else { &auth["hasLoginPwd"] };
    if ["false", "0", "\"false\"", "\"0\""].contains(&&*has_password.to_string()) {
        return Err(Trouble::NoPassword);
    }
    tenda_n_login(talk, &percent(&BASE64_STANDARD.encode(password), "-_.~"))
}

fn tenda_n_login(talk: &mut Talk, packed: &str) -> Opened {
    let login = post("/login/Auth", FORM_UTF8, format!("password={packed}")).from(LOGIN_PAGE);
    let reply = talk.ask(&login)?;
    match (reply.location(), reply.cookie(|name| name == "ecos_pw")) {
        (Some(to), _) if to.contains("login") => return WRONG,
        (Some(_), Some(cookie)) if talk.cookie.is_empty() => talk.cookie = cookie,
        (Some(_), Some(cookie)) => talk.cookie = format!("{cookie}; {}", talk.cookie),
        _ => return Err(ODD),
    }
    let logout = Some(post("/goform/loginOut", FORM_UTF8, "action=loginout").from(INDEX_PAGE));
    let proof = talk.ask(&get("/goform/getStatus?modules=systemInfo").from(INDEX_PAGE));
    let proof = proof.and_then(|reply| if reply.json().is_object() { Ok(()) } else { Err(ODD) });
    talk.or_leave(logout.as_ref(), proof)?;
    let restart = post("/goform/sysReboot", FORM_UTF8, "module1=sysOperate&action=reboot").from(INDEX_PAGE);
    let says_no = Box::new(|text: &str| tenda_code(text).is_some_and(|code| code != 0 && code != 100));
    Ok(Session { way: Way::Plain, restart, logout, says_no })
}

fn tenda_code(text: &str) -> Option<u64> {
    number(&serde_json::from_str::<Value>(text.trim()).ok()?["errCode"])
}

fn tenda_stok(talk: &mut Talk, password: &str) -> Opened {
    let info = talk.ask(&get("/goform/loginInfo"))?;
    let tries = cap(re!(r#""leftTimes"\s*:\s*"?(\d{1,6})\b"#), &info.text).and_then(|n| n.parse::<u32>().ok());
    if tries.is_some_and(|tries| tries < 2) {
        return Err(Trouble::Locked);
    }
    let login = json!({"userName": "admin", "password": md5_hex(password).to_uppercase()}).to_string();
    let reply = talk.ask(&post("/login/Auth", JSON, login))?;
    if reply.text.trim_start().starts_with('<') {
        return Err(Trouble::Locked);
    }
    match tenda_code(&reply.text) {
        Some(0) => {}
        Some(4) => return WRONG,
        _ => return Err(ODD),
    }
    let told = reply.json();
    let word = |key: &str, shape: &regex::Regex| told[key].as_str().filter(|s| shape.is_match(s)).map(String::from);
    let stok = word("stok", re!(r"^[0-9A-Fa-f]{32}$")).ok_or(ODD)?;
    let sign = word("sign", re!(r"^[!-~]{16}$")).ok_or(ODD)?;
    talk.cookie = reply.cookie(|name| name.starts_with("_:USERNAME:_")).ok_or(ODD)?;
    let lock = Rc::new(Lock { key: sign, iv: "EU5H62G9ICGRNI43".into() });
    let way = Way::Stok(stok.clone(), lock.clone());
    let sealed = lock.close(&json!({"systemReboot": {}}).to_string()).ok_or(ODD)?;
    let restart = post(
        format!("/;stok={stok}/goform/setModules?modules=systemReboot"),
        JSON,
        json!({"data": sealed}).to_string(),
    );
    let says_no = Box::new(move |text: &str| {
        let reply: Value = serde_json::from_str(text.trim()).unwrap_or_default();
        let inside = reply["data"].as_str().and_then(|data| lock.open(data));
        tenda_code(inside.as_deref().unwrap_or(text)).is_some_and(|code| code != 0 && code != 100)
    });
    Ok(Session { way, restart, logout: None, says_no })
}

// ---- TP-Link: the oldest ----

fn tplink_rpm(talk: &mut Talk, user: &str, password: &str, known: bool) -> Opened {
    const LOGIN: &str = "/userRpm/LoginRpm.htm";
    let front = talk.ask(&get("/"))?.text;
    if !front.contains(LOGIN) {
        return Err(ODD);
    }
    let way = re!(r"\bhttpAutErrorArray\s*=\s*(?:new\s+Array\s*\(|\[)\s*-?\d+\s*,\s*(\d+)");
    let sent = match cap(way, &front).as_deref() {
        Some("1") => md5_hex(password),
        // Readably, and that needs more than a page that anybody could have made.
        Some(_) if known => password.into(),
        Some(_) => return Err(ODD),
        None if !front.contains("httpAutErrorArray") => md5_hex(password),
        None => return Err(ODD),
    };
    let word = format!("Basic {}", BASE64_STANDARD.encode(format!("{user}:{sent}")));
    talk.cookie = format!("Authorization={}", percent(&word, "-_.~"));
    let reply = talk.ask(&get(format!("{LOGIN}?Save=Save")))?;
    if ![200, 401].contains(&reply.status) || reply.text.trim().is_empty() {
        return Err(ODD);
    }
    let Some(session) = cap(re!(r"/([A-Z]{8,32})/userRpm/Index\.htm"), &reply.text) else { return WRONG };
    let page = format!("/{session}/userRpm/SysRebootRpm.htm");
    let restart = get(format!("{page}?Reboot=Reboot")).from(&page);
    let logout = Some(get(format!("/{session}/userRpm/LogoutRpm.htm")));
    Ok(Session { way: Way::Rpm(format!("/{session}/userRpm")), restart, logout, says_no: Box::new(|_| false) })
}

const CGI_REBOOT: &str = "[ACT_REBOOT#0,0,0,0,0,0#0,0,0,0,0,0]0,0\r\n";
const CGI_LOGOUT: &str = "[/cgi/logout#0,0,0,0,0,0#0,0,0,0,0,0]0,0\r\n";

/// The number after the last "[error]", 0 if all went well.
fn cgi_error(text: &str) -> Option<u32> {
    re!(r"\[error\](\d{1,9})").captures_iter(text).last()?[1].parse().ok()
}

fn cgi_says_no(text: &str) -> bool {
    cgi_error(text).is_some_and(|code| code != 0)
}

fn tplink_cgi(talk: &mut Talk, user: &str, password: &str) -> Opened {
    // It holds the password readably. This router's own page does it like that.
    talk.cookie = format!("Authorization=Basic {}", BASE64_STANDARD.encode(format!("{user}:{password}")));
    // A small question that only somebody signed in gets an answer to.
    let proof = "[LAN_HOST_ENTRY#0,0,0,0,0,0#0,0,0,0,0,0]0,1\r\nhostName\r\n";
    let reply = talk.ask(&post("/cgi?5", PLAIN, proof))?;
    match (reply.status, cgi_error(&reply.text)) {
        (200, Some(0)) => {}
        (401 | 403, _) | (_, Some(71111)) => return WRONG,
        (500, _) => return Err(Trouble::Busy),
        _ => return Err(ODD),
    }
    let restart = post("/cgi?7", PLAIN, CGI_REBOOT);
    let logout = Some(post("/cgi?8", PLAIN, CGI_LOGOUT));
    Ok(Session { way: Way::Cgi, restart, logout, says_no: Box::new(cgi_says_no) })
}

// ---- TP-Link: packed with the router's key ----

/// What each request of the "gdpr" logins is packed with.
struct Sealer {
    lock: Lock,
    key: Key,
    hash: String,
    seq: u64,
}

impl Sealer {
    /// Asks the router for its key. Each login gets a new one.
    fn new(talk: &mut Talk, user: &str, password: &str, padding: Padding) -> Result<Sealer, Trouble> {
        talk.ask(&get("/"))?;
        let told = parameters_in(&talk.ask(&post(PARAMETERS, PLAIN, ""))?.text).ok_or(ODD)?;
        let key = Key::new((&told.nn, &told.ee), padding).ok_or(ODD)?;
        Ok(Sealer { lock: Lock::new(), key, hash: md5_hex(&format!("{user}{password}")), seq: told.seq })
    }

    /// The text, and the sign that belongs to it.
    fn pack(&self, text: &str) -> Option<(String, String)> {
        let data = self.lock.close(text)?;
        let Lock { key, iv } = &self.lock;
        let sign = format!("key={key}&iv={iv}&h={}&s={}", self.hash, self.seq + data.len() as u64);
        Some((data, self.key.sign(&sign)?))
    }

    fn request(&self, text: &str) -> Result<Request, Trouble> {
        let (data, sign) = self.pack(text).ok_or(ODD)?;
        Ok(post("/cgi_gdpr", PLAIN, format!("sign={sign}\r\ndata={data}\r\n")))
    }

    /// The restart, the way out, and how to read the reply.
    fn session(self) -> Opened {
        let restart = self.request(&format!("7\r\n{CGI_REBOOT}"))?;
        let logout = Some(self.request(&format!("8\r\n{CGI_LOGOUT}"))?);
        let sealer = Rc::new(self);
        let way = Way::Gdpr(sealer.clone());
        let says_no = Box::new(move |text: &str| cgi_says_no(sealer.lock.open(text).as_deref().unwrap_or(text)));
        Ok(Session { way, restart, logout, says_no })
    }
}

/// The number in "$.ret=0;".
fn ret(text: &str) -> Option<u32> {
    cap(re!(r"\$\.ret\s*=\s*(\d{1,9})"), text)?.parse().ok()
}

fn tplink_gdpr(talk: &mut Talk, user: &str, password: &str, padding: Padding) -> Opened {
    let sealer = Sealer::new(talk, user, password, padding)?;
    let login = format!("8\r\n[/cgi/login#0,0,0,0,0,0#0,0,0,0,0,0]0,2\r\nusername={user}\r\npassword={password}\r\n");
    let reply = talk.ask(&sealer.request(&login)?)?;
    let text = sealer.lock.open(&reply.text).unwrap_or(reply.text.clone());
    match ret(&text) {
        Some(0) if reply.status == 200 => {}
        Some(71233) => return WRONG,
        // One firmware forgets the header when the password is wrong.
        None if reply.status == 0 => return WRONG,
        _ => return Err(ODD),
    }
    talk.cookie = reply.cookie(|name| name == "JSESSIONID").unwrap_or_default();
    let session = sealer.session()?;
    // Its own page loads itself twice before it asks for anything.
    let loaded = talk.ask(&get("/")).and_then(|_| talk.ask(&get("/")));
    talk.or_leave(session.logout.as_ref(), loaded)?;
    Ok(session)
}

/// What a router with a SIM card says to a login.
fn mobile_login(reply: &Reply) -> Result<(), Trouble> {
    let count = |name: &regex::Regex| cap(name, &reply.text).and_then(|n| n.parse::<u32>().ok());
    if ret(&reply.text) == Some(0) && reply.status == 200 {
        return Ok(());
    }
    if count(re!(r#"\bcurrForbidTime\s*=\s*"?(\d{1,9})"#)).is_some_and(|time| time > 0) {
        return Err(Trouble::Locked);
    }
    // It counts to 5. The last try stays the owner's.
    match count(re!(r#"\bcurrAuthTimes\s*=\s*"?(\d{1,9})"#)) {
        Some(4..) => Err(Trouble::Locked),
        Some(_) => Err(Trouble::WrongPassword),
        None => Err(ODD),
    }
}

/// The page after the login holds a word that every request has to carry.
fn mobile_token(talk: &mut Talk, reply: &Reply) -> Result<(), Trouble> {
    talk.cookie = reply.cookie(|name| name == "JSESSIONID").unwrap_or_default();
    let page = talk.ask(&get("/"))?.text;
    talk.token = cap(re!(r#"\bvar\s+token\s*=\s*"([0-9A-Za-z]{1,128})""#), &page).ok_or(ODD)?;
    Ok(())
}

fn tplink_mr(talk: &mut Talk, user: &str, password: &str) -> Opened {
    let sealer = Sealer::new(talk, user, password, Padding::Raw)?;
    let (data, sign) = sealer.pack(&format!("{user}\n{password}")).ok_or(ODD)?;
    let data = percent(&data, "-_.~");
    let login = post(format!("/cgi/login?data={data}&sign={sign}&Action=1&LoginStatus=0&isMobile=0"), PLAIN, "");
    let reply = talk.ask(&login)?;
    mobile_login(&reply)?;
    let session = sealer.session()?;
    let token = mobile_token(talk, &reply);
    talk.or_leave(session.logout.as_ref(), token)?;
    Ok(session)
}

fn tplink_mr_readable(talk: &mut Talk, user: &str, password: &str) -> Opened {
    let sealer = Sealer::new(talk, user, password, Padding::Pkcs1)?;
    let user = sealer.key.seal(user.as_bytes()).ok_or(ODD)?;
    // A longer password doesn't fit, and how the page would cut it isn't known.
    let password = sealer.key.seal(BASE64_STANDARD.encode(password).as_bytes()).ok_or(ODD)?;
    let login = post(format!("/cgi/login?UserName={user}&Passwd={password}&Action=1&LoginStatus=0"), PLAIN, "");
    let reply = talk.ask(&login)?;
    mobile_login(&reply)?;
    let logout = Some(post("/cgi?8", PLAIN, CGI_LOGOUT));
    let token = mobile_token(talk, &reply);
    talk.or_leave(logout.as_ref(), token)?;
    let restart = post("/cgi?7", PLAIN, CGI_REBOOT);
    Ok(Session { way: Way::Cgi, restart, logout, says_no: Box::new(cgi_says_no) })
}

// ---- TP-Link: Archer C6, C7, AX, and Deco ----

#[derive(Clone, Copy, PartialEq)]
enum Luci {
    Classic,
    /// Newer, for the European rules. Guess: nobody tried this one on a real router.
    Sg,
    /// The same as classic, with JSON inside.
    Deco,
}

fn luci_post(path: &str, body: impl Into<String>) -> Request {
    post(path, FORM, body).from("/webpages/index.html")
}

/// What it says to a login: the word that every later address has to hold.
fn luci_login(reply: &Value) -> Result<String, Trouble> {
    let content = luci_content(reply).map(|(_, content)| content).unwrap_or(&Value::Null);
    if reply["success"] == true || reply["error_code"] == 0 {
        let stok = content["stok"].as_str().filter(|stok| re!(r"^[0-9A-Za-z]{8,64}$").is_match(stok));
        return stok.map(String::from).ok_or(ODD);
    }
    let refused = reply["success"] == false || reply["error_code"].is_i64();
    let said = |key: &str| if content[key].is_null() { &reply[key] } else { &content[key] };
    if !refused || *said("errorcode") == "no such callback" {
        return Err(ODD);
    }
    let count = |key: &str| number(said(key));
    let left = match (count("attemptsAllowed"), count("failureCount")) {
        (Some(allowed), Some(failed)) => Some(allowed.saturating_sub(failed)),
        _ => count("remainAttempts"),
    };
    // The last try stays the owner's.
    let locked = left.is_some_and(|left| left < 2) || count("remainTime").is_some_and(|time| time > 0);
    Err(if locked { Trouble::Locked } else { Trouble::WrongPassword })
}

fn luci_says_no(reply: &Value) -> bool {
    reply["success"] == false || reply["error_code"].as_i64().is_some_and(|code| code != 0)
}

fn tplink_luci_plain(talk: &mut Talk, password: &str) -> Opened {
    let keys = talk.ask(&luci_post(LUCI_KEY, ""))?.json();
    let key = key_in(&keys["data"]["password"]).and_then(|key| Key::new(key, Padding::Pkcs1)).ok_or(ODD)?;
    let sealed = key.seal(password.as_bytes()).ok_or(ODD)?;
    let login = luci_post("/cgi-bin/luci/;stok=/login?form=login", format!("operation=login&password={sealed}"));
    let reply = talk.ask(&login)?;
    let stok = luci_login(&reply.json())?;
    talk.cookie = reply.cookie(|name| name == "sysauth").unwrap_or_default();
    let act =
        |form: &str| luci_post(&format!("/cgi-bin/luci/;stok={stok}/admin/system?form={form}"), "operation=write");
    let says_no = Box::new(|text: &str| luci_says_no(&serde_json::from_str(text.trim()).unwrap_or_default()));
    let (restart, logout) = (act("reboot"), Some(act("logout")));
    Ok(Session { way: Way::LuciPlain(stok), restart, logout, says_no })
}

/// What each request of a "luci" router is packed with.
struct LuciSealer {
    kind: Luci,
    lock: Lock,
    key: Key,
    hash: String,
    seq: u64,
}

impl LuciSealer {
    fn request(&self, stok: &str, form: &str, text: &str) -> Result<Request, Trouble> {
        let data = self.lock.close(text).ok_or(ODD)?;
        let Lock { key, iv } = &self.lock;
        let seq = self.seq + data.len() as u64;
        let sign = if stok.is_empty() {
            self.key.sign(&format!("k={key}&i={iv}&h={}&s={seq}", self.hash))
        } else if self.kind == Luci::Sg {
            use hmac::{Hmac, Mac};
            let text = format!("h={}&s={seq}", sha256_hex(&data));
            let code = Hmac::<sha2::Sha256>::new_from_slice(format!("k={key}&i={iv}").as_bytes()).ok();
            code.map(|code| {
                let pieces = text.as_bytes().chunks(53);
                pieces.map(|piece| hex(&code.clone().chain_update(piece).finalize().into_bytes())).collect()
            })
        } else {
            self.key.sign(&format!("h={}&s={seq}", self.hash))
        };
        let body = format!("sign={}&data={}", sign.ok_or(ODD)?, percent(&data, "-_.~"));
        Ok(luci_post(&format!("/cgi-bin/luci/;stok={stok}/{form}"), body))
    }

    /// The reply inside the reply. An error can be readable.
    fn read(&self, text: &str) -> Value {
        let reply: Value = serde_json::from_str(text.trim()).unwrap_or_default();
        match reply["data"].as_str() {
            Some(sealed) => serde_json::from_str(&self.lock.open(sealed).unwrap_or_default()).unwrap_or_default(),
            None => reply,
        }
    }
}

fn tplink_luci(talk: &mut Talk, password: &str, kind: Luci) -> Opened {
    let padding = if kind == Luci::Sg { Padding::Oaep } else { Padding::Pkcs1 };
    let keys = talk.ask(&luci_post(LUCI_KEY, ""))?.json();
    let auth = talk.ask(&luci_post(LUCI_AUTH, ""))?.json();
    let expected = if kind == Luci::Deco { "tplink_deco" } else { "tplink_luci" };
    let content = |answer| luci_content(answer).filter(|(family, _)| *family == expected).map(|(_, content)| content);
    let (keys, auth) = (content(&keys).ok_or(ODD)?, content(&auth).ok_or(ODD)?);
    let password_key = key_in(&keys["password"]).and_then(|key| Key::new(key, padding)).ok_or(ODD)?;
    let owner = format!("admin{password}");
    let sealer = LuciSealer {
        kind,
        lock: Lock::new(),
        key: key_in(&auth["key"]).and_then(|key| Key::new(key, padding)).ok_or(ODD)?,
        hash: if kind == Luci::Sg { sha256_hex(&owner) } else { md5_hex(&owner) },
        seq: number(&auth["seq"]).filter(|seq| *seq < 1 << 60).ok_or(ODD)?,
    };
    let sealed = password_key.seal(password.as_bytes()).ok_or(ODD)?;
    let (login, logout) = match kind {
        Luci::Deco => {
            // Guess: that signing out is spoken like that too.
            let login = json!({"params": {"password": sealed}, "operation": "login"}).to_string();
            (login, json!({"operation": "write"}).to_string())
        }
        _ => (format!("operation=login&password={sealed}&confirm=true"), "operation=write".to_string()),
    };
    let reply = talk.ask(&sealer.request("", "login?form=login", &login)?)?;
    let stok = luci_login(&sealer.read(&reply.text))?;
    talk.cookie = reply.cookie(|name| name == "sysauth").unwrap_or_default();
    let logout = Some(sealer.request(&stok, "admin/system?form=logout", &logout)?);
    let restart = if kind == Luci::Deco {
        let list = deco_restart(talk, &sealer, &stok);
        sealer.request(&stok, "admin/device?form=system", &talk.or_leave(logout.as_ref(), list)?)?
    } else {
        sealer.request(&stok, "admin/system?form=reboot", "operation=write")?
    };
    let sealer = Rc::new(sealer);
    let way = Way::Luci(sealer.clone(), stok);
    Ok(Session { way, restart, logout, says_no: Box::new(move |text: &str| luci_says_no(&sealer.read(text))) })
}

/// A Deco restarts the boxes that it's told, so all of them.
fn deco_restart(talk: &mut Talk, sealer: &LuciSealer, stok: &str) -> Result<String, Trouble> {
    let ask = sealer.request(stok, "admin/device?form=device_list", &json!({"operation": "read"}).to_string())?;
    let list = sealer.read(&talk.ask(&ask)?.text);
    let boxes = list["result"]["device_list"].as_array().filter(|_| list["error_code"] == 0).ok_or(ODD)?;
    let macs = boxes.iter().filter_map(|one| one["mac"].as_str());
    let macs: Vec<Value> = macs
        .filter(|mac| re!(r"^[0-9A-Fa-f]{2}(?:[-:]?[0-9A-Fa-f]{2}){5}$").is_match(mac))
        .take(32)
        .map(|mac| json!({"mac": mac}))
        .collect();
    if macs.is_empty() {
        return Err(ODD);
    }
    Ok(json!({"operation": "reboot", "params": {"mac_list": macs}}).to_string())
}

// ---- TP-Link: Archer C80, C64, C24 ----

/// The same in the page of every such router, so it's no secret.
const C80_KEY: &str = "RDpbLfCPsJZ7fiv";
const C80_LETTERS: &str = concat!(
    "yLwVl0zKqws7LgKPRQ84Mdt708T1qQ3Ha7xv3H7NyU84p21BriUWBU43odz3iP4rBL3cD02KZciXTysVXiV8",
    "ngg6vL48rPJyAUw0HurW20xqxv9aYb4M9wK1Ae0wlro510qXeU07kV57fQMc8L6aLgMLwygtc0F10a0Dg70T",
    "OoouyFhdysuRMO51yY5ZlOZZLEal1h0t9YQW0Ko7oBwmCAHoic4HYbUyVeU3sfQ1xtXcPcf1aT303wAQhv66qzW",
);

/// How its page mixes two texts into one, letter by letter.
fn mix(a: &str, b: &str, letters: &str) -> String {
    let letters = letters.as_bytes();
    if letters.is_empty() {
        return String::new();
    }
    let at = |text: &str, i: usize| usize::from(text.as_bytes().get(i).copied().unwrap_or(187));
    (0..a.len().max(b.len())).map(|i| char::from(letters[(at(a, i) ^ at(b, i)) % letters.len()])).collect()
}

fn tplink_c80(talk: &mut Talk, password: &str) -> Opened {
    let told = talk.ask(&post(C80_READ, PLAIN, ""))?.text;
    let lines: Vec<&str> = told.lines().map(str::trim).collect();
    let line = |i: usize| lines.get(i).copied().filter(|l| re!(r"^[!-~]{1,1024}$").is_match(l)).ok_or(ODD);
    let token = percent(&mix(&mix(password, C80_KEY, C80_LETTERS), line(3)?, line(4)?), "-_.~!()*");

    let told = talk.ask(&post("/?code=16&asyn=0", PLAIN, "get"))?.text;
    let lines: Vec<&str> = told.lines().map(str::trim).collect();
    let ["00000", exponent, modulus, seq, ..] = lines[..] else { return Err(ODD) };
    let key = json!([modulus, exponent]);
    let key = key_in(&key).and_then(|key| Key::new(key, Padding::Pkcs1)).ok_or(ODD)?;
    let seq: u64 = seq.parse().ok().filter(|seq| *seq < 1 << 60).ok_or(ODD)?;
    let lock = Lock::new();
    let secret = format!("k={}&i={}", lock.key, lock.iv);
    let set = format!("set {}", key.sign(&secret).ok_or(ODD)?);
    if talk.ask(&post(format!("/?code=16&asyn=0&id={token}"), PLAIN, set))?.status != 200 {
        return Err(ODD);
    }
    match talk.ask(&post(format!("/?code=7&asyn=0&id={token}"), PLAIN, ""))?.status {
        200 => {}
        401 | 403 => return WRONG,
        _ => return Err(ODD),
    }

    let logout = Some(post(format!("/?code=11&asyn=0&id={token}"), PLAIN, ""));
    let mut way = C80 { token, lock: Rc::new(lock), key, secret, seq, readable: false };
    let proof = talk.ask(&way.request(2, 1, C80_NAME)?).and_then(|reply| {
        way.readable = reply.text.trim() == "00006";
        let text = if way.readable { talk.ask(&way.request(2, 1, C80_NAME)?)?.text } else { way.open(&reply.text) };
        if text.contains("modelName") { Ok(()) } else { Err(ODD) }
    });
    talk.or_leave(logout.as_ref(), proof)?;
    let restart = post(format!("/?code=6&asyn=1&id={}", way.token), PLAIN, "");
    Ok(Session { way: Way::C80(way), restart, logout, says_no: Box::new(|_| false) })
}

impl C80 {
    /// `code`: 0 is a command, 1 writes and 2 reads.
    fn request(&self, code: u8, asyn: u8, text: &str) -> Result<Request, Trouble> {
        let path = format!("/?code={code}&asyn={asyn}&id={}", self.token);
        if self.readable {
            return Ok(post(path, PLAIN, text));
        }
        let data = self.lock.close(text).ok_or(ODD)?;
        let sign = self.key.sign(&format!("{}&s={}", self.secret, self.seq + data.len() as u64)).ok_or(ODD)?;
        Ok(post(path, PLAIN, format!("sign={sign}\r\ndata={data}")))
    }

    /// The reply, which can be readable.
    fn open(&self, text: &str) -> String {
        self.lock.open(text).unwrap_or_else(|| text.to_string())
    }
}

// ---- Restarting it ----

/// What the person typed, or saved.
#[derive(Clone)]
pub struct Login {
    pub username: String,
    pub password: String,
    /// For a saved one the `key` of the router that took it. It goes to that one only.
    pub saved_for: Option<String>,
}

/// So that neither ends up in a message by accident.
impl std::fmt::Debug for Login {
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        f.write_str("Login(hidden)")
    }
}

/// Why a restart or another step in the router didn't happen. The words are stored in A6 and have texts in A5.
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
    /// It doesn't do that with this line, or with these settings. Nothing was changed.
    NotPossible,
    /// The line was ended, and neither starting it nor a restart was answered.
    LineOff,
}

impl Trouble {
    pub const ALL: [Trouble; 10] = [
        Trouble::NoAnswer,
        Trouble::WrongPassword,
        Trouble::Locked,
        Trouble::Busy,
        Trouble::NoPassword,
        Trouble::NotUnderstood,
        Trouble::Refused,
        Trouble::Stopped,
        Trouble::NotPossible,
        Trouble::LineOff,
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
            Trouble::NotPossible => "not_possible",
            Trouble::LineOff => "line_off",
        }
    }

    /// Back from the word in A6.
    pub fn from_name(name: &str) -> Option<Trouble> {
        Trouble::ALL.into_iter().find(|t| t.name() == name)
    }
}

/// One login and one restart, never a second try. `router` is `scan["router"]`, fresh
/// from `identify`. `signed_in` is called after the router let us in and right before
/// the restart is asked for. If it says no, the app signs out, nothing is restarted, and
/// the result is `Stopped`. Ok means that the request was written completely, whatever
/// came back except a clear no (`Refused`).
pub fn restart(gateway: Ipv4Addr, router: &Value, login: &Login, signed_in: &dyn Fn() -> bool) -> Result<(), Trouble> {
    if !gateway.is_private() {
        return Err(ODD);
    }
    restart_at(gateway, 80, router, login, signed_in)
}

fn restart_at(
    ip: Ipv4Addr,
    port: u16,
    router: &Value,
    login: &Login,
    signed_in: &dyn Fn() -> bool,
) -> Result<(), Trouble> {
    let mut inside = Inside::enter(ip, port, router, login)?;
    if !signed_in() {
        return Err(inside.leave(Trouble::Stopped));
    }
    inside.restart()
}

/// Signed in to a router.
struct Inside {
    family: &'static str,
    kind: Option<&'static str>,
    talk: Talk,
    session: Session,
}

impl Inside {
    /// The one login.
    fn enter(ip: Ipv4Addr, port: u16, router: &Value, login: &Login) -> Result<Inside, Trouble> {
        let family = family_of(router).filter(|family| family.ready && router["supported"] == true).ok_or(ODD)?;
        let kind = KINDS.into_iter().find(|kind| router["kind"] == *kind);
        let named = family.asks_name && !login.username.trim().is_empty();
        let user = if named { login.username.as_str() } else { "admin" };
        let fits = |text: &str| (1..=LONGEST_WORD).contains(&text.len()) && !text.chars().any(char::is_control);
        if !fits(user) || !fits(&login.password) {
            // No router has such a one, and it could be taken for a part of the request.
            return Err(Trouble::WrongPassword);
        }
        let client = Client::new(ip, port, Instant::now() + RESTART_TIME, RESTART_PATIENCE);
        let mut talk = Talk { client, cookie: String::new(), token: String::new() };
        let known = router["model"].as_str().is_some_and(is_known);
        let session = open(family.name, kind, known, &mut talk, user, &login.password)?;
        Ok(Inside { family: family.name, kind, talk, session })
    }

    /// Signs out, and hands the reason on.
    fn leave(&mut self, trouble: Trouble) -> Trouble {
        self.talk.leave(self.session.logout.as_ref());
        trouble
    }

    /// The one restart. Signs out only if there was none.
    fn restart(&mut self) -> Result<(), Trouble> {
        // What came before may have taken a while.
        self.talk.client.until = Instant::now() + RESTART_PATIENCE;
        let trouble = match self.talk.send(&self.session.restart) {
            // Sent, so it counts as done, also if the router was gone before it could say so.
            Err(Lost { sent: true }) => return Ok(()),
            Err(Lost { sent: false }) => Trouble::NoAnswer,
            Ok(reply) if (400..500).contains(&reply.status) || (self.session.says_no)(&reply.text) => Trouble::Refused,
            Ok(_) => return Ok(()),
        };
        Err(self.leave(trouble))
    }
}

// ---- Inside it: the requests ----

/// For looking around, or for changing something, after the login.
const INSIDE_TIME: Duration = Duration::from_secs(20);
/// Between ending the line and starting it again.
const PAUSE: Duration = Duration::from_millis(if cfg!(test) { 5 } else { 2000 });

/// What came back to something that changes the router.
#[derive(Clone, Copy, PartialEq, Debug)]
enum Said {
    Yes,
    /// A clear no: nothing was changed.
    No,
    /// It was sent, but what came back is no answer.
    Nothing,
    /// It never left.
    Unsent,
}

/// A connection of a router that speaks in blocks: its place, and what it says of itself.
type Item = (String, Vec<(String, String)>);

impl Inside {
    /// Everything from here on has its own time.
    fn take_time(&mut self) {
        self.talk.client.until = Instant::now() + INSIDE_TIME;
    }

    /// The text of a reply, without its lock.
    fn open(&self, text: &str) -> String {
        match &self.session.way {
            Way::Gdpr(sealer) => sealer.lock.open(text).unwrap_or_else(|| text.to_string()),
            Way::C80(way) => way.open(text),
            Way::Stok(_, lock) => {
                let reply: Value = serde_json::from_str(text.trim()).unwrap_or_default();
                reply["data"].as_str().and_then(|data| lock.open(data)).unwrap_or_else(|| text.to_string())
            }
            Way::Luci(sealer, _) => sealer.read(text).to_string(),
            _ => text.to_string(),
        }
    }

    /// Asks for something that changes nothing.
    fn read(&mut self, request: Result<Request, Trouble>) -> Result<String, Trouble> {
        let reply = self.talk.ask(&request?)?;
        if reply.status != 200 {
            return Err(ODD);
        }
        Ok(self.open(&reply.text))
    }

    /// Asks for something that changes the router, once. `no` knows a clear no.
    fn change(&mut self, request: Result<Request, Trouble>, no: impl Fn(&str) -> bool) -> Said {
        let Ok(request) = request else { return Said::Unsent };
        match self.talk.send(&request) {
            Err(Lost { sent: false }) => Said::Unsent,
            Err(Lost { sent: true }) => Said::Nothing,
            Ok(reply) if reply.status >= 400 || no(&self.open(&reply.text)) => Said::No,
            Ok(reply) if reply.whole && reply.status == 200 => Said::Yes,
            Ok(_) => Said::Nothing,
        }
    }

    /// A page of its own, for those that speak readably.
    fn json(&mut self, path: impl Into<String>) -> Result<Value, Trouble> {
        let from = if self.family == "tenda_ac" { "/" } else { INDEX_PAGE };
        let text = self.read(Ok(get(path).from(from)))?;
        serde_json::from_str::<Value>(text.trim()).ok().filter(Value::is_object).ok_or(ODD)
    }

    /// A page of the oldest TP-Link routers.
    fn page(&self, page: &str, query: &str) -> Result<Request, Trouble> {
        let Way::Rpm(base) = &self.session.way else { return Err(ODD) };
        let path = format!("{base}/{page}");
        Ok(get(format!("{path}{query}")).from(&path))
    }

    /// One of the lists that such a page holds.
    fn list(&mut self, page: &str, name: &str) -> Result<Vec<String>, Trouble> {
        let text = self.read(self.page(page, ""))?;
        list_in(&text, name).ok_or(ODD)
    }

    /// A question in blocks. 1 reads one, 2 writes, 5 reads all of a kind, 7 does something.
    fn blocks(&self, kind: u8, block: &str) -> Result<Request, Trouble> {
        match &self.session.way {
            Way::Cgi => Ok(post(format!("/cgi?{kind}"), PLAIN, block)),
            Way::Gdpr(sealer) => sealer.request(&format!("{kind}\r\n{block}")),
            _ => Err(ODD),
        }
    }

    /// The named lines of every entry of a kind. Nothing else is asked for, so nothing
    /// secret comes back. None if the router doesn't have that kind.
    fn entries(&mut self, kind: u8, name: &str, place: &str, lines: &[&'static str]) -> Result<Vec<Item>, Trouble> {
        let all: String = lines.iter().map(|line| format!("{line}\r\n")).collect();
        let block = format!("[{name}#{place}#0,0,0,0,0,0]0,{}\r\n{all}", lines.len());
        let text = self.read(self.blocks(kind, &block))?;
        match cgi_error(&text) {
            Some(0) => Ok(entries_in(&text, lines)),
            Some(_) => Ok(vec![]),
            None => Err(ODD),
        }
    }

    fn luci(&self, form: &str, operation: &str, fields: &str) -> Result<Request, Trouble> {
        let text = format!("operation={operation}{fields}");
        let form = format!("{form}&operation={operation}");
        match &self.session.way {
            Way::LuciPlain(stok) => Ok(luci_post(&format!("/cgi-bin/luci/;stok={stok}/{form}"), text)),
            Way::Luci(sealer, stok) => sealer.request(stok, &form, &text),
            _ => Err(ODD),
        }
    }

    /// What such a form holds.
    fn form(&mut self, form: &str) -> Result<Value, Trouble> {
        let text = self.read(self.luci(form, "read", ""))?;
        let reply: Value = serde_json::from_str(text.trim()).unwrap_or_default();
        let data = &reply["data"];
        if reply["success"] == true && data.is_object() { Ok(data.clone()) } else { Err(ODD) }
    }

    fn deco(&mut self, form: &str, ask: &Value) -> Result<Value, Trouble> {
        let Way::Luci(sealer, stok) = &self.session.way else { return Err(ODD) };
        let request = sealer.request(stok, form, &ask.to_string());
        let reply: Value = serde_json::from_str(self.read(request)?.trim()).unwrap_or_default();
        if reply["error_code"] == 0 { Ok(reply["result"].clone()) } else { Err(ODD) }
    }

    /// One block of a C80: "name value" on each line.
    fn block(&mut self, number: u8) -> Result<Vec<(String, String)>, Trouble> {
        let Way::C80(way) = &self.session.way else { return Err(ODD) };
        let text = self.read(way.request(2, 1, &format!("{number}|1,0,0")))?;
        let mut lines = text.lines().map(str::trim);
        if lines.next() != Some("00000") {
            return Err(ODD);
        }
        Ok(lines.filter_map(|line| line.rsplit_once(' ')).map(|(n, v)| (n.into(), v.into())).collect())
    }

    /// A command to a C80.
    fn command(&mut self, text: &str) -> Said {
        let Way::C80(way) = &self.session.way else { return Said::Unsent };
        let request = way.request(0, 0, text);
        self.change(request, |said| re!(r"^\d{5}$").is_match(said.trim()) && said.trim() != "00000")
    }
}

/// A list in a page, such as `var wanPara = new Array(1, "a", 0,0 );`, without the texts' quotes.
fn list_in(page: &str, name: &str) -> Option<Vec<String>> {
    let found = re!(r"\bvar\s+(\w{1,40})\s*=\s*new\s+Array\s*\(").captures_iter(page).find(|c| &c[1] == name)?;
    let rest = &page[found.get(0)?.end()..];
    let (mut all, mut one, mut in_text) = (vec![], String::new(), false);
    for c in rest.chars() {
        match c {
            '"' => in_text = !in_text,
            ',' if !in_text => all.push(std::mem::take(&mut one).trim().to_string()),
            ')' if !in_text => {
                all.push(one.trim().to_string());
                return Some(all);
            }
            _ => one.push(c),
        }
        if all.len() > 2000 || one.len() > 500 {
            return None;
        }
    }
    None
}

/// Of a reply in blocks: each entry's place, and those of its lines that were asked for.
/// Some answer with a small first letter where the question had a big one.
fn entries_in(text: &str, names: &[&'static str]) -> Vec<Item> {
    let mut all: Vec<Item> = vec![];
    for line in text.lines().map(str::trim) {
        if let Some(place) = cap(re!(r"^\[(\d{1,3}(?:,\d{1,3}){5})\]"), line) {
            all.push((place, vec![]));
        } else if let (Some((_, lines)), Some((name, value))) = (all.last_mut(), line.split_once('='))
            && let Some(name) = names.iter().find(|its| its.eq_ignore_ascii_case(name))
        {
            lines.push((name.to_string(), value.to_string()));
        }
    }
    all
}

/// The value of a name, empty if it isn't there.
fn value_of<'a, N: AsRef<str>>(lines: &'a [(N, String)], name: &str) -> &'a str {
    lines.iter().find(|(its, _)| its.as_ref() == name).map(|(_, value)| value.as_str()).unwrap_or_default()
}

/// A word or a number of a router's reply, as text.
fn word_of(value: &Value) -> String {
    match value {
        Value::String(text) => text.trim().to_string(),
        Value::Number(_) | Value::Bool(_) => value.to_string(),
        _ => String::new(),
    }
}

/// "a=1&b=2" for a form.
fn form_text(fields: &[(&'static str, String)]) -> String {
    fields.iter().map(|(name, value)| format!("{name}={}", percent(value, "-_.~"))).collect::<Vec<_>>().join("&")
}

// ---- Inside it: ending the line and starting it again ----

/// How a reconnect ended that was asked for.
#[derive(Clone, Copy, PartialEq, Debug)]
pub enum Again {
    /// The line was ended and started again.
    Line,
    /// It was ended, but starting it failed, so the router restarts.
    Restart,
}

/// The line, as its router is told to end and to start it.
enum Wire {
    /// The queries of the status page.
    Rpm([&'static str; 2]),
    /// The commands, with the connection's place.
    Cgi([&'static str; 2], String),
    /// The form, and the operations.
    Luci(&'static str, [&'static str; 2]),
    C80,
}

/// Ends the line to the company and starts it again. No setting changes. `signed_in` is called
/// before anything is sent, as in `restart`. Only for the kinds of line whose login the router
/// does by itself: a name or password of the line is never read or sent.
pub fn reconnect(
    gateway: Ipv4Addr,
    router: &Value,
    login: &Login,
    signed_in: &dyn Fn() -> bool,
) -> Result<Again, Trouble> {
    if !gateway.is_private() {
        return Err(ODD);
    }
    reconnect_at(gateway, 80, router, login, signed_in)
}

fn reconnect_at(
    ip: Ipv4Addr,
    port: u16,
    router: &Value,
    login: &Login,
    signed_in: &dyn Fn() -> bool,
) -> Result<Again, Trouble> {
    if !can_reconnect(router) {
        return Err(Trouble::NotPossible);
    }
    let mut inside = Inside::enter(ip, port, router, login)?;
    inside.take_time();
    let wire = match inside.wire() {
        Ok(wire) => wire,
        Err(trouble) => return Err(inside.leave(trouble)),
    };
    if !signed_in() {
        return Err(inside.leave(Trouble::Stopped));
    }
    inside.take_time();
    match inside.turn(&wire, false) {
        Said::Yes | Said::Nothing => {}
        Said::No => return Err(inside.leave(Trouble::Refused)),
        Said::Unsent => return Err(inside.leave(Trouble::NoAnswer)),
    }
    // From here on the line may be off, so it has to come back.
    for _ in 0..2 {
        std::thread::sleep(PAUSE);
        inside.take_time();
        if inside.turn(&wire, true) == Said::Yes {
            inside.talk.leave(inside.session.logout.as_ref());
            return Ok(Again::Line);
        }
    }
    inside.restart().map(|()| Again::Restart).map_err(|_| Trouble::LineOff)
}

impl Inside {
    /// Which line it is. `NotPossible` if it has none that can be started without more.
    fn wire(&mut self) -> Result<Wire, Trouble> {
        const NO: Trouble = Trouble::NotPossible;
        const DHCP: [&str; 2] = ["ACT_DHCP_RELEASE", "ACT_DHCP_RENEW"];
        const PPP: [&str; 2] = ["ACT_PPP_DISCONN", "ACT_PPP_CONN"];
        match self.family {
            "tplink_rpm" => {
                let text = self.read(self.page("StatusRpm.htm", ""))?;
                let (state, line) = (list_in(&text, "statusPara").ok_or(ODD)?, list_in(&text, "wanPara").ok_or(ODD)?);
                // With several lines it isn't clear which one is meant.
                if state.get(1).is_none_or(|lines| lines != "1") {
                    return Err(NO);
                }
                match line.get(3).map(String::as_str) {
                    Some("1") => Ok(Wire::Rpm(["?ReleaseIp=Release&wan=1", "?RenewIp=Renew&wan=1"])),
                    Some("3") => Ok(Wire::Rpm(["?Disconnect=Disconnect&wan=1", "?Connect=Connect&wan=1"])),
                    _ => Err(NO),
                }
            }
            "tplink_cgi" | "tplink_gdpr" => {
                let on = |(_, lines): &Item| value_of(lines, "enable") == "1";
                let ip = self.entries(5, "WAN_IP_CONN", NOWHERE, &["enable", "addressingType"])?;
                let ppp = self.entries(5, "WAN_PPP_CONN", NOWHERE, &["enable", "transportType"])?;
                let ip: Vec<&Item> = ip.iter().filter(|e| on(e)).collect();
                let ppp: Vec<&Item> = ppp.iter().filter(|e| on(e)).collect();
                match (&ip[..], &ppp[..]) {
                    ([(at, lines)], []) if value_of(lines, "addressingType") == "DHCP" => {
                        Ok(Wire::Cgi(DHCP, at.clone()))
                    }
                    ([], [(at, lines)]) if value_of(lines, "transportType") == "PPPoE" => {
                        Ok(Wire::Cgi(PPP, at.clone()))
                    }
                    _ => Err(NO),
                }
            }
            "tplink_mr" => {
                // With a SIM card in use the cable isn't the line.
                if self.sim()?.is_some_and(|(_, lines)| value_of(&lines, "enable") == "1") {
                    return Err(NO);
                }
                let ip = self.entries(5, "WAN_IP_CONN", NOWHERE, &["enable", "addressingType", "X_TP_IfName"])?;
                let ip: Vec<Item> = ip.into_iter().filter(|(_, l)| value_of(l, "enable") == "1").collect();
                match &ip[..] {
                    [(at, lines)]
                        if value_of(lines, "addressingType") == "DHCP"
                            && value_of(lines, "X_TP_IfName").contains("eth") =>
                    {
                        Ok(Wire::Cgi(DHCP, at.clone()))
                    }
                    _ => Err(NO),
                }
            }
            "tplink_luci" => match word_of(&self.form(LUCI_LINE)?["wan_ipv4_conntype"]).as_str() {
                "dhcp" => Ok(Wire::Luci("admin/network?form=wan_ipv4_dynamic", ["release", "renew"])),
                // Seen only in the newest pages.
                "pppoe" if self.kind == Some("sg") => {
                    Ok(Wire::Luci("admin/network?form=wan_ipv4_pppoe", ["disconnect", "connect"]))
                }
                _ => Err(NO),
            },
            "tplink_c80" => match value_of(&self.block(22)?, "linkType") {
                "0" | "2" => Ok(Wire::C80),
                _ => Err(NO),
            },
            _ => Err(NO),
        }
    }

    /// Ends the line, or starts it.
    fn turn(&mut self, wire: &Wire, on: bool) -> Said {
        let which = usize::from(on);
        match wire {
            Wire::Rpm(queries) => {
                let request = self.page("StatusRpm.htm", queries[which]);
                self.change(request, |_| false)
            }
            Wire::Cgi(acts, place) => {
                let request = self.blocks(7, &format!("[{}#{place}#0,0,0,0,0,0]0,0\r\n", acts[which]));
                self.change(request, cgi_says_no)
            }
            Wire::Luci(form, operations) => {
                let request = self.luci(form, operations[which], "");
                self.change(request, |text| luci_says_no(&serde_json::from_str(text.trim()).unwrap_or_default()))
            }
            Wire::C80 => self.command(if on { "wan -linkUp" } else { "wan -linkDown" }),
        }
    }

    /// The line over a SIM card, if it has one.
    fn sim(&mut self) -> Result<Option<Item>, Trouble> {
        Ok(self.entries(1, "WAN_LTE_LINK_CFG", SIM_PLACE, &["enable", "connectStatus"])?.pop())
    }
}

/// For a question that isn't about one place.
const NOWHERE: &str = "0,0,0,0,0,0";
const SIM_PLACE: &str = "2,1,0,0,0,0";
const LUCI_LINE: &str = "admin/network?form=status_ipv4";

// ---- Inside it: the DNS that it hands out ----

/// The settings of the DHCP server, all that its own page sends back.
struct Lan {
    family: &'static str,
    names: &'static [&'static str],
    /// Those of them that are about the DNS. Only these change, and only these are kept.
    dns: &'static [&'static str],
    /// How it says that the DHCP server is on.
    on: (&'static str, &'static str),
}

/// Only families whose own pages show how it's written. For the others it's a guess.
const LANS: [Lan; 6] = [
    Lan {
        family: "tenda_ac",
        names: &["lanIp", "lanMask", "dhcpEn", "startIp", "endIp", "leaseTime", "lanDnsAuto", "lanDns1", "lanDns2"],
        dns: &["lanDnsAuto", "lanDns1", "lanDns2"],
        on: ("dhcpEn", "1"),
    },
    Lan {
        family: "tenda_n_old",
        names: &["lanIP", "lanMask", "dhcpEn", "lanDhcpStartIP", "lanDhcpEndIP", "lanDns1", "lanDns2"],
        dns: &["lanDns1", "lanDns2"],
        on: ("dhcpEn", "true"),
    },
    Lan {
        family: "tplink_rpm",
        names: &["dhcpserver", "ip1", "ip2", "Lease", "gateway", "domain", "dnsserver", "dnsserver2"],
        dns: &["dnsserver", "dnsserver2"],
        on: ("dhcpserver", "1"),
    },
    Lan { family: "tplink_cgi", names: &CGI_LAN, dns: &["DNSServers"], on: ("DHCPServerEnable", "1") },
    Lan { family: "tplink_gdpr", names: &CGI_LAN, dns: &["DNSServers"], on: ("DHCPServerEnable", "1") },
    Lan {
        family: "tplink_luci",
        names: &["enable", "leasetime", "pri_dns", "snd_dns", "gateway", "ipaddr_start", "ipaddr_end", "domain"],
        dns: &["pri_dns", "snd_dns"],
        on: ("enable", "on"),
    },
];
const CGI_LAN: [&str; 9] = [
    "DHCPServerEnable",
    "minAddress",
    "maxAddress",
    "IPRouters",
    "DHCPLeaseTime",
    "domainName",
    "DNSServers",
    "DHCPRelay",
    "X_TP_DhcpRelayServer",
];
const LAN_PLACE: &str = "1,0,0,0,0,0";

type Fields = Vec<(&'static str, String)>;

/// What to do with the DNS that the router hands out.
pub enum Dns<'a> {
    /// Hand out these two instead.
    Use([Ipv4Addr; 2]),
    /// Put the old one back. Both as `note` was given them. Only if ours is still there.
    Back { old: &'a Value, ours: &'a Value },
}

/// How a change of a setting ended that was asked for.
#[derive(Clone, Copy, PartialEq, Debug)]
pub enum ChangeEnd {
    /// It's in the router. `restarts`: and the router restarts, so that every device takes it.
    Done { restarts: bool },
    /// The router answered strangely, so what it had before was put back at once.
    Back,
    /// Nobody can tell what is in the router now.
    Unknown,
    /// Somebody else changed it since. Nothing was done.
    Other,
}

/// Changes the DNS that the router's DHCP server hands out, and nothing else: reads all of its
/// settings, sends them back with the new DNS, and reads them again. `note` gets what was
/// there and what will be, before anything is written: {"old": {...}, "ours": {...}}. If it says no, nothing
/// is changed (`Stopped`).
pub fn set_dns(
    gateway: Ipv4Addr,
    router: &Value,
    login: &Login,
    dns: &Dns,
    note: &dyn Fn(&Value) -> bool,
) -> Result<ChangeEnd, Trouble> {
    if !gateway.is_private() {
        return Err(ODD);
    }
    set_dns_at(gateway, 80, router, login, dns, note)
}

fn set_dns_at(
    ip: Ipv4Addr,
    port: u16,
    router: &Value,
    login: &Login,
    dns: &Dns,
    note: &dyn Fn(&Value) -> bool,
) -> Result<ChangeEnd, Trouble> {
    let lan = family_of(router).and_then(lan_of).ok_or(Trouble::NotPossible)?;
    let mut inside = Inside::enter(ip, port, router, login)?;
    inside.take_time();
    let result = inside.change_dns(lan, dns, note);
    match result {
        Ok(ChangeEnd::Done { restarts: true }) => {}
        _ => inside.talk.leave(inside.session.logout.as_ref()),
    }
    result
}

fn lan_of(family: &Family) -> Option<&'static Lan> {
    LANS.iter().find(|lan| lan.family == family.name)
}

/// Whether the text can be nothing but addresses, or a switch. What isn't, isn't kept or sent.
fn is_dns(text: &str) -> bool {
    text.len() <= 32 && text.bytes().all(|b| b.is_ascii_digit() || b == b'.' || b == b',')
}

/// Whether two values mean the same. No address is written in different ways.
fn same_value(a: &str, b: &str) -> bool {
    let plain = |text: &str| text.split(',').filter(|ip| !["", "0.0.0.0"].contains(ip)).collect::<Vec<_>>().join(",");
    a == b || is_dns(a) && is_dns(b) && plain(a) == plain(b)
}

impl Lan {
    fn dns_of(&self, fields: &Fields) -> Value {
        self.dns.iter().map(|name| (name.to_string(), json!(value_of(fields, name)))).collect::<Value>()
    }

    /// The same settings with this DNS.
    fn with(&self, fields: &Fields, dns: &Value) -> Option<Fields> {
        let one = |(name, value): &(&'static str, String)| {
            let value = if self.dns.contains(name) { dns[*name].as_str().filter(|v| is_dns(v))? } else { value };
            Some((*name, value.to_string()))
        };
        fields.iter().map(one).collect()
    }

    fn ours(&self, [first, second]: [Ipv4Addr; 2]) -> Value {
        match self.dns {
            [_] => json!({self.dns[0]: format!("{first},{second}")}),
            [one, two] => json!({*one: first.to_string(), *two: second.to_string()}),
            // 0 is "by hand", the other way round than it looks.
            _ => json!({"lanDnsAuto": "0", "lanDns1": first.to_string(), "lanDns2": second.to_string()}),
        }
    }

    fn same(&self, a: &Fields, b: &Fields) -> bool {
        // While the router chooses, what stands beside it doesn't count.
        let auto = [a, b].iter().all(|fields| value_of(fields, "lanDnsAuto") == "1");
        let free = |name: &str| auto && name.starts_with("lanDns") && name != "lanDnsAuto";
        self.names.iter().all(|name| free(name) || same_value(value_of(a, name), value_of(b, name)))
    }
}

impl Inside {
    fn change_dns(&mut self, lan: &Lan, dns: &Dns, note: &dyn Fn(&Value) -> bool) -> Result<ChangeEnd, Trouble> {
        let before = self.lan(lan)?;
        let wanted = match dns {
            Dns::Use(servers) => lan.with(&before, &lan.ours(*servers)),
            Dns::Back { old, ours } => {
                if lan.with(&before, old).is_some_and(|old| lan.same(&before, &old)) {
                    return Ok(ChangeEnd::Done { restarts: false });
                }
                if !lan.with(&before, ours).is_some_and(|ours| lan.same(&before, &ours)) {
                    return Ok(ChangeEnd::Other);
                }
                lan.with(&before, old)
            }
        };
        let wanted = wanted.ok_or(ODD)?;
        if lan.same(&before, &wanted) {
            // It's there already, and that didn't help.
            return Err(Trouble::NotPossible);
        }
        if !note(&json!({"old": lan.dns_of(&before), "ours": lan.dns_of(&wanted)})) {
            return Err(Trouble::Stopped);
        }
        self.take_time();
        let said = self.write(lan, &wanted);
        if said == Said::Unsent {
            return Err(Trouble::NoAnswer);
        }
        // This family restarts its network after that by itself, and can't say much while it does.
        let by_itself = self.family == "tenda_n_old";
        match self.lan(lan) {
            Ok(now) if lan.same(&now, &wanted) => {}
            Ok(now) if lan.same(&now, &before) && matches!(dns, Dns::Use(_)) => return Err(Trouble::Refused),
            Err(Trouble::NoAnswer) if said == Said::Yes => {}
            Err(Trouble::NoAnswer) => return Ok(ChangeEnd::Unknown),
            Ok(now) if matches!(dns, Dns::Back { .. }) => return Ok(self.own_dns(lan, &now)),
            _ => {
                self.take_time();
                self.write(lan, &before);
                let back = self.lan(lan).is_ok_and(|now| lan.same(&now, &before));
                return Ok(if back { ChangeEnd::Back } else { ChangeEnd::Unknown });
            }
        }
        if matches!(dns, Dns::Back { .. }) {
            return Ok(ChangeEnd::Done { restarts: false });
        }
        // A device asks for the DNS only when it joins. After a restart all of them do.
        Ok(ChangeEnd::Done { restarts: by_itself || self.restart().is_ok() })
    }

    /// An empty DNS that the router didn't take: its own address has the same effect.
    fn own_dns(&mut self, lan: &Lan, now: &Fields) -> ChangeEnd {
        let own = self.talk.client.ip.to_string();
        let own = json!({"pri_dns": own, "snd_dns": ""});
        let Some(wanted) = lan.with(now, &own).filter(|_| lan.family == "tplink_luci") else {
            return ChangeEnd::Unknown;
        };
        self.take_time();
        self.write(lan, &wanted);
        let first = |fields: &Fields| value_of(fields, "pri_dns").to_string();
        let done = self.lan(lan).is_ok_and(|now| first(&now) == first(&wanted));
        if done { ChangeEnd::Done { restarts: false } } else { ChangeEnd::Unknown }
    }

    /// The same as `lan_fields`. `NotPossible` if the DHCP server is off.
    fn lan(&mut self, lan: &Lan) -> Result<Fields, Trouble> {
        let fields = self.lan_fields(lan)?;
        if value_of(&fields, lan.on.0) == lan.on.1 { Ok(fields) } else { Err(Trouble::NotPossible) }
    }

    /// Reads all the settings that have to be sent back. `NotPossible` if one of them is
    /// missing: nothing is ever written with a gap in it.
    fn lan_fields(&mut self, lan: &Lan) -> Result<Fields, Trouble> {
        let words = |told: &Value| {
            let one = |name: &&'static str| (!told[*name].is_null()).then(|| (*name, word_of(&told[*name])));
            lan.names.iter().map(one).collect::<Option<Fields>>()
        };
        let fields = match self.family {
            "tenda_ac" => words(&self.json("/goform/AdvGetLanIp")?),
            "tenda_n_old" => words(&self.json("/goform/getSysTools?modules=lanCfg")?["lanCfg"]),
            "tplink_luci" => words(&self.form(LUCI_DHCP)?),
            "tplink_rpm" => {
                let all = self.list("LanDhcpServerRpm.htm", "DHCPPara")?;
                (all.len() > lan.names.len()).then(|| lan.names.iter().copied().zip(all).collect())
            }
            _ => {
                let mut all = self.entries(1, "LAN_HOST_CFG", LAN_PLACE, lan.names)?;
                let (_, lines) = all.pop().filter(|_| all.is_empty()).ok_or(Trouble::NotPossible)?;
                let one = |name: &&'static str| Some((*name, lines.iter().find(|(its, _)| its == name)?.1.clone()));
                lan.names.iter().map(one).collect::<Option<Fields>>()
            }
        };
        let fields = fields.ok_or(Trouble::NotPossible)?;
        let sane = |(name, value): &(&'static str, String)| {
            value.len() <= LONGEST_WORD
                && !value.chars().any(char::is_control)
                && (!lan.dns.contains(name) || is_dns(value))
        };
        if fields.iter().all(sane) { Ok(fields) } else { Err(ODD) }
    }

    /// Sends the settings, all of them.
    fn write(&mut self, lan: &Lan, fields: &Fields) -> Said {
        let code = |text: &str| tenda_code(text).is_some_and(|code| code != 0 && code != 100);
        match self.family {
            "tenda_ac" => self.change(Ok(post("/goform/AdvSetLanip", FORM_UTF8, form_text(fields))), code),
            "tenda_n_old" => {
                let text = format!("module1=lanCfg&{}", form_text(fields));
                self.change(Ok(post("/goform/setSysTools", FORM_UTF8, text).from(INDEX_PAGE)), code)
            }
            "tplink_rpm" => {
                let request = self.page("LanDhcpServerRpm.htm", &format!("?{}&Save=Save", form_text(fields)));
                self.change(request, |_| false)
            }
            "tplink_luci" => {
                // As its own page does: what is empty is left out, but not the DNS.
                let sent = fields.iter().filter(|(name, value)| !value.is_empty() || lan.dns.contains(name));
                let text = form_text(&sent.cloned().collect::<Vec<_>>());
                let request = self.luci(LUCI_DHCP, "write", &format!("&{text}"));
                self.change(request, |text| luci_says_no(&serde_json::from_str(text.trim()).unwrap_or_default()))
            }
            _ => {
                let lines: String = fields.iter().map(|(name, value)| format!("{name}={value}\r\n")).collect();
                let block = format!("[LAN_HOST_CFG#{LAN_PLACE}#0,0,0,0,0,0]0,{}\r\n{lines}", fields.len());
                self.change(self.blocks(2, &block), cgi_says_no)
            }
        }
    }
}

const LUCI_DHCP: &str = "admin/dhcps?form=setting";

// ---- Inside it: the channel of its Wi-Fi ----

/// The settings of the 2.4 GHz radio that its own page sends back. The name and the
/// password of the Wi-Fi are never among them, and never asked for.
struct Radio {
    family: &'static str,
    names: &'static [&'static str],
    /// Those of them that say the channel. Only these change, and only these are kept.
    channel: &'static [&'static str],
}

/// Only families whose own pages show how it's written, without the Wi-Fi's password in it.
const RADIOS: [Radio; 4] = [
    Radio {
        family: "tenda_ac",
        names: &["adv_channel", "adv_band", "adv_mode", "adv_channel_5g", "adv_band_5g", "adv_mode_5g"],
        channel: &["adv_channel"],
    },
    Radio { family: "tenda_n_old", names: &["wifiMode", "wifiChannel", "wifiBandwidth"], channel: &["wifiChannel"] },
    Radio { family: "tplink_cgi", names: &CGI_CHANNEL, channel: &CGI_CHANNEL },
    Radio { family: "tplink_gdpr", names: &CGI_CHANNEL, channel: &CGI_CHANNEL },
];
const CGI_CHANNEL: [&str; 2] = ["AutoChannelEnable", "Channel"];

/// The three that don't disturb each other. Every device in the world can use them.
pub const CHANNELS: [u8; 3] = [1, 6, 11];

/// What to do with the channel of the 2.4 GHz Wi-Fi.
pub enum Channel<'a> {
    /// From the one that the phone is on to this one.
    Use { from: u8, to: u8 },
    /// Put the old one back. Both as `note` was given them. Only if ours is still there.
    Back { old: &'a Value, ours: &'a Value },
}

/// Changes the channel of the 2.4 GHz Wi-Fi to 1, 6 or 11, and nothing else. `note` as with
/// `set_dns`. The phone loses the Wi-Fi for a moment, so often nobody can read it again:
/// then it's `Done`, and the phone sees by itself on which channel it comes back.
pub fn set_channel(
    gateway: Ipv4Addr,
    router: &Value,
    login: &Login,
    channel: &Channel,
    note: &dyn Fn(&Value) -> bool,
) -> Result<ChangeEnd, Trouble> {
    if !gateway.is_private() {
        return Err(ODD);
    }
    set_channel_at(gateway, 80, router, login, channel, note)
}

fn set_channel_at(
    ip: Ipv4Addr,
    port: u16,
    router: &Value,
    login: &Login,
    channel: &Channel,
    note: &dyn Fn(&Value) -> bool,
) -> Result<ChangeEnd, Trouble> {
    let radio = RADIOS.iter().find(|radio| router["family"] == radio.family).ok_or(Trouble::NotPossible)?;
    if matches!(channel, Channel::Use { from, to } if from == to || !CHANNELS.contains(to)) {
        return Err(Trouble::NotPossible);
    }
    let mut inside = Inside::enter(ip, port, router, login)?;
    inside.take_time();
    let result = inside.change_channel(radio, channel, note);
    inside.talk.leave(inside.session.logout.as_ref());
    result
}

/// A channel, a switch or "auto", and nothing else.
fn is_channel(text: &str) -> bool {
    text == "auto" || (1..=3).contains(&text.len()) && text.bytes().all(|b| b.is_ascii_digit())
}

/// Whether one of the texts such as "1,2,3" or "1-13" has this number in it. True if there are none.
fn has_channel(list: &str, channel: u8) -> bool {
    let fits = |part: &str| {
        let (first, last) = part.split_once('-').unwrap_or((part, part));
        let number = |text: &str| text.trim().parse::<u8>().ok();
        number(first).zip(number(last)).is_some_and(|(first, last)| (first..=last).contains(&channel))
    };
    list.trim().is_empty() || list.split(',').any(fits)
}

impl Radio {
    fn channel_of(&self, fields: &Fields) -> Value {
        self.channel.iter().map(|name| (name.to_string(), json!(value_of(fields, name)))).collect::<Value>()
    }

    /// The same settings with this channel.
    fn with(&self, fields: &Fields, channel: &Value) -> Option<Fields> {
        let one = |(name, value): &(&'static str, String)| {
            let value =
                if self.channel.contains(name) { channel[*name].as_str().filter(|v| is_channel(v))? } else { value };
            Some((*name, value.to_string()))
        };
        fields.iter().map(one).collect()
    }

    fn ours(&self, to: u8) -> Value {
        match self.channel {
            [one] => json!({*one: to.to_string()}),
            _ => json!({"AutoChannelEnable": "0", "Channel": to.to_string()}),
        }
    }

    /// The channel that somebody has set by hand. None if the router chooses.
    fn by_hand(fields: &Fields) -> Option<u8> {
        if value_of(fields, "AutoChannelEnable") == "1" {
            return None;
        }
        let names = ["adv_channel", "wifiChannel", "Channel"];
        names.iter().find_map(|name| value_of(fields, name).parse().ok()).filter(|channel| *channel != 0)
    }

    fn same(&self, a: &Fields, b: &Fields) -> bool {
        // While the router chooses, the number beside it is only the one of this moment.
        let auto = [a, b].iter().all(|fields| value_of(fields, "AutoChannelEnable") == "1");
        self.names.iter().all(|name| auto && *name == "Channel" || value_of(a, name) == value_of(b, name))
    }
}

impl Inside {
    fn change_channel(
        &mut self,
        radio: &Radio,
        channel: &Channel,
        note: &dyn Fn(&Value) -> bool,
    ) -> Result<ChangeEnd, Trouble> {
        let to = if let Channel::Use { to, .. } = channel { Some(*to) } else { None };
        let (place, before) = self.radio(radio, to)?;
        let wanted = match channel {
            // Another one than the phone is on: then the phone isn't on this router's Wi-Fi.
            Channel::Use { from, .. } if Radio::by_hand(&before).is_some_and(|now| now != *from) => {
                return Err(Trouble::NotPossible);
            }
            Channel::Use { to, .. } => radio.with(&before, &radio.ours(*to)),
            Channel::Back { old, ours } => {
                if radio.with(&before, old).is_some_and(|old| radio.same(&before, &old)) {
                    return Ok(ChangeEnd::Done { restarts: false });
                }
                if !radio.with(&before, ours).is_some_and(|ours| radio.same(&before, &ours)) {
                    return Ok(ChangeEnd::Other);
                }
                radio.with(&before, old)
            }
        };
        let wanted = wanted.ok_or(ODD)?;
        if !note(&json!({"old": radio.channel_of(&before), "ours": radio.channel_of(&wanted)})) {
            return Err(Trouble::Stopped);
        }
        self.take_time();
        let said = self.write_radio(&place, &wanted);
        if said == Said::Unsent {
            return Err(Trouble::NoAnswer);
        }
        match self.radio(radio, None) {
            Ok((_, now)) if radio.same(&now, &wanted) => Ok(ChangeEnd::Done { restarts: false }),
            Ok((_, now)) if radio.same(&now, &before) => Err(Trouble::Refused),
            // The Wi-Fi is gone while the router changes it. The way back counts as gone only once
            // it's certain, so without a yes it stays open.
            Err(Trouble::NoAnswer) if said == Said::Yes || matches!(channel, Channel::Use { .. }) => {
                Ok(ChangeEnd::Done { restarts: false })
            }
            _ if matches!(channel, Channel::Back { .. }) => Ok(ChangeEnd::Unknown),
            _ => {
                self.take_time();
                self.write_radio(&place, &before);
                let back = self.radio(radio, None).is_ok_and(|(_, now)| radio.same(&now, &before));
                Ok(if back { ChangeEnd::Back } else { ChangeEnd::Unknown })
            }
        }
    }

    /// Reads all the settings that have to be sent back, and where they stand. `NotPossible` if
    /// one is missing, the radio is off, the router is joined to another one by Wi-Fi (then
    /// the channel is the other one's), or it doesn't offer the channel `to`.
    fn radio(&mut self, radio: &Radio, to: Option<u8>) -> Result<(String, Fields), Trouble> {
        let words = |told: &Value| {
            let one = |name: &&'static str| (!told[*name].is_null()).then(|| (*name, word_of(&told[*name])));
            radio.names.iter().map(one).collect::<Option<Fields>>()
        };
        let mut place = String::new();
        let fields = match self.family {
            "tenda_ac" => {
                let told = self.json("/goform/WifiRadioGet")?;
                let width = word_of(&told["adv_band"]);
                let offered = told["channel"][if width == "auto" { "40" } else { &width }].as_array();
                let has = |to: u8| offered.is_none_or(|all| all.iter().any(|one| word_of(one) == to.to_string()));
                if to.is_some_and(|to| !has(to) || !self.is_alone_ac()) {
                    return Err(Trouble::NotPossible);
                }
                words(&told)
            }
            "tenda_n_old" => {
                let told = self.json("/goform/getWifi?modules=wifiAdvCfg")?;
                if to.is_some() {
                    let all = self.json("/goform/getStatus?modules=internetStatus,systemInfo,deviceStatistics")?;
                    let status = word_of(&all["internetStatus"]["wanConnectStatus"]);
                    digits(&status).filter(|digits| digits.0 == '0').ok_or(Trouble::NotPossible)?;
                }
                words(&told["wifiAdvCfg"])
            }
            _ => {
                let lines = ["Enable", "AutoChannelEnable", "Channel", "PossibleChannels"];
                let all = self.entries(5, "LAN_WLAN", NOWHERE, &lines)?;
                // A router with 5 GHz has two.
                let low = |(_, lines): &Item| value_of(lines, "Channel").parse().is_ok_and(|n| (1..=13).contains(&n));
                let mut all: Vec<Item> = all.into_iter().filter(low).collect();
                let (its, lines) = all.pop().filter(|_| all.is_empty()).ok_or(Trouble::NotPossible)?;
                if value_of(&lines, "Enable") != "1" {
                    return Err(Trouble::NotPossible);
                }
                if let Some(to) = to {
                    // Only this line: the other Wi-Fi's password stands beside it.
                    let bridges = self.entries(5, "LAN_WLAN_WDSBRIDGE", NOWHERE, &["BridgeEnable"])?;
                    let on = |(_, lines): &Item| value_of(lines, "BridgeEnable") == "1";
                    if bridges.iter().any(on) || !has_channel(value_of(&lines, "PossibleChannels"), to) {
                        return Err(Trouble::NotPossible);
                    }
                }
                place = its;
                let one = |name: &&'static str| Some((*name, lines.iter().find(|(its, _)| its == name)?.1.clone()));
                radio.names.iter().map(one).collect::<Option<Fields>>()
            }
        };
        let fields = fields.ok_or(Trouble::NotPossible)?;
        let sane = |(name, value): &(&'static str, String)| {
            value.len() <= 24
                && value.bytes().all(|b| b.is_ascii_alphanumeric() || b"/_-+., ".contains(&b))
                && (!radio.channel.contains(name) || is_channel(value))
        };
        if fields.iter().all(sane) { Ok((place, fields)) } else { Err(ODD) }
    }

    /// Whether a Tenda of this kind gets its internet by cable, belongs to no mesh, and has its
    /// 2.4 GHz Wi-Fi on.
    fn is_alone_ac(&mut self) -> bool {
        let mesh = self.json("/goform/getMeshStatus").unwrap_or_default();
        let Ok(status) = self.json("/goform/GetRouterStatus") else { return false };
        let modes = [&mesh["workMode"], &status["workMode"]].map(word_of);
        let line = word_of(&status["wanInfo"][0]["wanStatus"]);
        modes.iter().all(|mode| ["", "router"].contains(&mode.as_str()))
            && digits(&line).is_some_and(|digits| digits.0 == '0')
            && word_of(&status["wl24gEn"]) != "0"
    }

    fn write_radio(&mut self, place: &str, fields: &Fields) -> Said {
        let code = |text: &str| tenda_code(text).is_some_and(|code| code != 0 && code != 100);
        match self.family {
            "tenda_ac" => self.change(Ok(post("/goform/WifiRadioSet", FORM_UTF8, form_text(fields))), code),
            "tenda_n_old" => {
                // Guess: that this part is taken alone, as the DNS is.
                let text = format!("module1=wifiAdvCfg&{}", form_text(fields));
                self.change(Ok(post("/goform/setWifi", FORM_UTF8, text).from(INDEX_PAGE)), code)
            }
            _ => {
                let lines: String = fields.iter().map(|(name, value)| format!("{name}={value}\r\n")).collect();
                let block = format!("[LAN_WLAN#{place}#0,0,0,0,0,0]0,{}\r\n{lines}", fields.len());
                self.change(self.blocks(2, &block), cgi_says_no)
            }
        }
    }
}

// ---- Inside it: its switches ----

/// A switch in the router that the app may turn, and only to this side.
#[derive(Clone, Copy, PartialEq, Debug)]
pub enum Switch {
    /// Off: the easy way in, also for a stranger.
    Wps,
    /// On: without it no new device gets an address.
    Dhcp,
}

pub enum Turn<'a> {
    Use(Switch),
    /// Put it back. Both as `note` was given them. Only if ours is still there.
    Back {
        switch: Switch,
        old: &'a Value,
        ours: &'a Value,
    },
}

/// How one family calls a switch: its name, and the words for how it was and how it should be.
struct Flip {
    switch: Switch,
    name: &'static str,
    before: &'static str,
    after: &'static str,
}

const LUCI_WPS: &str = "admin/wireless?form=syspara_wps";

fn flip_of(family: &str, switch: Switch) -> Option<Flip> {
    let (name, before, after) = match (switch, family) {
        (Switch::Wps, "tenda_ac") => ("wpsEn", "1", "0"),
        (Switch::Wps, "tplink_luci") => ("wps", "on", "off"),
        (Switch::Wps, _) => return None,
        (Switch::Dhcp, _) => {
            let (name, on) = LANS.iter().find(|lan| lan.family == family)?.on;
            let off = match on {
                "1" => "0",
                "true" => "false",
                _ => "off",
            };
            (name, off, on)
        }
    };
    Some(Flip { switch, name, before, after })
}

/// Turns one switch of the router, and changes nothing else. `note` as with `set_dns`. If it's
/// there already, that's `Done` too, and `note` isn't called.
pub fn turn(
    gateway: Ipv4Addr,
    router: &Value,
    login: &Login,
    turn: &Turn,
    note: &dyn Fn(&Value) -> bool,
) -> Result<ChangeEnd, Trouble> {
    if gateway.is_private() { turn_at(gateway, 80, router, login, turn, note) } else { Err(ODD) }
}

fn turn_at(
    ip: Ipv4Addr,
    port: u16,
    router: &Value,
    login: &Login,
    turn: &Turn,
    note: &dyn Fn(&Value) -> bool,
) -> Result<ChangeEnd, Trouble> {
    let (Turn::Use(switch) | Turn::Back { switch, .. }) = turn;
    let flip = family_of(router).and_then(|family| flip_of(family.name, *switch)).ok_or(Trouble::NotPossible)?;
    let mut inside = Inside::enter(ip, port, router, login)?;
    inside.take_time();
    let result = inside.flip(&flip, turn, note);
    inside.talk.leave(inside.session.logout.as_ref());
    result
}

impl Inside {
    fn flip(&mut self, flip: &Flip, turn: &Turn, note: &dyn Fn(&Value) -> bool) -> Result<ChangeEnd, Trouble> {
        let before = self.switch(flip)?;
        let (from, to) = match turn {
            Turn::Use(_) => (flip.before, flip.after),
            Turn::Back { old, ours, .. } => {
                let word = |kept: &Value| [flip.before, flip.after].into_iter().find(|word| kept[flip.name] == **word);
                word(ours).zip(word(old)).ok_or(ODD)?
            }
        };
        let now = value_of(&before, flip.name);
        if now == to {
            return Ok(ChangeEnd::Done { restarts: false });
        }
        if now != from {
            return if matches!(turn, Turn::Use(_)) { Err(Trouble::NotPossible) } else { Ok(ChangeEnd::Other) };
        }
        // Addresses to give out must stand there, or it would be on and still give out none.
        let pool = |(name, _): &&(&str, String)| DHCP_POOL.contains(name);
        let empty = |(_, ip): &(&str, String)| !ip.parse::<Ipv4Addr>().is_ok_and(|ip| ip.is_private());
        if flip.switch == Switch::Dhcp && before.iter().filter(pool).any(empty) {
            return Err(Trouble::NotPossible);
        }
        let set = |(name, value): &(&'static str, String)| {
            (*name, if *name == flip.name { to.to_string() } else { value.clone() })
        };
        let wanted: Fields = before.iter().map(set).collect();
        if !note(&json!({"old": {flip.name: from}, "ours": {flip.name: to}})) {
            return Err(Trouble::Stopped);
        }
        self.take_time();
        let said = self.write_switch(flip, &wanted);
        if said == Said::Unsent {
            return Err(Trouble::NoAnswer);
        }
        let same = |a: &Fields, b: &Fields| match lan_with(flip, self.family) {
            Some(lan) => lan.same(a, b),
            None => a == b,
        };
        match self.switch(flip) {
            Ok(now) if same(&now, &wanted) => Ok(ChangeEnd::Done { restarts: false }),
            Ok(now) if same(&now, &before) => Err(Trouble::Refused),
            // Some restart their Wi-Fi for that, and can't say much while they do.
            Err(Trouble::NoAnswer) if said == Said::Yes => Ok(ChangeEnd::Done { restarts: false }),
            Err(Trouble::NoAnswer) => Ok(ChangeEnd::Unknown),
            _ if matches!(turn, Turn::Back { .. }) => Ok(ChangeEnd::Unknown),
            _ => {
                self.take_time();
                self.write_switch(flip, &before);
                let back = self.switch(flip).is_ok_and(|now| same(&now, &before));
                Ok(if back { ChangeEnd::Back } else { ChangeEnd::Unknown })
            }
        }
    }

    /// The switch, with all that has to be sent back beside it.
    fn switch(&mut self, flip: &Flip) -> Result<Fields, Trouble> {
        if let Some(lan) = lan_with(flip, self.family) {
            return self.lan_fields(lan);
        }
        let told = match self.family {
            // Guess: that it's read where its neighbours are. Nothing is written if it isn't.
            "tenda_ac" => self.json("/goform/WifiWpsGet"),
            _ => self.form(LUCI_WPS),
        };
        // A router that doesn't have this page says something else.
        let told = told.map_err(|trouble| if trouble == ODD { Trouble::NotPossible } else { trouble })?;
        let value = word_of(&told[flip.name]);
        let known = [flip.before, flip.after].contains(&value.as_str());
        if known { Ok(vec![(flip.name, value)]) } else { Err(Trouble::NotPossible) }
    }

    fn write_switch(&mut self, flip: &Flip, fields: &Fields) -> Said {
        if let Some(lan) = lan_with(flip, self.family) {
            return self.write(lan, fields);
        }
        let text = form_text(fields);
        if self.family == "tenda_ac" {
            let code = |text: &str| tenda_code(text).is_some_and(|code| code != 0 && code != 100);
            return self.change(Ok(post("/goform/WifiWpsSet", FORM_UTF8, text)), code);
        }
        let request = self.luci(LUCI_WPS, "write", &format!("&{text}"));
        self.change(request, |text| luci_says_no(&serde_json::from_str(text.trim()).unwrap_or_default()))
    }
}

/// The settings among which this switch stands, if it isn't alone.
fn lan_with(flip: &Flip, family: &str) -> Option<&'static Lan> {
    LANS.iter().find(|lan| flip.switch == Switch::Dhcp && lan.family == family)
}

/// The first and the last address that a router gives out, as the families call them.
const DHCP_POOL: [&str; 10] = [
    "startIp",
    "endIp",
    "lanDhcpStartIP",
    "lanDhcpEndIP",
    "ip1",
    "ip2",
    "minAddress",
    "maxAddress",
    "ipaddr_start",
    "ipaddr_end",
];

// ---- Inside it: looking around ----

/// What the router says about its line. Only these fixed words and numbers ever leave this
/// file. None for what it doesn't say, or what nobody knows how to read.
#[derive(Default, Debug, PartialEq)]
struct Inner {
    /// "up", "down" or "trying".
    line: Option<&'static str>,
    /// "dhcp", "pppoe", "static", "mobile" or "other".
    kind: Option<&'static str>,
    /// "cable_out", "login_refused", "no_answer", "no_address", "same_addresses" (the line has
    /// the addresses that the home has) or "no_sim". Only while it's down.
    why: Option<&'static str>,
    /// "public", "private" or "none".
    address: Option<&'static str>,
    /// The company's servers, as the router has them. They never leave the phone.
    dns: Vec<Ipv4Addr>,
    dns_by_hand: Option<bool>,
    up_s: Option<u64>,
    lan_dhcp: Option<bool>,
    wifi_on: Option<bool>,
    devices: Option<u64>,
    /// The router switches its Wi-Fi off at set times.
    wifi_timer: Option<bool>,
    /// It lets only some devices in, or keeps some out. Which ones never leaves this file.
    filter_on: Option<bool>,
}

type State = (&'static str, Option<&'static str>);
const UP: State = ("up", None);
const DOWN: State = ("down", None);
const TRYING: State = ("trying", None);
const CABLE: State = ("down", Some("cable_out"));
const REFUSED: State = ("down", Some("login_refused"));
const SILENT: State = ("down", Some("no_answer"));
const EMPTY: State = ("down", Some("no_address"));
const SAME: State = ("down", Some("same_addresses"));
const NO_SIM: State = ("down", Some("no_sim"));

/// Signs in, looks at the state of the line and signs out. Changes nothing. Asks only for
/// pages and lines in which no password stands, and what else comes with them is dropped.
pub fn look_inside(
    gateway: Ipv4Addr,
    router: &Value,
    login: &Login,
    signed_in: &dyn Fn() -> bool,
) -> Result<Value, Trouble> {
    if !gateway.is_private() {
        return Err(ODD);
    }
    look_inside_at(gateway, 80, router, login, signed_in)
}

fn look_inside_at(
    ip: Ipv4Addr,
    port: u16,
    router: &Value,
    login: &Login,
    signed_in: &dyn Fn() -> bool,
) -> Result<Value, Trouble> {
    let mut inside = Inside::enter(ip, port, router, login)?;
    if !signed_in() {
        return Err(inside.leave(Trouble::Stopped));
    }
    inside.take_time();
    let mut told = Inner::default();
    let looked = inside.inner(&mut told);
    inside.talk.leave(inside.session.logout.as_ref());
    // What it said before it stopped talking still counts.
    if told == Inner::default() {
        return Err(looked.err().unwrap_or(ODD));
    }
    Ok(told.to_json())
}

/// The settings of the router that the app knows how to read, after one sign-in: what `look_inside` says, and
/// "channel" (a number or "auto") and "wps" (true or false). Null for what this router doesn't tell. It
/// changes nothing, and no name, password or number of the router is in it.
pub fn snapshot(
    gateway: Ipv4Addr,
    router: &Value,
    login: &Login,
    signed_in: &dyn Fn() -> bool,
) -> Result<Value, Trouble> {
    if gateway.is_private() { snapshot_at(gateway, 80, router, login, signed_in) } else { Err(ODD) }
}

fn snapshot_at(
    ip: Ipv4Addr,
    port: u16,
    router: &Value,
    login: &Login,
    signed_in: &dyn Fn() -> bool,
) -> Result<Value, Trouble> {
    let family = family_of(router).ok_or(Trouble::NotPossible)?.name;
    let mut inside = Inside::enter(ip, port, router, login)?;
    if !signed_in() {
        return Err(inside.leave(Trouble::Stopped));
    }
    inside.take_time();
    let mut told = Inner::default();
    let looked = inside.inner(&mut told);
    let mut all = told.to_json();
    if let Some(radio) = RADIOS.iter().find(|radio| radio.family == family) {
        inside.take_time();
        let channel = inside.radio(radio, None).ok().map(|(_, fields)| Radio::by_hand(&fields));
        all["channel"] = channel.map_or(Value::Null, |by_hand| by_hand.map_or(json!("auto"), |channel| json!(channel)));
    }
    if let Some(flip) = flip_of(family, Switch::Wps) {
        inside.take_time();
        let fields = inside.switch(&flip).ok();
        all["wps"] = json!(fields.map(|fields| value_of(&fields, flip.name) == flip.before));
    }
    inside.talk.leave(inside.session.logout.as_ref());
    let nothing = told == Inner::default() && all["channel"].is_null() && all["wps"].is_null();
    if nothing { Err(looked.err().unwrap_or(ODD)) } else { Ok(all) }
}

impl Inner {
    fn set(&mut self, state: Option<State>) {
        if let Some((line, why)) = state {
            (self.line, self.why) = (Some(line), why);
        }
    }

    fn set_address(&mut self, text: &str) {
        let text = text.trim();
        self.address = match text.parse::<Ipv4Addr>() {
            Ok(ip) if ip.is_unspecified() => Some("none"),
            Ok(ip) if ip.is_private() || ip.octets()[0] == 100 && (64..128).contains(&ip.octets()[1]) => {
                Some("private")
            }
            Ok(_) => Some("public"),
            Err(_) if text.is_empty() => Some("none"),
            Err(_) => None,
        };
    }

    fn set_dns(&mut self, texts: &[&str]) {
        let all = texts.iter().flat_map(|text| text.split(',')).filter_map(|ip| ip.trim().parse::<Ipv4Addr>().ok());
        self.dns = all.filter(|ip| !ip.is_unspecified() && !ip.is_loopback()).take(2).collect();
    }

    fn to_json(&self) -> Value {
        json!({
            "line": self.line, "kind": self.kind, "why": self.why, "address": self.address,
            "dns": self.dns.iter().map(Ipv4Addr::to_string).collect::<Vec<_>>(), "dns_by_hand": self.dns_by_hand,
            "up_s": self.up_s, "lan_dhcp": self.lan_dhcp, "wifi_on": self.wifi_on, "devices": self.devices,
            "wifi_timer": self.wifi_timer, "filter_on": self.filter_on,
        })
    }
}

fn kind_of(word: &str) -> Option<&'static str> {
    Some(match word.to_ascii_lowercase().as_str() {
        "" => return None,
        "dhcp" | "dynamic_ip" => "dhcp",
        "pppoe" => "pppoe",
        "static" | "static_ip" => "static",
        "lte" | "mobile" => "mobile",
        _ => "other",
    })
}

/// The last four of the seven digits with which a Tenda says how its line is. First how it
/// gets there, 0 for a cable and 1 for the Wi-Fi of another router, then the kind of line.
/// The two lists look alike but mean different things, so each has its own.
fn digits(status: &str) -> Option<(char, char, &str)> {
    re!(r"^\d{7}$").is_match(status).then_some(())?;
    let last = &status[3..];
    Some((last.chars().next()?, last.chars().nth(1)?, &last[2..]))
}

fn tenda_ac_state(status: &str) -> Option<State> {
    Some(match digits(status)? {
        ('0', _, "01") => CABLE,
        ('0', _, "02") => DOWN,
        ('0', '0' | '1', "03" | "04" | "06") | ('0', '0', "09") | ('0', '1', "08") => TRYING,
        ('0', '0' | '1', "05") | ('0', '0', "08") => SILENT,
        ('0', '0' | '1', "07") => UP,
        ('0', '2'..='5', "03" | "04" | "08" | "10") => TRYING,
        ('0', '2'..='5', "05") => REFUSED,
        ('0', '2'..='5', "06") => SILENT,
        ('0', '2'..='5', "07") => DOWN,
        ('0', '2'..='5', "09") => UP,
        ('1', '0' | '1', "01" | "02" | "05") => DOWN,
        ('1', '0' | '1', "03" | "04" | "06") => TRYING,
        ('1', '0' | '1', "07") => UP,
        _ => return None,
    })
}

fn tenda_n_state(status: &str) -> Option<State> {
    Some(match digits(status)? {
        ('0', '1'..='3', "01") => CABLE,
        ('0' | '1', '1'..='3', "02") => DOWN,
        ('0' | '1', '1'..='3', "03" | "04") => TRYING,
        // It has an address or is signed in, but there's nothing behind it.
        ('0', '2' | '3', "05") => UP,
        ('0' | '1', '1'..='3', "05") => DOWN,
        ('0' | '1', '1'..='3', "06") => UP,
        ('0' | '1', '2', "07") => SAME,
        ('1', '1', "07") | ('1', '2' | '3', "09") => DOWN,
        ('0' | '1', '3', "07") => REFUSED,
        ('0' | '1', '2' | '3', "08") => SILENT,
        _ => return None,
    })
}

impl Inside {
    /// Fills in what the router tells, as far as it gets.
    fn inner(&mut self, told: &mut Inner) -> Result<(), Trouble> {
        match self.family {
            "tenda_ac" => self.inner_tenda_ac(told),
            "tenda_n" | "tenda_n_old" => self.inner_tenda_n(told),
            "tenda_stok" => self.inner_tenda_stok(told),
            "tplink_rpm" => self.inner_rpm(told),
            "tplink_cgi" | "tplink_gdpr" | "tplink_mr" => self.inner_cgi(told),
            "tplink_luci" => self.inner_luci(told),
            "tplink_c80" => self.inner_c80(told),
            "tplink_deco" => self.inner_deco(told),
            _ => Err(ODD),
        }
    }

    fn inner_tenda_ac(&mut self, told: &mut Inner) -> Result<(), Trouble> {
        // Not `getWanParameters`: the line's password stands in it.
        let short = self.json("/goform/GetRouterStatus")?;
        let first = |all: &Value| all["wanInfo"].get(0).cloned().unwrap_or_default();
        let line = first(&short);
        told.set(tenda_ac_state(&word_of(&line["wanStatus"])));
        let radios = [&short["wl24gEn"], &short["wl5gEn"]].map(word_of);
        told.wifi_on = radios.iter().any(|on| !on.is_empty()).then(|| radios.iter().any(|on| on == "1"));
        told.devices = number(&short["clientNum"]);
        let long = first(&self.json("/goform/GetSystemStatus")?);
        told.kind = match word_of(&long["adv_connect_type"]).as_str() {
            "0" => Some("dhcp"),
            "1" => Some("static"),
            "2" | "5" => Some("pppoe"),
            "3" | "4" => Some("other"),
            _ => None,
        };
        if told.line.is_none() {
            told.set(match word_of(&long["adv_connect_status"]).as_str() {
                "0" => Some(CABLE),
                "1" => Some(DOWN),
                "2" => Some(TRYING),
                "3" => Some(UP),
                _ => None,
            });
        }
        if long["adv_ip"].is_string() {
            told.set_address(&word_of(&long["adv_ip"]));
        }
        told.set_dns(&[&word_of(&long["adv_dns1"]), &word_of(&long["adv_dns2"])]);
        told.up_s = number(&long["adv_connect_time"]);
        told.lan_dhcp = switch(&self.json("/goform/AdvGetLanIp")?["dhcpEn"]);
        // Not every model has these two.
        told.wifi_timer = self.json("/goform/GetWrlStatus").ok().and_then(|all| switch(&all["schedWifiEn"]));
        // Names and addresses of devices stand in it. Only whether there are any is taken.
        let filter = self.json("/goform/getMacFilterCfg").unwrap_or_default();
        told.filter_on = match filter["macFilterType"].as_str() {
            Some("black") => filter["blackList"].as_array(),
            Some("white") => filter["whiteList"].as_array(),
            _ => None,
        }
        .map(|list| !list.is_empty());
        Ok(())
    }

    fn inner_tenda_n(&mut self, told: &mut Inner) -> Result<(), Trouble> {
        let all = self.json("/goform/getStatus?modules=internetStatus,systemInfo,deviceStatistics")?;
        let (status, system) = (word_of(&all["internetStatus"]["wanConnectStatus"]), &all["systemInfo"]);
        let kind = kind_of(&word_of(&system["wanType"]));
        let of_digits = match digits(&status).map(|d| d.1) {
            Some('1') => Some("static"),
            Some('2') => Some("dhcp"),
            Some('3') => Some("pppoe"),
            _ => None,
        };
        // Guess: that the newer login has the same page. Believed only if both parts of it fit.
        if self.family == "tenda_n" && (kind.is_none() || kind != of_digits) {
            return Err(ODD);
        }
        told.kind = kind;
        told.set(tenda_n_state(&status));
        if told.line != Some("up") && switch(&all["internetStatus"]["lanWanIPConflict"]) == Some(true) {
            told.set(Some(SAME));
        }
        if system["statusWanIP"].is_string() {
            told.set_address(&word_of(&system["statusWanIP"]));
        }
        told.set_dns(&[&word_of(&system["statusWanDns1"]), &word_of(&system["statusWanDns2"])]);
        told.up_s = number(&system["wanConnectTime"]);
        told.devices = number(&all["deviceStastics"]["statusOnlineNumber"]);
        told.lan_dhcp = switch(&self.json("/goform/getSysTools?modules=lanCfg")?["lanCfg"]["dhcpEn"]);
        Ok(())
    }

    fn inner_tenda_stok(&mut self, told: &mut Inner) -> Result<(), Trouble> {
        let Way::Stok(stok, _) = &self.session.way else { return Err(ODD) };
        let all = self.json(format!("/;stok={stok}/goform/getModules?modules=ipConfig,lanCfg&rand=0.5"))?;
        // Which part says how the line is, isn't known.
        if all["ipConfig"]["wanIp"].is_string() {
            told.set_address(&word_of(&all["ipConfig"]["wanIp"]));
        }
        told.lan_dhcp = switch(&all["lanCfg"]["dhcpEn"]);
        Ok(())
    }

    fn inner_rpm(&mut self, told: &mut Inner) -> Result<(), Trouble> {
        let text = self.read(self.page("StatusRpm.htm", ""))?;
        let line = list_in(&text, "wanPara").ok_or(ODD)?;
        let at = |i: usize| line.get(i).map(String::as_str).unwrap_or_default();
        told.kind = match at(3) {
            "1" => Some("dhcp"),
            "2" => Some("static"),
            "3" => Some("pppoe"),
            "" => None,
            _ => Some("other"),
        };
        told.set_address(at(2));
        let has = matches!(told.address, Some("public" | "private"));
        told.set(match (told.kind, at(10), at(13)) {
            (Some("dhcp"), "2", _) => Some(CABLE),
            (Some("dhcp" | "static"), ..) if has => Some(UP),
            // It's asking, and nobody gives it an address.
            (Some("dhcp"), "1", _) => Some(EMPTY),
            (Some("dhcp"), ..) => Some(DOWN),
            (Some("pppoe"), _, "1") => Some(UP),
            (Some("pppoe"), _, "2") => Some(TRYING),
            (Some("pppoe"), _, "0") => Some(DOWN),
            _ => None,
        });
        told.set_dns(&[at(11)]);
        let radio = list_in(&text, "wlanPara").and_then(|all| all.first().cloned());
        told.wifi_on = radio.map(|on| on != "0");
        if told.kind == Some("dhcp") {
            let by_hand = self.list("WanDynamicIpCfgRpm.htm", "dhcpInf").ok().and_then(|all| all.get(19).cloned());
            told.dns_by_hand = by_hand.and_then(|on| switch(&json!(on)));
        }
        told.lan_dhcp = self.list("LanDhcpServerRpm.htm", "DHCPPara")?.first().and_then(|on| switch(&json!(on)));
        // Why the company refused stands only in the log, and only the sign is taken from it.
        if told.kind == Some("pppoe") && matches!(told.line, Some("down" | "trying")) {
            told.set(log_says(&self.list("SystemLogRpm.htm", "logList")?));
        }
        Ok(())
    }

    fn inner_cgi(&mut self, told: &mut Inner) -> Result<(), Trouble> {
        const LINES: [&str; 8] = [
            "enable",
            "connectionStatus",
            "externalIPAddress",
            "DNSServers",
            "DNSOverrideAllowed",
            "uptime",
            "lastConnectionError",
            "addressingType",
        ];
        const PPP: [&str; 8] = [
            "enable",
            "connectionStatus",
            "externalIPAddress",
            "DNSServers",
            "DNSOverrideAllowed",
            "uptime",
            "lastConnectionError",
            "transportType",
        ];
        let sim = if self.family == "tplink_mr" { self.sim()? } else { None };
        if let Some((_, lines)) = sim.filter(|(_, lines)| value_of(lines, "enable") == "1") {
            told.kind = Some("mobile");
            told.set(match value_of(&lines, "connectStatus") {
                "4" => Some(UP),
                "1" => Some(DOWN),
                _ => None,
            });
            // Missing, broken or locked. Never asks for its PIN or its number.
            let state = |all: Vec<Item>| all.iter().map(|(_, lines)| value_of(lines, "simStatus").to_string()).next();
            if told.line != Some("up")
                && let Some(state) = self.entries(1, "WAN_LTE_LINK_CFG", SIM_PLACE, &["simStatus"]).ok().and_then(state)
                && ["0", "1", "2", "4", "6", "7"].contains(&state.as_str())
            {
                told.set(Some(NO_SIM));
            }
        } else {
            let on = |all: Vec<Item>| all.into_iter().find(|(_, lines)| value_of(lines, "enable") == "1");
            let ppp = on(self.entries(5, "WAN_PPP_CONN", NOWHERE, &PPP)?);
            let line = match ppp {
                Some(line) => Some(line),
                None => on(self.entries(5, "WAN_IP_CONN", NOWHERE, &LINES)?),
            };
            if let Some((_, line)) = line {
                let at = |name: &str| value_of(&line, name);
                told.kind = kind_of(at("transportType")).or(kind_of(at("addressingType")));
                told.set_address(at("externalIPAddress"));
                told.set_dns(&[at("DNSServers")]);
                told.dns_by_hand = switch(&json!(at("DNSOverrideAllowed")));
                told.up_s = at("uptime").parse().ok();
                let waits = told.kind == Some("dhcp") && told.address == Some("none");
                told.set(match (at("connectionStatus"), at("lastConnectionError")) {
                    ("Connected", _) => Some(UP),
                    // It tries again by itself, so the last reason counts while it does.
                    ("Connecting" | "Disconnected" | "Unconfigured", "ERROR_AUTHENTICATION_FAILURE") => Some(REFUSED),
                    ("Connecting" | "Disconnected" | "Unconfigured", "ERROR_ISP_TIME_OUT") => Some(SILENT),
                    ("Connecting" | "Disconnected", _) if waits => Some(EMPTY),
                    ("Connecting", _) => Some(TRYING),
                    ("Disconnected" | "Unconfigured", _) => Some(DOWN),
                    _ => None,
                });
            }
            // With the cable out a line also says that nobody answers.
            let ports = self.entries(5, "WAN_ETH_INTF", NOWHERE, &["status"])?;
            if told.line != Some("up") && ports.iter().any(|(_, lines)| value_of(lines, "status") == "NoLink") {
                told.set(Some(CABLE));
            }
        }
        let lan = self.entries(1, "LAN_HOST_CFG", LAN_PLACE, &["DHCPServerEnable"])?;
        told.lan_dhcp = lan.first().and_then(|(_, lines)| switch(&json!(value_of(lines, "DHCPServerEnable"))));
        if self.family != "tplink_mr" {
            // Only this one line of the Wi-Fi: its password stands beside it.
            let radios = self.entries(5, "LAN_WLAN", NOWHERE, &["MACAddressControlEnabled"]).unwrap_or_default();
            let on = |(_, lines): &Item| switch(&json!(value_of(lines, "MACAddressControlEnabled")));
            told.filter_on = radios.iter().filter_map(on).reduce(|a, b| a || b);
        }
        Ok(())
    }

    fn inner_luci(&mut self, told: &mut Inner) -> Result<(), Trouble> {
        // Not the form of the line itself, nor the one with everything: passwords stand in both.
        let line = self.form(LUCI_LINE)?;
        let at = |name: &str| word_of(&line[name]);
        told.kind = kind_of(&at("wan_ipv4_conntype"));
        told.set_address(&at("wan_ipv4_ipaddr"));
        told.set_dns(&[&at("wan_ipv4_pridns"), &at("wan_ipv4_snddns")]);
        told.up_s = number(&line["wan_ipv4_uptime"]);
        told.lan_dhcp = switch(&line["lan_ipv4_dhcp_enable"]);
        told.set(match (told.address, told.kind) {
            (Some("none"), Some("dhcp")) => Some(EMPTY),
            (Some("none"), Some(_)) => Some(DOWN),
            (Some(_), _) => Some(UP),
            _ => None,
        });
        let internet = self.form("admin/status?form=internet")?;
        let says = |name: &str| internet[name] == "unplugged";
        if told.line != Some("up") && (says("internet_status") || says("wan_internet_status")) {
            told.set(Some(CABLE));
        }
        Ok(())
    }

    fn inner_c80(&mut self, told: &mut Inner) -> Result<(), Trouble> {
        told.kind = match value_of(&self.block(22)?, "linkType") {
            "0" => Some("dhcp"),
            "1" => Some("static"),
            "2" => Some("pppoe"),
            "" => None,
            _ => Some("other"),
        };
        let line = self.block(23)?;
        let at = |name: &str| value_of(&line, name);
        told.set_address(at("ip"));
        told.set_dns(&[at("dns 0"), at("dns 1")]);
        told.up_s = at("upTime").parse::<u64>().ok().map(|time| time / 100);
        told.set(match (at("status"), told.address) {
            ("1", _) => Some(UP),
            ("", _) => None,
            // The reason has a number, but nobody knows what it means.
            (_, Some("none")) if told.kind == Some("dhcp") => Some(EMPTY),
            (_, Some("none")) => Some(DOWN),
            _ => None,
        });
        told.lan_dhcp = switch(&json!(value_of(&self.block(8)?, "enable")));
        Ok(())
    }

    fn inner_deco(&mut self, told: &mut Inner) -> Result<(), Trouble> {
        let net = self.deco("admin/network?form=internet", &json!({"operation": "read"}))?;
        let line = &net["ipv4"];
        told.set(match (word_of(&net["link_status"]).as_str(), word_of(&line["dial_status"]).as_str()) {
            ("down", _) => Some(CABLE),
            (_, "connected") => Some(UP),
            (_, "disconnected") => Some(DOWN),
            (_, "connecting") => Some(TRYING),
            _ => None,
        });
        let ask = json!({"operation": "read", "params": {"device_mac": "default"}});
        let wan = self.deco("admin/network?form=wan_ipv4", &ask)?["wan"].take();
        told.kind = kind_of(&word_of(&wan["dial_type"]));
        let its = &wan["ip_info"];
        if its["ip"].is_string() {
            told.set_address(&word_of(&its["ip"]));
        }
        told.set_dns(&[&word_of(&its["dns1"]), &word_of(&its["dns2"])]);
        told.dns_by_hand = wan["enable_auto_dns"].as_bool().map(|auto| !auto);
        Ok(())
    }
}

/// A switch, as the families write it.
fn switch(value: &Value) -> Option<bool> {
    match word_of(value).as_str() {
        "1" | "true" | "on" => Some(true),
        "0" | "false" | "off" => Some(false),
        _ => None,
    }
}

/// What the log of an old TP-Link says about a line that is down: only the lines after the
/// last time that it was up.
fn log_says(log: &[String]) -> Option<State> {
    let after = log.iter().rposition(|line| line.contains("PPPoE connected")).map_or(0, |at| at + 1);
    log[after..].iter().rev().find_map(|line| {
        let says = |signs: &regex::Regex| signs.is_match(line);
        if says(re!(r"(?i)authentication failed|E=691\b")) {
            Some(REFUSED)
        } else if says(re!(r"WAN port is unplugged")) {
            Some(CABLE)
        } else if says(re!(r"No response to PAP|timeout sending Config-Requests")) {
            Some(SILENT)
        } else {
            None
        }
    })
}

// ---- Inside it: what a router can do ----

/// Whether the app may sign in to this one at all.
fn is_open_to_us(router: &Value) -> bool {
    router["supported"] == true && family_of(router).is_some_and(|family| family.ready)
}

/// Whether the app knows how this router ends and starts its line.
pub fn can_reconnect(router: &Value) -> bool {
    let families = ["tplink_rpm", "tplink_cgi", "tplink_gdpr", "tplink_luci", "tplink_c80", "tplink_mr"];
    is_open_to_us(router) && families.iter().any(|family| router["family"] == *family)
}

/// Whether the app knows how this router's DNS is changed.
pub fn can_set_dns(router: &Value) -> bool {
    is_open_to_us(router) && LANS.iter().any(|lan| router["family"] == lan.family)
}

/// Whether the app knows how this router's Wi-Fi gets another channel.
pub fn can_set_channel(router: &Value) -> bool {
    is_open_to_us(router) && RADIOS.iter().any(|radio| router["family"] == radio.family)
}

/// Whether the app knows how this switch is turned in this router.
pub fn can_turn(router: &Value, switch: Switch) -> bool {
    is_open_to_us(router) && flip_of(router["family"].as_str().unwrap_or_default(), switch).is_some()
}

/// Whether the app can look at the state of its line. Every family that it can sign in to
/// tells something.
pub fn can_look(router: &Value) -> bool {
    is_open_to_us(router)
}

/// Whether the same router answers again: only the questions of `identify` for this
/// one family, and 3 seconds.
pub fn answers(gateway: Ipv4Addr, router: &Value) -> bool {
    gateway.is_private() && answers_at(Site { ip: gateway, port: 80, until: Instant::now() + PATIENCE }, router)
}

fn answers_at(site: Site, router: &Value) -> bool {
    let Some(family) = family_of(router) else { return false };
    let says = |path: &str, body: Option<(&str, &str)>, right: &dyn Fn(&Reply) -> bool| {
        site.ask(path, body).is_some_and(|reply| (200..400).contains(&reply.status) && right(&reply))
    };
    let page = |name: &'static str| says("/", None, &|reply| reply.text.contains(name));
    match family.name {
        "tenda_ac" => says("/", None, &|reply| {
            reply.location().is_some_and(|to| site.own_page(to).is_some()) || Brand::Tenda.is_named_in(&reply.text)
        }),
        "tenda_n" => says(TOKEN_N, None, &|reply| reply.json()["random"].is_string()),
        "tenda_n_old" => says(HOME_INFO, None, &|reply| !reply.json()["loginAuth"].is_null()),
        "tenda_stok" => says(TOKEN_AX, None, &|reply| !reply.json()["stokCfg"].is_null()),
        "tplink_rpm" => page("/userRpm/LoginRpm.htm"),
        "tplink_cgi" => page("oid_str.js"),
        "tplink_gdpr" | "tplink_mr" => {
            says(PARAMETERS, Some((PLAIN, "")), &|reply| parameters_in(&reply.text).is_some())
        }
        "tplink_luci" | "tplink_deco" => says(LUCI_KEY, Some((FORM, "")), &|reply| {
            luci_content(&reply.json()).is_some_and(|(its, _)| its == family.name)
        }),
        "tplink_c80" => says(C80_READ, Some((PLAIN, C80_NAME)), &|reply| reply.text.trim_start().starts_with("00000")),
        _ => false,
    }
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

/// Whether two keys may mean the same router. Its id may be missing in one of them, as a
/// router doesn't always tell it. Enough for the limits, but not for a password.
pub fn is_same(a: &str, b: &str) -> bool {
    let (a, b): (Vec<&str>, Vec<&str>) = (a.split('|').collect(), b.split('|').collect());
    if a.len() != 4 || b.len() != 4 || a[1..3] != b[1..3] {
        return false;
    }
    // With its number it's the same one also after it got another address.
    if a[3] != "-" && b[3] != "-" { a[3] == b[3] } else { a[0] == b[0] }
}

/// Whether this key can tell the router from every other one of its model.
pub fn has_id(key: &str) -> bool {
    key.split('|').nth(3).is_some_and(|id| id != "-")
}

/// Whether both keys mean the same router for certain. A router that doesn't say which
/// one it is could be any.
pub fn is_surely(a: &str, b: &str) -> bool {
    is_same(a, b) && has_id(a) && has_id(b)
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

/// What a finished fault says about the router, for A7: {"brand","family","model"}, each a
/// known word or null. Never a text that the router sent.
pub fn for_case(router: &Value) -> Value {
    let named = router["maker"].as_str().or(router["brand"].as_str());
    let its_own = Brand::ALL.into_iter().map(Brand::name);
    let maker = its_own.chain(MAKERS.map(|(name, _)| name)).chain([OTHER]).find(|name| Some(*name) == named);
    let is_model = |text: &&str| {
        let found = maker.and_then(pattern_of).and_then(|models| models.find(text));
        text.is_ascii() && text.len() <= 24 && found.is_some_and(|m| m.as_str() == *text) && !SPEEDS.contains(text)
    };
    let family = family_of(router).filter(|_| maker.is_some()).map(|family| family.name);
    json!({"brand": maker, "family": family, "model": router["model"].as_str().filter(is_model)})
}

// ---- What is known about a model ----

/// The list. Every entry was read on the page or in the manual that it names. What a source
/// doesn't say is missing, never guessed.
pub const CATALOGUE: &str = include_str!("data/routers.json");

/// What a manual or a maker's support page says about a model, or about a few with the same lights.
#[derive(serde::Deserialize, Debug)]
#[serde(deny_unknown_fields)]
pub struct Entry {
    /// A fixed word, such as "huawei_eg8245w5".
    pub id: String,
    pub maker: String,
    /// As their maker writes them, without "ZXHN" and without a version.
    pub models: Vec<String>,
    /// "fibre_box", "router" or "sim_router", as in `KINDS` of ai1_advisor.rs.
    pub kind: String,
    pub lights: Vec<Light>,
    /// From switching it on until it works, in seconds.
    pub starts_s: Option<u32>,
    /// What else the lights can say.
    pub faults: Vec<Fault>,
    pub sources: Vec<String>,
    /// The day on which the sources were read.
    pub read: String,
}

/// A light, with fixed words in English: "stays on", "blinks slowly red", "off".
#[derive(serde::Deserialize, serde::Serialize, Debug)]
#[serde(deny_unknown_fields)]
pub struct Light {
    /// What it's about, such as "los" or "internet".
    pub is: String,
    /// What's written beside it. None for a router's only light, which often has no name.
    pub label: Option<String>,
    /// None if the source doesn't say it, or if the colour changes.
    pub colour: Option<String>,
    pub good: Option<String>,
    pub bad: Option<String>,
    /// What `bad` means.
    pub means: Option<String>,
}

/// "PON off and LOS off" means "blocked by the company".
#[derive(serde::Deserialize, serde::Serialize, Debug)]
#[serde(deny_unknown_fields)]
pub struct Fault {
    pub lights: String,
    pub means: String,
}

impl Entry {
    /// What the maker calls this light, such as "LOS".
    pub fn label(&self, is: &str) -> Option<&str> {
        self.lights.iter().find(|light| light.is == is)?.label.as_deref()
    }
}

/// The routers of a catalogue, or what's wrong with it. Only what was read somewhere, and only in fixed words,
/// because a small model learns from it, the page shows it, and some of it comes from the internet.
fn read_checked(text: &str) -> Result<Vec<Entry>, String> {
    const LIGHTS: [&str; 10] =
        ["fault", "power", "system", "status", "pon", "los", "auth", "line", "internet", "signal"];
    // A new one needs a new app, because free text from the internet must never get on the page.
    const LABELS: [&str; 40] = [
        "2G/3G/4G",
        "3G/4G",
        "4G",
        "5G/4G",
        "ADSL",
        "ALARM",
        "AUTH",
        "Alarm",
        "Auth",
        "Broadband",
        "CPU",
        "DSL",
        "GPON",
        "INET",
        "INT",
        "INTERNET",
        "Internet",
        "LINK",
        "LOS",
        "Link",
        "Mode",
        "Network",
        "Network mode",
        "PON",
        "POWER",
        "PWR",
        "Power",
        "Power/Status",
        "SIG",
        "SYS",
        "Signal",
        "Signal Strength",
        "Signal strength",
        "Status",
        "System",
        "WAN",
        "network",
        "network status",
        "signal strength",
        "system",
    ];
    const COLOURS: [&str; 4] = ["green", "blue", "red", "white"];
    const MEANS: [&str; 25] = [
        "blocked by the company",
        "cannot send light",
        "fault in the box",
        "new software going in",
        "no cable to the line",
        "no internet",
        "no internet, or no cable to the line",
        "no light",
        "no light, or no fibre",
        "no light, or too weak",
        "no light, too weak or no fibre",
        "no mobile network",
        "no power",
        "no power, or a fault in the box",
        "no signal on the phone line",
        "no signal, a weak one, or no SIM card",
        "no signal, or no SIM card",
        "not signed in to the company",
        "not signed in to the company, or no light",
        "signing in to the company",
        "SIM card not read, or PIN missing",
        "starting",
        "starting, or no internet",
        "weak signal",
        "Wi-Fi is off",
    ];
    let state = r"(?:off|(?:stays on|blinks|blinks slowly|blinks quickly)(?: (?:green|blue|red|white|orange|yellow|purple|cyan))?)";
    let states = Regex::new(&format!("^{state}(?: or {state})*$")).map_err(|e| e.to_string())?;
    let sign = Regex::new(&format!("^(.+?) {state}$")).map_err(|e| e.to_string())?;
    let entries = read_catalogue(text)?;
    let (mut ids, mut models) = (BTreeSet::new(), BTreeSet::new());
    for e in &entries {
        let wrong = |what: &str| Err(format!("{}: {what}", e.id));
        if !re!(r"^[a-z0-9]+(?:_[a-z0-9]+)+$").is_match(&e.id) || !ids.insert(e.id.clone()) {
            return wrong("its id");
        }
        if e.sources.is_empty() || !e.sources.iter().all(|s| re!(r"^https://[a-z0-9.-]+\.[a-z]+/\S+$").is_match(s)) {
            return wrong("no source");
        }
        if !re!(r"^20\d\d-[01]\d-[0-3]\d$").is_match(&e.read) {
            return wrong("the day it was read");
        }
        if !["fibre_box", "router", "sim_router"].contains(&e.kind.as_str()) {
            return wrong("its kind");
        }
        let Some(pattern) = pattern_of(&e.maker) else { return wrong("its maker") };
        if e.models.is_empty() {
            return wrong("no model");
        }
        for model in &e.models {
            if pattern.find(model).is_none_or(|m| m.as_str() != model) {
                return wrong(&format!("{model} isn't in MODELS"));
            }
            if !models.insert((e.maker.clone(), plain_model(model))) {
                return wrong(&format!("{model} is there twice"));
            }
        }
        if e.starts_s.is_some_and(|s| !(10..=600).contains(&s)) {
            return wrong("its start");
        }
        let mut seen = BTreeSet::new();
        for light in &e.lights {
            if !LIGHTS.contains(&light.is.as_str())
                || !seen.insert(&light.is)
                || light.label.as_deref().is_some_and(|label| !LABELS.contains(&label))
            {
                return wrong("a light");
            }
            if light.colour.as_deref().is_some_and(|c| !COLOURS.contains(&c)) {
                return wrong("a colour");
            }
            let both = [&light.good, &light.bad];
            if both.iter().any(|s| s.as_deref().is_some_and(|s| !states.is_match(s))) {
                return wrong("a light's state");
            }
            if light.bad.is_some() != light.means.is_some() || light.good.is_some() && light.good == light.bad {
                return wrong("good and bad");
            }
        }
        if e.faults.len() > 12 {
            return wrong("too many faults");
        }
        for fault in &e.faults {
            for one in fault.lights.split(" and ") {
                let named = sign.captures(one).map(|c| c[1].to_string());
                let is = |l: &Light| named.as_deref() == Some(l.label.as_deref().unwrap_or("light"));
                if !e.lights.iter().any(is) {
                    return wrong("a fault of a light that it doesn't have");
                }
            }
        }
        let mut means = e.lights.iter().filter_map(|l| l.means.as_ref()).chain(e.faults.iter().map(|f| &f.means));
        if let Some(unknown) = means.find(|m| !MEANS.contains(&m.as_str())) {
            return wrong(unknown);
        }
    }
    Ok(entries)
}

fn read_catalogue(text: &str) -> Result<Vec<Entry>, String> {
    #[derive(serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    struct File {
        format: u32,
        routers: Vec<Entry>,
    }
    let file: File = serde_json::from_str(text).map_err(|e| e.to_string())?;
    if file.format == 1 { Ok(file.routers) } else { Err(format!("format {}", file.format)) }
}

/// What the app knows from the start, also in an outage.
pub fn catalogue() -> &'static [Entry] {
    static ENTRIES: LazyLock<Vec<Entry>> = LazyLock::new(|| read_catalogue(CATALOGUE).unwrap_or_default());
    &ENTRIES
}

/// A model as it's compared: "ZXHN F660 V6.0" is "F660", and "Archer C6" is "ARCHERC6".
fn plain_model(model: &str) -> String {
    let model = model.trim().to_uppercase();
    let model = model.strip_prefix("ZXHN").unwrap_or(&model);
    re!(r"\s+V\d{1,2}(?:\.\d+)*$").replace(model, "").replace([' ', '-', '_'], "")
}

/// What is known about this check's router, by its maker and model. None for a model that
/// isn't in the list: one that is written almost the same can have other lights.
pub fn facts(router: &Value) -> Option<&'static Entry> {
    let maker = router["maker"].as_str().or(router["brand"].as_str())?;
    let model = plain_model(router["model"].as_str()?);
    let is_it = |e: &&'static Entry| e.maker == maker && e.models.iter().any(|its| plain_model(its) == model);
    let loaded = LOADED.read().unwrap_or_else(PoisonError::into_inner);
    loaded.iter().copied().find(is_it).or_else(|| catalogue().iter().find(is_it))
}

// ---- Packs: what is loaded for the routers of this network ----

/// What was loaded counts before the built-in list, which can be older.
static LOADED: RwLock<Vec<&'static Entry>> = RwLock::new(Vec::new());

/// Whether the app understands a pack completely.
pub fn check_pack(text: &str) -> Result<(), String> {
    read_checked(text).map(drop)
}

/// Takes these packs in place of all earlier ones. One that isn't right is left out.
pub fn use_packs(texts: &[&str]) {
    let all: Vec<Entry> = texts.iter().filter_map(|text| read_checked(text).ok()).flatten().collect();
    let mut loaded = LOADED.write().unwrap_or_else(PoisonError::into_inner);
    let ids = |its: &mut dyn Iterator<Item = &Entry>| its.map(|e| format!("{e:?}")).collect::<Vec<_>>();
    if ids(&mut loaded.iter().copied()) != ids(&mut all.iter()) {
        // A few KB stay in memory for each change, and there's hardly more than one a week.
        *loaded = all.into_iter().map(|e| &*Box::leak(Box::new(e))).collect();
    }
}

/// A router that a check saw: the maker, the model in the form of `plain_model`, and both as people write them.
#[derive(Clone, Debug, PartialEq)]
pub struct Known {
    pub maker: String,
    pub model: Option<String>,
    pub name: String,
}

/// Every router of this network whose maker is known: the one that the phone uses, and others that say over UPnP
/// that they are one. Nothing of it says whose network it is.
pub fn in_network(scan: &Value) -> Vec<Known> {
    let known = |maker: &str, model: Option<&str>| {
        pattern_of(maker)?;
        let name = [Some(maker), model].into_iter().flatten().collect::<Vec<_>>().join(" ");
        Some(Known { maker: maker.into(), model: model.map(plain_model), name })
    };
    let mut all: Vec<Known> = Vec::new();
    for its in [&scan["router"], &scan["front_box"]["router"]].map(for_case) {
        all.extend(its["brand"].as_str().and_then(|maker| known(maker, its["model"].as_str())));
    }
    for device in scan["upnp_devices"].as_array().into_iter().flatten().take(50) {
        let field = |key: &str| device[key].as_str().map(clean).unwrap_or_default();
        let kind = field("device_type");
        if device["ip"] == scan["gateway"]
            || !["InternetGateway", "AccessPoint", "WFADevice"].iter().any(|k| kind.contains(k))
        {
            continue;
        }
        let names = format!("{} {} {}", field("manufacturer"), field("model_name"), field("model_number"));
        let brand = Brand::ALL.into_iter().find(|brand| brand.is_named_in(&names)).map(Brand::name);
        let Some(maker) = brand.or_else(|| maker_in(&names)).filter(|maker| *maker != OTHER) else { continue };
        let model =
            pattern_of(maker).and_then(|p| p.find_iter(&names).map(|m| m.as_str()).find(|m| !SPEEDS.contains(m)));
        all.extend(known(maker, model));
    }
    let mut seen = BTreeSet::new();
    all.retain(|its| seen.insert(its.name.clone()));
    all
}

/// The maker and model of a page's title that is nothing but a model of the list, such as
/// "HG8245W5". Not if two makers have one of this name, and not a short one such as "F3". A
/// Tenda or a TP-Link needs better signs than that.
fn listed(title: &str) -> Option<(&'static str, &'static str)> {
    let model = plain_model(title);
    let same = catalogue().iter().flat_map(|e| e.models.iter().map(move |its| (e.maker.as_str(), its.as_str())));
    let mut same = same.filter(|(_, its)| plain_model(its) == model);
    let found = same.next().filter(|_| model.len() >= 5 && same.next().is_none())?;
    Brand::ALL.iter().all(|brand| brand.name() != found.0).then_some(found)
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
    use std::net::TcpListener;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use std::sync::{Arc, Mutex};

    /// How a pretend router answers one question: everything after the request.
    type Answer = Arc<dyn Fn(&str, &mut TcpStream) + Send + Sync>;

    /// How many questions are open at this moment, and the most so far, for each router.
    /// Only the side that asks knows it for certain.
    static OPEN: Mutex<std::collections::BTreeMap<u16, (usize, usize)>> = Mutex::new(std::collections::BTreeMap::new());

    pub(super) struct Asking(u16);

    impl Asking {
        pub(super) fn new(port: u16) -> Asking {
            let mut open = OPEN.lock().unwrap();
            let (now, most) = open.entry(port).or_default();
            *now += 1;
            *most = (*now).max(*most);
            Asking(port)
        }
    }

    impl Drop for Asking {
        fn drop(&mut self) {
            OPEN.lock().unwrap().get_mut(&self.0).unwrap().0 -= 1;
        }
    }

    struct Pretend {
        port: u16,
        /// "GET /", or "POST /path body".
        asked: Arc<Mutex<Vec<String>>>,
    }

    impl Pretend {
        fn new(answer: impl Fn(&str, &mut TcpStream) + Send + Sync + 'static) -> Pretend {
            let server = TcpListener::bind("127.0.0.1:0").unwrap();
            let port = server.local_addr().unwrap().port();
            let asked = Arc::new(Mutex::new(vec![]));
            let (log, answer) = (asked.clone(), Arc::new(answer) as Answer);
            std::thread::spawn(move || {
                for stream in server.incoming() {
                    let (mut stream, log, answer) = (stream.unwrap(), log.clone(), answer.clone());
                    std::thread::spawn(move || {
                        if let Some((question, whole)) = read_request(&mut stream) {
                            check_request(&question, &whole, port);
                            log.lock().unwrap().push(question.clone());
                            answer(&question, &mut stream);
                        }
                    });
                }
            });
            Pretend { port, asked }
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
            let keys: Vec<&String> = found.as_object().unwrap().keys().collect();
            assert_eq!(
                keys,
                ["brand", "maker", "model", "firmware", "family", "kind", "certain", "evidence", "supported", "id"]
            );
            found
        }

        fn asked(&self) -> Vec<String> {
            self.asked.lock().unwrap().clone()
        }

        fn only_allowed_questions(&self) {
            // Written out here again on purpose: a new question has to be added in both places.
            const ALLOWED: [&str; 15] = [
                "GET /",
                "GET /login.html",
                "GET /index.html",
                "GET /main.html",
                "GET /webpages/login.html",
                "GET /goform/getstok",
                "GET /goform/stokCfg?rand=0.5",
                "GET /goform/getHomePageInfo?modules=loginAuth",
                "GET /js/tpEncrypt.js",
                "POST /cgi/getParm",
                "POST /cgi-bin/luci/;stok=/login?form=keys&operation=read",
                "POST /cgi-bin/luci/;stok=/login?form=auth&operation=read",
                "POST /cgi-bin/luci/;stok=/device_config?form=config operation=read",
                "POST /?code=2&asyn=1 0|1,0,0",
                "GET /login.asp",
            ];
            let asked = self.asked();
            for question in &asked {
                assert!(ALLOWED.contains(&question.as_str()), "{question}");
            }
            assert!(asked.iter().collect::<BTreeSet<_>>().len() == asked.len(), "asked twice: {asked:?}");
            assert!(asked.len() <= 7, "{asked:?}");
            assert!(OPEN.lock().unwrap()[&self.port].1 <= AT_ONCE);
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

    /// Who made it, also if the app can do nothing with it, and what a case may say.
    #[test]
    fn the_maker_of_a_router() {
        let welcome = || vec![("GET /", ok("<title>Welcome</title>"))];
        for (pages, upnp, maker, case) in [
            (welcome(), upnp("Huawei Technologies Co., Ltd", "HG8145V5"), json!("Huawei"), json!("HG8145V5")),
            (welcome(), upnp("ZTE", "ZXHN F670L"), json!("ZTE"), json!("ZXHN F670L")),
            (welcome(), upnp("D-Link Corporation", "DIR-615"), json!("D-Link"), json!("DIR-615")),
            (welcome(), upnp("D-Link Corporation", "DIR-615 of Umm Ali"), json!("D-Link"), json!(null)),
            (welcome(), upnp("V-SOL", "V2802W"), json!("VSOL"), json!("V2802W")),
            (vec![("GET /", ok("<title>C-Data FD704GW</title>"))], json!([]), json!("C-Data"), json!("FD704GW")),
            (vec![("GET /", ok("<title>TOTOLINK AC1200</title>"))], json!([]), json!("TOTOLINK"), json!(null)),
            // A title that is nothing but a model of the list, and one that only holds it.
            (vec![("GET /", ok("<title>EG8145V5</title>"))], json!([]), json!("Huawei"), json!("EG8145V5")),
            (vec![("GET /", ok("<title>My EG8145V5</title>"))], json!([]), json!(null), json!(null)),
            (vec![("GET /", ok("<title>AC10</title>"))], json!([]), json!(null), json!(null)),
            (vec![("GET /", ok("<title>Archer C80</title>"))], json!([]), json!(null), json!(null)),
            (vec![("GET /", ok("<title>FiberHome</title>"))], json!([]), json!("FiberHome"), json!(null)),
            (welcome(), upnp("NETGEAR", "R7000"), json!("other"), json!(null)),
            // Not known at all isn't "other", and two makers are none.
            (welcome(), upnp("MiniUPnP", "HG8145V5"), json!(null), json!(null)),
            (vec![("GET /", ok("<title>Nokia</title>"))], upnp("Huawei", "HG8145V5"), json!(null), json!(null)),
            (vec![("GET /", ok("<title>Mercusys</title>"))], upnp("TP-Link", "Archer C6"), json!(null), json!(null)),
            (vec![], upnp("Tenda", "AC10"), json!("Tenda"), json!("AC10")),
        ] {
            let found = Pretend::with(&pages).look(upnp);
            assert_eq!(found["maker"], maker, "{found}");
            assert_eq!((&for_case(&found)["brand"], &for_case(&found)["model"]), (&maker, &case), "{found}");
        }
        assert_eq!(maker_in("Bazte 5"), None);
    }

    #[test]
    fn every_entry_has_a_source_and_only_known_words() {
        assert_eq!(check_pack(CATALOGUE), Ok(()));
        assert!(catalogue().len() >= 100, "{}", catalogue().len());
        for maker in makers() {
            assert!(maker == OTHER || catalogue().iter().any(|e| e.maker == maker), "{maker}");
            assert_eq!(pattern_of(maker).is_some(), maker != OTHER, "{maker}");
        }

        let good = json!({"format": 1, "routers": [
            {"id": "zte_f660", "maker": "ZTE", "models": ["F660"], "kind": "fibre_box",
             "lights": [{"is": "los", "label": "LOS", "colour": "red", "good": "off", "bad": "blinks", "means": "no light"}],
             "starts_s": null, "faults": [{"lights": "LOS stays on", "means": "cannot send light"}],
             "sources": ["https://www.example.com/f660"], "read": "2027-01-01"}]});
        assert_eq!(check_pack(&good.to_string()), Ok(()));
        for (place, bad) in [
            ("/format", json!(2)),
            ("/routers/0/id", json!("ZTE F660")),
            ("/routers/0/maker", json!("Umm Ali")),
            ("/routers/0/maker", json!("other")),
            ("/routers/0/models", json!([])),
            ("/routers/0/models", json!(["F660", "ZXHN F660 V6.0"])),
            ("/routers/0/models", json!(["My F660"])),
            ("/routers/0/kind", json!("box")),
            ("/routers/0/kind", json!("unknown")),
            ("/routers/0/starts_s", json!(5)),
            ("/routers/0/sources", json!([])),
            ("/routers/0/sources", json!(["somebody said so"])),
            ("/routers/0/sources", json!(["http://www.example.com/f660"])),
            ("/routers/0/read", json!("today")),
            ("/routers/0/lights/0/is", json!("lamp")),
            ("/routers/0/lights/0/label", json!("")),
            ("/routers/0/lights/0/label", json!("Call 0770123")),
            ("/routers/0/lights/0/colour", json!("reddish")),
            ("/routers/0/lights/0/good", json!("fine")),
            ("/routers/0/lights/0/good", json!("blinks")),
            ("/routers/0/lights/0/bad", json!(null)),
            ("/routers/0/lights/0/means", json!("it's broken")),
            ("/routers/0/faults/0/lights", json!("PON stays on")),
            ("/routers/0/faults/0/lights", json!("LOS is funny")),
            ("/routers/0/faults/0/means", json!("no idea")),
        ] {
            let mut file = good.clone();
            *file.pointer_mut(place).unwrap() = bad.clone();
            assert!(check_pack(&file.to_string()).is_err(), "{place} {bad}");
        }
        for (two, why) in [("zte_f660", "one id twice"), ("zte_f660_b", "one model twice")] {
            let mut file = good.clone();
            let mut again = file["routers"][0].clone();
            again["id"] = json!(two);
            file["routers"].as_array_mut().unwrap().push(again);
            assert!(check_pack(&file.to_string()).is_err(), "{why}");
        }
        let mut more = good.clone();
        more["routers"][0]["common_in_iraq"] = json!(true);
        assert!(check_pack(&more.to_string()).is_err(), "a field that nobody knows");
    }

    /// The files in data/packs, which the app loads for the routers of a network: made from the catalogue, never by
    /// hand. After a change of it: WRITE_PACKS=1 cargo test the_packs_hold_the_catalogue
    #[test]
    fn the_packs_hold_the_catalogue() {
        use sha2::{Digest, Sha256};
        let all: Value = serde_json::from_str(CATALOGUE).unwrap();
        let all = all["routers"].as_array().unwrap();
        let (mut files, mut packs) = (std::collections::BTreeMap::new(), Vec::new());
        let mut add = |maker: &str, models: Vec<String>, name: String, routers: Vec<&Value>| {
            let text = format!("{}\n", json!({"format": 1, "routers": routers}));
            assert_eq!(check_pack(&text), Ok(()));
            let sha: String = Sha256::digest(&text).iter().map(|b| format!("{b:02x}")).collect();
            packs.push(json!({"maker": maker, "models": models, "file": name, "size": text.len(), "sha256": sha}));
            assert!(files.insert(name.clone(), text).is_none(), "{name} twice");
        };
        for (e, its) in catalogue().iter().zip(all) {
            let models = e.models.iter().map(|model| plain_model(model)).collect();
            add(&e.maker, models, format!("{}.json", e.id), vec![its]);
        }
        for maker in makers().into_iter().filter(|maker| *maker != OTHER).collect::<BTreeSet<_>>() {
            let plain = maker.to_lowercase().replace(|c: char| !c.is_ascii_alphanumeric(), "");
            add(maker, vec![], format!("all_{plain}.json"), all.iter().filter(|e| e["maker"] == maker).collect());
        }
        let lines: Vec<String> = packs.iter().map(|pack| format!("  {pack}")).collect();
        files.insert("index.json".into(), format!("{{\"format\": 1, \"packs\": [\n{}\n]}}\n", lines.join(",\n")));

        let folder = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("data/packs");
        if std::env::var_os("WRITE_PACKS").is_some() {
            let _ = std::fs::remove_dir_all(&folder);
            std::fs::create_dir_all(&folder).unwrap();
            files.iter().for_each(|(name, text)| std::fs::write(folder.join(name), text).unwrap());
        }
        let there: BTreeSet<String> =
            std::fs::read_dir(&folder).unwrap().map(|f| f.unwrap().file_name().into_string().unwrap()).collect();
        assert_eq!(there, files.keys().cloned().collect());
        for (name, text) in files {
            // Git may give a Windows computer other line ends.
            let found = std::fs::read_to_string(folder.join(&name)).unwrap().replace("\r\n", "\n");
            assert!(found == text, "{name}: write the packs again");
        }
    }

    #[test]
    fn which_routers_are_in_a_network() {
        let upnp = |ip: &str, kind: &str, maker: &str, model: &str| {
            json!({"ip": ip, "device_type": format!("urn:schemas-upnp-org:device:{kind}:1"), "manufacturer": maker,
                   "model_name": model, "model_number": null, "friendly_name": "Ammar's"})
        };
        let mut scan = json!({
            "gateway": "192.168.1.1",
            "router": {"brand": "Tenda", "maker": "Tenda", "model": "AC10 v3", "certain": true},
            "upnp_devices": [
                upnp("192.168.1.1", "InternetGatewayDevice", "Tenda", "AC10"),
                upnp("192.168.1.9", "InternetGatewayDevice", "Huawei Technologies", "HG8145V5"),
                upnp("192.168.1.9", "WANDevice", "Huawei Technologies", "HG8145V5"),
                upnp("192.168.1.7", "WFADevice", "TP-Link", "Repeater"),
                upnp("192.168.1.8", "MediaRenderer", "Xiaomi", "Mi TV"),
                upnp("192.168.1.6", "InternetGatewayDevice", "Somebody", "X1"),
            ],
        });
        let names = |scan: &Value| in_network(scan).into_iter().map(|its| its.name).collect::<Vec<_>>();
        assert_eq!(names(&scan), ["Tenda AC10 v3", "Huawei HG8145V5", "TP-Link"]);
        assert_eq!(in_network(&scan)[0].model.as_deref(), Some("AC10"));
        scan["router"] = Value::Null;
        assert_eq!(names(&scan), ["Huawei HG8145V5", "TP-Link"]);
        assert!(in_network(&json!({})).is_empty());
    }

    #[test]
    fn a_loaded_pack_counts_before_the_built_in_list() {
        let _alone = LOADING.lock().unwrap_or_else(PoisonError::into_inner);
        let its = json!({"maker": "Linksys", "model": "WRT1900"});
        let before = facts(&json!({"maker": "Linksys", "model": "no such one"}));
        assert!(before.is_none());
        let pack = |label: &str| {
            json!({"format": 1, "routers": [{"id": "linksys_wrt1900", "maker": "Linksys", "models": ["WRT1900"],
                "kind": "router", "lights": [{"is": "internet", "label": label, "colour": null, "good": "stays on",
                "bad": "off", "means": "no internet"}], "starts_s": null, "faults": [],
                "sources": ["https://www.example.com/x"], "read": "2027-01-01"}]})
            .to_string()
        };
        assert_eq!(check_pack(&pack("INET")), Ok(()));
        use_packs(&["{", &pack("INET")]);
        assert_eq!(facts(&its).unwrap().label("internet"), Some("INET"));
        use_packs(&[&pack("Call us: 0770")]);
        assert!(facts(&its).is_none_or(|known| known.label("internet") != Some("Call us: 0770")));
        use_packs(&[]);
        assert!(facts(&json!({"maker": "Huawei", "model": "EG8145V5"})).is_some());
    }

    #[test]
    fn what_is_known_about_a_model() {
        let of = |maker: &str, model: &str| facts(&json!({"brand": null, "maker": maker, "model": model}));
        let box_ = of("Huawei", "EG8145V5").unwrap();
        assert_eq!(
            (box_.id.as_str(), box_.kind.as_str(), box_.label("los")),
            ("huawei_eg8145v5", "fibre_box", Some("LOS"))
        );
        assert_eq!(box_.label("signal"), None);
        for (maker, model, id) in [
            ("ZTE", "ZXHN F660 V6.0", "zte_f660"),
            ("ZTE", "f660", "zte_f660"),
            ("TP-Link", "Archer C6 v2", "tplink_archer_c6"),
            ("TP-Link", "TL-WR840N", "tplink_wr840n"),
            ("Nokia", "G-010G-R", "nokia_g010gr"),
            ("Tenda", "AC10 V3.0", "tenda_ac10"),
            ("Mercusys", "AC10", "mercusys_wan"),
        ] {
            assert_eq!(of(maker, model).map(|e| e.id.as_str()), Some(id), "{maker} {model}");
        }
        // Another maker, a model that is only alike, and what isn't a model at all.
        for (maker, model) in
            [("Nokia", "F660"), ("Tenda", "AC10U"), ("TP-Link", "Archer C60"), ("Huawei", ""), ("other", "F660")]
        {
            assert!(of(maker, model).is_none(), "{maker} {model}");
        }
        for nothing in [json!(null), json!({"maker": "ZTE", "model": null}), json!({"maker": null, "model": "F660"})] {
            assert!(facts(&nothing).is_none());
        }
        // The brand, if an older check has no maker.
        assert!(facts(&json!({"brand": "Tenda", "model": "AC10"})).is_some());
        // One that talks about its own start, and one whose only light has no name.
        assert_eq!(of("D-Link", "DIR-615").unwrap().starts_s, Some(30));
        assert_eq!(of("Huawei", "AX3").unwrap().label("status"), None);
    }

    /// Whatever stands where the model should be: only a model as its maker writes them gets out.
    #[test]
    fn a_case_holds_no_text_of_the_router() {
        let model = |brand: &str, text: Value| for_case(&json!({"brand": brand, "model": text}))["model"].clone();
        for (brand, good) in [
            ("Tenda", vec!["AC10", "F3", "N301", "AC10U V1.0", "FH1202", "AC6 Pro", "W308R", "TX27 Pro", "W15E"]),
            (
                "TP-Link",
                vec![
                    "TL-WR840N",
                    "Archer C6 v2",
                    "Deco M4",
                    "TL-WR841N v11",
                    "TL-MR6400",
                    "Archer C5400X",
                    "Archer AXE75",
                    "Archer C58HP",
                    "TL-WR842ND v2",
                    "TL-WR902AC v3",
                    "TL-WDR4300",
                    "TL-WA854RE",
                    "TL-WR1502X",
                    "TL-R600VPN",
                    "Deco XE75 V1.0",
                ],
            ),
            ("Mercusys", vec!["MW305R", "AC12G", "MR70X", "MR47BE", "MW330HP"]),
            ("Huawei", vec!["HG8145V5", "HG8245H", "EG8145V5", "HG532", "WS5200", "AX3", "HG8145X6", "DG8045"]),
            ("ZTE", vec!["ZXHN F670L", "F660", "H168N", "ZXHN H108N", "F609V3", "ZXHN H3601", "MF286C"]),
            ("Tenda", vec!["HG9", "HG7c", "4G05", "4G03 Pro", "5G03"]),
            ("TP-Link", vec!["XC220-G3v", "XN020-G3", "XX530v", "TX-6610", "Archer XR500v", "TD-W9970"]),
            ("Huawei", vec!["EG8245W5-6T", "B535-232", "HG532d", "K562"]),
            ("FiberHome", vec!["AN5506-04-FA", "AN5506-02B", "HG6145D2", "HG6245N"]),
            ("Nokia", vec!["G-240W-A", "G-1425G-B", "XS-240X-A"]),
            ("VSOL", vec!["V2802DAC", "V2804REW-RGW", "HG3221D"]),
            ("C-Data", vec!["FD511G", "FD514GD-R460", "FD511G-FA10", "FD511G-X-F371"]),
            ("D-Link", vec!["DIR-615", "DIR-X1560", "DIR-850L", "DWR-921"]),
            ("MikroTik", vec!["hAP ac lite", "hAP ax2", "RB941-2nD", "RB952Ui-5ac2nD", "L41G-2axD"]),
            ("Xiaomi", vec!["R4AC", "RB02", "AX3000T"]),
            ("ASUS", vec!["RT-N12", "RT-AC68U", "RT-AX53U"]),
            ("TOTOLINK", vec!["N300RT", "A3002RU", "X5000R"]),
            ("Netis", vec!["WF2419E", "N4", "MW5360"]),
            ("Linksys", vec!["EA6350", "E9450", "MR7350"]),
            ("Cudy", vec!["WR1300", "WR3000E", "LT500"]),
        ] {
            for text in good {
                assert_eq!(model(brand, json!(text)), text, "{brand}");
            }
            for bad in [
                json!("MyHome"),
                json!("Umm Ali's router"),
                json!("HG8145V5 48575443AABBCCDD"),
                json!("TL-WR840N 192.168.1.1"),
                json!("AC10 a4:2b:b0:11:22:33"),
                json!("F660 07701234567"),
                json!("AC1200"),
                json!("HWTC48213ABC"),
                json!("ZTEGC4821Q93"),
                json!("G-4821Q93XZ"),
                json!("DIR-48213ABCD"),
                json!("TL-QXZK48213ABC v17.93"),
                json!("TL-WR48213ABC"),
                json!("AC10U V17.93"),
                json!("HG4821Q93XZ"),
                json!("F4821QX9"),
                json!("MW4821QXZ"),
                json!("٣"),
                json!("AC٣"),
                json!(""),
                json!(5),
                json!(null),
                json!(["AC10"]),
                json!("a".repeat(5000)),
            ] {
                assert_eq!(model(brand, bad.clone()), Value::Null, "{brand}: {bad}");
            }
        }
        for unknown in
            [json!(null), json!([]), json!({}), json!({"brand": "MyHome", "maker": "Umm Ali", "model": "AC10"})]
        {
            assert_eq!(for_case(&unknown), json!({"brand": null, "family": null, "model": null}));
        }
        let full = json!({"brand": "TP-Link", "maker": "TP-Link", "family": "tplink_gdpr", "model": "TL-WR840N",
                          "firmware": "1.0.14", "id": "0123456789abcdef", "evidence": ["MyHome"], "kind": "gdpr"});
        assert_eq!(for_case(&full), json!({"brand": "TP-Link", "family": "tplink_gdpr", "model": "TL-WR840N"}));
        assert_eq!(for_case(&json!({"brand": "TP-Link", "family": "secret"}))["family"], Value::Null);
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
        let long = ok(&format!("{}<title>Tenda</title>", " ".repeat(LONGEST_REPLY)));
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
            let _ = (parameters_in(text).is_some(), c80_model(text), names_another_maker(text));
            let json: Value = serde_json::from_str(text).unwrap_or_default();
            let _ = luci_content(&json).and_then(|(_, content)| key_in(&content["password"])).map(|key| key.0.len());
            for brand in Brand::ALL {
                assert!(brand.model_in(text).is_none_or(|m| m.len() < 30));
            }
            assert!(firmware_in(text).is_none_or(|f| f.chars().count() <= LONGEST_TEXT && !f.contains('\n')), "{text}");
            assert!(harmless(text).is_none_or(|t| t.is_ascii()));
        };
        Random(5).texts(500, &[&page, &luci()], test);
        let deep = Reply { text: "[".repeat(100_000), ..Default::default() };
        assert!(deep.json().is_null(), "deep nesting");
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

    #[test]
    fn nothing_shows_what_was_typed() {
        let login = Login { username: "admin".into(), password: "geheim".into(), saved_for: None };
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
        let nameless = with("id", Value::Null);
        assert!(is_same(&known, &known) && is_same(&known, &nameless));
        // A password needs more: the router has to say which one it is, both times.
        assert!(is_surely(&known, &known) && has_id(&known) && !has_id(&nameless) && !has_id(""));
        for other in [&nameless, &with("id", json!("f")), &with("model", Value::Null)] {
            assert!(!is_surely(&known, other) && !is_surely(other, &known), "{other}");
        }
        assert!(!is_surely(&nameless, &nameless), "two of the same model look like that");
        assert!(is_surely(&known, &key("10.0.0.1", &router)), "it got another address");
        let mut nameless_one = router.clone();
        nameless_one["id"] = Value::Null;
        for other in [
            with("id", json!("f")),
            with("model", Value::Null),
            with("model", json!("a|b")),
            key("10.0.0.1", &nameless_one),
        ] {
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

    // ---- Pretend routers that can be signed in to ----

    /// The keys of the pretend routers, as their two primes. Nothing real has them.
    const SHORT: [&str; 2] = [
        "c30000000000000000000000000000000000000000000000 1234567890abce69",
        "d50000000000000000000000000000000000000000000000 fedcba09876543f7",
    ];
    const MIDDLE: [&str; 2] = [
        "dcf51c21c557150c6a22a090a124f269193e763ab73f1b2776ca00f376dba7f85823344e5156674f32eda7ff26db5ba088ff7e189c3efae8\
         9c891c7a1dff4683",
        "d797b16a2d6ff01bcc396117fa2b94c4af893cae41727b5a105f38a4cdb1e0977748269eaa15693e849510e33025a0da050005bc307e237e\
         b756167177e33643",
    ];
    const LONG: [&str; 2] = [
        "f5e3f17b4cb8eadd1b9dbe7bbea29bfdb16d618e39b5e956bee206dca39693dab41f94d48ca3bd532da2b1239a64302509b5cd1b400f0ed6\
         794ec63b5faac025c799a266b6af60c8f272ec20fade7284c4eaea8266d9e1878793ce773a061cc6dce62edbe10fb8d3c1eab67d69db5139\
         a8e9afa0c275e55b5f20d0db73229239",
        "f5424983c593fdcd6db811908a4053800c2d79917568b093f92ec57037753b0fb969dbc53065af011cc1a895ad8eb413f69d71460c60a101\
         cf8e930e199d98ba1665dfdb75e4eda4da58cc905b832a6730df37052267ea261563410538ab31a72ff74975ed82eedb4f41ef18ebf94573\
         ce1c9c2e8cd80fe01fdc7dd30d7ffc29",
    ];

    /// The router's side of a key.
    struct Private(rsa::PrivateKey);

    impl Private {
        fn new(primes: [&str; 2]) -> Private {
            let [p, q] = primes.map(|p| BoxedUint::from_str_radix_vartime(&p.replace(' ', ""), 16).unwrap());
            Private(rsa::PrivateKey::from_p_q(p, q, BoxedUint::from(65537u32)).unwrap())
        }

        fn modulus(&self) -> String {
            format!("{:0>1$}", hex(&self.0.n().as_ref().to_be_bytes_trimmed_vartime()), self.0.size() * 2)
        }

        /// The text behind the pieces, or None if one of them isn't right.
        fn read(&self, sealed: &str, padding: Padding) -> Option<String> {
            let size = self.0.size();
            assert!(!sealed.is_empty() && sealed.len().is_multiple_of(size * 2), "pieces of the key's length");
            let byte = |i: usize| u8::from_str_radix(&sealed[i..i + 2], 16).unwrap();
            let bytes: Vec<u8> = (0..sealed.len()).step_by(2).map(byte).collect();
            let mut text = Vec::new();
            for piece in bytes.chunks(size) {
                text.extend(match padding {
                    Padding::Pkcs1 => self.0.decrypt(Pkcs1v15Encrypt, piece).ok()?,
                    Padding::Oaep => self.0.decrypt(Oaep::<sha1::Sha1>::new(), piece).ok()?,
                    Padding::Raw => {
                        let piece = BoxedUint::from_be_slice(piece, size as u32 * 8).unwrap();
                        let random: Option<&mut getrandom_04::rand_core::UnwrapErr<getrandom_04::SysRng>> = None;
                        rsa::hazmat::rsa_decrypt(random, &self.0, &piece)
                            .unwrap()
                            .to_be_bytes_trimmed_vartime()
                            .to_vec()
                    }
                });
            }
            Some(String::from_utf8(text).ok()?.trim_end_matches('\0').to_string())
        }
    }

    struct Asked {
        what: String,
        headers: Vec<(String, String)>,
        body: String,
    }

    impl Asked {
        fn header(&self, name: &str) -> &str {
            self.headers.iter().find(|(n, _)| n == name).map(|(_, value)| value.as_str()).unwrap_or_default()
        }
    }

    /// What goes wrong at one request.
    #[derive(Clone, Copy, PartialEq, Debug)]
    enum Fault {
        Silence,
        Cut,
        Junk,
        Huge,
        /// Sends us to another address.
        Away,
        /// One byte after the other, without an end.
        Drip,
    }

    #[derive(Clone, Default)]
    struct Plan {
        fault: Option<(usize, Fault)>,
        /// Says no to the restart.
        refuses: bool,
        /// The connection breaks right after the restart.
        dies: bool,
        /// Whose router it is, if it lets its owner choose the name.
        user: Option<&'static str>,
        /// The oldest group: wants the password itself.
        readable: bool,
        /// Another answer to one question.
        instead: Option<(&'static str, &'static str)>,
        /// Answers every login like this, whatever the password.
        login_says: Option<&'static str>,
        /// How things are inside it.
        home: Home,
    }

    /// The line and the DHCP server of a pretend router.
    #[derive(Clone)]
    struct Home {
        /// "dhcp", "pppoe" or "static".
        kind: &'static str,
        /// "up", "cable", "refused", "silent", "private", or "sim".
        line: &'static str,
        dhcp: bool,
        /// The two that it hands out. Empty is its own.
        dns: [String; 2],
        /// A setting that it doesn't show.
        hides: Option<&'static str>,
        /// What it does with a new DNS.
        takes: Takes,
        /// Doesn't answer when the line is to be started.
        deaf: bool,
        /// Says no to everything that changes something.
        says_no: bool,
        /// Its 2.4 GHz Wi-Fi: "0" or "auto" if the router chooses the channel.
        channel: &'static str,
        /// "on", "off", "other": joined to another router or part of a mesh, or "few": without 11.
        radio: &'static str,
        /// The Wi-Fi has a timer, and keeps somebody out.
        strict: bool,
        /// The Wi-Fi is gone as soon as it gets another channel.
        gone: bool,
        /// "on" or "off".
        wps: &'static str,
    }

    #[derive(Clone, Copy, PartialEq, Debug)]
    enum Takes {
        All,
        /// Says yes, and forgets it.
        Nothing,
        /// Makes something else of the first one, whatever it is, the first time.
        Oddly,
        /// The same, and from then on it can't be asked any more.
        Breaks,
        /// Keeps the old one if the new one is empty.
        NotEmpty,
    }

    impl Default for Home {
        fn default() -> Home {
            let (kind, line, dns) = ("dhcp", "up", [String::new(), String::new()]);
            let (hides, takes, channel, radio) = (None, Takes::All, "0", "on");
            let (deaf, says_no, strict, gone) = (false, false, false, false);
            let wps = "on";
            Home { kind, line, dhcp: true, dns, hides, takes, deaf, says_no, channel, radio, strict, gone, wps }
        }
    }

    /// What stands in the replies of every pretend router and may not get any further.
    const SECRETS: [&str; 6] =
        ["isp-user-77", "isp-geheim-99", "C8:3A:35:12:34:56", "wlan-geheim-88", "Umm Ali", "SN99887766"];

    /// What happened in a pretend router.
    #[derive(Default)]
    struct Seen2 {
        requests: usize,
        logins: usize,
        is_in: bool,
        restarts: usize,
        logouts: usize,
        connections: usize,
        lines: Vec<String>,
        /// Times that the line was ended and started.
        ends: usize,
        starts: usize,
        /// Times that settings were sent.
        writes: usize,
        /// Whether the DHCP server was off in the settings that were sent last.
        sent_off: bool,
    }

    /// One of a family. Written from the notes about the routers, not from the driver.
    struct Fake {
        family: &'static str,
        kind: Option<&'static str>,
        /// As UPnP tells it.
        model: &'static str,
        /// The keys: for the sign, and for the password alone.
        key: Private,
        password_key: Private,
        plan: Plan,
        seen: Seen2,
        lock: Option<Lock>,
        /// Loads of the page after the login.
        loads: usize,
        elsewhere: u16,
    }

    const USER: &str = "admin";
    const PASSWORD: &str = "Pass word&1=%";
    const SEQ: u64 = 300_123_456;
    const STOK: &str = "0123456789abcdef0123456789abcdef";
    const SIGN: &str = "s0123456789abcd~";

    /// All that can be restarted. Every one is also shown to the recognition.
    const ALL: [(&str, Option<&str>, &str); 15] = [
        ("tenda_ac", None, "AC10"),
        ("tenda_n", None, "F6"),
        ("tenda_n_old", None, "F3"),
        ("tenda_stok", None, "RX2 Pro"),
        ("tplink_rpm", None, "TL-WR841N v11"),
        ("tplink_cgi", None, "Archer C50 v1"),
        ("tplink_gdpr", Some("raw"), "TL-WR840N"),
        ("tplink_gdpr", Some("pkcs1"), "Archer C50 v4"),
        ("tplink_luci", Some("classic"), "Archer C6"),
        ("tplink_luci", Some("plain"), "Archer C7 v5"),
        ("tplink_luci", Some("sg"), "Archer AX23 v2"),
        ("tplink_c80", None, "Archer C80"),
        ("tplink_mr", Some("raw"), "Archer MR400"),
        ("tplink_mr", Some("pkcs1"), "Archer MR200 v2"),
        ("tplink_deco", Some("classic"), "Deco M5"),
    ];

    fn sealed(lock: &Lock, text: &str) -> String {
        lock.close(text).unwrap()
    }

    impl Fake {
        fn new((family, kind, model): (&'static str, Option<&'static str>, &'static str), plan: Plan) -> Fake {
            let luci = ["tplink_luci", "tplink_deco"].contains(&family);
            let key = Private::new(if luci { MIDDLE } else { SHORT });
            let password_key = Private::new(if kind == Some("plain") { LONG } else { MIDDLE });
            let (seen, lock) = (Seen2::default(), None);
            Fake { family, kind, model, key, password_key, plan, seen, lock, loads: 0, elsewhere: 0 }
        }

        fn upnp(&self) -> Value {
            let maker = if self.family.starts_with("tenda") { "Tenda" } else { "TP-Link" };
            let number = if self.family == "tenda_n_old" { "11.01.01.55" } else { "1.0" };
            json!([{"ip": "127.0.0.1", "manufacturer": maker, "model_name": self.model, "model_number": number,
                    "device_type": "urn:schemas-upnp-org:device:InternetGatewayDevice:1", "udn_hash": "0123456789abcdef"}])
        }

        fn user(&self) -> &'static str {
            self.plan.user.unwrap_or("admin")
        }

        fn answer(&mut self, q: &Asked) -> String {
            if self.plan.home.gone && self.seen.writes > 0 {
                return String::new();
            }
            let none = http("404 Not Found", "", "<html>nothing here</html>");
            if let Some((_, answer)) = self.plan.instead.filter(|(question, _)| *question == q.what) {
                return answer.into();
            }
            if let Some(answer) = self.before_login(q) {
                return answer;
            }
            match self.family {
                "tenda_ac" => self.tenda_ac(q),
                "tenda_n" | "tenda_n_old" => self.tenda_n(q),
                "tenda_stok" => self.tenda_stok(q),
                "tplink_rpm" => self.rpm(q),
                "tplink_cgi" => self.cgi(q),
                "tplink_gdpr" => self.gdpr(q),
                "tplink_mr" => self.mr(q),
                "tplink_luci" | "tplink_deco" => self.luci(q),
                "tplink_c80" => self.c80(q),
                _ => None,
            }
            .unwrap_or(none)
        }

        /// The questions of `identify`.
        fn before_login(&mut self, q: &Asked) -> Option<String> {
            let old = "<title>TP-LINK</title><script src=\"/js/oid_str.js\"></script>";
            Some(match (self.family, q.what.as_str()) {
                ("tenda_ac", "GET /") => to("/main.html"),
                ("tenda_n" | "tenda_n_old", "GET /") => to("/login.html"),
                ("tenda_stok", "GET /") => ok("<title>Tenda Wi-Fi</title>"),
                (f, "GET /login.html") if f.starts_with("tenda") => ok("<title>Tenda</title> url: '/login/Auth'"),
                ("tenda_ac", "GET /main.html") => ok("<title>Tenda</title>"),
                ("tenda_n", "GET /goform/getstok") => ok("{\"random\": \"a1b2c3d4\"}"),
                ("tenda_n_old", "GET /goform/getHomePageInfo?modules=loginAuth") => {
                    ok("{\"loginAuth\": {\"hasLoginPwd\": \"true\"}}")
                }
                ("tenda_stok", "GET /goform/stokCfg?rand=0.5") => ok("{\"stokCfg\": {\"hasStok\": 1}}"),
                ("tenda_stok", "GET /goform/loginInfo") => ok("{\"loginInfo\": {\"leftTimes\": 5}}"),
                ("tplink_rpm", "GET /") if self.plan.readable => {
                    ok("var httpAutErrorArray = new Array(0, 0, 0,0 ); \"/userRpm/LoginRpm.htm\"")
                }
                ("tplink_rpm", "GET /") => {
                    ok("<title>TL-WR841N</title><script>var httpAutErrorArray = new Array(\n0, 1,\n0,0 );\
                    \nlocation = \"/userRpm/LoginRpm.htm?Save=Save\"</script>")
                }
                ("tplink_mr", "GET /") if self.seen.is_in => {
                    self.loads += 1;
                    ok("<script>var token=\"tok3n\";</script>")
                }
                ("tplink_gdpr" | "tplink_cgi" | "tplink_mr", "GET /") => {
                    self.loads += usize::from(self.seen.is_in);
                    ok(old)
                }
                ("tplink_gdpr", "GET /js/tpEncrypt.js") => {
                    ok(if self.kind == Some("raw") { "a(b, 512, 0);" } else { "a(b, 512, 1);" })
                }
                ("tplink_gdpr" | "tplink_mr", "POST /cgi/getParm") => ok(&format!(
                    "[cgi]0\nvar ee=\"010001\";\nvar nn=\"{}\";\nvar seq=\"{SEQ}\";\n$.ret=0;\n[error]0",
                    self.key.modulus()
                )),
                ("tplink_luci", "GET /") => ok("<title>Opening...</title>"),
                ("tplink_deco", "GET /") => ok("<title>Deco</title>"),
                ("tplink_c80", "GET /") => ok("<title>tplinkwifi.net</title>"),
                ("tplink_c80", "POST /?code=2&asyn=1") if q.body == C80_NAME => {
                    ok("00000\r\nid 0|1,0,0\r\nmodelName Archer C80\r\nfullName x\r\n")
                }
                _ => return None,
            })
        }

        /// Notes the login, and what to say if it isn't right.
        fn login(&mut self, right: bool, yes: String, no: String) -> String {
            self.seen.logins += 1;
            self.seen.is_in = right && self.plan.login_says.is_none();
            if self.seen.is_in {
                return yes;
            }
            self.plan.login_says.map_or(no, String::from)
        }

        fn restart(&mut self, yes: String, no: String) -> Option<String> {
            assert!(self.seen.is_in, "a restart without a login");
            if self.plan.refuses {
                return Some(no);
            }
            self.seen.restarts += 1;
            Some(yes)
        }

        fn logout(&mut self) -> Option<String> {
            self.seen.logouts += 1;
            Some(ok(""))
        }

        fn tenda_ac(&mut self, q: &Asked) -> Option<String> {
            let is_in = q.header("Cookie") == "password=abc123xyz";
            match q.what.as_str() {
                "POST /login/Auth" => {
                    assert_eq!(q.header("Content-Type"), "application/x-www-form-urlencoded; charset=UTF-8");
                    let right = q.body == format!("username=admin&password={}", md5_hex(PASSWORD));
                    let yes = http(
                        "302 Found",
                        "Location: http://127.0.0.1/main.html\r\nSet-Cookie: password=abc123xyz; path=/\r\n",
                        "",
                    );
                    Some(self.login(right, yes, to("/login.html?1")))
                }
                _ if is_in && !q.what.contains("SysToolReboot") => self.tenda_ac_inside(q),
                _ if q.what.starts_with("GET /goform/") => Some(to("/login.html")),
                "POST /goform/SysToolReboot" if is_in && q.body == "action=0" => {
                    self.restart(to("/main.html"), http("403 Forbidden", "", ""))
                }
                _ => None,
            }
        }

        fn tenda_n(&mut self, q: &Asked) -> Option<String> {
            let old = self.family == "tenda_n_old";
            let cookie = if old { "ecos_pw=xyz:language=en; bLanguage=en" } else { "ecos_pw=xyz:language=en" };
            let is_in = q.header("Cookie") == cookie;
            let referer = |page: &str| assert!(q.header("Referer").ends_with(page), "{}", q.header("Referer"));
            match q.what.as_str() {
                "POST /login/Auth" => {
                    referer("/login.html");
                    let base = BASE64_STANDARD.encode(PASSWORD);
                    let packed = if old {
                        base.replace('+', "%2B").replace('/', "%2F").replace('=', "%3D")
                    } else {
                        md5_hex(&format!("{base}a1b2c3d4"))
                    };
                    let right = q.body == format!("password={packed}");
                    let yes = http(
                        "302 Found",
                        "Location: /index.html\r\nSet-Cookie: ecos_pw=xyz:language=en; path=/\r\n",
                        "",
                    );
                    Some(self.login(right, yes, to("/login.html?error")))
                }
                _ if !is_in => Some(to("/login.html")),
                "GET /goform/getStatus?modules=systemInfo" => {
                    Some(ok("{\"systemInfo\": {\"softVersion\": \"V12.03\"}}"))
                }
                "POST /goform/sysReboot" if q.body == "module1=sysOperate&action=reboot" => {
                    referer("/index.html");
                    self.restart(ok("{\"errCode\": \"100\"}"), ok("{\"errCode\": \"1\"}"))
                }
                "POST /goform/loginOut" if q.body == "action=loginout" => self.logout(),
                _ => {
                    referer("/index.html");
                    self.tenda_n_inside(q)
                }
            }
        }

        fn tenda_stok(&mut self, q: &Asked) -> Option<String> {
            let lock = Lock { key: SIGN.into(), iv: "EU5H62G9ICGRNI43".into() };
            if q.what == "POST /login/Auth" {
                assert_eq!(q.header("Content-Type"), "application/json");
                let right = q.body
                    == format!("{{\"userName\":\"admin\",\"password\":\"{}\"}}", md5_hex(PASSWORD).to_uppercase());
                let yes = json!({"errCode": 0, "stok": STOK, "sign": SIGN}).to_string();
                let yes = http("200 OK", "Set-Cookie: _:USERNAME:_=a1b2; path=/\r\n", &yes);
                return Some(self.login(right, yes, ok("{\"errCode\": 4}")));
            }
            if q.what == format!("GET /;stok={STOK}/goform/getModules?modules=ipConfig,lanCfg&rand=0.5") {
                let all = json!({"ipConfig": {"wanIp": self.wan_ip()}, "lanCfg": {
                    "lanMac": SECRETS[2], "dhcpEn": self.plan.home.dhcp, "lanDns1": "", "lanDns2": ""}});
                return Some(ok(&json!({"data": sealed(&lock, &all.to_string())}).to_string()));
            }
            let path = format!("POST /;stok={STOK}/goform/setModules?modules=systemReboot");
            if q.what != path || q.header("Cookie") != "_:USERNAME:_=a1b2" {
                return None;
            }
            let body: Value = serde_json::from_str(&q.body).unwrap();
            assert_eq!(lock.open(body["data"].as_str().unwrap()).unwrap(), "{\"systemReboot\":{}}");
            let say = |code: u32| ok(&json!({"data": sealed(&lock, &format!("{{\"errCode\":{code}}}"))}).to_string());
            self.restart(say(0), say(9))
        }

        fn rpm(&mut self, q: &Asked) -> Option<String> {
            let password = if self.plan.readable { PASSWORD.into() } else { md5_hex(PASSWORD) };
            let word = BASE64_STANDARD.encode(format!("{}:{password}", self.user()));
            let right = q.header("Cookie") == format!("Authorization=Basic%20{}", word.replace('=', "%3D"));
            match q.what.as_str() {
                "GET /userRpm/LoginRpm.htm?Save=Save" => {
                    let yes = "<body><script>window.parent.location.href = \"http://127.0.0.1/ABCDEFGHIJKLMNOP/userRpm/Index.htm\";</script>";
                    Some(self.login(right, ok(yes), ok("<body>The username or password is incorrect")))
                }
                "GET /ABCDEFGHIJKLMNOP/userRpm/SysRebootRpm.htm?Reboot=Reboot" => {
                    assert!(right && q.header("Referer").ends_with("/ABCDEFGHIJKLMNOP/userRpm/SysRebootRpm.htm"));
                    self.restart(ok("<html>Restarting"), http("403 Forbidden", "", ""))
                }
                "GET /ABCDEFGHIJKLMNOP/userRpm/LogoutRpm.htm" => self.logout(),
                _ if right => self.rpm_inside(q),
                _ => None,
            }
        }

        fn cgi(&mut self, q: &Asked) -> Option<String> {
            if !q.what.starts_with("POST /cgi?") {
                return None;
            }
            assert!(q.header("Referer").ends_with('/') && q.header("Content-Type") == "text/plain");
            let right = q.header("Cookie")
                == format!("Authorization=Basic {}", BASE64_STANDARD.encode(format!("{}:{PASSWORD}", self.user())));
            match (q.what.as_str(), q.body.as_str()) {
                ("POST /cgi?5", "[LAN_HOST_ENTRY#0,0,0,0,0,0#0,0,0,0,0,0]0,1\r\nhostName\r\n") => {
                    let no = http("401 Unauthorized", "", "<html>401</html>");
                    Some(self.login(right, ok("[1,0,0,0,0,0]0\nhostName=TV\n[error]0"), no))
                }
                ("POST /cgi?7", CGI_REBOOT) => self.restart(ok("[error]0"), ok("[error]7001")),
                ("POST /cgi?8", CGI_LOGOUT) => self.logout(),
                (_, block) => {
                    let kind = q.what.strip_prefix("POST /cgi?")?.parse().unwrap();
                    assert!(right);
                    Some(self.blocks(kind, block).map_or_else(String::new, |text| ok(&text)))
                }
            }
        }

        /// Opens the "sign=...&data=..." of the packed logins. None if it's badly made.
        fn unpack(
            &mut self,
            sign: &str,
            data: &str,
            padding: Padding,
            hash: &str,
            names: [&str; 2],
        ) -> Option<(String, bool)> {
            let sign = self.key.read(sign, padding)?;
            let field = |name: &str| sign.split('&').find_map(|part| part.strip_prefix(name)?.strip_prefix('='));
            assert_eq!(field("s").unwrap(), (SEQ + data.len() as u64).to_string());
            if let (Some(key), Some(iv)) = (field(names[0]), field(names[1])) {
                assert!(key.len() == 16 && iv.len() == 16 && key.bytes().chain(iv.bytes()).all(|b| b.is_ascii_digit()));
                self.lock = Some(Lock { key: key.into(), iv: iv.into() });
            }
            Some((self.lock.as_ref().unwrap().open(data).unwrap(), field("h") == Some(hash)))
        }

        fn say(&self, text: &str) -> String {
            sealed(self.lock.as_ref().unwrap(), text)
        }

        fn gdpr(&mut self, q: &Asked) -> Option<String> {
            if q.what != "POST /cgi_gdpr" {
                return None;
            }
            let (sign, data) = q.body.strip_suffix("\r\n")?.split_once("\r\n")?;
            let (sign, data) = (sign.strip_prefix("sign=")?, data.strip_prefix("data=")?);
            let padding = if self.kind == Some("pkcs1") { Padding::Pkcs1 } else { Padding::Raw };
            let hash = md5_hex(&format!("{}{PASSWORD}", self.user()));
            let (text, same) = self.unpack(sign, data, padding, &hash, ["key", "iv"])?;
            if let Some(login) = text.strip_prefix("8\r\n[/cgi/login#0,0,0,0,0,0#0,0,0,0,0,0]0,2\r\n") {
                let right = login == format!("username={}\r\npassword={PASSWORD}\r\n", self.user());
                assert_eq!(right, same);
                let yes = self.say("[cgi]0\n$.ret=0;\n[error]0");
                let yes =
                    http("200 OK", "Set-Cookie: JSESSIONID=deleted\r\nSet-Cookie: JSESSIONID=9a8b; HttpOnly\r\n", &yes);
                let no = ok(&self.say("[cgi]0\n$.ret=71233;\n[error]0"));
                return Some(self.login(right, yes, no));
            }
            assert!(same && q.header("Cookie") == "JSESSIONID=9a8b");
            if text == format!("7\r\n{CGI_REBOOT}") {
                assert_eq!(self.loads, if self.family == "tplink_mr" { 1 } else { 2 });
                // Says that it comes in pieces, and sends it as it is.
                let odd = |text: String| {
                    format!("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n{text}")
                };
                return self.restart(ok(&self.say("[error]0")), odd(self.say("[error]9005")));
            }
            if text == format!("8\r\n{CGI_LOGOUT}") {
                return self.logout();
            }
            let (kind, block) = text.split_once("\r\n").unwrap();
            let told = self.blocks(kind.parse().unwrap(), block);
            Some(told.map_or_else(String::new, |text| ok(&self.say(&text))))
        }

        fn mr(&mut self, q: &Asked) -> Option<String> {
            let raw = self.kind == Some("raw");
            if let Some(query) = q.what.strip_prefix("POST /cgi/login?") {
                let field = |name: &str| query.split('&').find_map(|part| part.strip_prefix(name)?.strip_prefix('='));
                let right = if raw {
                    assert!(query.ends_with("&Action=1&LoginStatus=0&isMobile=0"));
                    let data = field("data")?.replace("%2B", "+").replace("%2F", "/").replace("%3D", "=");
                    let hash = md5_hex(&format!("{}{PASSWORD}", self.user()));
                    let (text, same) = self.unpack(field("sign")?, &data, Padding::Raw, &hash, ["key", "iv"])?;
                    same && text == format!("{}\n{PASSWORD}", self.user())
                } else {
                    assert!(query.ends_with("&Action=1&LoginStatus=0"));
                    let read = |name: &str| self.key.read(field(name).unwrap(), Padding::Pkcs1).unwrap();
                    read("UserName") == self.user() && read("Passwd") == BASE64_STANDARD.encode(PASSWORD)
                };
                let yes = http("200 OK", "Set-Cookie: JSESSIONID=9a8b\r\n", "[cgi]0\n$.ret=0;\n[error]0");
                return Some(self.login(right, yes, ok("$.ret=1;\nvar currAuthTimes=1;\nvar currForbidTime=0;")));
            }
            if q.header("TokenID") != "tok3n" || q.header("Cookie") != "JSESSIONID=9a8b" {
                return None;
            }
            if raw {
                return self.gdpr(&Asked { what: q.what.clone(), headers: q.headers.clone(), body: q.body.clone() });
            }
            match (q.what.as_str(), q.body.as_str()) {
                ("POST /cgi?7", CGI_REBOOT) => self.restart(ok("[error]0"), ok("[error]7001")),
                ("POST /cgi?8", CGI_LOGOUT) => self.logout(),
                (what, block) => {
                    let kind = what.strip_prefix("POST /cgi?")?.parse().unwrap();
                    Some(self.blocks(kind, block).map_or_else(String::new, |text| ok(&text)))
                }
            }
        }

        fn luci(&mut self, q: &Asked) -> Option<String> {
            let deco = self.family == "tplink_deco";
            let wrap = |content: Value| {
                ok(&if deco {
                    json!({"error_code": 0, "result": content})
                } else {
                    json!({"success": true, "data": content})
                }
                .to_string())
            };
            let (stok, form) = q.what.strip_prefix("POST /cgi-bin/luci/;stok=")?.split_once('/')?;
            assert_eq!(q.header("Content-Type"), "application/x-www-form-urlencoded");
            match form {
                "login?form=keys&operation=read" => {
                    return Some(wrap(json!({"password": [self.password_key.modulus(), "010001"], "username": ""})));
                }
                "login?form=auth&operation=read" => {
                    return Some(wrap(json!({"seq": SEQ, "key": [self.key.modulus(), "010001"]})));
                }
                "device_config?form=config" => {
                    let names = if self.kind == Some("sg") { json!(["SG CLS L1 STAGE2"]) } else { json!([]) };
                    return Some(wrap(json!({"certification": names})));
                }
                _ => {}
            }
            assert!(q.header("Referer").ends_with("/webpages/index.html"));
            let sg = self.kind == Some("sg");
            let padding = if sg { Padding::Oaep } else { Padding::Pkcs1 };
            let owner = format!("admin{PASSWORD}");
            let plain = self.kind == Some("plain");
            let text = if plain {
                q.body.clone()
            } else {
                let (sign, data) = q.body.strip_prefix("sign=")?.split_once("&data=")?;
                let data = data.replace("%2B", "+").replace("%2F", "/").replace("%3D", "=");
                if sg && !stok.is_empty() {
                    // The later signs of the newest kind.
                    use hmac::Mac;
                    let lock = self.lock.as_ref().unwrap();
                    let text = format!("h={}&s={}", sha256_hex(&data), SEQ + data.len() as u64);
                    let code = |piece: &str| {
                        let key = format!("k={}&i={}", lock.key, lock.iv);
                        hex(&hmac::Hmac::<sha2::Sha256>::new_from_slice(key.as_bytes())
                            .unwrap()
                            .chain_update(piece)
                            .finalize()
                            .into_bytes())
                    };
                    assert_eq!(sign, code(&text[..53]) + &code(&text[53..]));
                    lock.open(&data).unwrap()
                } else {
                    let hash = if sg { sha256_hex(&owner) } else { md5_hex(&owner) };
                    self.unpack(sign, &data, padding, &hash, ["k", "i"])?.0
                }
            };
            let lock = self.lock.as_ref().map(|lock| Lock { key: lock.key.clone(), iv: lock.iv.clone() });
            let pack = |text: Value| match &lock {
                Some(lock) if !plain => json!({"data": sealed(lock, &text.to_string())}).to_string(),
                _ => text.to_string(),
            };
            let good = |content: Value| {
                pack(if deco {
                    json!({"error_code": 0, "result": content})
                } else {
                    json!({"success": true, "data": content})
                })
            };
            let bad = |content: Value| {
                pack(if deco {
                    json!({"error_code": -5002, "result": content})
                } else {
                    json!({"success": false, "errorcode": "login failed", "data": content})
                })
            };
            if form == "login?form=login" {
                let typed = if deco {
                    let v: Value = serde_json::from_str(&text).unwrap();
                    assert_eq!(v["operation"], "login");
                    v["params"]["password"].as_str().unwrap().to_string()
                } else {
                    let rest = text.strip_prefix("operation=login&password=").unwrap();
                    (if plain { rest } else { rest.strip_suffix("&confirm=true").unwrap() }).to_string()
                };
                let right = self.password_key.read(&typed, padding).as_deref() == Some(PASSWORD);
                let yes = http("200 OK", "Set-Cookie: sysauth=77aa; path=/\r\n", &good(json!({"stok": STOK})));
                return Some(self.login(right, yes, ok(&bad(json!({"failureCount": 1, "attemptsAllowed": 10})))));
            }
            if stok != STOK || q.header("Cookie") != "sysauth=77aa" {
                return Some(http("403 Forbidden", "", ""));
            }
            match (form, text.as_str()) {
                ("admin/system?form=reboot", "operation=write") => {
                    self.restart(ok(&good(json!({}))), ok(&bad(json!({}))))
                }
                ("admin/system?form=logout", "operation=write" | "{\"operation\":\"write\"}") => self.logout(),
                ("admin/device?form=device_list", "{\"operation\":\"read\"}") => Some(ok(&good(
                    json!({"device_list": [{"mac": "AA-BB-CC-00-00-01"}, {"mac": "AA-BB-CC-00-00-02"}]}),
                ))),
                (
                    "admin/device?form=system",
                    "{\"operation\":\"reboot\",\"params\":{\"mac_list\":[{\"mac\":\"AA-BB-CC-00-00-01\"},{\"mac\":\"AA-BB-CC-00-00-02\"}]}}",
                ) => self.restart(ok(&good(json!({}))), ok(&bad(json!({})))),
                _ if deco => self.deco_inside(form, &text).map(|told| ok(&good(told))),
                _ => match self.luci_inside(form, &text)? {
                    Ok(told) => Some(ok(&good(told))),
                    Err(true) => Some(ok(&bad(json!({})))),
                    Err(false) => Some(String::new()),
                },
            }
        }

        fn c80(&mut self, q: &Asked) -> Option<String> {
            let letters: String = C80_LETTERS.chars().rev().collect();
            let token = percent(&mix(&mix(PASSWORD, C80_KEY, C80_LETTERS), "Ab3dEf6hIj9lMn2p", &letters), "-_.~!()*");
            let (what, id) = q.what.split_once("&id=").unwrap_or((&q.what, ""));
            let right = id == token;
            match what {
                "POST /?code=2&asyn=1" if id.is_empty() && q.body.is_empty() => Some(http(
                    "401 Unauthorized",
                    "",
                    &format!("00007\r\n00002\r\n00000\r\nAb3dEf6hIj9lMn2p\r\n{letters}\r\n"),
                )),
                "POST /?code=16&asyn=0" if q.body == "get" => {
                    Some(ok(&format!("00000\r\n010001\r\n{}\r\n{SEQ}\r\n", self.key.modulus())))
                }
                "POST /?code=16&asyn=0" => {
                    let text = self.key.read(q.body.strip_prefix("set ")?, Padding::Pkcs1)?;
                    let (key, iv) = text.strip_prefix("k=")?.split_once("&i=")?;
                    self.lock = Some(Lock { key: key.into(), iv: iv.into() });
                    Some(ok("00000\r\n"))
                }
                "POST /?code=7&asyn=0" => {
                    Some(self.login(right, ok("00000\r\n"), http("401 Unauthorized", "", "00007\r\n")))
                }
                _ if !right => Some(http("401 Unauthorized", "", "00007\r\n")),
                "POST /?code=2&asyn=1" => {
                    let (sign, data) = q.body.split_once("\r\n")?;
                    let (text, _) = self.unpack(
                        sign.strip_prefix("sign=")?,
                        data.strip_prefix("data=")?,
                        Padding::Pkcs1,
                        "",
                        ["k", "i"],
                    )?;
                    let told = if text == C80_NAME {
                        "00000\r\nmodelName Archer C80\r\n".to_string()
                    } else {
                        self.c80_inside(&text)?
                    };
                    Some(ok(&self.say(&told)))
                }
                "POST /?code=0&asyn=0" => {
                    let (sign, data) = q.body.split_once("\r\n")?;
                    let (sign, data) = (sign.strip_prefix("sign=")?, data.strip_prefix("data=")?);
                    let (text, _) = self.unpack(sign, data, Padding::Pkcs1, "", ["k", "i"])?;
                    let on = match text.as_str() {
                        "wan -linkDown" => false,
                        "wan -linkUp" => true,
                        _ => panic!("{text}"),
                    };
                    Some(match self.turn(on) {
                        Some(true) => ok(&self.say("00000\r\n")),
                        Some(false) => ok(&self.say("00005\r\n")),
                        None => String::new(),
                    })
                }
                "POST /?code=6&asyn=1" => self.restart(ok("00000\r\n"), http("403 Forbidden", "", "")),
                "POST /?code=11&asyn=0" => self.logout(),
                _ => None,
            }
        }
    }

    /// Inside, each as its notes say it.
    impl Fake {
        fn wan_ip(&self) -> &'static str {
            match self.plan.home.line {
                "up" => "85.10.20.30",
                "private" => "100.64.3.4",
                _ => "0.0.0.0",
            }
        }

        fn is_up(&self) -> bool {
            self.wan_ip() != "0.0.0.0"
        }

        /// Ends or starts the line. None: no answer.
        fn turn(&mut self, on: bool) -> Option<bool> {
            assert!(self.seen.is_in, "without a login");
            if self.plan.home.says_no {
                return Some(false);
            }
            if on {
                assert!(self.seen.ends > 0, "started before it was ended");
                self.seen.starts += 1;
                return (!self.plan.home.deaf).then_some(true);
            }
            self.seen.ends += 1;
            Some(true)
        }

        /// Takes a new DNS, or does what the plan says. False: a clear no.
        fn take(&mut self, dns: [&str; 2]) -> bool {
            assert!(self.seen.is_in, "without a login");
            let (sent_on, home) = (!self.seen.sent_off, &mut self.plan.home);
            assert!(sent_on == home.dhcp || home.dns == dns || home.takes != Takes::All, "two changes at once");
            if home.says_no {
                return false;
            }
            self.seen.writes += 1;
            if home.takes != Takes::Nothing {
                home.dhcp = sent_on;
            }
            match home.takes {
                Takes::Nothing => {}
                Takes::NotEmpty if dns[0].is_empty() => {}
                Takes::Oddly | Takes::Breaks if self.seen.writes == 1 => {
                    home.dns = ["9.9.9.9".into(), String::new()];
                    if home.takes == Takes::Breaks {
                        home.hides = Some("all");
                    }
                }
                _ => home.dns = dns.map(String::from),
            }
            true
        }

        /// The settings as if the DHCP server were on in them. Whether it is stands in `sent_off`.
        fn dhcp_in(&mut self, text: &str, off: &str, on: &str) -> String {
            self.seen.sent_off = text.contains(off);
            text.replacen(off, on, 1)
        }

        /// Turns WPS, or does what the plan says. False: a clear no.
        fn take_wps(&mut self, to: &'static str) -> bool {
            assert!(self.seen.is_in, "without a login");
            if self.plan.home.says_no {
                return false;
            }
            self.seen.writes += 1;
            let home = &mut self.plan.home;
            match home.takes {
                Takes::Nothing => {}
                Takes::Oddly | Takes::Breaks if self.seen.writes == 1 => home.hides = Some("all"),
                _ => home.wps = to,
            }
            true
        }

        /// Takes another channel, or does what the plan says. None: a clear no.
        fn take_channel(&mut self, channel: &str) -> Option<String> {
            assert!(self.seen.is_in, "without a login");
            if self.plan.home.says_no {
                return None;
            }
            self.seen.writes += 1;
            let home = &mut self.plan.home;
            match home.takes {
                Takes::Nothing => {}
                Takes::Oddly | Takes::Breaks if self.seen.writes == 1 => {
                    home.channel = "3";
                    if home.takes == Takes::Breaks {
                        home.hides = Some("all");
                    }
                }
                _ => home.channel = ["0", "1", "4", "6", "11"].into_iter().find(|one| *one == channel).unwrap(),
            }
            Some(if home.gone { String::new() } else { "yes".into() })
        }

        /// Removes what the router doesn't show.
        fn hide(&self, mut told: Value) -> Value {
            if let Some(hidden) = self.plan.home.hides {
                if hidden == "all" {
                    return json!({});
                }
                told.as_object_mut().unwrap().remove(hidden).unwrap_or_else(|| panic!("{hidden} isn't in it"));
            }
            told
        }

        fn tenda_ac_inside(&mut self, q: &Asked) -> Option<String> {
            let home = self.plan.home.clone();
            let kind = ["dhcp", "static", "pppoe"].iter().position(|kind| *kind == home.kind).unwrap();
            let code = match (home.line, home.kind) {
                ("up" | "private", "pppoe") => "1310209".to_string(),
                ("up" | "private", _) => format!("1310{kind}07"),
                ("cable", _) => format!("0100{kind}01"),
                ("refused", _) => "0100205".to_string(),
                ("silent", "pppoe") => "0100206".to_string(),
                _ => "0100008".to_string(),
            };
            Some(ok(&match q.what.as_str() {
                "GET /goform/GetRouterStatus" => json!({"lanMAC": SECRETS[2], "wl24gName": SECRETS[4], "wl5gEn": "0",
                    "wl24gEn": if home.radio == "off" { "0" } else { "1" }, "clientNum": 3,
                    "wanInfo": [{"wanStatus": code, "wanIp": self.wan_ip(), "adslPwd": SECRETS[1]}]}),
                "GET /goform/GetSystemStatus" => json!({"adv_wrl_ssid": SECRETS[4], "wanInfo": [{
                    "adv_connect_type": kind.to_string(), "adv_connect_status": "3", "adv_connect_time": "3600",
                    "adv_ip": self.wan_ip(), "adv_dns1": "10.1.1.1", "adv_dns2": "10.1.1.2", "adv_mac": SECRETS[2]}]}),
                "GET /goform/AdvGetLanIp" => self.hide(json!({"lanMac": SECRETS[2], "lanIp": "192.168.0.1",
                    "lanMask": "255.255.255.0", "dhcpEn": u8::from(home.dhcp).to_string(), "startIp": "192.168.0.100",
                    "endIp": "192.168.0.200", "leaseTime": "86400",
                    "lanDnsAuto": if home.dns[0].is_empty() { "1" } else { "0" },
                    "lanDns1": home.dns[0], "lanDns2": home.dns[1]})),
                "GET /goform/GetWrlStatus" => json!({"ssid": SECRETS[4], "schedWifiEn": u8::from(home.strict).to_string()}),
                "GET /goform/getMacFilterCfg" => json!({"macFilterType": "black", "blackList":
                    if home.strict { json!([{"devName": "TV", "mac": SECRETS[2]}]) } else { json!([]) },
                    "whiteList": [{"devName": "TV", "mac": SECRETS[2]}]}),
                "GET /goform/getMeshStatus" => {
                    json!({"workMode": if home.radio == "other" { "client+ap" } else { "router" }, "sn": SECRETS[5]})
                }
                "GET /goform/WifiRadioGet" => {
                    let all: &[u8] = if home.radio == "few" { &[0, 1, 3] } else { &[0, 1, 3, 4, 6, 11] };
                    self.hide(json!({"adv_channel": home.channel, "adv_band": "auto", "adv_mode": "bgn",
                        "adv_channel_5g": "36", "adv_band_5g": "80", "adv_mode_5g": "ac",
                        "channel": {"20": [0, 11], "40": all}}))
                }
                "POST /goform/WifiRadioSet" => {
                    let rest = "&adv_band=auto&adv_mode=bgn&adv_channel_5g=36&adv_band_5g=80&adv_mode_5g=ac";
                    let channel = q.body.strip_prefix("adv_channel=").unwrap().strip_suffix(rest).unwrap();
                    match self.take_channel(channel) {
                        Some(gone) if gone.is_empty() => return Some(gone),
                        taken => json!({"errCode": if taken.is_some() { "0" } else { "1" }}),
                    }
                }
                "GET /goform/WifiWpsGet" => self.hide(json!({"wpsEn": if home.wps == "on" { "1" } else { "0" }})),
                "POST /goform/WifiWpsSet" => {
                    let to = if q.body == "wpsEn=0" { "off" } else { "on" };
                    assert!(to == "off" || q.body == "wpsEn=1", "{}", q.body);
                    json!({"errCode": if self.take_wps(to) { 0 } else { 1 }})
                }
                "POST /goform/AdvSetLanip" => {
                    let body = self.dhcp_in(&q.body, "dhcpEn=0", "dhcpEn=1");
                    let text = body.strip_prefix(
                        "lanIp=192.168.0.1&lanMask=255.255.255.0&dhcpEn=1&startIp=192.168.0.100&endIp=192.168.0.200&leaseTime=86400&",
                    );
                    let dns = re!(r"^lanDnsAuto=([01])&lanDns1=([\d.]*)&lanDns2=([\d.]*)$").captures(text.unwrap()).unwrap();
                    assert_eq!(&dns[1] == "1", dns[2].is_empty());
                    let taken = self.take([&dns[2], &dns[3]]);
                    json!({"errCode": if taken { "0" } else { "1" }})
                }
                _ => return None,
            }
            .to_string()))
        }

        fn tenda_n_inside(&mut self, q: &Asked) -> Option<String> {
            let home = self.plan.home.clone();
            let kind = ["static", "dhcp", "pppoe"].iter().position(|kind| *kind == home.kind).unwrap() + 1;
            let code = match home.line {
                _ if home.radio == "other" => format!("1311{kind}06"),
                "same" => format!("0100{kind}03"),
                "up" | "private" => format!("1310{kind}06"),
                "cable" => format!("0100{kind}01"),
                "refused" => "0100307".to_string(),
                _ => format!("0100{kind}08"),
            };

            Some(ok(&match q.what.as_str() {
                "GET /goform/getStatus?modules=internetStatus,systemInfo,deviceStatistics" => {
                    json!({"internetStatus": {"wanConnectStatus": code, "lanWanIPConflict":
                        (home.line == "same").to_string()}, "systemInfo": {"wanType": home.kind,
                        "statusWanIP": self.wan_ip(), "statusWanGaterway": "85.10.20.1", "statusWanDns1": "10.1.1.1",
                        "statusWanDns2": "10.1.1.2", "wanConnectTime": "3600", "statusWanMAC": SECRETS[2]},
                        "deviceStastics": {"statusOnlineNumber": "3"}})
                }
                "GET /goform/getSysTools?modules=lanCfg" => {
                    json!({"lanCfg": self.hide(json!({"lanIP": "192.168.0.1", "lanMask": "255.255.255.0",
                "dhcpEn": home.dhcp.to_string(), "lanDhcpStartIP": "192.168.0.100", "lanDhcpEndIP": "192.168.0.200",
                "lanDns1": home.dns[0], "lanDns2": home.dns[1]}))})
                }
                "GET /goform/getWifi?modules=wifiAdvCfg" if self.family == "tenda_n_old" => {
                    let channel = if home.channel == "0" { "auto" } else { home.channel };
                    json!({"wifiAdvCfg": self.hide(json!({"wifiMode": "bgn", "wifiChannel": channel,
                        "wifiChannelCurrent": "4", "wifiBandwidth": "20/40", "wifiMaxChannel": "13"}))})
                }
                "POST /goform/setWifi" => {
                    let rest = q.body.strip_prefix("module1=wifiAdvCfg&wifiMode=bgn&wifiChannel=").unwrap();
                    let channel = rest.strip_suffix("&wifiBandwidth=20%2F40").unwrap();
                    match self.take_channel(if channel == "auto" { "0" } else { channel }) {
                        Some(gone) if gone.is_empty() => return Some(gone),
                        taken => json!({"errCode": if taken.is_some() { "100" } else { "1" }}),
                    }
                }
                "POST /goform/setSysTools" => {
                    let body = self.dhcp_in(&q.body, "dhcpEn=false", "dhcpEn=true");
                    let text = body.strip_prefix(
                        "module1=lanCfg&lanIP=192.168.0.1&lanMask=255.255.255.0&dhcpEn=true&\
                        lanDhcpStartIP=192.168.0.100&lanDhcpEndIP=192.168.0.200&",
                    );
                    let dns = re!(r"^lanDns1=([\d.]*)&lanDns2=([\d.]*)$").captures(text.unwrap()).unwrap();
                    json!({"errCode": if self.take([&dns[1], &dns[2]]) { "0" } else { "1" }})
                }
                _ => return None,
            }
            .to_string()))
        }

        fn rpm_inside(&mut self, q: &Asked) -> Option<String> {
            let home = self.plan.home.clone();
            let (page, query) = q
                .what
                .strip_prefix("GET /ABCDEFGHIJKLMNOP/userRpm/")?
                .split_once('?')
                .unwrap_or((q.what.rsplit('/').next()?, ""));
            assert!(
                q.header("Referer").ends_with(&format!("/ABCDEFGHIJKLMNOP/userRpm/{page}")),
                "{}",
                q.header("Referer")
            );
            let kind = ["", "dhcp", "static", "pppoe"].iter().position(|kind| *kind == home.kind).unwrap();
            let on = match (home.kind, query) {
                (_, "") => None,
                ("dhcp", "ReleaseIp=Release&wan=1") | ("pppoe", "Disconnect=Disconnect&wan=1") => Some(false),
                ("dhcp", "RenewIp=Renew&wan=1") | ("pppoe", "Connect=Connect&wan=1") => Some(true),
                _ if page == "LanDhcpServerRpm.htm" => None,
                _ => panic!("{query}"),
            };
            match on.map(|on| self.turn(on)) {
                Some(None) => return Some(String::new()),
                Some(Some(false)) => return Some(http("403 Forbidden", "", "")),
                _ => {}
            }
            Some(ok(&match page {
                "StatusRpm.htm" => format!(
                    "<script>var statusPara = new Array(1, 1, 16, 1, 3600, \"3.16.9\", 0,0 );\nvar wlanPara = new Array(\n1, \"{}\", 6,0 );\n\
                     var wanPara = new Array(4, \"{}\", \"{}\", {kind}, \"255.255.255.0\", 0, 0, \"85.10.20.1\", 1, 1, {}, \"10.1.1.1 , 10.1.1.2\", \"\", {}, 0,0 );</script>",
                    SECRETS[4],
                    SECRETS[2],
                    self.wan_ip(),
                    match home.line {
                        "cable" if home.kind == "dhcp" => 2,
                        "silent" => 1,
                        _ => 0,
                    },
                    match home.line {
                        _ if home.kind != "pppoe" => 0,
                        "up" | "private" => 1,
                        "refused" => 2,
                        _ => 0,
                    },
                ),
                "WanDynamicIpCfgRpm.htm" => format!("var dhcpInf = new Array({}0, 0,0 );", "1, ".repeat(18) + "1, "),
                "LanDhcpServerRpm.htm" => {
                    if !query.is_empty() {
                        let query = self.dhcp_in(query, "dhcpserver=0", "dhcpserver=1");
                        let text = query.strip_prefix("dhcpserver=1&ip1=192.168.0.100&ip2=192.168.0.199&Lease=120&gateway=192.168.0.1&domain=&").unwrap();
                        let dns = re!(r"^dnsserver=([\d.]*)&dnsserver2=([\d.]*)&Save=Save$").captures(text).unwrap();
                        if !self.take([&dns[1], &dns[2]]) {
                            return Some(http("403 Forbidden", "", ""));
                        }
                    }
                    if self.plan.home.hides.is_some() {
                        return Some(ok("var DHCPPara = new Array(1, 2,0 );"));
                    }
                    let [one, two] = &self.plan.home.dns;
                    format!(
                        "var DHCPPara = new Array({}, \"192.168.0.100\", \"192.168.0.199\", 120, \"192.168.0.1\", \"\", \"{one}\", \"{two}\", 0, 0,0 );",
                        u8::from(self.plan.home.dhcp)
                    )
                }
                "SystemLogRpm.htm" => {
                    let last = match home.line {
                        "refused" => "PPP\\tCHAP authentication failed for isp-user-77",
                        "cable" => "WAN\\tWAN port is unplugged",
                        "silent" => "PPP\\tLCP: timeout sending Config-Requests",
                        _ => "nothing",
                    };
                    format!(
                        "var logList = new Array(\n\"1\\tCHAP authentication failed\",\n\"2\\tPPPoE connected\",\n\"3\\t{last}\",\n0,0 );"
                    )
                }
                _ => return None,
            }))
        }

        /// The blocks of the "cgi" families. None: no answer.
        fn blocks(&mut self, kind: u8, block: &str) -> Option<String> {
            let home = self.plan.home.clone();
            let (head, lines) = block.split_once("\r\n").unwrap();
            let head = re!(r"^\[(\w+)#([\d,]+)#0,0,0,0,0,0\]0,(\d+)$").captures(head).unwrap();
            let lines: Vec<&str> = lines.split_terminator("\r\n").collect();
            assert_eq!(head[3].parse::<usize>().unwrap(), lines.len());
            let line = match home.line {
                "up" | "private" => ("Connected", "ERROR_NONE"),
                "refused" => ("Connecting", "ERROR_AUTHENTICATION_FAILURE"),
                "silent" if home.kind == "pppoe" => ("Disconnected", "ERROR_ISP_TIME_OUT"),
                "cable" if home.kind == "pppoe" => ("Disconnected", "ERROR_ISP_TIME_OUT"),
                _ => ("Disconnected", "ERROR_NONE"),
            };
            let sim = ["sim", "no_sim"].contains(&home.line);
            let mut dns = home.dns.join(",");
            if dns == "," {
                dns = "0.0.0.0,0.0.0.0".into();
            }
            // All that the router has, and it answers only what was asked.
            let mut its: Vec<(&str, Vec<(&str, String)>)> = vec![];
            let wan = |on: bool| {
                vec![
                    ("enable", u8::from(on).to_string()),
                    ("connectionStatus", if on { line.0 } else { "Disconnected" }.into()),
                    ("lastConnectionError", line.1.into()),
                    ("externalIPAddress", if on { self.wan_ip() } else { "0.0.0.0" }.into()),
                    ("DNSServers", "10.1.1.1,10.1.1.2".into()),
                    ("DNSOverrideAllowed", "0".into()),
                    ("uptime", "3600".into()),
                    ("X_TP_IfName", "eth0.2".into()),
                    ("addressingType", if home.kind == "static" { "Static" } else { "DHCP" }.into()),
                    ("transportType", "PPPoE".into()),
                    ("username", SECRETS[0].into()),
                    ("password", SECRETS[1].into()),
                    ("MACAddress", SECRETS[2].into()),
                ]
            };
            let pppoe = home.kind == "pppoe";
            match (kind, &head[1], &head[2]) {
                (5, "WAN_IP_CONN", "0,0,0,0,0,0") => its.push(("1,1,2,0,0,0", wan(!pppoe && !sim))),
                (5, "WAN_PPP_CONN", "0,0,0,0,0,0") => its.push(("1,1,1,0,0,0", wan(pppoe && !sim))),
                (5, "WAN_ETH_INTF", "0,0,0,0,0,0") => its
                    .push(("1,0,0,0,0,0", vec![("status", if home.line == "cable" { "NoLink" } else { "Up" }.into())])),
                (1, "WAN_LTE_LINK_CFG", "2,1,0,0,0,0") => {
                    assert_eq!(self.family, "tplink_mr");
                    let works = if home.line == "sim" { "4" } else { "1" };
                    let all = vec![
                        ("enable", u8::from(sim).to_string()),
                        ("connectStatus", works.into()),
                        ("simStatus", "1".into()),
                        ("IMEI", SECRETS[5].into()),
                    ];
                    its.push(("2,1,0,0,0,0", all));
                }
                (5, "LAN_WLAN", "0,0,0,0,0,0") if home.hides != Some("all") => {
                    // Asked with a big first letter, and answered with a small one.
                    let (auto, now) = (home.channel == "0", if home.channel == "0" { "4" } else { home.channel });
                    let mut all: Vec<(&str, String)> = vec![
                        ("Standard", "n".into()),
                        ("Enable", u8::from(home.radio != "off").to_string()),
                        ("AutoChannelEnable", u8::from(auto).to_string()),
                        ("Channel", now.into()),
                        (
                            "PossibleChannels",
                            if home.radio == "few" { "1-10" } else { "1,2,3,4,5,6,7,8,9,10,11" }.into(),
                        ),
                        ("MACAddressControlEnabled", u8::from(home.strict).to_string()),
                        ("SSID", SECRETS[4].into()),
                        ("X_TP_PreSharedKey", SECRETS[3].into()),
                    ];
                    let mut high = all.clone();
                    high[3].1 = "36".into();
                    all.retain(|(name, _)| Some(*name) != home.hides);
                    its.extend([("1,1,0,0,0,0", all), ("1,2,0,0,0,0", high)]);
                }
                (5, "LAN_WLAN_WDSBRIDGE", "0,0,0,0,0,0") => {
                    let on = u8::from(home.radio == "other").to_string();
                    its.push(("1,1,0,0,0,0", vec![("BridgeEnable", on), ("BridgeKey", SECRETS[3].into())]));
                }
                (2, "LAN_WLAN", "1,1,0,0,0,0") => {
                    let channel = lines[1].strip_prefix("Channel=").unwrap();
                    let taken = match lines[0] {
                        "AutoChannelEnable=1" => self.take_channel("0"),
                        "AutoChannelEnable=0" => self.take_channel(channel),
                        _ => panic!("{block}"),
                    };
                    assert_eq!(lines.len(), 2);
                    return match taken {
                        Some(gone) if gone.is_empty() => None,
                        taken => Some(if taken.is_some() { "[error]0" } else { "[error]9003" }.into()),
                    };
                }
                (1, "LAN_HOST_CFG", "1,0,0,0,0,0") if home.hides != Some("all") => {
                    let mut all: Vec<(&str, String)> = vec![
                        ("DHCPServerEnable", u8::from(home.dhcp).to_string()),
                        ("minAddress", "192.168.0.100".into()),
                        ("maxAddress", "192.168.0.199".into()),
                        ("IPRouters", "192.168.0.1".into()),
                        ("DHCPLeaseTime", "7200".into()),
                        ("domainName", "".into()),
                        ("DNSServers", dns),
                        ("DHCPRelay", "0".into()),
                        ("X_TP_DhcpRelayServer", "0.0.0.0".into()),
                    ];
                    all.retain(|(name, _)| Some(*name) != home.hides);
                    its.push(("1,0,0,0,0,0", all));
                }
                (2, "LAN_HOST_CFG", "1,0,0,0,0,0") => {
                    let all = "DHCPServerEnable=1|minAddress=192.168.0.100|maxAddress=192.168.0.199|IPRouters=192.168.0.1|DHCPLeaseTime=7200|domainName=|DNSServers=*|DHCPRelay=0|X_TP_DhcpRelayServer=0.0.0.0";
                    let sent = lines[6].strip_prefix("DNSServers=").unwrap();
                    let text = self.dhcp_in(&lines.join("|"), "DHCPServerEnable=0", "DHCPServerEnable=1");
                    assert_eq!(text, all.replace('*', sent));
                    let dns = sent.split_once(',').unwrap();
                    let empty = |ip: &str| if ip == "0.0.0.0" { String::new() } else { ip.to_string() };
                    let (one, two) = (empty(dns.0), empty(dns.1));
                    return Some(if self.take([&one, &two]) { "[error]0" } else { "[error]9003" }.into());
                }
                (7, act, place) => {
                    let on = match (act, place, pppoe) {
                        ("ACT_DHCP_RELEASE", "1,1,2,0,0,0", false) | ("ACT_PPP_DISCONN", "1,1,1,0,0,0", true) => false,
                        ("ACT_DHCP_RENEW", "1,1,2,0,0,0", false) | ("ACT_PPP_CONN", "1,1,1,0,0,0", true) => true,
                        _ => panic!("{block}"),
                    };
                    return self.turn(on).map(|yes| if yes { "[error]0" } else { "[error]9003" }.into());
                }
                (1 | 5, ..) => return Some("[error]1002".into()),
                _ => panic!("{kind} {block}"),
            }
            let mut text = String::new();
            for (place, all) in its {
                text += &format!("[{place}]0\n");
                for asked in &lines {
                    let never =
                        ["username", "password", "MACAddress", "SSID", "X_TP_PreSharedKey", "BridgeKey", "IMEI"];
                    assert!(!never.contains(asked), "{asked}");
                    for (name, value) in all.iter().filter(|(name, _)| name == asked) {
                        // Of the Wi-Fi's own lines the first letter comes back small.
                        let name = match name.split_at(1) {
                            (first, rest)
                                if head[1].starts_with("LAN_WLAN") && rest.starts_with(char::is_lowercase) =>
                            {
                                first.to_lowercase() + rest
                            }
                            _ => name.to_string(),
                        };
                        text += &format!("{name}={value}\n");
                    }
                }
            }
            Some(text + "[error]0")
        }

        /// Err: a clear no (true) or no answer.
        fn luci_inside(&mut self, form: &str, text: &str) -> Option<Result<Value, bool>> {
            let home = self.plan.home.clone();
            let (form, operation) = form.split_once("&operation=").unwrap();
            let rest = text.strip_prefix("operation=").unwrap().strip_prefix(operation).unwrap();
            let on = match (form, operation) {
                ("admin/network?form=wan_ipv4_dynamic", "release") if home.kind == "dhcp" => Some(false),
                ("admin/network?form=wan_ipv4_dynamic", "renew") if home.kind == "dhcp" => Some(true),
                ("admin/network?form=wan_ipv4_pppoe", "disconnect") if home.kind == "pppoe" => Some(false),
                ("admin/network?form=wan_ipv4_pppoe", "connect") if home.kind == "pppoe" => Some(true),
                _ => None,
            };
            if let Some(on) = on {
                assert_eq!(rest, "");
                return Some(match self.turn(on) {
                    Some(true) => Ok(json!({})),
                    Some(false) => Err(true),
                    None => Err(false),
                });
            }
            Some(match (form, operation) {
                ("admin/network?form=status_ipv4", "read") => Ok(json!({"wan_ipv4_conntype": home.kind,
                    "wan_ipv4_ipaddr": self.wan_ip(), "wan_ipv4_pridns": "10.1.1.1", "wan_ipv4_snddns": "10.1.1.2",
                    "wan_ipv4_uptime": 3600, "lan_ipv4_dhcp_enable": if home.dhcp { "On" } else { "Off" }.to_lowercase(),
                    "wan_macaddr": SECRETS[2]})),
                ("admin/status?form=internet", "read") => {
                    Ok(json!({"internet_status": if home.line == "cable" { "unplugged" } else { "connected" }}))
                }
                ("admin/dhcps?form=setting", "read") => Ok(self.hide(json!({
                    "enable": if home.dhcp { "on" } else { "off" }, "leasetime": "120", "pri_dns": home.dns[0],
                    "snd_dns": home.dns[1], "gateway": "192.168.0.1", "ipaddr_start": "192.168.0.100",
                    "ipaddr_end": "192.168.0.199", "domain": ""}))),
                ("admin/wireless?form=syspara_wps", "read") => Ok(self.hide(json!({"wps": home.wps}))),
                ("admin/wireless?form=syspara_wps", "write") => {
                    let to = if rest == "&wps=off" { "off" } else { "on" };
                    assert!(to == "off" || rest == "&wps=on", "{rest}");
                    if self.take_wps(to) { Ok(json!({})) } else { Err(true) }
                }
                ("admin/dhcps?form=setting", "write") => {
                    let rest = &self.dhcp_in(rest, "enable=off", "enable=on");
                    let dns = re!(
                        r"^&enable=on&leasetime=120&pri_dns=([\d.]*)&snd_dns=([\d.]*)&gateway=192\.168\.0\.1&ipaddr_start=192\.168\.0\.100&ipaddr_end=192\.168\.0\.199$"
                    );
                    let dns = dns.captures(rest).unwrap();
                    if self.take([&dns[1], &dns[2]]) { Ok(json!({})) } else { Err(true) }
                }
                _ => return None,
            })
        }

        fn deco_inside(&mut self, form: &str, text: &str) -> Option<Value> {
            let home = &self.plan.home;
            Some(match (form, text) {
                ("admin/network?form=internet", "{\"operation\":\"read\"}") => {
                    json!({"link_status": if home.line == "cable" { "down" } else { "up" },
                        "ipv4": {"dial_status": if self.is_up() { "connected" } else { "disconnected" }, "error_code": 7}})
                }
                ("admin/network?form=wan_ipv4", "{\"operation\":\"read\",\"params\":{\"device_mac\":\"default\"}}") => {
                    json!({"wan": {"dial_type": if home.kind == "dhcp" { "dynamic_ip" } else { home.kind },
                        "enable_auto_dns": true, "user_info": {"username": SECRETS[0], "password": SECRETS[1]},
                        "ip_info": {"ip": self.wan_ip(), "dns1": "10.1.1.1", "dns2": "10.1.1.2", "mac": SECRETS[2]}}})
                }
                _ => return None,
            })
        }

        fn c80_inside(&mut self, text: &str) -> Option<String> {
            let home = &self.plan.home;
            Some(match text {
                "22|1,0,0" => {
                    let kind = ["dhcp", "static", "pppoe"].iter().position(|kind| *kind == home.kind).unwrap();
                    format!("00000\r\nid 22|1,0,0\r\nenable 1\r\nlinkType {kind}\r\n")
                }
                "23|1,0,0" => format!(
                    "00000\r\nid 23|1,0,0\r\nip {}\r\ndns 0 10.1.1.1\r\ndns 1 10.1.1.2\r\nstatus {}\r\nupTime 360000\r\ncode 1\r\n",
                    self.wan_ip(),
                    u8::from(self.is_up())
                ),
                "8|1,0,0" => format!("00000\r\nid 8|1,0,0\r\nenable {}\r\ndns 0 0.0.0.0\r\n", u8::from(home.dhcp)),
                _ => return None,
            })
        }
    }

    /// A pretend router that is running. It keeps connections open, as real ones do.
    struct Running {
        port: u16,
        fake: Arc<Mutex<Fake>>,
        /// Nobody may ever come here.
        elsewhere: TcpListener,
        over: Arc<AtomicBool>,
    }

    /// Ends its thread. A Mac allows only some thousands of them, and there are as many routers in these tests.
    impl Drop for Running {
        fn drop(&mut self) {
            self.over.store(true, Ordering::SeqCst);
            drop(TcpStream::connect(("127.0.0.1", self.port)));
            self.elsewhere.set_nonblocking(true).unwrap();
            if self.elsewhere.accept().is_ok() {
                eprintln!("somebody was sent elsewhere, and went there");
                std::process::abort();
            }
        }
    }

    impl Running {
        fn start(mut fake: Fake) -> Running {
            let server = TcpListener::bind("127.0.0.1:0").unwrap();
            let port = server.local_addr().unwrap().port();
            let elsewhere = TcpListener::bind("127.0.0.1:0").unwrap();
            fake.elsewhere = elsewhere.local_addr().unwrap().port();
            let (fake, over) = (Arc::new(Mutex::new(fake)), Arc::new(AtomicBool::new(false)));
            let (shared, ends) = (fake.clone(), over.clone());
            std::thread::spawn(move || {
                for stream in server.incoming() {
                    if ends.load(Ordering::SeqCst) {
                        return;
                    }
                    let (stream, fake) = (stream.unwrap(), shared.clone());
                    std::thread::spawn(move || Running::serve(stream, &fake));
                }
            });
            Running { port, fake, elsewhere, over }
        }

        fn serve(mut stream: TcpStream, fake: &Mutex<Fake>) {
            fake.lock().unwrap().seen.connections += 1;
            while let Some(asked) = read_asked(&mut stream) {
                let mut router = fake.lock().unwrap();
                let step = router.seen.requests;
                router.seen.requests += 1;
                router.seen.lines.push(format!("{} {}", asked.what, asked.body));
                let restarts = router.seen.restarts;
                let answer = router.answer(&asked);
                let fault = router.plan.fault.filter(|(at, _)| *at == step).map(|(_, fault)| fault);
                let elsewhere = router.elsewhere;
                if router.plan.dies && router.seen.restarts > restarts {
                    return;
                }
                drop(router);
                let junk = Random(step as u64 + 7).bytes(3000);
                let (answer, hold): (Vec<u8>, bool) = match fault {
                    None => (answer.into_bytes(), false),
                    Some(Fault::Silence) => (vec![], true),
                    Some(Fault::Cut) => return,
                    Some(Fault::Junk) => (junk, false),
                    Some(Fault::Huge) => (ok(&"a".repeat(1_000_000)).into_bytes(), false),
                    Some(Fault::Away) => (to(&format!("http://127.0.0.1:{elsewhere}/index.html")).into_bytes(), false),
                    Some(Fault::Drip) => {
                        let _ = stream.write_all(b"HTTP/1.1 200 OK\r\n\r\n");
                        while stream.write_all(b" ").is_ok() {
                            std::thread::sleep(Duration::from_millis(50));
                        }
                        return;
                    }
                };
                if stream.write_all(&answer).is_err() {
                    return;
                }
                if hold {
                    let _ = stream.read(&mut [0; 10]);
                    return;
                }
                if fault == Some(Fault::Junk) {
                    return;
                }
            }
        }

        fn site(&self) -> Site {
            Site { ip: Ipv4Addr::LOCALHOST, port: self.port, until: Instant::now() + TIME }
        }

        /// What `identify` finds, and then the count starts anew.
        fn identify(&self) -> Value {
            let upnp = self.fake.lock().unwrap().upnp();
            let found = look(self.site(), &upnp);
            let mut fake = self.fake.lock().unwrap();
            assert_eq!((fake.seen.logins, fake.seen.restarts), (0, 0));
            fake.seen = Seen2::default();
            found
        }

        fn restart(&self, router: &Value, password: &str, signed_in: &dyn Fn() -> bool) -> Result<(), Trouble> {
            let login = Login { username: USER.into(), password: password.into(), saved_for: None };
            restart_at(Ipv4Addr::LOCALHOST, self.port, router, &login, signed_in)
        }
    }

    fn read_asked(stream: &mut TcpStream) -> Option<Asked> {
        let (_, whole) = read_request(stream)?;
        let (head, body) = whole.split_once("\r\n\r\n")?;
        let mut lines = head.split("\r\n");
        let what = lines.next()?.strip_suffix(" HTTP/1.1")?.to_string();
        let headers: Vec<(String, String)> =
            lines.map(|line| line.split_once(": ").map(|(n, v)| (n.into(), v.into())).unwrap()).collect();
        // Written as browsers write them.
        for (name, _) in &headers {
            assert!(
                ["Host", "User-Agent", "Connection", "Referer", "Cookie", "TokenID", "Content-Type", "Content-Length"]
                    .contains(&name.as_str())
            );
        }
        Some(Asked { what, headers, body: body.to_string() })
    }

    fn router_value(story: (&str, Option<&str>, &str)) -> Value {
        json!({"brand": "x", "family": story.0, "kind": story.1, "model": story.2, "certain": true, "supported": true})
    }

    /// Runs `test` for each family at the same time.
    fn for_each_family(test: impl Fn((&'static str, Option<&'static str>, &'static str)) + Sync) {
        std::thread::scope(|s| {
            for story in ALL {
                let test = &test;
                s.spawn(move || test(story));
            }
        });
    }

    #[test]
    fn every_family_is_recognised_and_restarted_once() {
        assert_eq!(ALL.iter().map(|story| story.0).collect::<BTreeSet<_>>().len(), FAMILIES.len());
        for_each_family(|story| {
            let router = Running::start(Fake::new(story, Plan::default()));
            let found = router.identify();
            assert_eq!((&found["family"], &found["kind"]), (&json!(story.0), &json!(story.1)), "{found}");
            assert_eq!((&found["model"], &found["supported"]), (&json!(story.2), &json!(true)), "{found}");
            assert_eq!(found["id"], "0123456789abcdef");
            assert!(answers_at(router.site(), &found), "{story:?}");

            router.fake.lock().unwrap().seen = Seen2::default();
            let calls = AtomicUsize::new(0);
            let signed_in = || {
                let seen = &router.fake.lock().unwrap().seen;
                assert!(seen.is_in && seen.logins == 1 && seen.restarts == 0, "{story:?}: {:?}", seen.lines);
                calls.fetch_add(1, Ordering::SeqCst) == 0
            };
            assert_eq!(router.restart(&found, PASSWORD, &signed_in), Ok(()), "{story:?}");
            let fake = router.fake.lock().unwrap();
            let seen = &fake.seen;
            assert_eq!((seen.logins, seen.restarts, seen.logouts), (1, 1, 0), "{story:?}: {:?}", seen.lines);
            assert_eq!(seen.connections, 1, "{story:?}: some remember a visitor by the connection");
            assert_eq!(calls.load(Ordering::SeqCst), 1);
        });
    }

    /// A name of its own only where there can be one, and "admin" everywhere else.
    #[test]
    fn the_user_name() {
        for_each_family(|story| {
            let router = Running::start(Fake::new(story, Plan { readable: true, ..Default::default() }));
            let sign_in = |router: &Running, name: &str| {
                let login = Login { username: name.into(), password: PASSWORD.into(), saved_for: None };
                restart_at(Ipv4Addr::LOCALHOST, router.port, &router_value(story), &login, &|| true)
            };
            let named = asks_name(&router_value(story));
            assert_eq!(sign_in(&router, " "), Ok(()), "{story:?}");
            let router =
                Running::start(Fake::new(story, Plan { user: named.then_some("umm ali"), ..Default::default() }));
            assert_eq!(sign_in(&router, "umm ali"), Ok(()), "{story:?}");
            if named {
                assert_eq!(sign_in(&router, "a\nb"), Err(Trouble::WrongPassword), "{story:?}");
                assert_eq!(router.fake.lock().unwrap().seen.logins, 1);
            }
        });
    }

    /// A page that wants the password readably is easily made. It gets it only if it's
    /// a model that is known to do that.
    #[test]
    fn a_readable_password_needs_a_known_model() {
        let story = ALL.into_iter().find(|story| story.0 == "tplink_rpm").unwrap();
        for (model, readable, end) in [
            (json!("TL-WR841N v11"), true, Ok(())),
            (json!(null), true, Err(Trouble::NotUnderstood)),
            (json!("Wireless Router 5"), true, Err(Trouble::NotUnderstood)),
            (json!(null), false, Ok(())),
        ] {
            let router = Running::start(Fake::new(story, Plan { readable, ..Default::default() }));
            let mut value = router_value(story);
            value["model"] = model.clone();
            assert_eq!(router.restart(&value, PASSWORD, &|| true), end, "{model} {readable}");
            assert_eq!(router.fake.lock().unwrap().seen.logins, usize::from(end.is_ok()), "{model} {readable}");
        }
    }

    /// Whether the family has a known way to sign out.
    fn signs_out(family: &str) -> bool {
        !["tenda_ac", "tenda_stok"].contains(&family)
    }

    #[test]
    fn no_restart_after_a_wrong_password_a_no_or_a_changed_network() {
        for_each_family(|story| {
            let start = |plan: Plan| Running::start(Fake::new(story, plan));
            let value = router_value(story);
            let router = start(Plan::default());
            let nobody = || panic!("nobody signed in");
            assert_eq!(router.restart(&value, "geheim", &nobody), Err(Trouble::WrongPassword), "{story:?}");
            let counts = |router: &Running| {
                let fake = router.fake.lock().unwrap();
                (fake.seen.logins, fake.seen.restarts, fake.seen.logouts)
            };
            assert_eq!(counts(&router), (1, 0, 0), "{story:?}");

            // What can't be a password isn't even sent.
            for bad in ["", "a\r\nb", "a\u{0}", "\u{7f}", &"x".repeat(65)] {
                let router = start(Plan::default());
                assert_eq!(router.restart(&value, bad, &nobody), Err(Trouble::WrongPassword));
                assert_eq!(router.fake.lock().unwrap().seen.requests, 0);
            }

            let out = usize::from(signs_out(story.0));
            let router = start(Plan::default());
            assert_eq!(router.restart(&value, PASSWORD, &|| false), Err(Trouble::Stopped), "{story:?}");
            assert_eq!(counts(&router), (1, 0, out), "{story:?}");

            let router = start(Plan { refuses: true, ..Default::default() });
            assert_eq!(router.restart(&value, PASSWORD, &|| true), Err(Trouble::Refused), "{story:?}");
            assert_eq!(counts(&router), (1, 0, out), "{story:?}");

            // It went down before it could say so.
            let router = start(Plan { dies: true, ..Default::default() });
            assert_eq!(router.restart(&value, PASSWORD, &|| true), Ok(()), "{story:?}");
            assert_eq!(counts(&router), (1, 1, 0), "{story:?}");
        });
    }

    /// Silence, a cut, junk, a megabyte, another address or an endless reply at each
    /// single request of each family.
    #[test]
    fn whatever_goes_wrong_nothing_is_done_twice() {
        for_each_family(|story| {
            let value = router_value(story);
            let whole = Running::start(Fake::new(story, Plan::default()));
            whole.restart(&value, PASSWORD, &|| true).unwrap();
            let steps = whole.fake.lock().unwrap().seen.requests;
            // One kind after the other, so that a slow computer isn't kept busy by all at once.
            for fault in [Fault::Silence, Fault::Cut, Fault::Junk, Fault::Huge, Fault::Away, Fault::Drip] {
                std::thread::scope(|s| {
                    for step in 0..steps {
                        let value = &value;
                        s.spawn(move || {
                            let plan = Plan { fault: Some((step, fault)), ..Default::default() };
                            let router = Running::start(Fake::new(story, plan));
                            let start = Instant::now();
                            let asked = AtomicUsize::new(0);
                            let signed_in = || {
                                assert!(router.fake.lock().unwrap().seen.is_in);
                                asked.fetch_add(1, Ordering::SeqCst) == 0
                            };
                            let result = router.restart(value, PASSWORD, &signed_in);
                            let fake = router.fake.lock().unwrap();
                            let (seen, asked) = (&fake.seen, asked.load(Ordering::SeqCst));
                            let what = format!("{story:?} {fault:?} at {step}: {result:?} {:?}", seen.lines);
                            assert!(seen.logins <= 1 && seen.restarts <= 1 && seen.logouts <= 1, "{what}");
                            assert_eq!(result.is_ok(), seen.restarts == 1, "{what}");
                            assert!(seen.restarts == 0 || asked == 1, "{what}");
                            // Only what can't be told apart from it is a wrong password.
                            let headless = fault == Fault::Junk && story.0 == "tplink_gdpr";
                            let any_page = story.0 == "tplink_rpm";
                            assert!(result != Err(Trouble::WrongPassword) || headless || any_page, "{what}");
                            // In and seen to be in, but no restart: out again.
                            if asked == 1 && result.is_err() && signs_out(story.0) {
                                assert_eq!(seen.logouts, 1, "{what}");
                            }
                            assert!(start.elapsed() < RESTART_TIME, "{what}");
                        });
                    }
                });
            }
        });
    }

    impl Running {
        fn with(story: (&'static str, Option<&'static str>, &'static str), home: Home) -> Running {
            Running::start(Fake::new(story, Plan { home, ..Default::default() }))
        }

        fn reconnect(&self, router: &Value, signed_in: &dyn Fn() -> bool) -> Result<Again, Trouble> {
            reconnect_at(Ipv4Addr::LOCALHOST, self.port, router, &right(), signed_in)
        }

        fn look_inside(&self, router: &Value) -> Result<Value, Trouble> {
            look_inside_at(Ipv4Addr::LOCALHOST, self.port, router, &right(), &|| true)
        }

        fn set_dns(&self, router: &Value, dns: &Dns, note: &dyn Fn(&Value) -> bool) -> Result<ChangeEnd, Trouble> {
            set_dns_at(Ipv4Addr::LOCALHOST, self.port, router, &right(), dns, note)
        }

        fn set_channel(
            &self,
            router: &Value,
            channel: &Channel,
            note: &dyn Fn(&Value) -> bool,
        ) -> Result<ChangeEnd, Trouble> {
            set_channel_at(Ipv4Addr::LOCALHOST, self.port, router, &right(), channel, note)
        }

        fn turn(&self, router: &Value, turn: &Turn, note: &dyn Fn(&Value) -> bool) -> Result<ChangeEnd, Trouble> {
            turn_at(Ipv4Addr::LOCALHOST, self.port, router, &right(), turn, note)
        }

        /// Whether WPS, or the DHCP server, is on.
        fn is_on(&self, switch: Switch) -> bool {
            let home = &self.fake.lock().unwrap().plan.home;
            if switch == Switch::Wps { home.wps == "on" } else { home.dhcp }
        }

        fn channel(&self) -> &'static str {
            self.fake.lock().unwrap().plan.home.channel
        }

        /// Logins, ends, starts, writes, restarts.
        fn done(&self) -> [usize; 5] {
            let seen = &self.fake.lock().unwrap().seen;
            [seen.logins, seen.ends, seen.starts, seen.writes, seen.restarts]
        }

        fn dns(&self) -> [String; 2] {
            self.fake.lock().unwrap().plan.home.dns.clone()
        }
    }

    fn right() -> Login {
        Login { username: USER.into(), password: PASSWORD.into(), saved_for: None }
    }

    const OURS: [Ipv4Addr; 2] = [Ipv4Addr::new(1, 1, 1, 1), Ipv4Addr::new(8, 8, 8, 8)];

    /// What each family can say about the same faults, and nothing that it can't know.
    #[test]
    fn a_look_says_how_the_line_is_and_nothing_secret() {
        for_each_family(|story| {
            let is = |families: &[&str]| families.contains(&story.0);
            let speaks_of_it = is(&["tenda_ac", "tenda_n", "tenda_n_old", "tplink_cgi", "tplink_gdpr", "tplink_mr"]);
            for (kind, line, mut state, address) in [
                ("dhcp", "up", UP, "public"),
                ("pppoe", "up", UP, "public"),
                ("dhcp", "private", UP, "private"),
                ("dhcp", "cable", CABLE, "none"),
                ("pppoe", "refused", REFUSED, "none"),
                ("pppoe", "silent", SILENT, "none"),
                ("dhcp", "silent", EMPTY, "none"),
            ] {
                let router = Running::with(story, Home { kind, line, ..Default::default() });
                let told = router.look_inside(&router_value(story)).unwrap();
                let what = format!("{story:?} {kind} {line}: {told}");
                for secret in SECRETS {
                    assert!(!what.contains(secret), "{what}");
                }
                assert_eq!(router.done(), [1, 0, 0, 0, 0], "{what}");
                assert_eq!(router.fake.lock().unwrap().seen.logouts, usize::from(signs_out(story.0)), "{what}");
                assert_eq!(told["address"], address, "{what}");
                let keys: Vec<&String> = told.as_object().unwrap().keys().collect();
                assert_eq!(keys.len(), 12, "{what}");
                let knows = |families: &[&str]| if is(families) { json!(false) } else { Value::Null };
                assert_eq!(told["wifi_timer"], knows(&["tenda_ac"]), "{what}");
                assert_eq!(told["filter_on"], knows(&["tenda_ac", "tplink_cgi", "tplink_gdpr"]), "{what}");
                if story.0 == "tenda_stok" {
                    // It tells its address, and nobody knows where it says more.
                    assert!(told["line"].is_null() && told["why"].is_null() && told["kind"].is_null(), "{what}");
                    continue;
                }
                match (kind, line) {
                    (_, "cable") if is(&["tplink_c80"]) => state = EMPTY,
                    ("pppoe", "refused" | "silent") if !speaks_of_it && story.0 != "tplink_rpm" => state = DOWN,
                    ("dhcp", "silent") if is(&["tenda_ac", "tenda_n", "tenda_n_old"]) => state = SILENT,
                    ("dhcp", "silent") if is(&["tplink_deco"]) => state = DOWN,
                    _ => {}
                }
                assert_eq!((&told["line"], &told["why"]), (&json!(state.0), &json!(state.1)), "{what}");
                assert_eq!(told["kind"], kind, "{what}");
                assert!(told["lan_dhcp"] == true || is(&["tplink_deco"]), "{what}");
                assert!(told["dns"][0] == "10.1.1.1", "{what}");
            }
            let router = Running::with(story, Home { dhcp: false, ..Default::default() });
            let told = router.look_inside(&router_value(story)).unwrap();
            assert!(told["lan_dhcp"] == false || is(&["tplink_deco"]), "{told}");
            // The Wi-Fi has a timer and keeps a device out. Which one isn't said.
            let router = Running::with(story, Home { strict: true, ..Default::default() });
            let told = router.look_inside(&router_value(story)).unwrap();
            assert_eq!(told["wifi_timer"] == true, is(&["tenda_ac"]), "{told}");
            assert_eq!(told["filter_on"] == true, is(&["tenda_ac", "tplink_cgi", "tplink_gdpr"]), "{told}");
            assert!(
                !SECRETS.iter().any(|secret| told.to_string().contains(secret)) && told["line"] != "down",
                "{told}"
            );
        });
        for (story, line, why) in
            [(ALL[2], "same", "same_addresses"), (ALL[12], "no_sim", "no_sim"), (ALL[13], "no_sim", "no_sim")]
        {
            let router = Running::with(story, Home { line, ..Default::default() });
            let told = router.look_inside(&router_value(story)).unwrap();
            assert_eq!((&told["line"], &told["why"]), (&json!("down"), &json!(why)), "{told}");
            assert!(!told.to_string().contains(SECRETS[5]), "{told}");
        }
        let sim = Running::with(ALL[12], Home { line: "sim", ..Default::default() });
        let told = sim.look_inside(&router_value(ALL[12])).unwrap();
        assert_eq!((&told["line"], &told["kind"], &told["address"]), (&json!("up"), &json!("mobile"), &Value::Null));
    }

    /// Both write seven digits, and the same ones mean other things.
    #[test]
    fn the_two_tenda_lists_are_not_mixed() {
        for (status, ac, n) in [
            ("1310007", Some(UP), None),
            ("1310107", Some(UP), None),
            ("1310206", Some(SILENT), Some(UP)),
            ("1310306", Some(SILENT), Some(UP)),
            ("0100205", Some(REFUSED), Some(UP)),
            ("0100305", Some(REFUSED), Some(UP)),
            ("0100307", Some(DOWN), Some(REFUSED)),
            ("0100207", Some(DOWN), Some(SAME)),
            ("0100001", Some(CABLE), None),
            ("0100201", Some(CABLE), Some(CABLE)),
            ("0100008", Some(SILENT), None),
            ("0100208", Some(TRYING), Some(SILENT)),
            ("0100209", Some(UP), None),
            ("0101005", Some(DOWN), None),
            ("0101307", None, Some(REFUSED)),
            // A repeater, an access point, and what isn't in any list.
            ("0102003", None, None),
            ("0104102", None, None),
            ("0100399", None, None),
            ("", None, None),
            ("131000", None, None),
            ("13100070", None, None),
            ("<html>1", None, None),
        ] {
            assert_eq!((tenda_ac_state(status), tenda_n_state(status)), (ac, n), "{status}");
        }
        for n in 0..10_000 {
            let status = format!("010{n:04}");
            for state in [tenda_ac_state(&status), tenda_n_state(&status)].into_iter().flatten() {
                assert!(state.1.is_none() || state.0 == "down", "{status}");
            }
        }
    }

    #[test]
    fn reading_what_stands_inside_never_crashes() {
        let page = "var wanPara = new Array(1, \"a, )b\", 3,\n0,0 );";
        assert_eq!(list_in(page, "wanPara").unwrap(), ["1", "a, )b", "3", "0", "0"]);
        assert_eq!((list_in(page, "wan"), list_in("var a = new Array(1, 2", "a")), (None, None));
        Random(5).texts(2000, &[page], |text| drop(list_in(text, "wanPara")));
        let blocks = "[1,1,2,0,0,0]0\nenable=1\nusername=x\nDNSServers=1.1.1.1,8.8.8.8\n[1,1,3,0,0,0]0\n[error]0";
        let found = entries_in(blocks, &["enable", "DNSServers"]);
        assert_eq!(found.len(), 2);
        assert_eq!(found[0].0, "1,1,2,0,0,0");
        assert_eq!((found[0].1.len(), value_of(&found[0].1, "DNSServers")), (2, "1.1.1.1,8.8.8.8"));
        Random(6).texts(2000, &[blocks], |text| drop(entries_in(text, &["enable"])));
        let log = |lines: &[&str]| log_says(&lines.iter().map(|l| l.to_string()).collect::<Vec<_>>());
        assert_eq!(log(&["CHAP authentication failed", "PPPoE connected", "PPPoE link down"]), None);
        assert_eq!(log(&["PPPoE connected", "E=691 Authentication failure"]), Some(REFUSED));
        for (a, b, same) in [
            ("", "0.0.0.0", true),
            ("0.0.0.0,0.0.0.0", "", true),
            ("1.1.1.1,0.0.0.0", "1.1.1.1", true),
            ("1.1.1.1,8.8.8.8", "8.8.8.8,1.1.1.1", false),
            ("home", "", false),
        ] {
            assert_eq!(same_value(a, b), same, "{a} {b}");
        }
    }

    /// Which families can do what. The README names them too.
    #[test]
    fn what_each_family_can_do() {
        let those = |can: &dyn Fn(&Value) -> bool| -> BTreeSet<&str> {
            ALL.into_iter().filter(|story| can(&router_value(*story))).map(|story| story.0).collect()
        };
        assert_eq!(
            those(&can_reconnect),
            BTreeSet::from(["tplink_rpm", "tplink_cgi", "tplink_gdpr", "tplink_luci", "tplink_c80", "tplink_mr"])
        );
        assert_eq!(
            those(&can_set_dns),
            BTreeSet::from(["tenda_ac", "tenda_n_old", "tplink_rpm", "tplink_cgi", "tplink_gdpr", "tplink_luci"])
        );
        assert_eq!(those(&can_set_channel), BTreeSet::from(["tenda_ac", "tenda_n_old", "tplink_cgi", "tplink_gdpr"]));
        assert_eq!(those(&|its| can_turn(its, Switch::Wps)), BTreeSet::from(["tenda_ac", "tplink_luci"]));
        assert_eq!(those(&|its| can_turn(its, Switch::Dhcp)), those(&can_set_dns));
        assert_eq!(those(&can_look).len(), FAMILIES.len());
        let not = json!({"family": "tplink_cgi", "supported": false});
        assert!(
            !can_reconnect(&not)
                && !can_set_dns(&not)
                && !can_set_channel(&not)
                && !can_turn(&not, Switch::Dhcp)
                && !can_look(&not)
                && !can_look(&Value::Null)
        );
        for ip in ["8.8.8.8", "127.0.0.1"] {
            let (ip, good) = (ip.parse().unwrap(), router_value(ALL[5]));
            assert_eq!(reconnect(ip, &good, &right(), &|| true), Err(ODD));
            assert_eq!(look_inside(ip, &good, &right(), &|| true), Err(ODD));
            assert_eq!(set_dns(ip, &good, &right(), &Dns::Use(OURS), &|_| true), Err(ODD));
            assert_eq!(set_channel(ip, &good, &right(), &Channel::Use { from: 1, to: 6 }, &|_| true), Err(ODD));
            assert_eq!(turn(ip, &good, &right(), &Turn::Use(Switch::Dhcp), &|_| true), Err(ODD));
        }
    }

    #[test]
    fn the_line_is_ended_and_started_again() {
        for_each_family(|story| {
            let value = router_value(story);
            let can = can_reconnect(&value);
            for kind in ["dhcp", "pppoe", "static"] {
                let its = match kind {
                    "dhcp" => can,
                    "pppoe" => can && story.0 != "tplink_mr" && !(story.0 == "tplink_luci" && story.1 != Some("sg")),
                    _ => false,
                };
                let home = |deaf, says_no| Home { kind, deaf, says_no, ..Default::default() };
                let router = Running::with(story, home(false, false));
                let result = router.reconnect(&value, &|| router.done() == [1, 0, 0, 0, 0]);
                let what = format!("{story:?} {kind}: {result:?} {:?}", router.fake.lock().unwrap().seen.lines);
                if !its {
                    assert_eq!(result, Err(Trouble::NotPossible), "{what}");
                    assert_eq!(router.done(), [usize::from(can), 0, 0, 0, 0], "{what}");
                    continue;
                }
                assert_eq!((result, router.done()), (Ok(Again::Line), [1, 1, 1, 0, 0]), "{what}");
                assert_eq!(router.fake.lock().unwrap().seen.logouts, 1, "{what}");
                // No name and no password of the line is ever sent.
                for secret in SECRETS {
                    assert!(!what.contains(secret), "{what}");
                }

                let router = Running::with(story, home(false, false));
                assert_eq!(router.reconnect(&value, &|| false), Err(Trouble::Stopped), "{what}");
                assert_eq!(router.done(), [1, 0, 0, 0, 0], "{what}");

                let router = Running::with(story, home(false, true));
                assert_eq!(router.reconnect(&value, &|| true), Err(Trouble::Refused), "{what}");
                assert_eq!(router.done(), [1, 0, 0, 0, 0], "{what}");

                // The line is off and doesn't start: then the whole router restarts.
                let router = Running::with(story, home(true, false));
                assert_eq!(router.reconnect(&value, &|| true), Ok(Again::Restart), "{what}");
                assert_eq!(router.done(), [1, 1, 2, 0, 1], "{what}");

                let plan = Plan { home: home(true, false), refuses: true, ..Default::default() };
                let router = Running::start(Fake::new(story, plan));
                assert_eq!(router.reconnect(&value, &|| true), Err(Trouble::LineOff), "{what}");
            }
        });
        // With a SIM card in use the cable's line isn't the one that matters.
        let sim = Running::with(ALL[12], Home { line: "sim", ..Default::default() });
        assert_eq!(sim.reconnect(&router_value(ALL[12]), &|| true), Err(Trouble::NotPossible));
        assert_eq!(sim.done()[1..], [0, 0, 0, 0]);
    }

    #[test]
    fn the_dns_is_changed_and_put_back() {
        let use_ours = Dns::Use(OURS);
        let ours = OURS.map(|ip| ip.to_string());
        for_each_family(|story| {
            let value = router_value(story);
            if !can_set_dns(&value) {
                let router = Running::with(story, Home::default());
                let result = router.set_dns(&value, &use_ours, &|_| panic!("nothing to note"));
                assert_eq!((result, router.done()), (Err(Trouble::NotPossible), [0; 5]), "{story:?}");
                return;
            }
            let by_itself = usize::from(story.0 != "tenda_n_old");
            for before in [[String::new(), String::new()], ["10.0.0.53".to_string(), "10.0.0.54".to_string()]] {
                let home = |takes| Home { dns: before.clone(), takes, ..Default::default() };
                let noted = Mutex::new(Value::Null);
                let note = |v: &Value| {
                    *noted.lock().unwrap() = v.clone();
                    true
                };
                let router = Running::with(story, home(Takes::All));
                let result = router.set_dns(&value, &use_ours, &|v| router.done()[3] == 0 && note(v));
                let what = format!("{story:?} {result:?} {:?}", router.fake.lock().unwrap().seen.lines);
                assert_eq!(result, Ok(ChangeEnd::Done { restarts: true }), "{what}");
                assert_eq!((router.done(), router.dns()), ([1, 0, 0, 1, by_itself], ours.clone()), "{what}");
                let kept = noted.lock().unwrap().clone();
                // Kept is the DNS and nothing else of the router.
                let lan = lan_of(family_of(&value).unwrap()).unwrap();
                for side in ["old", "ours"] {
                    let its = kept[side].as_object().unwrap();
                    assert!(its.iter().all(|(name, v)| lan.dns.contains(&&**name) && is_dns(v.as_str().unwrap())));
                    assert_eq!((its.len(), kept.as_object().unwrap().len()), (lan.dns.len(), 2), "{kept}");
                }

                // Put back later, in another sign-in.
                let back = Dns::Back { old: &kept["old"], ours: &kept["ours"] };
                let nothing = |_: &Value| true;
                let result = router.set_dns(&value, &back, &nothing);
                assert_eq!((result, router.dns()), (Ok(ChangeEnd::Done { restarts: false }), before.clone()), "{what}");
                assert_eq!(router.done(), [2, 0, 0, 2, by_itself], "{what}");
                // Twice is once.
                assert_eq!(router.set_dns(&value, &back, &nothing), Ok(ChangeEnd::Done { restarts: false }), "{what}");
                assert_eq!(router.done()[3], 2, "{what}");
                // Somebody else has changed it since: left alone.
                router.fake.lock().unwrap().plan.home.dns = ["8.8.4.4".into(), String::new()];
                assert_eq!(router.set_dns(&value, &back, &nothing), Ok(ChangeEnd::Other), "{what}");
                assert_eq!(router.done()[3], 2, "{what}");
                // It's ours already, and names fail all the same.
                router.fake.lock().unwrap().plan.home.dns = ours.clone();
                assert_eq!(router.set_dns(&value, &use_ours, &note), Err(Trouble::NotPossible), "{what}");

                let router = Running::with(story, home(Takes::All));
                assert_eq!(router.set_dns(&value, &use_ours, &|_| false), Err(Trouble::Stopped), "{what}");
                assert_eq!((router.done(), router.dns()), ([1, 0, 0, 0, 0], before.clone()), "{what}");

                let router = Running::with(story, home(Takes::Nothing));
                assert_eq!(router.set_dns(&value, &use_ours, &note), Err(Trouble::Refused), "{what}");
                assert_eq!((router.done(), router.dns()), ([1, 0, 0, 1, 0], before.clone()), "{what}");

                let router = Running::with(story, Home { says_no: true, ..home(Takes::All) });
                assert_eq!(router.set_dns(&value, &use_ours, &note), Err(Trouble::Refused), "{what}");
                assert_eq!(router.done(), [1, 0, 0, 0, 0], "{what}");

                // It makes something else of it, so the old one goes back at once.
                let router = Running::with(story, home(Takes::Oddly));
                assert_eq!(router.set_dns(&value, &use_ours, &note), Ok(ChangeEnd::Back), "{what}");
                assert_eq!((router.done(), router.dns()), ([1, 0, 0, 2, 0], before.clone()), "{what}");
                let router = Running::with(story, home(Takes::Breaks));
                assert_eq!(router.set_dns(&value, &use_ours, &note), Ok(ChangeEnd::Unknown), "{what}");
                assert_eq!((router.done(), router.dns()), ([1, 0, 0, 2, 0], before.clone()), "{what}");
            }
            // Off, or a setting that it doesn't show: nothing is written.
            let lan = lan_of(family_of(&value).unwrap()).unwrap();
            let off = Home { dhcp: false, ..Default::default() };
            let gap = |name: &&'static str| Home { hides: Some(name), ..Default::default() };
            for home in lan.names.iter().map(gap).chain([off]) {
                let what = format!("{story:?} {:?} {}", home.hides, home.dhcp);
                let router = Running::with(story, home);
                let result = router.set_dns(&value, &use_ours, &|_| panic!("nothing to note"));
                assert!(matches!(result, Err(Trouble::NotPossible | ODD)), "{what}: {result:?}");
                assert_eq!(router.done(), [1, 0, 0, 0, 0], "{what}");
            }
        });
        // One that keeps the last DNS instead of an empty one gets its own address.
        for story in [ALL[8], ALL[9], ALL[10]] {
            let router = Running::with(story, Home { takes: Takes::NotEmpty, dns: ours.clone(), ..Default::default() });
            let (old, its) =
                (json!({"pri_dns": "", "snd_dns": ""}), json!({"pri_dns": "1.1.1.1", "snd_dns": "8.8.8.8"}));
            let result = router.set_dns(&router_value(story), &Dns::Back { old: &old, ours: &its }, &|_| true);
            assert_eq!(result, Ok(ChangeEnd::Done { restarts: false }));
            assert_eq!(router.dns(), ["127.0.0.1".to_string(), String::new()]);
        }
    }

    const NEW: Channel = Channel::Use { from: 4, to: 11 };

    #[test]
    fn the_channel_is_changed_and_put_back() {
        for_each_family(|story| {
            let value = router_value(story);
            if !can_set_channel(&value) {
                let router = Running::with(story, Home::default());
                let result = router.set_channel(&value, &NEW, &|_| panic!("nothing to note"));
                assert_eq!((result, router.done()), (Err(Trouble::NotPossible), [0; 5]), "{story:?}");
                return;
            }
            let done = Ok(ChangeEnd::Done { restarts: false });
            // It chose by itself, or somebody set it.
            for before in ["0", "4"] {
                let home = |takes| Home { channel: before, takes, ..Default::default() };
                let noted = Mutex::new(Value::Null);
                let note = |v: &Value| {
                    *noted.lock().unwrap() = v.clone();
                    true
                };
                let router = Running::with(story, home(Takes::All));
                let result = router.set_channel(&value, &NEW, &|v| router.done()[3] == 0 && note(v));
                let lines = router.fake.lock().unwrap().seen.lines.join("\n");
                let what = format!("{story:?} {result:?} {lines}");
                assert_eq!((result, router.done(), router.channel()), (done, [1, 0, 0, 1, 0], "11"), "{what}");
                // Neither the name nor the password of the Wi-Fi is asked for, sent or kept.
                for word in SECRETS.into_iter().chain(["SSID", "ssid", "PreShared", "wifiBasicCfg", "BridgeKey", "Pwd"])
                {
                    assert!(!what.contains(word), "{word}: {what}");
                }
                let kept = noted.lock().unwrap().clone();
                assert_eq!(kept.as_object().unwrap().len(), 2);
                for side in ["old", "ours"] {
                    let its = kept[side].as_object().unwrap();
                    assert!(!its.is_empty() && its.values().all(|v| is_channel(v.as_str().unwrap())), "{kept}");
                }

                let back = Channel::Back { old: &kept["old"], ours: &kept["ours"] };
                let nothing = |_: &Value| true;
                assert_eq!((router.set_channel(&value, &back, &nothing), router.channel()), (done, before), "{what}");
                assert_eq!(router.done(), [2, 0, 0, 2, 0], "{what}");
                // Twice is once, and somebody else's channel is left alone.
                assert_eq!((router.set_channel(&value, &back, &nothing), router.done()[3]), (done, 2), "{what}");
                router.fake.lock().unwrap().plan.home.channel = "1";
                assert_eq!(router.set_channel(&value, &back, &nothing), Ok(ChangeEnd::Other), "{what}");
                // The phone is on 4, so this isn't the Wi-Fi that it's on.
                assert_eq!(router.set_channel(&value, &NEW, &nothing), Err(Trouble::NotPossible), "{what}");
                assert_eq!(router.done()[3], 2, "{what}");

                let router = Running::with(story, home(Takes::All));
                assert_eq!(router.set_channel(&value, &NEW, &|_| false), Err(Trouble::Stopped), "{what}");
                assert_eq!((router.done(), router.channel()), ([1, 0, 0, 0, 0], before), "{what}");
                let router = Running::with(story, home(Takes::Nothing));
                assert_eq!(router.set_channel(&value, &NEW, &note), Err(Trouble::Refused), "{what}");
                let router = Running::with(story, Home { says_no: true, ..home(Takes::All) });
                assert_eq!(router.set_channel(&value, &NEW, &note), Err(Trouble::Refused), "{what}");
                assert_eq!((router.done(), router.channel()), ([1, 0, 0, 0, 0], before), "{what}");
                let router = Running::with(story, home(Takes::Oddly));
                assert_eq!(router.set_channel(&value, &NEW, &note), Ok(ChangeEnd::Back), "{what}");
                assert_eq!((router.done(), router.channel()), ([1, 0, 0, 2, 0], before), "{what}");
                let router = Running::with(story, home(Takes::Breaks));
                assert_eq!(router.set_channel(&value, &NEW, &note), Ok(ChangeEnd::Unknown), "{what}");
                assert_eq!((router.done(), router.channel()), ([1, 0, 0, 2, 0], before), "{what}");
                // The Wi-Fi is gone at once: it's in, and never sent twice.
                let router = Running::with(story, Home { gone: true, ..home(Takes::All) });
                assert_eq!(router.set_channel(&value, &NEW, &note), done, "{what}");
                assert_eq!((router.done(), router.channel()), ([1, 0, 0, 1, 0], "11"), "{what}");
                // On the way back that isn't enough: it stays open, so that it can be tried again.
                let router = Running::with(story, Home { channel: "11", gone: true, ..home(Takes::All) });
                assert_eq!(router.set_channel(&value, &back, &nothing), Ok(ChangeEnd::Unknown), "{what}");
            }
            // Off, joined to another one, without that channel, or a gap: nothing is written.
            let radio = |radio: &'static str| Home { radio, ..Default::default() };
            let gap = |hides: &'static str| Home { hides: Some(hides), ..Default::default() };
            let mut bad = vec![radio("other"), gap("all")];
            let its = RADIOS.iter().find(|radio| radio.family == story.0).unwrap();
            bad.extend(its.names.iter().map(|name| gap(name)));
            if story.0 != "tenda_n_old" {
                bad.extend([radio("off"), radio("few")]);
            }
            for home in bad {
                let what = format!("{story:?} {} {:?}", home.radio, home.hides);
                let router = Running::with(story, home);
                let result = router.set_channel(&value, &NEW, &|_| panic!("nothing to note"));
                assert!(matches!(result, Err(Trouble::NotPossible | ODD)), "{what}: {result:?}");
                assert_eq!(router.done(), [1, 0, 0, 0, 0], "{what}");
            }
            // Only 1, 6 and 11, and not the one that it's on. Nobody signs in for that.
            for (from, to) in [(1, 13), (1, 36), (1, 0), (6, 6), (1, 3)] {
                let router = Running::with(story, Home::default());
                let result = router.set_channel(&value, &Channel::Use { from, to }, &|_| true);
                assert_eq!((result, router.done()), (Err(Trouble::NotPossible), [0; 5]), "{from} {to}");
            }
        });
        for (list, has) in [
            ("", true),
            ("1,2,6", false),
            ("1-13", true),
            ("1-10", false),
            ("1, 6, 11", true),
            ("x", false),
            ("9-", false),
        ] {
            assert_eq!(has_channel(list, 11), has, "{list}");
        }
    }

    /// The backup: one sign-in, nothing is written, and nothing secret is in it.
    #[test]
    fn a_snapshot_reads_the_settings_and_changes_nothing() {
        let (channels, switches) = (AtomicUsize::new(0), AtomicUsize::new(0));
        for_each_family(|story| {
            let value = router_value(story);
            let router = Running::with(story, Home { wps: "on", ..Default::default() });
            let told = snapshot_at(Ipv4Addr::LOCALHOST, router.port, &value, &right(), &|| true);
            let lines = router.fake.lock().unwrap().seen.lines.join("\n");
            let told = told.unwrap_or_else(|trouble| panic!("{story:?}: {trouble:?} {lines}"));
            assert_eq!((router.done()[0], router.done()[3], router.done()[4]), (1, 0, 0), "{story:?} {lines}");
            let inside = router.look_inside(&value).unwrap();
            assert_eq!((&told["dns"], &told["lan_dhcp"]), (&inside["dns"], &inside["lan_dhcp"]), "{story:?}");
            channels.fetch_add(usize::from(!told["channel"].is_null()), Ordering::SeqCst);
            switches.fetch_add(usize::from(told["wps"] == true), Ordering::SeqCst);
            for word in SECRETS.into_iter().chain(["SSID", "ssid", "PreShared", "pin"]) {
                assert!(!told.to_string().contains(word), "{word}: {told}");
            }
            let router = Running::with(story, Home::default());
            let stopped = snapshot_at(Ipv4Addr::LOCALHOST, router.port, &value, &right(), &|| false);
            assert_eq!(stopped, Err(Trouble::Stopped), "{story:?}");
        });
        let (channels, switches) = (channels.into_inner(), switches.into_inner());
        assert!(channels >= 4 && switches >= 2, "{channels} {switches}");
    }

    #[test]
    fn a_switch_is_turned_and_put_back() {
        for_each_family(|story| {
            let value = router_value(story);
            for switch in [Switch::Wps, Switch::Dhcp] {
                // How it was before the app came, and after.
                let (before, after) = (switch == Switch::Wps, switch == Switch::Dhcp);
                let home = |takes| Home { wps: "on", dhcp: switch == Switch::Wps, takes, ..Default::default() };
                let turned = Turn::Use(switch);
                if !can_turn(&value, switch) {
                    let router = Running::with(story, home(Takes::All));
                    let result = router.turn(&value, &turned, &|_| panic!("nothing to note"));
                    assert_eq!((result, router.done()), (Err(Trouble::NotPossible), [0; 5]), "{story:?}");
                    continue;
                }
                let done = Ok(ChangeEnd::Done { restarts: false });
                let noted = Mutex::new(Value::Null);
                let note = |v: &Value| {
                    *noted.lock().unwrap() = v.clone();
                    true
                };
                let router = Running::with(story, home(Takes::All));
                let result = router.turn(&value, &turned, &|v| router.done()[3] == 0 && note(v));
                let lines = router.fake.lock().unwrap().seen.lines.join("\n");
                let what = format!("{story:?} {switch:?} {result:?} {lines}");
                assert_eq!((result, router.done(), router.is_on(switch)), (done, [1, 0, 0, 1, 0], after), "{what}");
                // Three letters alone can also stand in something encrypted.
                for word in SECRETS.into_iter().chain(["SSID", "ssid", "PreShared", "pin=", "\"pin\""]) {
                    assert!(!what.contains(word), "{word}: {what}");
                }
                let kept = noted.lock().unwrap().clone();
                assert!(["old", "ours"].iter().all(|side| kept[side].as_object().unwrap().len() == 1), "{kept}");
                // It's there already: nothing is sent.
                let nothing = |_: &Value| panic!("nothing to note");
                assert_eq!((router.turn(&value, &turned, &nothing), router.done()[3]), (done, 1), "{what}");

                let back = Turn::Back { switch, old: &kept["old"], ours: &kept["ours"] };
                assert_eq!((router.turn(&value, &back, &|_| true), router.is_on(switch)), (done, before), "{what}");
                assert_eq!((router.turn(&value, &back, &nothing), router.done()[3]), (done, 2), "{what}");
                let odd = json!({"wps": "x"});
                let back = Turn::Back { switch, old: &odd, ours: &odd };
                assert_eq!((router.turn(&value, &back, &nothing), router.done()[3]), (Err(ODD), 2), "{what}");

                for (its, stops, end, writes) in [
                    (home(Takes::All), true, Err(Trouble::Stopped), 0),
                    (home(Takes::Nothing), false, Err(Trouble::Refused), 1),
                    (Home { says_no: true, ..home(Takes::All) }, false, Err(Trouble::Refused), 0),
                    (home(Takes::Breaks), false, Ok(ChangeEnd::Unknown), 2),
                    // A page that it doesn't have.
                    (Home { hides: Some("all"), ..home(Takes::All) }, false, Err(Trouble::NotPossible), 0),
                ] {
                    let router = Running::with(story, its);
                    let result = router.turn(&value, &turned, &|_| !stops);
                    let what = format!("{what}\n{:?} {end:?}", router.fake.lock().unwrap().plan.home.takes);
                    // Without its list one family says nothing that can be read.
                    let same = result == end || end == Err(Trouble::NotPossible) && result == Err(ODD);
                    assert!(same && router.done()[3] == writes, "{result:?} {:?} {what}", router.done());
                    assert!(writes > 1 || router.is_on(switch) == before, "{what}");
                }
            }
            // Something else changed too, so all of it goes back.
            if can_turn(&value, Switch::Dhcp) {
                let router = Running::with(story, Home { dhcp: false, takes: Takes::Oddly, ..Default::default() });
                let result = router.turn(&value, &Turn::Use(Switch::Dhcp), &|_| true);
                assert_eq!((result, router.is_on(Switch::Dhcp)), (Ok(ChangeEnd::Back), false), "{story:?}");
            }
        });
    }

    /// Silence, a cut, junk and so on at each single request after the login.
    #[test]
    fn whatever_goes_wrong_inside_the_line_is_not_left_off() {
        for_each_family(|story| {
            let value = &router_value(story);
            let plan = |fault| Plan { fault, ..Default::default() };
            let steps = |run: &dyn Fn(&Running)| {
                let router = Running::start(Fake::new(story, plan(None)));
                run(&router);
                router.fake.lock().unwrap().seen.requests
            };
            let login =
                steps(&|router| drop(look_inside_at(Ipv4Addr::LOCALHOST, router.port, value, &right(), &|| false)));
            let login = login - usize::from(signs_out(story.0));
            let (look, line) = (steps(&|r| _ = r.look_inside(value)), steps(&|r| _ = r.reconnect(value, &|| true)));
            let dns = steps(&|r| _ = r.set_dns(value, &Dns::Use(OURS), &|_| true));
            let channel = steps(&|r| _ = r.set_channel(value, &NEW, &|_| true));
            for fault in [Fault::Silence, Fault::Cut, Fault::Junk, Fault::Huge, Fault::Away, Fault::Drip] {
                std::thread::scope(|s| {
                    for step in login..look {
                        s.spawn(move || {
                            let router = Running::start(Fake::new(story, plan(Some((step, fault)))));
                            let result = router.look_inside(value);
                            let what = format!("{story:?} {fault:?} at {step}: {result:?}");
                            assert_eq!(router.done(), [1, 0, 0, 0, 0], "{what}");
                            // Nothing that it says can be a fault that isn't there.
                            let why = result.as_ref().map(|told| told["why"].clone()).unwrap_or_default();
                            assert!(why.is_null(), "{what}");
                        });
                    }
                    for step in login..line {
                        s.spawn(move || {
                            let router = Running::start(Fake::new(story, plan(Some((step, fault)))));
                            let result = router.reconnect(value, &|| true);
                            let [logins, ends, starts, writes, restarts] = router.done();
                            let what = format!("{story:?} {fault:?} at {step}: {result:?} {:?}", router.done());
                            assert!(logins == 1 && ends <= 1 && writes == 0 && restarts <= 1, "{what}");
                            assert!(ends == 0 || starts >= 1, "the line is left off: {what}");
                            assert_eq!(result.is_ok(), ends == 1, "{what}");
                        });
                    }
                    for step in login..channel {
                        s.spawn(move || {
                            let router = Running::start(Fake::new(story, plan(Some((step, fault)))));
                            let noted = AtomicUsize::new(0);
                            let result = router.set_channel(value, &NEW, &|_| {
                                noted.fetch_add(1, Ordering::SeqCst);
                                true
                            });
                            let [logins, _, _, writes, restarts] = router.done();
                            let what = format!("{story:?} {fault:?} at {step}: {result:?} {:?}", router.done());
                            assert!(logins == 1 && writes <= 2 && restarts == 0, "{what}");
                            assert_eq!(writes > 0, noted.load(Ordering::SeqCst) == 1, "{what}");
                            match result {
                                Err(_) => assert!(writes == 0, "{what}"),
                                Ok(ChangeEnd::Done { .. }) => assert_eq!(router.channel(), "11", "{what}"),
                                Ok(ChangeEnd::Back) => assert_eq!(router.channel(), "0", "{what}"),
                                Ok(ChangeEnd::Unknown) => {}
                                _ => panic!("{what}"),
                            }
                        });
                    }
                    for step in login..dns {
                        s.spawn(move || {
                            let router = Running::start(Fake::new(story, plan(Some((step, fault)))));
                            let noted = AtomicUsize::new(0);
                            let result = router.set_dns(value, &Dns::Use(OURS), &|_| {
                                noted.fetch_add(1, Ordering::SeqCst);
                                true
                            });
                            let [logins, _, _, writes, restarts] = router.done();
                            let what = format!("{story:?} {fault:?} at {step}: {result:?} {:?}", router.done());
                            assert!(logins == 1 && writes <= 2 && restarts <= 1, "{what}");
                            assert!(writes == 0 || noted.load(Ordering::SeqCst) == 1, "{what}");
                            let now = router.dns();
                            match result {
                                Err(Trouble::Refused | Trouble::NotPossible | ODD) | Ok(ChangeEnd::Back) => {
                                    assert_eq!(now, ["", ""], "{what}");
                                }
                                Ok(ChangeEnd::Done { .. }) => assert_eq!(now[0], "1.1.1.1", "{what}"),
                                Err(Trouble::NoAnswer) => assert_eq!(writes, 0, "{what}"),
                                Ok(ChangeEnd::Unknown) => {}
                                _ => panic!("{what}"),
                            }
                        });
                    }
                });
            }
        });
    }

    #[test]
    fn locked_busy_and_other_answers_to_a_login() {
        let page = "HTTP/1.1 200 OK\r\nContent-Length: 13\r\n\r\n<html></html>";
        let say = |story: usize, answer: &'static str| {
            let router = Running::start(Fake::new(ALL[story], Plan { login_says: Some(answer), ..Default::default() }));
            let result = router.restart(&router_value(ALL[story]), PASSWORD, &|| panic!("nobody signed in"));
            assert_eq!(router.fake.lock().unwrap().seen.logins, 1);
            result.unwrap_err()
        };
        let http = |status: &str, body: &str| &*Box::leak(http(status, "", body).into_boxed_str());
        let json = |v: Value| http("200 OK", &v.to_string());
        let (ac, n, stok, cgi, gdpr, classic, plain, c80, mr) = (0, 1, 3, 5, 6, 8, 9, 11, 12);
        for (story, answer, trouble) in [
            (ac, http("200 OK", "1"), Trouble::WrongPassword),
            (ac, page, ODD),
            (ac, http("500 Oops", ""), ODD),
            (n, page, ODD),
            (stok, page, Trouble::Locked),
            (stok, http("200 OK", "{\"errCode\": 0}"), ODD),
            (stok, http("200 OK", "{\"errCode\": 77}"), ODD),
            (cgi, http("500 Internal Server Error", ""), Trouble::Busy),
            (cgi, http("200 OK", "[error]71111"), Trouble::WrongPassword),
            (cgi, http("403 Forbidden", ""), Trouble::WrongPassword),
            (cgi, page, ODD),
            (gdpr, "no header at all, only this", Trouble::WrongPassword),
            (gdpr, http("200 OK", "$.ret=71233;"), Trouble::WrongPassword),
            (gdpr, http("200 OK", "$.ret=71234;"), ODD),
            (gdpr, http("500 Oops", ""), ODD),
            (
                gdpr,
                "HTTP/1.1 406 Not Acceptable\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n<html>406</html>",
                ODD,
            ),
            (
                plain,
                json(json!({"success": false, "data": {"failureCount": 9, "attemptsAllowed": 10}})),
                Trouble::Locked,
            ),
            (
                plain,
                json(json!({"success": false, "data": {"failureCount": 3, "attemptsAllowed": 10}})),
                Trouble::WrongPassword,
            ),
            (plain, json(json!({"success": false, "data": {"remainTime": "7100"}})), Trouble::Locked),
            (plain, json(json!({"success": false, "data": {"remainAttempts": 1}})), Trouble::Locked),
            (plain, json(json!({"success": false})), Trouble::WrongPassword),
            (plain, json(json!({"success": false, "errorcode": "no such callback"})), ODD),
            (plain, json(json!({"success": true, "data": {"stok": "../x"}})), ODD),
            (classic, json(json!({"success": false, "errorcode": "no such callback"})), ODD),
            (classic, json(json!({"data": "bm9ib2R5"})), ODD),
            (c80, http("403 Forbidden", ""), Trouble::WrongPassword),
            (c80, http("503 Busy", ""), ODD),
            (mr, http("200 OK", "$.ret=1; var currAuthTimes=2;"), Trouble::WrongPassword),
            (mr, http("200 OK", "$.ret=1; var currAuthTimes=4;"), Trouble::Locked),
            (mr, http("200 OK", "$.ret=1; var currAuthTimes=5; var currForbidTime=\"900\";"), Trouble::Locked),
            (mr, page, ODD),
        ] {
            assert_eq!(say(story, answer), trouble, "{:?}: {answer}", ALL[story]);
        }

        // Before the login.
        let early = |story: usize, question: &'static str, answer: &'static str| {
            let plan = Plan { instead: Some((question, answer)), ..Default::default() };
            let router = Running::start(Fake::new(ALL[story], plan));
            let result = router.restart(&router_value(ALL[story]), PASSWORD, &|| panic!("nobody signed in"));
            assert_eq!(router.fake.lock().unwrap().seen.logins, 0, "{question}");
            result.unwrap_err()
        };
        let http = |body: &str| &*Box::leak(ok(body).into_boxed_str());
        let home = "GET /goform/getHomePageInfo?modules=loginAuth";
        for (story, question, answer, trouble) in [
            (stok, "GET /goform/loginInfo", http("{\"leftTimes\": \"1\"}"), Trouble::Locked),
            (2, home, http("{\"loginAuth\": {\"hasLoginPwd\": false}}"), Trouble::NoPassword),
            (2, home, http("{\"loginAuth\": {\"hasLoginPwd\": \"false\"}}"), Trouble::NoPassword),
            (2, home, http("{}"), ODD),
            (n, "GET /goform/getstok", http("{\"random\": \"\"}"), ODD),
            (4, "GET /", http("<html>something else</html>"), ODD),
            (gdpr, "POST /cgi/getParm", http("ee=\"3\"; nn=\"1\"; seq=\"1\";"), ODD),
            (classic, "POST /cgi-bin/luci/;stok=/login?form=auth&operation=read", http("{\"success\": true}"), ODD),
            (c80, "POST /?code=16&asyn=0", http("00000\r\n010001\r\nxyz\r\n5\r\n"), ODD),
        ] {
            assert_eq!(early(story, question, answer), trouble, "{question}: {answer}");
        }
    }

    #[test]
    fn only_a_supported_router_is_restarted() {
        let router = Running::start(Fake::new(ALL[0], Plan::default()));
        let good = router_value(ALL[0]);
        for (key, value) in [
            ("supported", json!(false)),
            ("supported", json!("true")),
            ("family", json!("x")),
            ("family", Value::Null),
            ("kind", json!("raw")),
        ] {
            let mut other = good.clone();
            other[key] = value;
            assert_eq!(router.restart(&other, PASSWORD, &|| true), Err(ODD), "{other}");
        }
        assert_eq!(router.restart(&json!({"family": "tplink_luci", "supported": true}), PASSWORD, &|| true), Err(ODD));
        assert_eq!(router.fake.lock().unwrap().seen.requests, 0);
        let login = Login { username: USER.into(), password: PASSWORD.into(), saved_for: None };
        for ip in ["8.8.8.8", "127.0.0.1", "169.254.1.1"] {
            assert_eq!(restart(ip.parse().unwrap(), &good, &login, &|| true), Err(ODD));
            assert!(!answers(ip.parse().unwrap(), &good));
        }
        // Nobody is there.
        let gone = TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port();
        for story in ALL {
            let result = restart_at(Ipv4Addr::LOCALHOST, gone, &router_value(story), &login, &|| panic!("not in"));
            assert_eq!(result, Err(Trouble::NoAnswer), "{story:?}");
            let site = Site { ip: Ipv4Addr::LOCALHOST, port: gone, until: Instant::now() + PATIENCE };
            assert!(!answers_at(site, &router_value(story)));
        }
    }

    /// Another router at the same address doesn't count as "back".
    #[test]
    fn another_family_is_not_the_same_router() {
        let same = |a: &str, b: &str| {
            // The two share their page or their question: gateway and network number tell more there.
            let groups = [["tplink_gdpr", "tplink_mr"], ["tplink_cgi", "tplink_gdpr"], ["tplink_cgi", "tplink_mr"]];
            a == b || groups.contains(&[a, b]) || groups.contains(&[b, a]) || a == "tenda_ac" && b.starts_with("tenda")
        };
        for_each_family(|story| {
            let router = Running::start(Fake::new(story, Plan::default()));
            for asked in ALL {
                let answered = answers_at(router.site(), &router_value(asked));
                assert!(!answered || same(asked.0, story.0), "{asked:?} but it's {story:?}");
            }
        });
        assert!(!answers_at(Site { ip: Ipv4Addr::LOCALHOST, port: 1, until: Instant::now() }, &Value::Null));
    }

    /// Near misses: what looks almost like a family that the app knows.
    #[test]
    fn in_doubt_a_router_is_not_supported() {
        for (family, kind, model, firmware, expected) in [
            ("tenda_ac", None, None, None, true),
            ("tenda_ac", None, Some("RX3"), None, true),
            ("tenda_ac", None, Some("Wireless Router"), None, true),
            ("tenda_ac", None, Some("RX12"), None, false),
            ("tenda_ac", None, Some("Nova MW6"), None, false),
            ("tenda_n", None, Some("N301"), None, true),
            ("tenda_n", None, Some("N150"), None, false),
            ("tenda_n_old", None, Some("F3"), Some("V12.01.01.55"), true),
            ("tenda_n_old", None, Some("F3"), Some("V12.02.01.55"), false),
            ("tenda_n_old", None, Some("F3"), None, false),
            ("tenda_n_old", None, Some("F6"), Some("11.0.0.1"), false),
            ("tenda_n_old", None, None, Some("11.0.0.1"), false),
            ("tenda_stok", None, Some("RX27"), None, true),
            ("tenda_stok", None, Some("AC23"), None, false),
            ("tplink_rpm", None, Some("TL-WR740N"), None, true),
            ("tplink_rpm", None, Some("TD-W8960N"), None, false),
            ("tplink_cgi", None, Some("Archer C20"), None, true),
            ("tplink_cgi", None, None, None, false),
            ("tplink_cgi", None, Some("EX220"), None, false),
            ("tplink_cgi", None, Some("Archer VR600"), None, false),
            ("tplink_gdpr", Some("raw"), None, None, false),
            ("tplink_gdpr", Some("raw"), Some("TL-MR3420"), None, false),
            ("tplink_gdpr", Some("raw"), Some("Archer C20 v4"), None, true),
            ("tplink_luci", Some("classic"), None, None, false),
            ("tplink_luci", Some("classic"), Some("Archer C1200"), None, false),
            ("tplink_luci", Some("classic"), Some("Archer C5400X"), None, false),
            ("tplink_luci", Some("sg"), Some("Archer AX72"), None, false),
            ("tplink_luci", Some("classic"), Some("Archer AX73"), None, true),
            ("tplink_luci", Some("classic"), Some("TL-WR3002X"), None, true),
            ("tplink_c80", None, Some("Archer MR515"), None, true),
            ("tplink_mr", Some("raw"), Some("TL-MR105"), None, true),
            ("tplink_mr", Some("raw"), Some("Archer MR600"), None, false),
            ("tplink_mr", Some("raw"), Some("Archer MR600 v5"), None, false),
            ("tplink_mr", Some("raw"), Some("Archer MR600 V2.0"), None, true),
            ("tplink_mr", Some("raw"), Some("Archer MR200 v2"), None, false),
            ("tplink_mr", Some("pkcs1"), Some("TL-MR6400 v7"), None, true),
            ("tplink_mr", Some("pkcs1"), Some("Archer VR400 v2"), None, true),
            ("tplink_mr", None, Some("Archer MR400"), None, false),
            ("tplink_deco", Some("classic"), Some("Deco X50"), None, true),
            ("tplink_deco", Some("classic"), Some("Deco E4R"), None, false),
            ("tplink_deco", Some("classic"), Some("Deco BE85"), None, false),
            ("x", None, None, None, false),
        ] {
            assert_eq!(fits(family, kind, model, firmware), expected, "{family} {model:?} {firmware:?}");
        }
        let certificate = |name: &str| json!({"data": {"certification": [name]}});
        let auth = |len: usize| json!({"data": {"key": ["b".repeat(len), "010001"]}});
        for (password, auth, config, kind) in [
            (256, Some(auth(256)), None, Some("classic")),
            (512, Some(auth(256)), None, Some("plain")),
            (512, None, None, Some("plain")),
            (256, Some(auth(128)), None, None),
            (512, Some(auth(128)), None, None),
            (256, None, None, None),
            (384, Some(auth(256)), None, None),
            (256, Some(auth(128)), Some(certificate("EU CE RED")), Some("sg")),
            (256, Some(auth(256)), Some(certificate("other")), Some("classic")),
        ] {
            assert_eq!(luci_kind(password, auth.as_ref(), config.as_ref()), kind, "{password} {config:?}");
        }

        // By what they answer. Always TP-Link with this model, known over UPnP.
        let middle = || ("GET /", ok("<title>TP-Link</title> oid_str.js"));
        let short = |script: &str| ok(&format!("ee=\"010001\"; nn=\"{}\"; seq=\"5\"; {script}", "A1".repeat(64)));
        let way = |text: &str| ("GET /js/tpEncrypt.js", ok(text));
        for (model, pages, family, kind, supported) in [
            ("TL-WR840N", vec![middle(), (GDPR, short("")), way("x(512, 1)")], "tplink_gdpr", Some("pkcs1"), true),
            ("TL-WR840N", vec![middle(), (GDPR, short("")), way("x(512, 1) y(512, 0)")], "tplink_gdpr", None, false),
            ("TL-WR840N", vec![middle(), (GDPR, short(""))], "tplink_gdpr", None, false),
            ("TL-WR840N", vec![(GDPR, short("")), way("x(512, 1)")], "tplink_gdpr", None, false),
            ("Router", vec![middle(), (GDPR, short("")), way("x(512, 1)")], "tplink_gdpr", Some("pkcs1"), false),
            ("TL-WR840N", vec![middle()], "tplink_cgi", None, true),
            // A key in another form, or a script that only the later ones have.
            ("TL-WR840N", vec![middle(), (GDPR, ok("{\"nn\": \"1\"}"))], "tplink_cgi", None, false),
            ("TL-WR840N", vec![middle(), (GDPR, http("500 x", "", "")), way("x(512, 1)")], "tplink_cgi", None, false),
            ("Archer MR600 v5", vec![middle(), (GDPR, short(""))], "tplink_mr", None, false),
            ("Archer VR400 v2", vec![middle(), (GDPR, short("var userSetting=1;"))], "tplink_mr", Some("pkcs1"), true),
            ("Archer VR600", vec![middle(), (GDPR, short("var userSetting=1;"))], "tplink_mr", None, false),
        ] {
            let found = Pretend::with(&pages).look(upnp("TP-Link", model));
            assert_eq!((&found["family"], &found["kind"]), (&json!(family), &json!(kind)), "{found}");
            assert_eq!((&found["certain"], &found["supported"]), (&json!(true), &json!(supported)), "{found}");
        }
        // Made by the same company, but nothing is known about its models.
        let found = Pretend::with(&[(LUCI, luci()), ("GET /", ok("x"))]).look(upnp("Mercusys", "MR70X"));
        assert!(found["supported"] == false && found["brand"].is_null(), "{found}");
    }

    #[test]
    fn the_client_reads_what_routers_really_send() {
        let read = |reply: &'static [u8]| {
            let server = TcpListener::bind("127.0.0.1:0").unwrap();
            let port = server.local_addr().unwrap().port();
            std::thread::spawn(move || {
                let mut stream = server.accept().unwrap().0;
                let _ = (stream.read(&mut [0; 2000]), stream.write_all(reply));
                // It stays open: the reply itself has to say where it ends.
                std::thread::sleep(Duration::from_secs(8));
            });
            let mut client = Client::new(Ipv4Addr::LOCALHOST, port, Instant::now() + TIME, PATIENCE);
            let reply = client.send("/", &[], None);
            (reply, client.stream.is_some())
        };
        for (sent, status, text, whole, kept) in [
            (&b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nab"[..], 200, "ab", true, true),
            (b"HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Length: 2\r\n\r\nab", 200, "ab", true, false),
            (b"HTTP/1.0 200 OK\r\nContent-Length: 2\r\n\r\nab", 200, "ab", true, false),
            (b"HTTP/1.1 200 OK\r\nContent-Length: 9\r\n\r\nab", 200, "ab", false, false),
            (b"HTTP/1.1 200 OK\r\nContent-Length: 1\r\n\r\nab", 200, "a", true, false),
            (b"HTTP/1.1 200 OK\r\nContent-Length: x\r\n\r\nab", 200, "ab", true, false),
            (b"HTTP/1.1 200 OK\r\n\r\nab", 200, "ab", true, false),
            (b"HTTP/1.1 302 Found\r\nLocation: /x\r\nContent-Length: 0\r\n\r\n", 302, "", true, true),
            (b"HTTP/1.1 304 Same\r\n\r\n", 304, "", true, true),
            (
                b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n2\r\nab\r\n1;x=1\r\nc\r\n0\r\n\r\n",
                200,
                "abc",
                true,
                true,
            ),
            (b"HTTP/1.1 200 OK\r\nTransfer-Encoding: Chunked\r\n\r\n2\r\nab\r\n0\r\n", 200, "ab", true, false),
            (b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nab", 200, "ab", false, false),
            (b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n$.ret=0;\r\n", 200, "$.ret=0;\r\n", true, false),
            (b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n2\r\nab\r\n<html>", 200, "ab<html>", true, false),
            (b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\nffffffff\r\nab", 200, "ab", false, false),
            (b"<html>no header", 0, "<html>no header", true, false),
            (b"HT", 0, "", false, false),
        ] {
            let (reply, stays) = read(sent);
            let shown = String::from_utf8_lossy(sent);
            if (status, text, whole) == (0, "", false) {
                assert!(reply.unwrap_err().sent, "{shown}");
                continue;
            }
            let reply = reply.unwrap();
            assert_eq!((reply.status, reply.text.as_str(), reply.whole, stays), (status, text, whole, kept), "{shown}");
        }
        // Whatever comes: no crash.
        let good = "2\r\nab\r\n10;a=b\r\n0123456789abcdef\r\n0\r\n\r\n";
        Random(3).texts(2000, &[good], |text| assert!(unpack(text.as_bytes()).0.len() <= text.len()));

        // Nothing from a router may add a line to a request.
        let mut client = Client::new(Ipv4Addr::LOCALHOST, 1, Instant::now() + TIME, PATIENCE);
        for (path, header) in [("/a b", "x"), ("/a\r\nX: y", "x"), ("a", "x"), ("/", "x\r\ny"), ("/", "x\ny")] {
            assert!(!client.send(path, &[("Cookie", header)], None).unwrap_err().sent, "{path}");
        }
        let cookie = |set: &str| {
            let headers = vec![("set-cookie".into(), "a=1".into()), ("Set-Cookie".into(), set.into())];
            Reply { headers, ..Default::default() }.cookie(|name| name == "id")
        };
        assert_eq!(cookie("id=5a; Path=/; HttpOnly").as_deref(), Some("id=5a"));
        for bad in ["id=deleted", "id=", "id", "", "idx=1", "id=a\tb", "id=\u{e9}"] {
            assert_eq!(cookie(bad), None, "{bad}");
        }
    }

    /// The numbers were made with Python.
    #[test]
    fn passwords_are_packed_as_the_routers_pages_do_it() {
        let password = "Pass word&1";
        assert_eq!(md5_hex(password), "69b8794267256ac4d65eb4763d3ab4f6");
        let base = BASE64_STANDARD.encode(password);
        assert_eq!((base.as_str(), &*percent(&base, "-_.~")), ("UGFzcyB3b3JkJjE=", "UGFzcyB3b3JkJjE%3D"));
        assert_eq!(md5_hex(&(base + "a1b2c3d4")), "f6e57a3c572aacdbb62d2fbc38da7cc2");
        let lock = Lock { key: "0123456789abcdef".into(), iv: "EU5H62G9ICGRNI43".into() };
        assert_eq!(lock.close("{\"systemReboot\":{}}").unwrap(), "lAZdGwO6BEflKsjAuLtuknmeWrQg/LNCEFA/CzvO+sY=");
        assert_eq!(json!({"systemReboot": {}}).to_string(), "{\"systemReboot\":{}}");

        assert_eq!((C80_LETTERS.len(), &*md5_hex(C80_LETTERS)), (255, "c2582f2f9a5656e336cf5d3cac0d6ebb"));
        let mixed = mix(password, C80_KEY, C80_LETTERS);
        assert_eq!(mixed, "wHVQxQpx7xqfbwK");
        let backwards: String = C80_LETTERS.chars().rev().collect();
        assert_eq!(mix(&mixed, "Ab3dEf6hIj9lMn2p", &backwards), "9CyYEtyf1P537fUW");
        assert_eq!(mix("a", "", ""), "");

        let public = Private::new(SHORT).modulus();
        let sealer = Sealer {
            lock: Lock { key: "1234567890123456".into(), iv: "6543210987654321".into() },
            key: Key::new((&public, "010001"), Padding::Raw).unwrap(),
            hash: md5_hex("adminPass word&1"),
            seq: 300_123_456,
        };
        let (data, sign) = sealer
            .pack("8\r\n[/cgi/login#0,0,0,0,0,0#0,0,0,0,0,0]0,2\r\nusername=admin\r\npassword=Pass word&1\r\n")
            .unwrap();
        assert!(data.starts_with("Tru8GjiSH2393ZoTxfxporhfuewzCY4f") && data.len() == 128);
        assert!(
            sign.starts_with("a0bf4736c9f69816b59b96bde7a3aaa2") && sign.ends_with("f7bf18f709d5") && sign.len() == 256
        );

        // Digits only, and new ones each time.
        let (one, two) = (Lock::new(), Lock::new());
        for part in [&one.key, &one.iv, &two.key, &two.iv] {
            assert!(part.len() == 16 && part.bytes().all(|b| b.is_ascii_digit()), "{part}");
        }
        assert!(one.key != two.key && one.key != one.iv);
        // A senseless key, or a text that doesn't fit: no request, and no crash.
        for (n, e) in [("0", "3"), ("4", "3"), (&*"0".repeat(128), "010001"), (&*"f".repeat(128), "0"), ("xyz", "1")] {
            assert!(Key::new((n, e), Padding::Raw).is_none(), "{n} {e}");
        }
        assert!(sealer.key.seal(&[1; 65]).is_none());
        assert!(Key::new((&public, "010001"), Padding::Pkcs1).unwrap().seal(&[1; 54]).is_none());
    }

    /// A text of its own for everything that a router says, so nothing of a password or a
    /// reply can get out. The addresses are written out here again on purpose.
    #[test]
    fn only_these_addresses_are_in_this_file() {
        let file = include_str!("router.rs").replace("\r\n", "\n");
        let code: String = file
            .split("#[cfg(test)]\nmod tests")
            .next()
            .unwrap()
            .lines()
            .filter(|l| !l.trim_start().starts_with("//"))
            .collect();
        let found: BTreeSet<&str> =
            re!(r#""(/[^" ]*)""#).captures_iter(&code).map(|c| c.get(1).unwrap().as_str()).collect();
        let expected = BTreeSet::from([
            "/",
            "/login.html",
            "/index.html",
            "/main.html",
            "/webpages/index.html",
            // No addresses, but parts of a check of one.
            "//",
            "/{path}",
            "/([A-Z]{8,32})/userRpm/Index\\.htm",
            // Before a login.
            "/goform/getstok",
            "/goform/stokCfg?rand=0.5",
            "/goform/getHomePageInfo?modules=loginAuth",
            "/goform/loginInfo",
            "/js/tpEncrypt.js",
            "/cgi/getParm",
            "/cgi-bin/luci/;stok=/login?form=keys&operation=read",
            "/cgi-bin/luci/;stok=/login?form=auth&operation=read",
            "/cgi-bin/luci/;stok=/device_config?form=config",
            "/?code=2&asyn=1",
            "/?code=16&asyn=0",
            // The login.
            "/login/Auth",
            "/userRpm/LoginRpm.htm",
            "/cgi_gdpr",
            "/cgi/login?data={data}&sign={sign}&Action=1&LoginStatus=0&isMobile=0",
            "/cgi/login?UserName={user}&Passwd={password}&Action=1&LoginStatus=0",
            "/cgi-bin/luci/;stok=/login?form=login",
            "/?code=16&asyn=0&id={token}",
            "/?code=7&asyn=0&id={token}",
            // The proof.
            "/goform/GetRouterStatus",
            "/goform/getStatus?modules=systemInfo",
            "/cgi?5",
            // The restart.
            "/goform/SysToolReboot",
            "/goform/sysReboot",
            "/;stok={stok}/goform/setModules?modules=systemReboot",
            "/{session}/userRpm/SysRebootRpm.htm",
            "/cgi?7",
            "/cgi-bin/luci/;stok={stok}/admin/system?form={form}",
            "/cgi-bin/luci/;stok={stok}/{form}",
            "/?code=6&asyn=1&id={}",
            // The way out.
            "/goform/loginOut",
            "/{session}/userRpm/LogoutRpm.htm",
            "/cgi?8",
            "/?code=11&asyn=0&id={token}",
            // Inside it: to look.
            "/goform/GetSystemStatus",
            "/goform/AdvGetLanIp",
            "/goform/getStatus?modules=internetStatus,systemInfo,deviceStatistics",
            "/goform/getSysTools?modules=lanCfg",
            "/;stok={stok}/goform/getModules?modules=ipConfig,lanCfg&rand=0.5",
            "/{session}/userRpm",
            "/cgi?{kind}",
            "/?code={code}&asyn={asyn}&id={}",
            // To change the DNS that it hands out.
            "/goform/AdvSetLanip",
            "/goform/setSysTools",
            // To look at its Wi-Fi, and to change its channel.
            "/goform/GetWrlStatus",
            "/goform/getMacFilterCfg",
            "/goform/getMeshStatus",
            "/goform/WifiRadioGet",
            "/goform/WifiRadioSet",
            // To switch its WPS off.
            "/goform/WifiWpsGet",
            "/goform/WifiWpsSet",
            "/goform/getWifi?modules=wifiAdvCfg",
            "/goform/setWifi",
        ]);
        assert_eq!(found, expected);
        // What's behind "{form}" and "{base}", and the blocks of the "cgi" families.
        let found: BTreeSet<&str> = re!(r#""(admin/[^" ]*|\w+\.htm|[A-Z]+(?:_[A-Z]+)+)""#)
            .captures_iter(&code)
            .map(|c| c.get(1).unwrap().as_str())
            .filter(|found| !found.starts_with("ERROR_"))
            .collect();
        let expected = BTreeSet::from([
            "admin/system?form=logout",
            "admin/system?form=reboot",
            "admin/device?form=device_list",
            "admin/device?form=system",
            "admin/network?form=status_ipv4",
            "admin/network?form=wan_ipv4_dynamic",
            // Only to end and to start the line. Reading it would bring its password.
            "admin/network?form=wan_ipv4_pppoe",
            "admin/status?form=internet",
            "admin/dhcps?form=setting",
            "admin/wireless?form=syspara_wps",
            "admin/network?form=internet",
            "admin/network?form=wan_ipv4",
            "StatusRpm.htm",
            "LanDhcpServerRpm.htm",
            "WanDynamicIpCfgRpm.htm",
            "SystemLogRpm.htm",
            "ACT_DHCP_RELEASE",
            "ACT_DHCP_RENEW",
            "ACT_PPP_DISCONN",
            "ACT_PPP_CONN",
            "WAN_IP_CONN",
            "WAN_PPP_CONN",
            "WAN_ETH_INTF",
            "WAN_LTE_LINK_CFG",
            "LAN_HOST_CFG",
            "LAN_WLAN",
            "LAN_WLAN_WDSBRIDGE",
        ]);
        assert_eq!(found, expected);
        for word in ["println", "eprintln", "dbg!", "panic!", "File::", "Command", ".unwrap()", ".expect("] {
            assert!(!code.contains(word), "{word}");
        }
    }
}
