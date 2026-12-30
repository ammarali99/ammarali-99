//! The manager: starts each engine when it's its turn.
//!
//! The engines don't watch the cache or wait for each other. The manager calls
//! one, it does its job, saves in A6 and returns, and then the next one starts:
//!
//!   a check:  A1 scans, A2 finds the problems, A5 reports, A3 does the repairs
//!             that need no question, and A5 updates the report
//!   a repair: A3 (which uses A4), then A5
//!   a rollback: A4, then A5
//!
//! Every step of a check works on the same scan number. One job runs at a time.
//! The window (`app.rs`) sends commands and shows events; the manager has no
//! screen of its own, so it can also run without the window.
//!
//! AI1 and A7 aren't built. AI1 would come after A2, and A7 after everything.
//!
//! VERSION: 0.1.0
//!
//! CHANGELOG
//! 0.1.0 -- First version.

// The window loads this file too, and doesn't use all of it.
#![allow(dead_code)]

#[path = "a3_fix.rs"]
mod a3_fix;
// These load A6 for themselves too, and share only its files with the others.
#[allow(clippy::duplicate_mod)]
#[path = "a5_report.rs"]
mod a5_report;
#[path = "credential_manager.rs"]
mod credential_manager;

use a3_fix::a4_rollback::a1_discovery::a6_cache::Cache;
use a3_fix::a4_rollback::a1_discovery::util::Os;
use a3_fix::a4_rollback::a1_discovery::{self, Skip};
use a3_fix::{Computer, Engine, Progress, Status, Step, a2_rules, a4_rollback};
pub use a5_report::Lang;
use a5_report::Text;
use clap::Parser;
use credential_manager::{Login, Vault};
use serde_json::{Value, json};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{Receiver, RecvTimeoutError, Sender, channel};
use std::sync::{Arc, Mutex};
use std::time::Duration;

pub const VERSION: &str = "0.1.0";

/// A scan takes one to three minutes. After this long something is stuck.
const SCAN_LIMIT: Duration = Duration::from_secs(10 * 60);
/// How long a question waits. No answer means no.
const ANSWER_LIMIT: Duration = Duration::from_secs(5 * 60);
/// Checks that run by themselves would otherwise fill the disk over the years.
const KEEP_SCANS: u32 = 100;

/// What the manager needs from the computer. The tests use a pretend one.
pub trait Machine: Send + Sync {
    fn scan(&self, skip: Skip, stage: &dyn Fn(&'static str)) -> Value;
    fn computer(&self) -> Box<dyn Computer>;
}

pub struct RealMachine;

impl Machine for RealMachine {
    fn scan(&self, skip: Skip, stage: &dyn Fn(&'static str)) -> Value {
        a1_discovery::run_discovery(Os::current(), skip, stage)
    }
    fn computer(&self) -> Box<dyn Computer> {
        Box::new(a3_fix::this_computer::ThisComputer(Os::current()))
    }
}

/// Where the app keeps its files for this user.
pub fn default_folder() -> PathBuf {
    let from = |name: &str| std::env::var_os(name).filter(|v| !v.is_empty()).map(PathBuf::from);
    let home = || from("HOME").unwrap_or_else(|| ".".into());
    match Os::current() {
        Os::Windows => from("LOCALAPPDATA").unwrap_or_else(|| ".".into()).join("Network App"),
        Os::MacOs => home().join("Library/Application Support/Network App"),
        Os::Linux => from("XDG_DATA_HOME").unwrap_or_else(|| home().join(".local/share")).join("network-app"),
    }
}

/// Shows something in the window. Called from any thread.
pub type Emit = Box<dyn Fn(Value) + Send + Sync>;

pub struct Manager {
    folder: PathBuf,
    machine: Arc<dyn Machine>,
    emit: Emit,
    busy: AtomicBool,
    /// Whether settings may be changing right now, so the app must not be closed.
    changing: AtomicBool,
    /// Where the answer to the open question goes.
    answer: Mutex<Option<Sender<bool>>>,
    /// How the last repair of each problem ended, for what A6 doesn't record,
    /// such as "the problem was already gone".
    results: Mutex<Value>,
    /// Something the customer should know since the app started.
    notice: Mutex<Option<Text>>,
}

fn text(en: &str, ar: &str) -> Text {
    Text { en: en.into(), ar: ar.into() }
}

/// What went wrong: a plain sentence, and the technical reason.
pub struct Problem {
    pub plain: Text,
    pub technical: String,
}

impl From<String> for Problem {
    fn from(technical: String) -> Problem {
        Problem {
            plain: text("Something went wrong. Nothing else was changed.", "حدث خطأ ما. لم يتغير شيء آخر."),
            technical,
        }
    }
}

type Done = Result<(), Problem>;

/// Marks the manager as free again, even if a job panics.
struct Busy<'a>(&'a Manager);

impl Drop for Busy<'_> {
    fn drop(&mut self) {
        self.0.changing.store(false, Ordering::SeqCst);
        self.0.busy.store(false, Ordering::SeqCst);
    }
}

impl Manager {
    /// Opens the app's folder. A cache that can't be read is set aside there.
    pub fn new(folder: &Path, machine: Arc<dyn Machine>, emit: Emit) -> Result<Manager, String> {
        std::fs::create_dir_all(folder).map_err(|e| format!("could not use {}: {e}", folder.display()))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(folder, std::fs::Permissions::from_mode(0o700));
        }
        let manager = Manager {
            folder: folder.into(),
            machine,
            emit,
            busy: AtomicBool::new(false),
            changing: AtomicBool::new(false),
            answer: Mutex::new(None),
            results: Mutex::new(json!({})),
            notice: Mutex::new(None),
        };
        let (_, moved) = Cache::open_or_replace(&manager.db(), &manager.key())?;
        if let Some(folder) = moved {
            let folder = folder.display();
            *manager.notice.lock().unwrap() = Some(Text {
                en: format!(
                    "The saved history was damaged, so the app started a new one. Earlier repairs can't be undone from \
                     here any more. The old files are in {folder}."
                ),
                ar: format!(
                    "كان السجل المحفوظ تالفاً، فبدأ البرنامج سجلاً جديداً. لا يمكن التراجع عن الإصلاحات السابقة من هنا بعد \
                     الآن. الملفات القديمة موجودة في \u{2068}{folder}\u{2069}."
                ),
            });
        }
        Ok(manager)
    }

    fn db(&self) -> PathBuf {
        self.folder.join("network_cache.db")
    }
    fn key(&self) -> PathBuf {
        self.folder.join("network_cache.key")
    }
    fn cache(&self) -> Result<Cache, String> {
        Cache::open(&self.db(), &self.key())
    }
    fn vault(&self) -> Result<Vault, String> {
        Vault::open(&self.folder.join(credential_manager::DEFAULT_FILE))
    }

    fn start(&self) -> Result<Busy<'_>, Problem> {
        if self.busy.swap(true, Ordering::SeqCst) {
            return Err(Problem {
                plain: text("The app is still busy. Wait a moment.", "البرنامج ما زال مشغولاً. انتظر قليلاً."),
                technical: "another job is running".into(),
            });
        }
        Ok(Busy(self))
    }

    /// Only one job that changes settings, also across two open windows. Free
    /// again when the returned file is dropped.
    fn start_changing(&self) -> Result<std::fs::File, String> {
        let lock = a3_fix::lock(&self.db())?;
        self.changing.store(true, Ordering::SeqCst);
        Ok(lock)
    }

    /// For closing the app: answers an open question with no, and waits until
    /// no setting is being changed any more.
    pub fn finish(&self) {
        self.handle_answer(false);
        for _ in 0..600 {
            if !self.changing.load(Ordering::SeqCst) {
                return;
            }
            std::thread::sleep(Duration::from_millis(200));
        }
    }

    fn handle_answer(&self, yes: bool) {
        if let Some(send) = self.answer.lock().unwrap().take() {
            let _ = send.send(yes);
        }
    }

    // ---- The jobs ----

    /// A whole check. `by_itself` leaves out the download test, which would use
    /// up data every time.
    pub fn check(&self, quick: bool, by_itself: bool) -> Done {
        let _busy = self.start()?;
        self.show(json!({"type": "check", "stage": "computer"}));
        let skip = Skip {
            traceroute: quick,
            pmtu: quick,
            nat_type: quick,
            mdns: quick,
            upnp: quick,
            dhcp_probe: quick,
            throughput: quick || by_itself,
            ..Default::default()
        };
        let scan = self.scan(skip)?;

        self.show(json!({"type": "check", "stage": "rules"}));
        let mut cache = self.cache()?;
        let source = format!("a1_discovery v{} (Rust)", a1_discovery::VERSION);
        let scan_id = cache.write_scan(&scan, Some(&source))?;
        let (findings, errors) = a2_rules::evaluate(&scan);
        cache.write_findings(&findings, Some(scan_id))?;
        *self.results.lock().unwrap() = json!({});
        if !errors.is_empty() {
            self.show(json!({"type": "error", "text": text(
                "Some checks couldn't be judged, so the result may be incomplete.",
                "تعذر تقييم بعض الفحوصات، لذلك قد تكون النتيجة غير كاملة."), "technical": errors.join("; ")}));
        }
        a5_report::make(&self.db(), &self.key(), Some(scan_id))?;

        let harmless: Vec<Value> = a3_fix::findings_of(&cache, scan_id)?
            .into_iter()
            .filter(|f| f["fix_classification"] == a2_rules::FIX_AUTO)
            .collect();
        if !harmless.is_empty() {
            self.show(json!({"type": "check", "stage": "repairs"}));
            let _lock = self.start_changing()?;
            for finding in &harmless {
                if self.repair(&cache, finding, &|_| false)? == Status::NeedsYes {
                    // Nobody was asked yet, so nobody said no.
                    let id = finding["finding_id"].as_str().unwrap_or_default();
                    self.results.lock().unwrap()[id] = Value::Null;
                }
            }
            a5_report::make(&self.db(), &self.key(), Some(scan_id))?;
        }
        cache.remove_old_scans(KEEP_SCANS)?;
        Ok(())
    }

    /// Runs A1 on a thread of its own, so that a scan that hangs or crashes
    /// doesn't take the app with it. Only the manager writes the result, so a
    /// late one is simply dropped.
    fn scan(&self, skip: Skip) -> Result<Value, Problem> {
        let failed = |technical: &str| Problem {
            plain: text(
                "The check stopped before it was finished. Try again, or restart the app.",
                "توقف الفحص قبل أن يكتمل. حاول مرة أخرى أو أعد تشغيل البرنامج.",
            ),
            technical: technical.into(),
        };
        enum Message {
            Stage(&'static str),
            Finished(Value),
        }
        let (send, receive): (_, Receiver<Message>) = channel();
        let machine = self.machine.clone();
        std::thread::spawn(move || {
            let stages = send.clone();
            let scan = machine.scan(skip, &move |stage| drop(stages.send(Message::Stage(stage))));
            let _ = send.send(Message::Finished(scan));
        });
        let end = std::time::Instant::now() + SCAN_LIMIT;
        loop {
            match receive.recv_timeout(end.saturating_duration_since(std::time::Instant::now())) {
                Ok(Message::Stage(stage)) => self.show(json!({"type": "check", "stage": stage})),
                Ok(Message::Finished(scan)) => return Ok(scan),
                Err(RecvTimeoutError::Timeout) => return Err(failed("A1 took more than 10 minutes")),
                // The thread ended without a result, so it crashed.
                Err(RecvTimeoutError::Disconnected) => return Err(failed("A1 stopped unexpectedly")),
            }
        }
    }

    /// Lets A3 work on one problem and remembers how it ended.
    fn repair(&self, cache: &Cache, finding: &Value, ask: &dyn Fn(&Step) -> bool) -> Result<Status, Problem> {
        let id = &finding["finding_id"];
        let say = |progress: Progress| {
            let shown = match &progress {
                Progress::Checking => text("Checking the problem...", "جارٍ التحقق من المشكلة..."),
                Progress::Doing(step) => {
                    let what = step_text(step);
                    Text { en: format!("{}...", what.en), ar: format!("{}...", what.ar) }
                }
                Progress::Waiting(_) => text("Waiting for the connection...", "بانتظار الاتصال..."),
                Progress::Note(note) => {
                    text(note, "تعذر حفظ نتيجة الإصلاح.") // The only note there is.
                }
            };
            self.show(json!({"type": "repair", "finding_id": id, "text": shown}));
        };
        let computer = self.machine.computer();
        let report = Engine { pc: computer.as_ref(), cache, ask, say: &say }.fix(finding)?;
        let result = json!({
            "status": report.status.name(),
            "text": a5_report::describe_status(report.status.name()),
            "technical": report.message,
        });
        self.results.lock().unwrap()[id.as_str().unwrap_or_default()] = result;
        Ok(report.status)
    }

    /// One problem from the latest check, after a click on Fix. `again` allows
    /// a repair that was stopped for repeating.
    pub fn fix(&self, finding_id: &str, again: bool) -> Result<Status, Problem> {
        let _busy = self.start()?;
        let _lock = self.start_changing()?;
        let cache = self.cache()?;
        let (scan_id, _) = cache.scan_times(1)?.pop().ok_or("there is no check yet".to_string())?;
        let findings = a3_fix::findings_of(&cache, scan_id)?;
        let finding = findings.iter().find(|f| f["finding_id"] == finding_id);
        let finding = finding.ok_or_else(|| format!("the latest check has no problem {finding_id}"))?;
        if again {
            let computer = self.machine.computer();
            Engine { pc: computer.as_ref(), cache: &cache, ask: &|_| false, say: &|_| {} }.try_again(finding_id)?;
        }
        let status = self.repair(&cache, finding, &|step| self.ask(step))?;
        a5_report::make(&self.db(), &self.key(), Some(scan_id))?;
        Ok(status)
    }

    /// Shows a question and waits for the answer.
    fn ask(&self, step: &Step) -> bool {
        let (send, receive) = channel();
        *self.answer.lock().unwrap() = Some(send);
        self.show(json!({"type": "question", "text": step_text(step)}));
        let yes = receive.recv_timeout(ANSWER_LIMIT).unwrap_or(false);
        *self.answer.lock().unwrap() = None;
        self.show(json!({"type": "question", "text": null}));
        yes
    }

    pub fn undo(&self, fix_id: i64) -> Done {
        let _busy = self.start()?;
        let _lock = self.start_changing()?;
        let cache = self.cache()?;
        let computer = self.machine.computer();
        let engine = Engine { pc: computer.as_ref(), cache: &cache, ask: &|_| false, say: &|_| {} };
        engine.undo(Some(fix_id)).map_err(|technical| Problem {
            plain: text("This couldn't be undone.", "تعذر التراجع عن هذا."),
            technical,
        })?;
        *self.results.lock().unwrap() = json!({});
        self.report_again(&cache)
    }

    fn report_again(&self, cache: &Cache) -> Done {
        if let Some((scan_id, _)) = cache.scan_times(1)?.pop() {
            a5_report::make(&self.db(), &self.key(), Some(scan_id))?;
        }
        Ok(())
    }

    /// Compares the settings now with an earlier check, or puts them back.
    pub fn restore(&self, scan_id: i64, put_back: bool) -> Result<Value, Problem> {
        let _busy = self.start()?;
        let cache = self.cache()?;
        let scan = a4_rollback::baseline(&cache, Some(scan_id))?;
        let os = Os::current();
        let result = if put_back {
            let _lock = self.start_changing()?;
            let result = a4_rollback::rollback(os, &cache, scan, false);
            self.report_again(&cache)?;
            result
        } else {
            a4_rollback::compare(os, scan)
        };
        let differences: Vec<Value> = result
            .differences
            .iter()
            .map(|d| {
                json!({
                    "text": a5_report::describe_setting(d.category, &d.target),
                    "then": d.baseline, "now": d.current, "can_restore": d.revertible, "action": d.action,
                    "technical": d.message.as_ref().or(d.note.as_ref()),
                })
            })
            .collect();
        Ok(json!({"type": "restore", "scan_id": scan_id, "done": put_back, "differences": differences,
                  "not_compared": result.not_compared}))
    }

    // ---- What the window shows ----

    fn show(&self, event: Value) {
        (self.emit)(event);
    }

    /// Everything the window needs, read from A6.
    pub fn state(&self) -> Result<Value, String> {
        let cache = self.cache()?;
        let checks: Vec<Value> =
            cache.scan_times(30)?.into_iter().map(|(id, at)| json!({"id": id, "at": at})).collect();
        let (mut report, mut map) = (Value::Null, Value::Null);
        if let Some(scan) = cache.scans(1)?.pop() {
            // Missing if the app was closed in the middle of a check.
            report = match cache.report(scan.id)? {
                Some(report) => report,
                None => a5_report::make(&self.db(), &self.key(), Some(scan.id))?.1,
            };
            let results = self.results.lock().unwrap();
            for p in report["problems"].as_array_mut().into_iter().flatten() {
                let rule = p["rule_id"].as_str().unwrap_or_default();
                p["can_fix"] = json!(a3_fix::REPAIRS.contains(&rule));
                p["result"] = results[p["finding_id"].as_str().unwrap_or_default()].clone();
                if p["result"]["status"] == "already-gone" {
                    p["solved"] = json!(true);
                }
            }
            map = network_map(&scan.discovery);
        }
        let text = |lang| if report.is_null() { String::new() } else { a5_report::to_text(&report, lang) };
        let text = json!({"en": text(Lang::En), "ar": text(Lang::Ar)});
        let logins = match self.vault() {
            Ok(vault) => json!(vault.list().map(|(d, u)| json!({"device": d, "username": u})).collect::<Vec<_>>()),
            Err(e) => json!({"error": e}),
        };
        Ok(json!({
            "type": "state",
            "busy": self.busy.load(Ordering::SeqCst),
            "admin": self.machine.computer().is_admin(),
            "windows": Os::current() == Os::Windows,
            "notice": *self.notice.lock().unwrap(),
            "settings": self.settings(),
            "report_text": text,
            "report": report,
            "map": map,
            "checks": checks,
            "history": a5_report::history(&self.db(), &self.key(), 50)?,
            "logins": logins,
        }))
    }

    pub fn settings(&self) -> Value {
        let saved = std::fs::read(self.folder.join("settings.json")).ok();
        let saved: Value = saved.and_then(|s| serde_json::from_slice(&s).ok()).unwrap_or_default();
        json!({
            "lang": if saved["lang"] == "ar" { "ar" } else { "en" },
            "check_every_hours": saved["check_every_hours"].as_u64().filter(|h| [1, 6, 24].contains(h)).unwrap_or(0),
        })
    }

    fn change_settings(&self, new: &Value) -> Done {
        let mut settings = self.settings();
        for key in ["lang", "check_every_hours"] {
            if !new[key].is_null() {
                settings[key] = new[key].clone();
            }
        }
        let path = self.folder.join("settings.json");
        std::fs::write(&path, settings.to_string()).map_err(|e| format!("{}: {e}", path.display()))?;
        Ok(())
    }

    /// The latest report, to save or send.
    pub fn export(&self, lang: Lang, page: bool) -> Result<String, String> {
        let cache = self.cache()?;
        let (id, _) = cache.scan_times(1)?.pop().ok_or("there is no check yet")?;
        let report = cache.report(id)?.ok_or("the latest check has no report")?;
        Ok(if page { a5_report::to_html(&report, lang) } else { a5_report::to_text(&report, lang) })
    }

    // ---- Commands from the window ----

    /// Does what the window asks, on a thread of its own, and shows the result.
    pub fn handle(self: &Arc<Self>, command: Value) {
        if command["do"] == "answer" {
            return self.handle_answer(command["yes"] == true);
        }
        let manager = self.clone();
        std::thread::spawn(move || {
            if let Err(p) = manager.run(&command) {
                manager.show(json!({"type": "error", "text": p.plain, "technical": p.technical}));
            }
            match manager.state() {
                Ok(state) => manager.show(state),
                Err(e) => {
                    let p = Problem::from(e);
                    manager.show(json!({"type": "error", "text": p.plain, "technical": p.technical}));
                }
            }
        });
    }

    fn run(&self, command: &Value) -> Done {
        let word = |key: &str| command[key].as_str().unwrap_or_default();
        let number = |key: &str| command[key].as_i64().ok_or_else(|| Problem::from(format!("{key} is missing")));
        match word("do") {
            "show" => Ok(()),
            "check" => self.check(command["quick"] == true, false),
            "fix" => self.fix(word("finding_id"), command["again"] == true).map(drop),
            "undo" => self.undo(number("fix_id")?),
            "restore" => {
                let result = self.restore(number("scan_id")?, command["put_back"] == true)?;
                self.show(result);
                Ok(())
            }
            "settings" => self.change_settings(command),
            "close_notice" => {
                *self.notice.lock().unwrap() = None;
                Ok(())
            }
            "save_login" => {
                let word = |key: &str| word(key).trim().to_string();
                // A space at the end of a password may be meant.
                let password = command["password"].as_str().unwrap_or_default().to_string();
                Ok(self.vault()?.set(Login { device: word("device"), username: word("username"), password })?)
            }
            "remove_login" => Ok(self.vault()?.remove(word("device")).map(drop)?),
            other => Err(Problem::from(format!("unknown command {other:?}"))),
        }
    }

    /// Starts a check when it's time, if the customer switched that on.
    /// Returns whether it did.
    pub fn check_if_due(&self) -> Result<bool, Problem> {
        let hours = self.settings()["check_every_hours"].as_i64().unwrap_or(0);
        if hours == 0 || self.busy.load(Ordering::SeqCst) {
            return Ok(false);
        }
        let due = match self.cache()?.scan_times(1)?.pop() {
            None => true,
            Some((_, at)) => chrono::DateTime::parse_from_rfc3339(&at).is_ok_and(|at| {
                let age = chrono::Utc::now().signed_duration_since(at);
                // A clock that was set back must not stop the checks.
                age >= chrono::Duration::hours(hours) || age < chrono::Duration::zero()
            }),
        };
        if due {
            self.check(false, true)?;
        }
        Ok(due)
    }
}

fn step_text(step: &Step) -> Text {
    a5_report::describe_action(step.action, &step.what, &json!(step.changes()))
}

/// The parts of a scan the map is drawn from.
fn network_map(scan: &Value) -> Value {
    let list = |v: &Value| v.as_array().cloned().unwrap_or_default();
    let upnp = list(&scan["upnp_devices"]);
    let devices: Vec<Value> = list(&scan["devices"])
        .into_iter()
        .map(|d| {
            let named = upnp.iter().find(|u| u["ip"] == d["ip"]).map(|u| &u["friendly_name"]);
            let known = |v: &Value| v.as_str().is_some_and(|s| !s.is_empty() && s.to_lowercase() != "unknown");
            let name = [&d["hostname"], named.unwrap_or(&Value::Null), &d["vendor"]].into_iter().find(|v| known(v));
            json!({
                "ip": d["ip"], "mac": d["mac"], "name": name, "vendor": Some(&d["vendor"]).filter(|v| known(v)),
                "ports": d["open_ports"], "router": d["ip"] == scan["gateway"], "this": d["ip"] == scan["local_ip"],
            })
        })
        .collect();
    let external = scan["upnp_gateway"]["external_ip"].as_str().and_then(|ip| ip.parse::<std::net::Ipv4Addr>().ok());
    json!({
        "local_ip": scan["local_ip"],
        "router": scan["gateway"],
        "internet": scan["internet"]["reachable"],
        "wifi": scan["wifi_connection"]["ssid"],
        // A router whose own internet address is private sits behind another one.
        "second_router": external.is_some_and(|ip| ip.is_private() || (ip.octets()[0] == 100 && ip.octets()[1] & 0xC0 == 64)),
        "devices": devices,
    })
}

// ---- The program: options and printing ----

/// The app without its window: checks the network with every engine and prints the report
#[derive(Parser)]
#[command(name = "manager", version = VERSION)]
struct Args {
    /// Leave out the slower checks
    #[arg(long)]
    quick: bool,
    /// The report's language
    #[arg(long, value_enum, default_value = "en")]
    lang: Lang,
    /// Where to keep the app's files, instead of the user's own folder
    #[arg(long, value_name = "FOLDER")]
    data: Option<PathBuf>,
}

fn main() -> ExitCode {
    let args = Args::parse();
    let run = || -> Result<String, String> {
        let emit: Emit = Box::new(|_| {});
        let manager = Manager::new(&args.data.unwrap_or_else(default_folder), Arc::new(RealMachine), emit)?;
        manager.check(args.quick, false).map_err(|p| format!("{} ({})", p.plain.en, p.technical))?;
        manager.export(args.lang, false)
    };
    match run() {
        Ok(report) => {
            println!("\n==== REPORT ====\n{report}");
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("Error: {e}");
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use a3_fix::{Check, Connection, OneOff};
    use a4_rollback::Outcome;
    use a4_rollback::diff::Difference;

    /// A computer with one adapter that is off and a clock that is wrong.
    #[derive(Default)]
    struct Pretend {
        on: Arc<AtomicBool>,
        clock: Arc<AtomicBool>,
        crash: bool,
    }

    struct Pc(Arc<AtomicBool>, Arc<AtomicBool>);

    impl Machine for Pretend {
        fn scan(&self, _: Skip, stage: &dyn Fn(&'static str)) -> Value {
            assert!(!self.crash, "a pretend crash");
            stage("devices");
            json!({
                "local_ip": "192.168.1.5", "gateway": "192.168.1.1", "internet": {"reachable": true},
                "dns_servers": ["192.168.1.1"], "clock_drift": {"synchronized": self.clock.load(Ordering::SeqCst)},
                "interfaces": [{"name": "Wi-Fi", "admin_enabled": self.on.load(Ordering::SeqCst), "connected": null}],
                "devices": [{"ip": "192.168.1.1", "vendor": "Tenda"}, {"ip": "192.168.1.5", "vendor": "Unknown"}],
                "upnp_gateway": {"external_ip": "100.70.1.2"},
            })
        }
        fn computer(&self) -> Box<dyn Computer> {
            Box::new(Pc(self.on.clone(), self.clock.clone()))
        }
    }

    impl Computer for Pc {
        fn os(&self) -> Os {
            Os::Windows
        }
        fn check(&self, f: &Value) -> Check {
            let ok = if f["rule_id"] == "clock_not_synced" { &self.1 } else { &self.0 };
            if ok.load(Ordering::SeqCst) { Check::Gone } else { Check::Still(vec![f.clone()]) }
        }
        fn connection(&self) -> Connection {
            Connection::Internet
        }
        fn network(&self) -> Value {
            json!({})
        }
        fn working_dns(&self, _: &[String]) -> Vec<String> {
            vec![]
        }
        fn current(&self, _: &Difference) -> Result<Value, String> {
            Ok(json!(self.0.load(Ordering::SeqCst)))
        }
        fn change(&self, d: &Difference) -> Outcome {
            self.0.store(d.baseline == true, Ordering::SeqCst);
            Ok("done".into())
        }
        fn one_off(&self, _: &Cache, action: &OneOff) -> Outcome {
            assert_eq!(*action, OneOff::SyncClock);
            self.1.store(true, Ordering::SeqCst);
            Ok("done".into())
        }
        fn is_admin(&self) -> bool {
            true
        }
        fn wait(&self, _: u64) {}
    }

    fn folder(name: &str) -> PathBuf {
        let folder = std::env::temp_dir().join(format!("manager-{}-{name}", std::process::id()));
        let _ = std::fs::remove_dir_all(&folder);
        folder
    }

    /// A manager whose events arrive in the returned channel.
    fn manager(name: &str, machine: Pretend) -> (Arc<Manager>, Receiver<Value>) {
        let (send, receive) = channel();
        let send = Mutex::new(send);
        let emit: Emit = Box::new(move |e| drop(send.lock().unwrap().send(e)));
        (Arc::new(Manager::new(&folder(name), Arc::new(machine), emit).ok().unwrap()), receive)
    }

    fn wait_for(events: &Receiver<Value>, kind: &str) -> Value {
        loop {
            let event = events.recv_timeout(Duration::from_secs(20)).expect(kind);
            if event["type"] == kind {
                return event;
            }
        }
    }

    fn problem<'a>(state: &'a Value, rule: &str) -> &'a Value {
        state["report"]["problems"].as_array().unwrap().iter().find(|p| p["rule_id"] == rule).unwrap()
    }

    #[test]
    fn a_check_a_question_a_fix_and_an_undo() {
        let (m, events) = manager("flow", Pretend::default());
        m.handle(json!({"do": "show"}));
        assert!(wait_for(&events, "state")["report"].is_null());

        m.handle(json!({"do": "check"}));
        let state = wait_for(&events, "state");
        assert_eq!(state["busy"], false);
        assert_eq!(problem(&state, "clock_not_synced")["solved"], true, "harmless, so done without asking");
        let adapter = problem(&state, "interface_disabled");
        assert_eq!((&adapter["solved"], &adapter["can_fix"]), (&json!(false), &json!(true)));
        assert_eq!(state["map"]["second_router"], true);
        assert_eq!(state["map"]["devices"][0]["name"], "Tenda");
        assert!(state["map"]["devices"][1]["name"].is_null(), "\"Unknown\" isn't a name");
        let id = adapter["finding_id"].clone();

        for (yes, solved) in [(false, false), (true, true)] {
            m.handle(json!({"do": "fix", "finding_id": id}));
            let question = wait_for(&events, "question");
            assert!(question["text"]["ar"].as_str().unwrap().contains("Wi-Fi"));
            m.handle(json!({"do": "check"}));
            assert_eq!(wait_for(&events, "error")["technical"], "another job is running");
            wait_for(&events, "state");
            m.handle(json!({"do": "answer", "yes": yes}));
            let state = wait_for(&events, "state");
            assert_eq!(problem(&state, "interface_disabled")["solved"], solved);
        }
        let state = m.state().unwrap();
        let fix = &state["history"][0];
        assert_eq!((&fix["status"], &fix["can_undo"]), (&json!("fixed"), &json!(true)));
        m.undo(fix["id"].as_i64().unwrap()).ok().unwrap();
        assert_eq!(problem(&m.state().unwrap(), "interface_disabled")["solved"], false);
        for page in [true, false] {
            assert!(m.export(Lang::Ar, page).unwrap().contains("كرت الشبكة"));
        }
    }

    #[test]
    fn a_crash_in_a_scan_does_not_stop_the_app() {
        let (m, events) = manager("crash", Pretend { crash: true, ..Default::default() });
        for _ in 0..2 {
            m.handle(json!({"do": "check"}));
            assert_eq!(wait_for(&events, "error")["technical"], "A1 stopped unexpectedly");
            assert_eq!(wait_for(&events, "state")["busy"], false);
        }
    }

    #[test]
    fn a_damaged_cache_is_set_aside() {
        let (m, _) = manager("damaged", Pretend::default());
        m.check(true, false).ok().unwrap();
        let (folder, db) = (m.folder.clone(), m.db());
        drop(m);
        let open = || Manager::new(&folder, Arc::new(Pretend::default()), Box::new(|_| {})).ok().unwrap();
        assert!(open().notice.lock().unwrap().is_none(), "a good one stays");
        assert_eq!(open().state().unwrap()["checks"].as_array().unwrap().len(), 1);

        let aside = || {
            let all = std::fs::read_dir(&folder).unwrap().map(|e| e.unwrap().file_name().into_string().unwrap());
            all.filter(|n| n.starts_with("damaged-")).count()
        };
        // Damaged, without its key, and with another key.
        std::fs::write(&db, vec![7; 9000]).unwrap();
        assert!(open().notice.lock().unwrap().is_some());
        assert_eq!(aside(), 1);
        std::fs::remove_file(open().key()).unwrap();
        assert!(open().notice.lock().unwrap().is_some());
        let m = open();
        m.check(true, false).ok().unwrap();
        std::fs::write(m.key(), "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=").unwrap();
        assert!(open().notice.lock().unwrap().is_some());
        assert_eq!(aside(), 3);
        assert!(open().state().unwrap()["report"].is_null());
    }

    #[test]
    fn checks_by_itself_only_when_asked_and_due() {
        let (m, _) = manager("clock", Pretend::default());
        assert!(!m.check_if_due().ok().unwrap());
        m.run(&json!({"do": "settings", "check_every_hours": 1})).ok().unwrap();
        m.run(&json!({"do": "settings", "lang": "ar"})).ok().unwrap();
        assert_eq!(m.settings(), json!({"lang": "ar", "check_every_hours": 1}));
        assert!(m.check_if_due().ok().unwrap());
        assert!(!m.check_if_due().ok().unwrap(), "not again so soon");
    }

    #[test]
    fn old_scans_go_but_fixes_stay() {
        let (m, _) = manager("old", Pretend::default());
        for _ in 0..3 {
            m.check(true, false).ok().unwrap();
        }
        let mut cache = m.cache().unwrap();
        assert_eq!(cache.remove_old_scans(1).unwrap(), 2);
        assert_eq!(cache.scan_times(9).unwrap().len(), 1);
        assert_eq!(cache.fixes(None, 9).unwrap().len(), 1);
        assert!(!m.state().unwrap()["report"].is_null());
    }

    #[test]
    fn a_login_is_kept_but_its_password_is_never_shown() {
        let (m, _) = manager("login", Pretend::default());
        m.run(&json!({"do": "save_login", "device": " 192.168.1.1 ", "username": "admin", "password": "s3cret"}))
            .ok()
            .unwrap();
        let state = m.state().unwrap();
        assert_eq!(state["logins"], json!([{"device": "192.168.1.1", "username": "admin"}]));
        assert!(!state.to_string().contains("s3cret"));
        m.run(&json!({"do": "remove_login", "device": "192.168.1.1"})).ok().unwrap();
        assert_eq!(m.state().unwrap()["logins"], json!([]));
    }
}
