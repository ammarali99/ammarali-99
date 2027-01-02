//! The manager: starts each engine when it's its turn.
//!
//! The engines don't watch the cache or wait for each other. The manager calls
//! one, it does its job, saves in A6 and returns, and then the next one starts:
//!
//!   a check:  A1 scans, A2 finds the problems, A5 reports, A3 does the repairs
//!             that need no question, and A5 updates the report
//!   an answer on a phone: A2 says again who is at fault, then A5. No new scan
//!   a repair: A3 (which uses A4), then A5
//!   a restart of the router from a phone: A3, then A5 and a new check
//!   a rollback: A3 (with what A4 found different), then A5
//!   an auto fix run on a phone: after one yes, AI1 picks a step that needs nobody, A3 or a check
//!             does it, and so on until the fault is gone or nothing is left
//!
//! Every step of a check works on the same scan number. One job runs at a time.
//! The window (`app.rs`) sends commands and shows events; the manager has no
//! screen of its own, so it can also run without the window.
//!
//! A7 (helping others, newer cards), AI1 (what to try next), the auto fix run, the internet
//! company and a model for AI1 have a block each at the end. The rest calls them when a report
//! is ready, a repair is over, and the app starts or is left. They only exist on a phone, and
//! nothing depends on them. A model is loaded on a thread of its own, by itself after the first check.
//!
//! On an Android phone `phone.rs` takes the window's place. The engines and their
//! order are the same; what's different is asked from the `Machine`.
//!
//! VERSION: 0.11.0
//!
//! CHANGELOG
//! 0.13.0 -- On a phone: looks inside the router by itself when there's no internet and its
//! password is saved, asks before the app taps in the settings, and keeps what the person pays for.
//! 0.12.0 -- On a phone: which routers belong to one home, a page for all passwords, and while the app is open the
//!          backup of the router's settings and the look for new devices. Small repairs in the router go by themselves.
//! 0.11.0 -- The model comes by itself and can't be switched off any more. Its loading and its trial go on while
//!          the app isn't on the screen, if Android lets them. "ready" only after it answered two questions on this
//!          phone; too little memory, too slow and a failure are told apart, and the first is tried again.
//! 0.10.0 -- On a phone: each check notes which routers it saw. A7 then loads what is known about exactly
//!          these models in the background, and after a month without a router its file goes.
//! 0.9.0 -- Three signs from earlier checks: the router has moved, was reset, or its line cuts out often.
//!          What a person said about others and about the bill counts for the next check too. The auto
//!          fix can change the Wi-Fi channel, under the same yes.
//! 0.8.0 -- The auto fix run first signs in to the router and looks whether the fault is there or
//!          after it. What the router says counts as signs until the next check that is for a
//!          person, and the line is connected again or the DNS changed only if it fits them.
//!          "Put it back" in the history also works for the router's DNS.
//!          A model on the phone can pick the steps of the auto fix run, always from the rules' own
//!          list. The person loads it in the app, over a Wi-Fi that costs nothing or after a
//!          second yes, never during a check or a repair, and can pause, switch off or remove it.
//!          It has to pass a trial on that phone first. No answer, a strange one or a late one
//!          means that the rule picks, and after three of them it's off.
//! 0.7.0 -- The auto fix run on a phone: one question, then all steps that need nobody, one after
//!          the other, at most 6 in 15 minutes. It can be stopped at any time, and it goes on
//!          after Android ended the app in the middle. A3's limits are the same as for the button.
//!          On a phone: the name of the internet company, from the home's own address on the
//!          internet (isp.rs, nobody is asked) or from the person, whose word always wins. It's
//!          kept for the last 10 networks and stands in the ready message. The address isn't
//!          kept with it, and the name never goes into a case.
//! 0.6.0 -- On a phone, and only if the app was built with the address of our server: a fault
//!          is followed from its first check to its end, the page can ask what helped, and
//!          the person can agree to share it. A thread of its own talks with the server, at
//!          most once an hour and never during a check or a repair, and newer cards are used
//!          from the next check on. Whatever goes wrong there never touches a check.
//!          On a phone AI1 suggests one next step under a verdict that isn't sure, or after
//!          a repair that didn't help, and never the same twice for one fault. An answer
//!          about the light or about being at home also counts for the next check.
//! 0.5.1 -- A saved router password is used only for a router that says which one it is,
//!          and only for such a one the app offers to keep it. Saved logins that can't be
//!          opened for a moment aren't deleted any more by just looking at the page.
//! 0.5.0 -- The page gets what the last check found out about the router, and the
//!          text of the router check to send. On a phone a button restarts the
//!          router, after a question that takes the router's password. It's kept only
//!          if the router took it and the person wants that. A restart that was going
//!          on when Android ended the app is watched to its end the next time.
//! 0.4.0 -- On a phone: a check can be for the internet at home or for mobile data, a
//!          person can answer the app's questions about the latest check, and A2's
//!          verdict is saved before every report. After joining a Wi-Fi the whole
//!          check follows, not the short one. Nothing changes for a computer.
//! 0.3.1 -- On a phone: the page hears that something changed before it hears how a
//!          visit to the settings ended, and a report from before that is marked as
//!          outdated until the next check. Two settings changed quickly after each
//!          other are both kept. A check that starts right after a setting was
//!          changed no longer shows the first screen for a moment.
//! 0.3.0 -- For Android: visits to the phone's settings, and what the page needs to
//!          draw a phone (additions only). A check can be stopped.
//! 0.2.0 -- Every job ends on the screen, also one that crashes. Undo asks first.
//!          Going back to an earlier check has the safeguards of a repair. A repair
//!          that was interrupted is mentioned at the start. Links in the app's
//!          folder are refused.
//! 0.1.0 -- First version.

// The window loads this file too, and doesn't use all of it.
#![allow(dead_code)]

#[path = "a3_fix.rs"]
pub mod a3_fix;
// These load A6 for themselves too, and share only its files with the others.
#[allow(clippy::duplicate_mod)]
#[path = "a5_report.rs"]
pub mod a5_report;
#[allow(clippy::duplicate_mod)]
#[path = "a7_sync.rs"]
pub mod a7_sync;
#[path = "ai1_advisor.rs"]
pub mod ai1_advisor;
#[path = "credential_manager.rs"]
pub mod credential_manager;

use a3_fix::a4_rollback::Comparison;
use a3_fix::a4_rollback::a1_discovery::a6_cache::{Cache, Fix, Scan};
use a3_fix::a4_rollback::a1_discovery::isp;
use a3_fix::a4_rollback::a1_discovery::router;
use a3_fix::a4_rollback::a1_discovery::util::Os;
use a3_fix::a4_rollback::a1_discovery::{self, Skip};
use a3_fix::a4_rollback::diff::Difference;
use a3_fix::{
    Button, Check, Computer, CutOff, Engine, Progress, RestartStep, Screen, Status, Step, Work, a2_rules, a4_rollback,
};
pub use a5_report::Lang;
use a5_report::Text;
use chrono::{DateTime, Utc};
use clap::Parser;
use credential_manager::{KeyLock, Login, SystemLock, Vault};
use serde_json::{Value, json};
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{Receiver, RecvTimeoutError, Sender, channel};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant, SystemTime};

pub const VERSION: &str = "0.13.0";

/// A scan takes one to three minutes. After this long something is stuck.
const SCAN_LIMIT: Duration = Duration::from_secs(10 * 60);
/// From how many checks A2 learns which Wi-Fi is used every day.
const USUAL_SCANS: u32 = 30;
/// How long a question waits. No answer means no.
const ANSWER_LIMIT: Duration = Duration::from_secs(5 * 60);
/// How long closing waits for a repair. A stuck tool must not keep it for ever.
const CLOSE_LIMIT: Duration = Duration::from_secs(10 * 60);
/// How long the clock waits after a check by itself that failed.
const PAUSE: Duration = Duration::from_secs(60 * 60);
/// Checks that run by themselves would otherwise fill the disk over the years.
const KEEP_SCANS: u32 = 100;

/// What the manager needs from the computer. The tests use a pretend one.
pub trait Machine: Send + Sync {
    fn scan(&self, skip: Skip, stage: &dyn Fn(&'static str)) -> Value;
    fn computer(&self) -> Box<dyn Computer>;
    fn compare(&self, scan: Scan) -> Comparison {
        a4_rollback::compare(Os::current(), scan)
    }
    fn os(&self) -> Os {
        Os::current()
    }
    /// The language to start with.
    fn lang(&self) -> &'static str {
        "en"
    }
    /// What locks the key of the saved logins.
    fn key_lock(&self) -> Box<dyn KeyLock> {
        Box::new(SystemLock)
    }
    /// The app's version.
    fn version(&self) -> &'static str {
        env!("CARGO_PKG_VERSION")
    }
    /// The time. The tests set the clock.
    fn now(&self) -> DateTime<Utc> {
        Utc::now()
    }

    /// A short look at who is on the phone's Wi-Fi now, as `a1_discovery::phone::glance`. None: it's on none.
    fn glance(&self) -> Option<Value> {
        None
    }

    // For a model. Only a phone may have one.

    /// What the phone is capable of: {"library","ram_mb","free_ram_mb","low_ram","api","free_mb"}. `library` is
    /// the path of liblitert-lm.so, or null if this app has none for this processor.
    fn strength(&self) -> Option<Value> {
        None
    }
    /// Asks the model in a process of its own: a job of `ai1_advisor::think`, and its answer. It waits
    /// until there's one or the process ends. None: it ended, or couldn't start.
    fn think(&self, _job: &Value) -> Option<String> {
        None
    }
    /// Whether the app may tap in the phone's Wi-Fi settings for the person. None: this phone can't do that.
    fn hand(&self) -> Option<bool> {
        None
    }
    /// Ends that process, also in the middle of a question.
    fn stop_thinking(&self) {}
    /// Keeps the app at work while it isn't on the screen, for as long as the phone shows this notice:
    /// {"title","text","percent"}, and with "over" it only says that the work is done. None: there's
    /// no more work. Returns whether the app may go on when it's left.
    fn background(&self, _notice: Option<&Value>) -> bool {
        false
    }
    /// Runs `part` with our sockets on a Wi-Fi that costs nothing and has no VPN, or with `any` on whatever
    /// connection the phone uses. None if there is none now.
    fn on_network(
        &self,
        _any: bool,
        _part: &mut dyn FnMut() -> Result<u64, a7_sync::Trouble>,
    ) -> Option<Result<u64, a7_sync::Trouble>> {
        None
    }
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
        // Only Android's own part of the app knows it, and tells it when it starts.
        Os::Android => ".".into(),
    }
}

/// Every name the app itself opens in its folder.
const FILES: [&str; 14] = [
    "network_cache.db",
    "network_cache.db-journal",
    "network_cache.key",
    "network_cache.key.new",
    "network_cache.lock",
    "network_cache.start.lock",
    "credentials.vault",
    "credentials.key.vault",
    "credentials.lock",
    "settings.json",
    "app.lock",
    "crash.log",
    "window",
    "model",
];

/// Refuses a folder where a name leads somewhere else. The app often runs with
/// more rights than the person whose folder this is, so a link prepared there
/// would let another program overwrite any file. Folders above it may be links.
pub fn check_folder(folder: &Path) -> Result<(), String> {
    let refuse = |path: &Path, why: &str| Err(format!("The app doesn't use {}, because {why}.", path.display()));
    let look = |path: &Path| match std::fs::symlink_metadata(path) {
        Ok(about) => Ok(Some(about)),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(format!("could not use {}: {e}", path.display())),
    };
    #[cfg(windows)]
    let is_link = |about: &std::fs::Metadata| {
        const REPARSE_POINT: u32 = 0x400;
        about.is_symlink() || std::os::windows::fs::MetadataExt::file_attributes(about) & REPARSE_POINT != 0
    };
    #[cfg(not(windows))]
    let is_link = std::fs::Metadata::is_symlink;
    let Some(about_folder) = look(folder)? else { return Ok(()) };
    if is_link(&about_folder) {
        return refuse(folder, "it's a link to somewhere else");
    }
    for name in FILES {
        let path = folder.join(name);
        let Some(about) = look(&path)? else { continue };
        if is_link(&about) {
            return refuse(&path, "it's a link to somewhere else");
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            unsafe extern "C" {
                safe fn geteuid() -> u32;
            }
            if geteuid() == 0 && about.uid() != 0 && about.uid() != about_folder.uid() {
                return refuse(&path, "it belongs to another user");
            }
        }
    }
    Ok(())
}

/// The lock on a value, also after a job crashed while it had it.
pub fn locked<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Whether the computer slept during a wait of a minute. Then the network isn't
/// back yet, and a check right now would find problems that aren't there.
pub fn just_woke_up(before: SystemTime, after: SystemTime) -> bool {
    after.duration_since(before).is_ok_and(|passed| passed > Duration::from_secs(90))
}

/// What the person typed for the router. It goes to A3 and nowhere else.
struct Typed {
    name: String,
    password: String,
    /// Whether to keep it, once the router took it.
    remember: bool,
}

/// So that it never ends up in a message by accident.
impl std::fmt::Debug for Typed {
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        f.write_str("Typed(hidden)")
    }
}

/// The answer to a question of the app.
#[derive(Debug, Default)]
struct Answer {
    yes: bool,
    /// Yes, but without what needs the router's password.
    without: bool,
    typed: Option<Typed>,
}

/// A question that waits for its answer.
struct Open {
    send: Sender<Answer>,
    /// Only the question about the router takes a password.
    takes_password: bool,
    /// Without one, a yes isn't an answer yet.
    needs_password: bool,
    /// Whether the part that needs it can be left out.
    may_skip: bool,
}

/// The router's login for a restart, and where it comes from.
struct RouterKey {
    login: router::Login,
    typed: bool,
    remember: bool,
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
    /// The window is gone, so nobody can answer a question any more.
    closing: AtomicBool,
    /// Whether A1 is at work, and whether the customer doesn't want to wait for it.
    scanning: AtomicBool,
    stop: AtomicBool,
    /// The running job's last event and its time, for a page that is opened in the middle.
    now: Mutex<(Value, Instant)>,
    /// A restart of the router that was going on when the app was closed.
    unfinished: Mutex<Option<Fix>>,
    /// Held while the state is read and shown, so an older one never comes last.
    showing: Mutex<()>,
    /// Held while the settings are read, changed and saved.
    saving: Mutex<()>,
    /// Until when no check starts by itself.
    pause: Mutex<Option<Instant>>,
    /// Where the answer to the open question goes.
    answer: Mutex<Option<Open>>,
    /// How the last repair of each problem ended, for what A6 doesn't record,
    /// such as "the problem was already gone".
    results: Mutex<Value>,
    /// Something the customer should know since the app started.
    notice: Mutex<Option<Text>>,
    knowing: Knowing,
    helping: Helping,
    advising: Advising,
    syncing: Synchronizing,
    running: Running,
    company: Company,
    thinking: Thinking,
}

pub fn text(en: &str, ar: &str) -> Text {
    Text { en: en.into(), ar: ar.into() }
}

/// What went wrong: a plain sentence, and the technical reason.
pub struct Problem {
    pub plain: Text,
    pub technical: String,
}

fn newer_check(scan_id: impl std::fmt::Display) -> Problem {
    Problem {
        plain: text("There is a newer check. Look at its result first.", "يوجد فحص أحدث. انظر إلى نتيجته أولاً."),
        technical: format!("check {scan_id} isn't the latest"),
    }
}

impl From<String> for Problem {
    fn from(technical: String) -> Problem {
        // In the words of SQLite, which are always English, or the system's numbers.
        let says = |any: &[&str]| any.iter().any(|s| technical.contains(s));
        let plain = if says(&["disk is full", "(os error 28)", "(os error 112)"]) {
            text(
                "The disk is full, so the app can't save anything. Free some space and try again.",
                "القرص ممتلئ، لذلك لا يستطيع البرنامج حفظ أي شيء. وفّر بعض المساحة وحاول مرة أخرى.",
            )
        } else if says(&["readonly database", "(os error 30)"]) {
            text(
                "The app's files can only be read, so it can't save anything. Start it the way you did the first time.",
                "ملفات البرنامج للقراءة فقط، لذلك لا يستطيع حفظ أي شيء. شغّله بالطريقة التي شغّلته بها أول مرة.",
            )
        } else {
            text("Something went wrong. Nothing else was changed.", "حدث خطأ ما. لم يتغير شيء آخر.")
        };
        Problem { plain, technical }
    }
}

impl Problem {
    /// The same in the words that people use for a phone.
    fn on_a_phone(mut self) -> Problem {
        for (from, to) in [
            ("The disk is full", "The phone's storage is full"),
            (" If it was a repair, open History to undo it.", " Try again."),
        ] {
            self.plain.en = self.plain.en.replace(from, to);
        }
        for (from, to) in [
            ("القرص ممتلئ", "ذاكرة الهاتف ممتلئة"),
            (" إذا كان ذلك إصلاحاً، فافتح السجل للتراجع عنه.", " حاول مرة أخرى."),
            ("البرنامج", "التطبيق"),
        ] {
            self.plain.ar = self.plain.ar.replace(from, to);
        }
        self
    }
}

type Done = Result<(), Problem>;

/// Marks the manager as free again, even if a job panics.
struct Busy<'a>(&'a Manager);

impl Drop for Busy<'_> {
    fn drop(&mut self) {
        locked(&self.0.now).0 = Value::Null;
        self.0.changing.store(false, Ordering::SeqCst);
        self.0.busy.store(false, Ordering::SeqCst);
    }
}

impl Manager {
    /// Opens the app's folder. A cache that can't be read is set aside there.
    pub fn new(folder: &Path, machine: Arc<dyn Machine>, emit: Emit) -> Result<Manager, String> {
        std::fs::create_dir_all(folder).map_err(|e| format!("could not use {}: {e}", folder.display()))?;
        check_folder(folder)?;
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
            closing: AtomicBool::new(false),
            scanning: AtomicBool::new(false),
            stop: AtomicBool::new(false),
            now: Mutex::new((Value::Null, Instant::now())),
            unfinished: Mutex::new(None),
            showing: Mutex::new(()),
            saving: Mutex::new(()),
            pause: Mutex::new(None),
            answer: Mutex::new(None),
            results: Mutex::new(json!({})),
            notice: Mutex::new(None),
            knowing: Knowing::default(),
            helping: Helping::default(),
            advising: Advising::default(),
            syncing: Synchronizing::default(),
            running: Running::default(),
            company: Company::default(),
            thinking: Thinking::default(),
        };
        let (cache, moved) = Cache::open_or_replace(&manager.db(), &manager.key())?;
        if let Some(folder) = moved {
            let folder = folder.display();
            // Nobody can open that folder on a phone, and there was nothing to undo.
            *locked(&manager.notice) = Some(if manager.on_phone() {
                text(
                    "The saved results were damaged, so the app started over. Check again to get a new one.",
                    "كانت النتائج المحفوظة تالفة، فبدأ التطبيق من جديد. افحص مرة أخرى لتحصل على نتيجة جديدة.",
                )
            } else {
                Text {
                    en: format!(
                        "The saved history was damaged, so the app started a new one. Earlier repairs can't be undone from \
                     here any more. The old files are in {folder}."
                    ),
                    ar: format!(
                        "كان السجل المحفوظ تالفاً، فبدأ البرنامج سجلاً جديداً. لا يمكن التراجع عن الإصلاحات السابقة من هنا بعد \
                     الآن. الملفات القديمة موجودة في \u{2068}{folder}\u{2069}."
                    ),
                }
            });
        } else if a3_fix::was_cut_off(&cache)? && a3_fix::lock(&manager.db()).is_ok() {
            // Not cut off if another program is still at it.
            *locked(&manager.notice) = Some(text(
                "A repair was interrupted. Open History to undo it, or check again.",
                "انقطع أحد الإصلاحات قبل أن يكتمل. افتح السجل للتراجع عنه، أو افحص مرة أخرى.",
            ));
        }
        // Android may end the app while the customer is in the phone's settings.
        if manager.on_phone() && a3_fix::close_visits(&cache)? {
            *locked(&manager.notice) = Some(text(
                "Welcome back. Check again to see if it's solved.",
                "أهلاً بعودتك. افحص مرة أخرى لترى إن حُلّت المشكلة.",
            ));
        }
        if manager.on_phone() {
            match a3_fix::cut_off_restart(&cache)? {
                None => {}
                Some(CutOff::Watchable(fix)) => *locked(&manager.unfinished) = Some(*fix),
                Some(CutOff::BeforeSending) => {
                    *locked(&manager.notice) = Some(text(
                        "It was interrupted before the router was restarted.",
                        "انقطعت العملية قبل إعادة تشغيل الراوتر.",
                    ));
                }
                Some(CutOff::TooLate) => {
                    *locked(&manager.notice) = Some(a5_report::describe_restart_end("cut_off"));
                }
            }
            manager.aside(|| manager.find_cut_off_run(&cache));
        }
        Ok(manager)
    }

    fn on_phone(&self) -> bool {
        self.machine.os() == Os::Android
    }

    fn db(&self) -> PathBuf {
        self.folder.join("network_cache.db")
    }
    fn key(&self) -> PathBuf {
        self.folder.join("network_cache.key")
    }
    fn cache(&self) -> Result<Cache, String> {
        check_folder(&self.folder)?;
        Cache::open(&self.db(), &self.key())
    }
    fn vault(&self) -> Result<Vault, String> {
        check_folder(&self.folder)?;
        Vault::open_with(&self.vault_file(), &*self.machine.key_lock())
    }
    fn vault_file(&self) -> PathBuf {
        self.folder.join(credential_manager::DEFAULT_FILE)
    }

    /// The saved logins on a phone, if there are any. One that can't be opened stays as it
    /// is: Android may only be busy, and looking must not delete anything.
    fn phone_vault(&self) -> Option<Vault> {
        check_folder(&self.folder).ok()?;
        Vault::exists(&self.vault_file()).then(|| self.vault().ok()).flatten()
    }

    /// The saved login of this check's router. A router that doesn't say which one it is
    /// gets none: another one can look just the same.
    fn router_login(&self, scan: &Value) -> Option<router::Login> {
        let key = router_key(scan)?;
        let vault = self.phone_vault()?;
        let login = vault.of_router(|saved| router::is_surely(saved, &key))?;
        Some(router::Login {
            username: login.username.clone(),
            password: login.password.clone(),
            saved_for: Some(login.router.clone()),
        })
    }

    /// The same, if the person was told that the app then goes in by itself.
    fn login_for_itself(&self, scan: &Value) -> Option<router::Login> {
        let (key, vault) = (router_key(scan)?, self.phone_vault()?);
        vault.of_router(|saved| router::is_surely(saved, &key)).filter(|login| login.by_itself)?;
        self.router_login(scan)
    }

    /// Whether a login is saved that may be for this check's router, so that it can be
    /// deleted also when the router doesn't say which one it is.
    fn has_router_login(&self, scan: &Value) -> bool {
        let Some(key) = router_key(scan) else { return false };
        self.phone_vault().is_some_and(|vault| vault.of_router(|saved| router::is_same(saved, &key)).is_some())
    }

    /// Removes the saved login of this check's router if the router has just refused this very one. The person
    /// may have saved the right one meanwhile.
    fn drop_refused(&self, scan: &Value, refused: &router::Login) {
        let same = |now: router::Login| now.password == refused.password && now.username == refused.username;
        if self.router_login(scan).is_some_and(same) {
            let _ = self.save_router_login(scan, None); // If not, A3 stops after a few tries.
        }
    }

    /// Keeps the login of this check's router, or removes it. Without any the files go too.
    fn save_router_login(&self, scan: &Value, login: Option<&router::Login>) -> Result<(), String> {
        let Some(key) = router_key(scan) else { return Ok(()) };
        let earlier =
            self.phone_vault().and_then(|vault| vault.of_router(|saved| router::is_same(saved, &key)).cloned());
        let login = login.map(|login| Login {
            device: scan["gateway"].as_str().unwrap_or_default().into(),
            username: login.username.clone(),
            password: login.password.clone(),
            router: key.clone(),
            by_itself: true, // Said beside "Remember it".
            ..earlier.unwrap_or_default()
        });
        if login.is_none() && !Vault::exists(&self.vault_file()) {
            return Ok(());
        }
        // Android may only be busy for a moment, and there can be more logins in it than this one.
        let again = || {
            std::thread::sleep(Duration::from_millis(300));
            self.vault()
        };
        // One that stays shut is only deleted by the person, see "forget_logins".
        let mut vault = self.vault().or_else(|_| again()).or_else(|_| again())?;
        vault.set_router(|saved| router::is_same(saved, &key), login)?;
        if vault.list().next().is_none() {
            Vault::erase(&self.vault_file())?;
        }
        Ok(())
    }

    /// The logins on a phone, for every router and every other device of the home. `password` only leaves the
    /// vault for A3, and for the person who taps "Show".
    fn logins_for_page(&self, scan: &Value) -> Value {
        if !Vault::exists(&self.vault_file()) {
            return json!([]);
        }
        let vault = match self.vault() {
            Ok(vault) => vault,
            Err(e) => return json!({"error": e}),
        };
        let key = router_key(scan);
        let here = |login: &Login| key.as_ref().is_some_and(|key| router::is_surely(&login.router, key));
        let follows = |login: &Login| router::has_id(&login.router) || !login.known_by.is_empty();
        let one = |login: &Login| {
            json!({"id": login_id(login), "name": login.name, "device": login.device, "username": login.username,
                   "router": !login.router.is_empty(), "here": here(login), "follows": follows(login)})
        };
        json!(vault.all().iter().map(one).collect::<Vec<_>>())
    }

    /// Saves what the person typed for a device: a new login, or with `id` a change of that one. Without a
    /// password the earlier one stays.
    fn save_phone_login(&self, command: &Value) -> Done {
        let word = |key: &str| command[key].as_str().unwrap_or_default().trim();
        let wrong =
            |en: &'static str, ar: &'static str, why: &str| Problem { plain: text(en, ar), technical: why.into() };
        let ip = word("device").parse::<std::net::Ipv4Addr>().ok().filter(|ip| ip.is_private());
        let Some(ip) = ip else {
            return Err(wrong(
                "That isn't the address of a device at home. It looks like 192.168.1.1.",
                "هذا ليس عنوان جهاز في المنزل. يكون شكله مثل 192.168.1.1.",
                "no private address",
            ));
        };
        // A space at the end of a password may be meant.
        let password = command["password"].as_str().unwrap_or_default();
        let name: String = router::clean(word("name")).chars().take(40).collect();
        if password.len() > 256 || word("username").len() > 256 {
            return Err("the login is too long".to_string().into());
        }
        let cache = self.cache()?;
        let scan = cache.scans(1)?.pop().map(|scan| scan.discovery).unwrap_or_default();
        let home = place_of(&cache, &scan, &Value::Null, &[])?.unwrap_or_default();
        let (router, known_by) = match router_key(&scan).filter(|_| scan["gateway"] == ip.to_string()) {
            Some(key) => (key, String::new()),
            None => (String::new(), sign_of(&scan, &ip.to_string()).unwrap_or_default()),
        };
        let id = command["id"].as_str();
        let new_id = format!("{:016x}", getrandom::u64().map_err(|e| e.to_string())?);
        self.wants_backup();
        let saved = self.vault()?.edit(|all| {
            let earlier = match id {
                Some(id) => Some(all.remove(all.iter().position(|login| login_id(login) == id)?)),
                None => None,
            };
            let mut login = Login {
                device: ip.to_string(),
                username: word("username").into(),
                password: password.into(),
                router,
                name,
                known_by,
                home,
                id: new_id,
                by_itself: true, // Said on the page where it was typed.
            };
            if let Some(earlier) = earlier {
                let as_before = login.device == earlier.device;
                if password.is_empty() {
                    // The phone may be somewhere else now, where another router has the same address. That one never
                    // gets a password that wasn't typed for it.
                    if !as_before && !login.router.is_empty() && !router::is_surely(&earlier.router, &login.router) {
                        return None;
                    }
                    (login.password, login.by_itself) = (earlier.password, earlier.by_itself);
                }
                if as_before && (password.is_empty() || login.router.is_empty() && login.known_by.is_empty()) {
                    (login.router, login.known_by, login.home) = (earlier.router, earlier.known_by, earlier.home);
                }
            }
            if login.password.is_empty() || all.len() >= LOGINS {
                return None;
            }
            let same = |its: &Login| match (its.router.is_empty(), login.router.is_empty()) {
                (false, false) => router::is_same(&its.router, &login.router),
                (true, true) => its.device == login.device && its.home == login.home,
                _ => false,
            };
            all.retain(|its| !same(its));
            all.push(login);
            Some(())
        })?;
        saved.ok_or_else(|| {
            wrong("It needs a password too.", "تحتاج إلى كلمة مرور أيضاً.", "no password, no such login, or too many")
        })
    }

    /// The commands "remove_login" and "show_login" on a phone.
    fn one_login(&self, command: &Value, show: bool) -> Done {
        let gone = || Problem::from("there's no such login any more".to_string());
        let id = command["id"].as_str().ok_or_else(gone)?;
        let mut vault = self.vault()?;
        if show {
            let login = vault.all().iter().find(|login| login_id(login) == id).ok_or_else(gone)?;
            self.show(json!({"type": "password", "id": id, "password": login.password}));
            return Ok(());
        }
        vault.edit(|all| all.retain(|login| login_id(login) != id))?;
        if vault.all().is_empty() {
            Vault::erase(&self.vault_file())?;
        }
        Ok(())
    }

    /// Devices get new addresses. A login whose device is surely known again gets the address that it has now.
    fn follow_logins(&self, cache: &Cache, scan: &Value) -> Result<(), String> {
        let Some(mut vault) = self.phone_vault().filter(|_| history::is_on_wifi(scan)) else { return Ok(()) };
        let homes = cache.kept(HOMES)?.unwrap_or_default();
        let home = place_in(&homes, scan, &Value::Null, &[]).unwrap_or_default();
        let (key, gateway) = (router_key(scan), scan["gateway"].as_str().unwrap_or_default());
        let id = scan["router"]["id"].as_str();
        let now = |login: &Login| {
            let mut login = login.clone();
            let at_home = homes::name(&homes, &login.home) == home;
            // Anybody can call themselves by a number that devices tell everybody.
            let was_known = at_home && id.is_some_and(|id| login.known_by.strip_prefix(UPNP) == Some(id));
            if let Some(key) = key.as_ref().filter(|key| router::is_surely(&login.router, key) || was_known) {
                (login.device, login.router, login.known_by) = (gateway.into(), key.clone(), String::new());
            } else if login.known_by.starts_with(UPNP) || at_home {
                if let Some(ip) = address_of(scan, &login.known_by) {
                    login.device = ip;
                }
            }
            login
        };
        if vault.all().iter().any(|login| now(login) != *login) {
            vault.edit(|all| all.iter_mut().for_each(|login| *login = now(login)))?;
        }
        Ok(())
    }

    fn start(&self) -> Result<Busy<'_>, Problem> {
        // A state that says "not busy" is on the screen before the job's first word, never after it.
        let _order = locked(&self.showing);
        if self.busy.swap(true, Ordering::SeqCst) {
            return Err(Problem {
                plain: text("The app is still busy. Wait a moment.", "البرنامج ما زال مشغولاً. انتظر قليلاً."),
                technical: "another job is running".into(),
            });
        }
        // Two sign-ins at once would throw each other out of the router, so the backup's comes to its end first.
        self.syncing.stop.store(true, Ordering::SeqCst);
        drop(locked(&self.syncing.signed_in));
        Ok(Busy(self))
    }

    /// Only one job that changes settings, also across two open windows. Free
    /// again when the returned file is dropped.
    fn start_changing(&self) -> Result<std::fs::File, String> {
        check_folder(&self.folder)?;
        let lock = a3_fix::lock(&self.db())?;
        self.changing.store(true, Ordering::SeqCst);
        // Looked at after saying so, and `finish` does it the other way round, so
        // one of the two always sees the other.
        if self.closing.load(Ordering::SeqCst) {
            return Err("the app is closing".into());
        }
        Ok(lock)
    }

    /// For closing the app: answers the open question and any later one with no,
    /// and waits until no setting is being changed any more. The app has to exit
    /// right after this.
    pub fn finish(&self) {
        self.closing.store(true, Ordering::SeqCst);
        self.handle_answer(Answer::default());
        let end = Instant::now() + CLOSE_LIMIT;
        while self.changing.load(Ordering::SeqCst) && Instant::now() < end {
            std::thread::sleep(Duration::from_millis(200));
        }
        self.closing.store(false, Ordering::SeqCst);
    }

    fn handle_answer(&self, mut answer: Answer) {
        let mut open = locked(&self.answer);
        let Some(question) = open.as_ref() else { return };
        if !question.takes_password {
            answer.typed = None;
        }
        answer.without &= question.may_skip;
        if answer.without {
            answer.typed = None;
        }
        if answer.yes && question.needs_password && answer.typed.is_none() && !answer.without {
            return; // Still open: the page asks for it.
        }
        if let Some(question) = open.take() {
            let _ = question.send.send(answer);
        }
    }

    /// The page's `answer`. An empty password is none.
    fn read_answer(command: &Value) -> Answer {
        let word = |key: &str| command[key].as_str().unwrap_or_default().to_string();
        let typed = Typed { name: word("name"), password: word("password"), remember: command["remember"] == true };
        let (yes, without) = (command["yes"] == true, command["yes"] != false && command["without"] == true);
        let typed = Some(typed).filter(|typed| yes && !without && !typed.password.is_empty());
        Answer { yes: yes || without, without, typed }
    }

    // ---- The jobs ----

    /// A whole check. `by_itself` leaves out the download test, which would use
    /// up data every time.
    pub fn check(&self, quick: bool, by_itself: bool) -> Done {
        let _busy = self.start()?;
        self.check_now(quick, by_itself, None, None)
    }

    /// A check on a phone for what the person wants to fix: "home" or "mobile".
    pub fn check_for(&self, quick: bool, goal: Option<&str>) -> Done {
        if goal.is_some_and(|g| !a2_rules::allowed_answers("goal").contains(&g)) {
            return Err(Problem::from(format!("unknown goal {goal:?}")));
        }
        let _busy = self.start()?;
        self.check_now(quick, false, goal, None)
    }

    /// `restarted` is the address of the router that the app has just restarted.
    fn check_now(&self, quick: bool, by_itself: bool, goal: Option<&str>, restarted: Option<&str>) -> Done {
        let goal = goal.filter(|_| self.on_phone());
        self.show(json!({"type": "check", "stage": "computer"}));
        let skip = Skip {
            traceroute: quick,
            pmtu: quick,
            nat_type: quick,
            mdns: quick,
            // Most routers tell their model only this way. Without it a phone wouldn't know its own router again
            // after a restart, nor the password saved for it.
            upnp: quick && !self.on_phone(),
            dhcp_probe: quick,
            throughput: quick || by_itself,
            wait: quick,
            ..Default::default()
        };
        // Mobile data says nothing about the internet at home. If the phone turns out
        // to be at home, the rest wasn't needed yet, and a real check follows.
        let skip = Skip { plan: if skip.throughput { None } else { self.plan_at_last() }, ..skip };
        let look = Skip { internet: true, devices: true, upnp: true, mdns: true, wait: true, router: true, ..skip };
        let Some(mut scan) = self.scan(if goal == Some("home") { look } else { skip })? else { return Ok(()) };
        if goal == Some("home") && !off_wifi(&scan) {
            let Some(again) = self.scan(skip)? else { return Ok(()) };
            scan = again;
        }

        self.aside(|| self.compare_speed(&mut scan));
        self.show(json!({"type": "check", "stage": "rules"}));
        let (findings, errors) = a2_rules::evaluate(&scan);
        let mut cache = self.cache()?;
        let source = format!("a1_discovery v{} (Rust)", a1_discovery::VERSION);
        let scan_id = cache.write_check(&scan, Some(&source), &findings)?;
        *locked(&self.results) = json!({});
        *locked(&self.advising.quick) = quick.then_some(scan_id);
        if let Some(goal) = goal.filter(|_| off_wifi(&scan)) {
            cache.write_answer(scan_id, "goal", Some(goal))?;
        }
        let restarted = restarted.is_some_and(|router| scan["gateway"] == router)
            || self.on_phone() && a3_fix::came_back_late(&cache, scan_id, &scan)?;
        if restarted && scan["phone"]["checked"] == "wifi" {
            // So that nobody is told to do it again.
            cache.write_answer(scan_id, a2_rules::RESTARTED, Some("yes"))?;
        }
        self.aside(|| self.learn_home(&cache, &scan));
        self.aside(|| self.follow_logins(&cache, &scan));
        self.aside(|| self.write_history(&cache, scan_id, &scan));
        self.aside(|| self.keep_answers(&cache, scan_id, restarted));
        self.aside(|| self.keep_look(&cache, scan_id, &scan));
        self.aside(|| self.company_after_check(&cache, scan_id, &scan));
        if !errors.is_empty() {
            self.show(json!({"type": "error", "text": text(
                "Some checks couldn't be judged, so the result may be incomplete.",
                "تعذر تقييم بعض الفحوصات، لذلك قد تكون النتيجة غير كاملة."), "technical": errors.join("; ")}));
        }
        self.report(scan_id)?;
        if self.on_phone() {
            *locked(&self.notice) = None; // It asked for this check.
        }
        self.aside(|| self.look_by_itself(&cache, scan_id));

        // The only repair a phone allows without a question is a part of its scan.
        let harmless: Vec<Value> = a3_fix::findings_of(&cache, scan_id)?
            .into_iter()
            .filter(|f| f["fix_classification"] == a2_rules::FIX_AUTO && !self.on_phone())
            .collect();
        if !harmless.is_empty() {
            self.show(json!({"type": "check", "stage": "repairs"}));
            let _lock = self.start_changing()?;
            for finding in &harmless {
                if self.repair(&cache, finding, &|_| false)? == Status::NeedsYes {
                    // Nobody was asked yet, so nobody said no.
                    let id = finding["finding_id"].as_str().unwrap_or_default();
                    locked(&self.results)[id] = Value::Null;
                }
            }
            self.report(scan_id)?;
        }
        cache.remove_old_scans(KEEP_SCANS)?;
        let done = if quick { vec![] } else { self.small_repairs(&cache, scan_id)? };
        if !done.is_empty() {
            // So that the report doesn't name any more what is done.
            self.check_now(true, by_itself, None, None)?;
            *locked(&self.notice) = Some(a5_report::describe_small(&done));
            return Ok(());
        }
        self.after_report(scan_id);
        Ok(())
    }

    /// `home` in the state. Null on a computer, and where the phone isn't at a home.
    fn home_for_page(&self, cache: &Cache) -> Result<Value, String> {
        let Some(scan) = cache.scans(1)?.pop().filter(|_| self.on_phone()) else { return Ok(Value::Null) };
        Ok(homes::for_page(&cache.kept(HOMES)?.unwrap_or_default(), &scan.discovery))
    }

    /// Notes which home this network belongs to.
    fn learn_home(&self, cache: &Cache, scan: &Value) -> Result<(), String> {
        let Some(seen) = homes::seen(scan, &self.machine.now().to_rfc3339()).filter(|_| self.on_phone()) else {
            return Ok(());
        };
        let mut all = cache.kept(HOMES)?.unwrap_or_default();
        let joined = homes::learn(&mut all, &seen);
        cache.keep(HOMES, &all)?;
        joined.map_or(Ok(()), |(old, home)| one_home(cache, &old, &home))
    }

    /// The command "home": the answer to "Is this the same home?", or `leave`: this Wi-Fi isn't a part of it.
    fn home_command(&self, command: &Value) -> Done {
        let cache = self.cache()?;
        let mut all = cache.kept(HOMES)?.unwrap_or_default();
        let joined = match (&command["same"], command["leave"].as_str()) {
            (Value::Bool(same), None) => homes::answer(&mut all, *same),
            (Value::Null, Some(place)) if homes::leave(&mut all, place) => None,
            _ => return Err(Problem::from("no such home".to_string())),
        };
        cache.keep(HOMES, &all)?;
        Ok(joined.map_or(Ok(()), |(old, home)| one_home(&cache, &old, &home))?)
    }

    /// The small things in the router that the app does by itself (Ammar, 2027-01-02): only if the
    /// person has saved its password, everything else is fine, and it wasn't tried lately. The history
    /// tells it and can put it back. Returns what was done.
    fn small_repairs(&self, cache: &Cache, scan_id: i64) -> Result<Vec<&'static str>, Problem> {
        let Some(scan) = cache.scan(scan_id)?.filter(|_| self.on_phone() && !self.is_running()) else {
            return Ok(vec![]);
        };
        let found = &scan.discovery;
        let findings = a3_fix::findings_of(cache, scan_id)?;
        let fine = found["internet"]["reachable"] == true && findings.iter().all(|f| f["severity"] == a2_rules::INFO);
        let Some(login) = self.login_for_itself(found).filter(|_| fine) else { return Ok(vec![]) };
        let mut done = vec![];
        for finding in &findings {
            let offers = self.offers_for(cache, &scan, finding)?;
            let Some(offer) = offers.first().filter(|offer| a3_fix::SMALL.contains(&offer.action)) else { continue };
            if !a3_fix::small_is_due(cache, found, offer.action)? || self.closing.load(Ordering::SeqCst) {
                continue;
            }
            let _lock = self.start_changing()?;
            let key = RouterKey { login: login.clone(), typed: false, remember: false };
            let (status, reason) = self.do_in_router(cache, finding, &scan, offer.action, &key, &|| false)?;
            self.note_router(cache, &finding["finding_id"], offer.action, status, reason).1?;
            if reason == router::Trouble::WrongPassword.name() {
                break; // Once is enough, and it isn't saved any more.
            }
            done.extend((status == Status::Fixed).then_some(offer.action));
        }
        Ok(done)
    }

    /// Runs A1 on a thread of its own, so that a scan that hangs or crashes
    /// doesn't take the app with it. Only the manager writes the result, so a
    /// late one is simply dropped. None if the customer stopped it.
    fn scan(&self, skip: Skip) -> Result<Option<Value>, Problem> {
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
            let scan = machine.scan(skip, &move |stage| {
                if stages.send(Message::Stage(stage)).is_err() {
                    // Nobody waits for it any more, so the rest isn't worth doing.
                    std::panic::resume_unwind(Box::new("stopped"));
                }
            });
            let _ = send.send(Message::Finished(scan));
        });
        struct Scanning<'a>(&'a Manager);
        impl Drop for Scanning<'_> {
            fn drop(&mut self) {
                self.0.scanning.store(false, Ordering::SeqCst);
            }
        }
        self.stop.store(false, Ordering::SeqCst);
        self.scanning.store(true, Ordering::SeqCst);
        let _scanning = Scanning(self);
        let end = Instant::now() + SCAN_LIMIT;
        loop {
            if self.stop.load(Ordering::SeqCst) || self.run_stopped() {
                return Ok(None);
            }
            let left = end.saturating_duration_since(Instant::now());
            match receive.recv_timeout(left.min(Duration::from_millis(200))) {
                Ok(Message::Stage(stage)) => self.show(json!({"type": "check", "stage": stage})),
                Ok(Message::Finished(scan)) => return Ok(Some(scan)),
                Err(RecvTimeoutError::Timeout) if !left.is_zero() => {}
                Err(RecvTimeoutError::Timeout) => return Err(failed("A1 took more than 10 minutes")),
                // The thread ended without a result, so it crashed.
                Err(RecvTimeoutError::Disconnected) => return Err(failed("A1 stopped unexpectedly")),
            }
        }
    }

    /// How a repair ended, in words.
    fn describe(&self, status: Status) -> Text {
        let describe = if self.on_phone() { a5_report::describe_status_on_phone } else { a5_report::describe_status };
        describe(status.name())
    }

    /// Shows how far a repair is.
    fn say(&self, finding_id: &Value, progress: Progress) {
        // The page may show something else while the customer is away.
        let visiting = matches!(&progress, Progress::Doing(step) if matches!(step.work, Work::Visit(_)));
        let shown = match &progress {
            Progress::Doing(_) if visiting => {
                text("Do the step in Settings, then come back here.", "نفّذ الخطوة في الإعدادات ثم عُد إلى هنا.")
            }
            Progress::CheckingAgain => text("Checking if it's solved...", "جارٍ التحقق من حل المشكلة..."),
            Progress::Checking => text("Checking the problem...", "جارٍ التحقق من المشكلة..."),
            Progress::Doing(step) => {
                let what = step_text(step);
                Text { en: format!("{}...", what.en), ar: format!("{}...", what.ar) }
            }
            Progress::Waiting(_) => text("Waiting for the connection...", "بانتظار الاتصال..."),
            Progress::Restart { step, join, .. } => a5_report::describe_restart_step(step.name(), *join),
            Progress::Note(note) => {
                text(note, "تعذر حفظ نتيجة الإصلاح.") // The only note there is.
            }
        };
        let mut event = json!({"type": "repair", "finding_id": finding_id, "text": shown});
        if visiting {
            event["waiting"] = json!(true);
        }
        if let Progress::Restart { step, since, join } = progress {
            (event["step"], event["since"], event["join"]) = (json!(step.name()), json!(since), json!(join));
        }
        self.show(event);
    }

    /// Lets A3 work on one problem and remembers how it ended.
    fn repair(&self, cache: &Cache, finding: &Value, ask: &dyn Fn(&Step) -> bool) -> Result<Status, Problem> {
        let id = &finding["finding_id"];
        let say = |progress: Progress| self.say(id, progress);
        let computer = self.machine.computer();
        let report = Engine { pc: computer.as_ref(), cache, ask, say: &say, stop: &|| false }.fix(finding)?;
        let result = json!({
            "status": report.status.name(),
            "text": self.describe(report.status),
            "technical": report.message,
        });
        locked(&self.results)[id.as_str().unwrap_or_default()] = result;
        Ok(report.status)
    }

    /// One problem from the latest check, after a click on Fix. `again` allows
    /// a repair that was stopped for repeating.
    pub fn fix(&self, finding_id: &str, again: bool) -> Result<Status, Problem> {
        self.fix_with(finding_id, again, None)
    }

    /// `chosen` is the action to take. A3 has to offer it now. None: the first that it offers.
    fn fix_with(&self, finding_id: &str, again: bool, chosen: Option<&str>) -> Result<Status, Problem> {
        let _busy = self.start()?;
        let lock = self.start_changing()?;
        let cache = self.cache()?;
        let (scan_id, _) = cache.scan_times(1)?.pop().ok_or("there is no check yet".to_string())?;
        let findings = a3_fix::findings_of(&cache, scan_id)?;
        let finding = findings.iter().find(|f| f["finding_id"] == finding_id);
        let finding = finding.ok_or_else(|| format!("the latest check has no problem {finding_id}"))?;
        if again {
            let computer = self.machine.computer();
            Engine { pc: computer.as_ref(), cache: &cache, ask: &|_| false, say: &|_| {}, stop: &|| false }
                .try_again(finding_id)?;
        }
        let rule = finding["rule_id"].as_str().unwrap_or_default();
        let mut action = "";
        if let Some(scan) = cache.scan(scan_id)?.filter(|_| self.on_phone()) {
            let report = cache.report(scan_id)?.unwrap_or_default();
            let first = &report["problems"][0];
            let verdict = if first["finding_id"] == finding_id { &first["verdict"] } else { &Value::Null };
            let blocked = a3_fix::blocked(&cache, &scan.discovery)?;
            let first = json!({"rule_id": rule, "verdict": verdict});
            let mut offers = self.offers_for(&cache, &scan, &first)?;
            if let Some(chosen) = chosen {
                offers.retain(|offer| offer.action == chosen);
                if offers.is_empty() {
                    return Err(Problem::from(format!("{chosen} isn't offered now")));
                }
            }
            if let Some(offer) = offers.first().filter(|offer| offer.needs_password) {
                return self.in_router(&cache, finding, &scan, offer.action, lock);
            }
            if let (Some(why), [], true) =
                (blocked, &offers[..], a3_fix::can_restart(Os::Android, verdict, &scan.discovery))
            {
                return Err(Problem { plain: a5_report::describe_blocked(why), technical: why.into() });
            }
            action = offers.first().map_or("", |offer| offer.action);
        }
        let status = self.repair(&cache, finding, &|step| match step.work {
            Work::Visit(_) => self.ask_to_visit(finding),
            _ => self.ask(json!({"type": "question", "kind": "change", "text": step_text(step), "undo": false})),
        })?;
        self.report(scan_id)?;
        self.after_repair(scan_id, action, status);
        let visited = matches!(a3_fix::button(self.machine.os(), rule), Some(Button::Visit(_)));
        if visited && matches!(status, Status::Fixed | Status::NotYet | Status::AlreadyGone) {
            let text = self.describe(status);
            // First the news, so that the page never shows the old result again.
            self.show(self.state()?);
            self.show(json!({"type": "visited", "finding_id": finding_id, "status": status.name(), "text": text}));
            if status != Status::NotYet {
                // What was behind it may show only now.
                drop(lock);
                let goal = cache.answers(scan_id)?["goal"].as_str().map(str::to_string);
                // The phone may be at home now, so there's a router to look at.
                let joined = ["phone_on_mobile_data", "phone_not_connected", "wifi_radio_software_off"].contains(&rule);
                self.check_now(!joined, false, goal.as_deref(), None)?;
            }
        }
        Ok(status)
    }

    /// Asks, with the password if there's none saved, and lets A3 do one thing in the router.
    fn in_router(
        &self,
        cache: &Cache,
        finding: &Value,
        scan: &Scan,
        action: &'static str,
        lock: std::fs::File,
    ) -> Result<Status, Problem> {
        let Some(key) = self.ask_for_router(&scan.discovery, action) else { return Ok(Status::NeedsYes) };
        let (status, reason) = self.do_in_router(cache, finding, scan, action, &key, &|| false)?;
        let (id, gateway) = (&finding["finding_id"], &scan.discovery["gateway"]);
        self.after_router(cache, id, gateway, action, status, reason, lock)?;
        Ok(status)
    }

    /// What the sheet says about this router, and which fields it needs.
    fn about_login(&self, found: &Value, saved: bool) -> Value {
        json!({
            "router": router::name(&found["router"]), "saved": saved,
            "asks_name": router::asks_name(&found["router"]), "name": "admin",
            "can_remember": can_remember(found),
            // Android before version 12 doesn't tell, so the person has to know.
            "wifi_unknown": a3_fix::wifi_has_password(&found["phone"]).is_none(),
        })
    }

    /// The typed login, or else the saved one.
    fn key_of(typed: Option<Typed>, saved: Option<router::Login>) -> Option<RouterKey> {
        match typed {
            Some(Typed { name, password, remember }) => {
                let username = if name.trim().is_empty() { "admin".into() } else { name };
                Some(RouterKey { login: router::Login { username, password, saved_for: None }, typed: true, remember })
            }
            None => saved.map(|login| RouterKey { login, typed: false, remember: false }),
        }
    }

    /// The question before one job in the router. None: the person said no.
    fn ask_for_router(&self, found: &Value, action: &str) -> Option<RouterKey> {
        let saved = self.router_login(found);
        let words = a5_report::describe_in_router(action);
        let mut question = json!({
            "type": "question", "kind": "restart", "undo": false,
            "text": words.what, "about": words.about, "yes": words.button,
        });
        if let (Some(question), Value::Object(its)) =
            (question.as_object_mut(), self.about_login(found, saved.is_some()))
        {
            question.extend(its);
        }
        let answer = self.ask_for(question, true, saved.is_none());
        Manager::key_of(answer.typed, saved).filter(|_| answer.yes)
    }

    /// Signs in with this login through A3, for `job`. What the person typed is kept if the router
    /// took it and they want that. A saved one that it didn't take is removed.
    #[allow(clippy::type_complexity)]
    fn with_key<T>(
        &self,
        cache: &Cache,
        finding: &Value,
        found: &Value,
        key: &RouterKey,
        stop: &dyn Fn() -> bool,
        job: &dyn Fn(&Engine, &dyn Fn()) -> Result<T, String>,
    ) -> Result<(T, bool), String> {
        let taken = std::cell::Cell::new(false);
        // Not kept before the router took it, and a phone that can't keep it asks again.
        let accepted = || {
            taken.set(true);
            if key.typed && can_remember(found) {
                let saved = self.save_router_login(found, key.remember.then_some(&key.login));
                if saved.is_err() && key.remember {
                    *locked(&self.notice) = Some(a5_report::describe_not_saved());
                }
            }
        };
        let say = |progress: Progress| self.say(&finding["finding_id"], progress);
        let computer = self.machine.computer();
        let engine = Engine { pc: computer.as_ref(), cache, ask: &|_| false, say: &say, stop };
        Ok((job(&engine, &accepted)?, taken.get()))
    }

    /// Lets A3 do one job in the router, after a yes.
    fn do_in_router(
        &self,
        cache: &Cache,
        finding: &Value,
        scan: &Scan,
        action: &str,
        key: &RouterKey,
        stop: &dyn Fn() -> bool,
    ) -> Result<(Status, &'static str), String> {
        let (found, login) = (&scan.discovery, &key.login);
        let ((status, reason), _) =
            self.with_key(cache, finding, found, key, stop, &|engine, accepted| match action {
                a3_fix::RESTART_ROUTER => engine.restart_router(finding, found, login, accepted),
                a3_fix::RECONNECT_LINE => engine.reconnect_line(finding, found, login, accepted),
                a3_fix::ROUTER_DNS => engine.router_dns(finding, found, login, accepted),
                a3_fix::WIFI_CHANNEL => engine.wifi_channel(finding, found, login, accepted),
                a3_fix::WPS_OFF => engine.router_switch(a3_fix::WPS_OFF, finding, found, login, accepted),
                a3_fix::ROUTER_DHCP => engine.router_switch(a3_fix::ROUTER_DHCP, finding, found, login, accepted),
                other => Err(format!("nothing in the router is called {other}")),
            })?;
        self.forget_wrong(found, key, reason);
        Ok((status, reason))
    }

    /// Removes a saved login that the router didn't take.
    fn forget_wrong(&self, found: &Value, key: &RouterKey, reason: &str) {
        if !key.typed && reason == router::Trouble::WrongPassword.name() {
            self.drop_refused(found, &key.login);
        }
    }

    /// Notes how a job in the router ended, for the page and for the engines that wait for it. The
    /// error is that of the report, which may not fit on the disk any more.
    fn note_router(
        &self,
        cache: &Cache,
        finding_id: &Value,
        action: &str,
        status: Status,
        reason: &str,
    ) -> (Text, Done) {
        let gone = status == Status::AlreadyGone;
        let text = if gone { self.describe(status) } else { a5_report::describe_router_end(action, reason) };
        let result = json!({"status": status.name(), "text": text, "technical": reason});
        locked(&self.results)[finding_id.as_str().unwrap_or_default()] = result;
        // The person hears how it ended even if nothing can be saved any more.
        let saved = self.report_again(cache);
        if let Some((scan_id, _)) = cache.scan_times(1).ok().and_then(|mut latest| latest.pop()) {
            self.after_repair(scan_id, action, status);
        }
        (text, saved)
    }

    /// Tells how a job in the router ended, and checks again if that can show something new.
    #[allow(clippy::too_many_arguments)]
    fn after_router(
        &self,
        cache: &Cache,
        finding_id: &Value,
        gateway: &Value,
        action: &str,
        status: Status,
        reason: &str,
        lock: std::fs::File,
    ) -> Done {
        let gone = status == Status::AlreadyGone;
        let (text, saved) = self.note_router(cache, finding_id, action, status, reason);
        // First the news, as after a visit to the settings.
        self.show(self.state()?);
        self.show(json!({"type": "visited", "finding_id": finding_id, "status": status.name(), "text": text}));
        saved?;
        let works = gone || WORKS_AGAIN.contains(&reason);
        if works || CHANGED_NOTHING_YET.contains(&reason) {
            drop(lock);
            let did = !gone && reason != a3_fix::WORKS && has_restarted(cache, action)?;
            self.check_now(works, false, None, gateway.as_str().filter(|_| did))?;
        }
        Ok(())
    }

    /// Goes on with a restart of the router, or a run, that was going on when the app was closed.
    /// Busy at once, so that the page's first state says so. Never restarts it again.
    pub fn resume(self: &Arc<Self>) {
        let (fix, run) = (locked(&self.unfinished).take(), locked(&self.running.cut_off).take());
        if fix.is_none() && run.is_none() {
            return;
        }
        let Ok(busy) = self.start() else { return };
        std::mem::forget(busy); // The thread frees it.
        if let Some(run) = &run {
            *locked(&self.running.run) = run.clone();
        }
        if let Some(fix) = &fix {
            let sent = fix.details["sent_at"].as_str().and_then(|at| chrono::DateTime::parse_from_rfc3339(at).ok());
            let since = sent.map_or(0, |at| chrono::Utc::now().signed_duration_since(at).num_seconds().max(0) as u64);
            let moves = fix.action == a3_fix::WIFI_CHANNEL;
            let step = if moves { RestartStep::Moving } else { RestartStep::Restarting };
            self.say(&json!(fix.finding_id), Progress::Restart { step, since, join: false });
        }
        let manager = self.clone();
        std::thread::spawn(move || {
            manager.job(|| {
                let _busy = Busy(&manager);
                if let Some(run) = run {
                    return manager.resume_run(run, fix).map(|()| true);
                }
                let Some(fix) = fix else { return Ok(false) };
                let lock = manager.start_changing()?;
                let cache = manager.cache()?;
                let (status, reason) = manager.watch_again(&cache, &fix, &|| false);
                let (id, gateway) = (json!(fix.finding_id), &fix.details["gateway"]);
                manager.after_router(&cache, &id, gateway, &fix.action, status, reason, lock)?;
                Ok(true)
            });
        });
    }

    fn watch_again(&self, cache: &Cache, fix: &Fix, stop: &dyn Fn() -> bool) -> (Status, &'static str) {
        let (computer, id) = (self.machine.computer(), json!(fix.finding_id));
        let say = |progress: Progress| self.say(&id, progress);
        Engine { pc: computer.as_ref(), cache, ask: &|_| false, say: &say, stop }.resume_restart(fix)
    }

    /// Deletes every saved login, also if they can't be opened any more.
    fn forget_logins(&self) -> Done {
        Ok(Vault::erase(&self.vault_file())?)
    }

    /// Removes the saved password of the latest check's router.
    fn forget_router(&self) -> Done {
        match self.cache()?.scans(1)?.pop() {
            Some(scan) => Ok(self.save_router_login(&scan.discovery, None)?),
            None => Ok(()),
        }
    }

    /// Asks before sending the customer to the phone's settings, and says what to
    /// do there.
    fn ask_to_visit(&self, finding: &Value) -> bool {
        let rule = finding["rule_id"].as_str().unwrap_or_default();
        let may =
            self.machine.hand().filter(|_| a3_fix::button(Os::Android, rule) == Some(Button::Visit(Screen::Address)));
        if let Some(may) = may {
            let hand = a5_report::describe_hand(may);
            return self.ask(json!({
                "type": "question", "kind": "hand", "undo": false, "text": hand.what, "about": hand.about,
                "yes": hand.yes, "steps": hand.steps, "allowed": may,
            }));
        }
        let visit = a5_report::describe_visit(rule);
        self.ask(json!({
            "type": "question", "kind": "visit", "undo": false, "text": visit.what, "yes": visit.button,
            "steps": a5_report::explain(finding).steps,
        }))
    }

    /// Shows a question and waits for the answer.
    fn ask(&self, question: Value) -> bool {
        self.ask_for(question, false, false).yes
    }

    fn ask_for(&self, question: Value, takes_password: bool, needs_password: bool) -> Answer {
        let (send, receive) = channel();
        let may_skip = question["without"].is_object();
        *locked(&self.answer) = Some(Open { send, takes_password, needs_password, may_skip });
        // Looked at after `answer` is ready: closing does it the other way round.
        if self.closing.load(Ordering::SeqCst) {
            *locked(&self.answer) = None;
            return Answer::default();
        }
        self.show(question);
        let answer = receive.recv_timeout(ANSWER_LIMIT).unwrap_or_default();
        *locked(&self.answer) = None;
        self.show(json!({"type": "question", "text": null}));
        answer
    }

    pub fn undo(&self, fix_id: i64) -> Done {
        self.undo_if(fix_id, &|_| true)
    }

    /// Undo on a phone: the only thing there is a setting that the app left in the router. Asks first, with the password if there's none saved.
    fn undo_in_router(&self, fix_id: i64) -> Done {
        let _busy = self.start()?;
        let lock = self.start_changing()?;
        let cache = self.cache()?;
        let is_its = |fix: &Fix| fix.id == fix_id && a3_fix::way_back(&fix.action).is_some() && a3_fix::can_undo(fix);
        let fix = cache.fixes(None, u32::MAX)?.into_iter().find(is_its);
        let fix = fix.ok_or_else(|| format!("the fix {fix_id} left nothing in a router"))?;
        let scan = cache.scans(1)?.pop().ok_or("there is no check yet".to_string())?;
        let found = &scan.discovery;
        if !a3_fix::can_put_back(&fix, found) {
            return Err(Problem {
                plain: text(
                    "Join the Wi-Fi of that router first, and check again. Then the app can put it back.",
                    "اتصل أولاً بشبكة ذلك الراوتر وافحص مرة أخرى. بعدها يستطيع التطبيق إعادته كما كان.",
                ),
                technical: "the latest check is not about that router".into(),
            });
        }
        // It was restarted twice: this is what puts things right.
        if let Some(why) = a3_fix::blocked(&cache, found)?.filter(|why| *why != "twice") {
            return Err(Problem { plain: a5_report::describe_blocked(why), technical: why.into() });
        }
        let action = a3_fix::way_back(&fix.action).unwrap_or_default();
        let Some(key) = self.ask_for_router(found, action) else { return Ok(()) };
        let finding = json!({"finding_id": fix.finding_id, "rule_id": fix.rule_id});
        let job = |engine: &Engine, accepted: &dyn Fn()| engine.put_back_in_router(fix_id, found, &key.login, accepted);
        let ((status, reason), _) = self.with_key(&cache, &finding, found, &key, &|| false, &job)?;
        self.forget_wrong(found, &key, reason);
        *locked(&self.notice) = None; // It may be about this one.
        self.after_router(&cache, &finding["finding_id"], &found["gateway"], action, status, reason, lock)
    }

    /// Undo from the window. The question shows the values that would be set, not
    /// what the history says was done.
    fn undo_after_asking(&self, fix_id: i64) -> Done {
        self.undo_if(fix_id, &|back| {
            let what = a5_report::describe_changes(&json!(back));
            let ar = format!("إعادة الإعداد السابق. {}", what.ar);
            let question = Text { en: format!("Put the earlier setting back. {}", what.en), ar };
            self.ask(json!({"type": "question", "kind": "undo", "text": question, "undo": true}))
        })
    }

    fn undo_if(&self, fix_id: i64, sure: &dyn Fn(&[Difference]) -> bool) -> Done {
        let _busy = self.start()?;
        let _lock = self.start_changing()?;
        let cache = self.cache()?;
        let computer = self.machine.computer();
        let engine = Engine { pc: computer.as_ref(), cache: &cache, ask: &|_| false, say: &|_| {}, stop: &|| false };
        let undone = engine.undo_if(Some(fix_id), sure).map_err(|technical| Problem {
            plain: text("This couldn't be undone.", "تعذر التراجع عن هذا."),
            technical,
        })?;
        if undone {
            *locked(&self.results) = json!({});
            *locked(&self.notice) = None; // It may be about this one.
            self.report_again(&cache)?;
        }
        Ok(())
    }

    /// What the person answered to a question about the latest check, or None to take
    /// the answer back. A2 thinks again, with what the scan already found.
    fn tell(&self, scan_id: i64, question: &str, answer: Option<&str>) -> Done {
        let _busy = self.start()?;
        let allowed = a2_rules::allowed_answers(question);
        // What was done and seen in the router only the app itself says.
        if a2_rules::is_own_answer(question) || allowed.is_empty() || answer.is_some_and(|a| !allowed.contains(&a)) {
            return Err(Problem::from(format!("{answer:?} is no answer to {question:?}")));
        }
        let cache = self.cache()?;
        if cache.scan_times(1)?.pop().is_none_or(|(latest, _)| latest != scan_id) {
            return Err(newer_check(scan_id));
        }
        cache.write_answer(scan_id, question, answer)?;
        self.report(scan_id)?;
        self.after_report(scan_id);
        Ok(())
    }

    /// Lets A2 say who is at fault, from everything that A6 knows by now.
    fn diagnose(&self, scan_id: i64) -> Result<(), String> {
        let cache = self.cache()?;
        let Some(scan) = cache.scan(scan_id)? else { return Ok(()) };
        let usual = usual_wifi(&cache, &scan)?;
        let verdict = a2_rules::diagnose(&scan.discovery, &cache.answers(scan_id)?, &usual);
        cache.write_verdict(scan_id, &format!("a2_rules v{} (Rust)", a2_rules::VERSION), &json!(verdict))
    }

    /// Lets A5 write the report on a check again.
    fn report(&self, scan_id: i64) -> Result<Value, String> {
        check_folder(&self.folder)?;
        if self.on_phone() {
            self.diagnose(scan_id)?;
        }
        let results = locked(&self.results).clone();
        let gone = results.as_object().into_iter().flatten().filter(|(_, r)| r["status"] == "already-gone");
        let gone: Vec<String> = gone.map(|(id, _)| id.clone()).collect();
        Ok(a5_report::make(&self.db(), &self.key(), Some(scan_id), &gone)?.1)
    }

    fn report_again(&self, cache: &Cache) -> Done {
        if let Some((scan_id, _)) = cache.scan_times(1)?.pop() {
            self.report(scan_id)?;
        }
        Ok(())
    }

    /// Compares the settings now with an earlier check, or puts them back.
    pub fn restore(&self, scan_id: i64, put_back: bool) -> Result<Value, Problem> {
        let _busy = self.start()?;
        let _lock = if put_back { Some(self.start_changing()?) } else { None };
        let cache = self.cache()?;
        let mut result = self.machine.compare(a4_rollback::baseline(&cache, Some(scan_id))?);
        if put_back {
            let computer = self.machine.computer();
            let engine =
                Engine { pc: computer.as_ref(), cache: &cache, ask: &|_| false, say: &|_| {}, stop: &|| false };
            let status = engine.restore(scan_id, &mut result.differences)?;
            *locked(&self.results) = json!({});
            self.report_again(&cache)?;
            if matches!(status, Status::NeedsAdmin | Status::RolledBack | Status::UndoFailed) {
                let why: Vec<&str> = result.differences.iter().filter_map(|d| d.message.as_deref()).collect();
                return Err(Problem { plain: a5_report::describe_status(status.name()), technical: why.join("\n") });
            }
        }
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
        if ["check", "repair", "question"].iter().any(|kind| event["type"] == *kind) {
            let closed = event["type"] == "question" && event["text"].is_null();
            *locked(&self.now) = (if closed { Value::Null } else { event.clone() }, Instant::now());
        }
        (self.emit)(event);
    }

    /// What is going on. The seconds of a restart have gone on since it was told.
    fn now(&self) -> Value {
        let (mut now, at) = locked(&self.now).clone();
        if let Some(since) = now["since"].as_u64()
            && now["step"] != RestartStep::SigningIn.name()
        {
            now["since"] = json!(since + at.elapsed().as_secs());
        }
        now
    }

    /// Everything the window needs, read from A6.
    pub fn state(&self) -> Result<Value, String> {
        let cache = self.cache()?;
        let checks: Vec<Value> =
            cache.scan_times(30)?.into_iter().map(|(id, at)| json!({"id": id, "at": at})).collect();
        let (mut report, mut map, mut router_check, mut latest) = (Value::Null, Value::Null, Value::Null, Value::Null);
        let os = self.machine.os();
        if let Some(scan) = cache.scans(1)?.pop() {
            // Missing if the app was closed in the middle of a check.
            report = match cache.report(scan.id)? {
                Some(report) => report,
                None => self.report(scan.id)?,
            };
            let results = locked(&self.results);
            let blocked = a3_fix::blocked(&cache, &scan.discovery)?;
            let saved = self.router_login(&scan.discovery).is_some();
            let its_router = &scan.discovery["router"];
            for p in report["problems"].as_array_mut().into_iter().flatten() {
                let rule = p["rule_id"].as_str().unwrap_or_default();
                let offers = self.offers_for(&cache, &scan, p)?;
                let button = offers.iter().map(|offer| offer.button).find(|button| *button != Button::Router);
                // A restart that would be offered, also if it's blocked now.
                let restarts = a3_fix::can_restart(os, &p["verdict"], &scan.discovery);
                let restarts = restarts && button.is_none_or(|b| b == Button::Restart);
                let shown = button.map(|b| match b {
                    Button::Repair => ("repair", text("Fix", "إصلاح")),
                    Button::Visit(Screen::Address) if self.machine.hand().is_some() => {
                        ("hand", a5_report::describe_hand(true).button)
                    }
                    Button::Visit(_) => ("visit", a5_report::describe_visit(rule).button),
                    Button::Restart | Button::Router => ("restart", a5_report::describe_restart().button),
                });
                // What the app does in the router without a fault, or without a restart.
                let inside = offers.first().filter(|offer| offer.button == Button::Router && !restarts);
                let shown = shown
                    .or_else(|| inside.map(|offer| ("router", a5_report::describe_in_router(offer.action).button)));
                p["router_page"] = json!(IN_ROUTER.contains(&rule) && router_page(&scan.discovery).is_some());
                p["can_fix"] = json!(shown.is_some());
                if restarts {
                    let why = blocked.map(|why| json!({"id": why, "text": a5_report::describe_blocked(why)}));
                    p["restart"] = json!({
                        "router": router::name(its_router), "saved": saved,
                        "asks_name": router::asks_name(its_router), "blocked": why,
                    });
                }
                p["button"] = json!(shown.map(|(kind, label)| json!({"kind": kind, "label": label})));
                p["result"] = results[p["finding_id"].as_str().unwrap_or_default()].clone();
            }
            if let advice @ Value::Object(_) = self.aside(|| self.advice_for_page(&cache, scan.id))
                && let Some(first) = report["problems"].as_array_mut().and_then(|all| all.first_mut())
            {
                first["advice"] = advice;
            }
            map = network_map(&with_newcomers(&cache, scan.id, &scan.discovery)?);
            latest = scan.discovery.clone();
            router_check = router::for_page(&scan.discovery, &self.app_name(), last_trouble(&cache, &scan.discovery)?);
            if router_check.is_object() {
                router_check["saved"] = json!(self.has_router_login(&scan.discovery));
            }
            if self.on_phone() {
                // The person changed something in the settings after this check.
                let changed =
                    |f: &Fix| f.details["scan_id"] == scan.id && ["fixed", "unconfirmed"].contains(&&*f.status);
                report["outdated"] = json!(cache.fixes(None, 20)?.iter().any(changed));
            }
        }
        let text = |lang| if report.is_null() { String::new() } else { a5_report::to_text(&report, lang) };
        let text = json!({"en": text(Lang::En), "ar": text(Lang::Ar)});
        let phone = self.on_phone();
        let logins = if phone {
            self.logins_for_page(&latest)
        } else {
            match self.vault() {
                Ok(vault) => json!(vault.list().map(|(d, u)| json!({"device": d, "username": u})).collect::<Vec<_>>()),
                Err(e) => json!({"error": e}),
            }
        };
        Ok(json!({
            "type": "state",
            "busy": self.busy.load(Ordering::SeqCst),
            "admin": self.machine.computer().is_admin(),
            "windows": os == Os::Windows,
            "platform": match os {
                Os::Windows => "windows",
                Os::MacOs => "macos",
                Os::Linux => "linux",
                Os::Android => "android",
            },
            "version": self.machine.version(),
            "features": {"restore": !phone, "logins": !phone, "auto_check": !phone, "save": true, "share": phone,
                         "stop": true},
            "now": self.now(),
            "notice": *locked(&self.notice),
            "settings": self.settings(),
            "report_text": text,
            "report": report,
            "map": map,
            "router_check": router_check,
            "checks": checks,
            "history": a5_report::history(&self.db(), &self.key(), 50, &a3_fix::undoable(&cache)?)?,
            "logins": logins,
            "help": self.aside(|| self.help_for_page(&cache)),
            "ai": self.aside(|| self.ai_for_page(&cache)),
            "routers": self.aside(|| self.routers_for_page(&cache)),
            "run": self.aside(|| self.run_for_page(&cache)),
            "isp": self.aside(|| self.company_for_page(&cache)),
            "home": self.aside(|| self.home_for_page(&cache)),
            "sync": self.aside(|| self.sync_for_page(&cache, &latest)),
            "speed": self.aside(|| self.speed_for_page(&cache)),
        }))
    }

    pub fn settings(&self) -> Value {
        let saved = check_folder(&self.folder).ok();
        let saved = saved.and_then(|()| std::fs::read(self.folder.join("settings.json")).ok());
        let saved: Value = saved.and_then(|s| serde_json::from_slice(&s).ok()).unwrap_or_default();
        let one_of = |key: &str, words: &[&'static str]| words.iter().copied().find(|word| saved[key] == **word);
        let mut settings = json!({
            "lang": one_of("lang", &["ar", "en"]).unwrap_or_else(|| self.machine.lang()),
            "check_every_hours": saved["check_every_hours"].as_u64().filter(|h| [1, 6, 24].contains(h)).unwrap_or(0),
        });
        if self.on_phone() {
            settings["check_every_hours"] = json!(0);
            settings["welcomed"] = json!(saved["welcomed"] == true);
            settings["look"] = json!(one_of("look", &["around", "tree"]).unwrap_or("around"));
        }
        settings
    }

    fn change_settings(&self, new: &Value) -> Done {
        let _alone = locked(&self.saving);
        let mut settings = self.settings();
        for key in ["lang", "check_every_hours", "welcomed", "look"] {
            if !new[key].is_null() {
                settings[key] = new[key].clone();
            }
        }
        check_folder(&self.folder)?;
        // In one step, so a power cut can't leave half a file.
        Ok(credential_manager::write_private(&self.folder.join("settings.json"), settings.to_string().as_bytes())?)
    }

    /// The address of the router's own page, if it answered in the last check.
    pub fn router_page(&self) -> Result<Option<String>, String> {
        Ok(self.cache()?.scans(1)?.pop().and_then(|scan| router_page(&scan.discovery)))
    }

    fn app_name(&self) -> String {
        format!("Network App {}", self.machine.version())
    }

    /// The text of the router check, if the last check saw a router.
    pub fn router_check(&self) -> Result<Option<String>, String> {
        let cache = self.cache()?;
        let Some(scan) = cache.scans(1)?.pop() else { return Ok(None) };
        let last = last_trouble(&cache, &scan.discovery)?;
        Ok(router::check_text(&scan.discovery, &self.app_name(), last))
    }

    /// The latest report, to save or send.
    pub fn export(&self, lang: Lang, page: bool) -> Result<String, String> {
        let report = self.newest_report()?;
        Ok(if page { a5_report::to_html(&report, lang) } else { a5_report::to_text(&report, lang) })
    }

    /// The ready message for the internet or mobile company, from the latest report.
    /// `scan_id` is the check on the screen: what's sent is what the person has read.
    pub fn message(&self, lang: Lang, scan_id: &Value) -> Result<String, Problem> {
        let report = self.newest_report()?;
        if !scan_id.is_i64() || report["scan_id"] != *scan_id {
            return Err(newer_check(scan_id));
        }
        let mut message = report["problems"][0]["verdict"]["message"].clone();
        if message.is_null()
            && let Some(scan_id) = scan_id.as_i64()
        {
            // For whoever is to be called when nothing is left to try.
            let advice = self.aside(|| self.advice_for_page(&self.cache()?, scan_id));
            message = advice["message"].clone();
        }
        let message = message[if lang == Lang::Ar { "ar" } else { "en" }].as_str();
        Ok(message.ok_or_else(|| "the latest report has no message".to_string())?.into())
    }

    fn newest_report(&self) -> Result<Value, String> {
        let cache = self.cache()?;
        // The newest check may still be on its way to a report, also in another copy of this program.
        let mut report = None;
        for (id, _) in cache.scan_times(KEEP_SCANS)? {
            report = cache.report(id)?;
            if report.is_some() {
                break;
            }
        }
        report.ok_or("there is no report yet".into())
    }

    // ---- Commands from the window ----

    /// Does what the window asks, on a thread of its own, and shows the result.
    pub fn handle(self: &Arc<Self>, command: Value) {
        if command["do"] == "answer" {
            return self.handle_answer(Manager::read_answer(&command));
        }
        if command["do"] == "stop" {
            if self.is_running() {
                return self.stop_run();
            }
            // Only A1's part of a check: a repair is never cut off.
            return self.stop.store(self.scanning.load(Ordering::SeqCst), Ordering::SeqCst);
        }
        if command["do"] == "auto_stop" && self.on_phone() {
            return self.stop_run(); // Like "stop": the run itself keeps the app busy.
        }
        // At once and in the order of the taps: side by side, one of two quick changes got lost.
        let changed = (command["do"] == "settings").then(|| self.change_settings(&command));
        let manager = self.clone();
        std::thread::spawn(move || {
            manager.job(|| changed.unwrap_or_else(|| manager.run(&command)).map(|()| true));
        });
    }

    /// For the app's clock, every minute: starts a check if it's time.
    pub fn check_by_itself(&self) {
        self.job(|| self.check_if_due());
    }

    /// Does a job, and lets the window know that it's over however it ends: the
    /// buttons there wait for that. `work` returns whether it did anything.
    fn job(&self, work: impl FnOnce() -> Result<bool, Problem>) {
        match catch_unwind(AssertUnwindSafe(work)) {
            Ok(Ok(false)) => return,
            Ok(Ok(true)) => {}
            Ok(Err(p)) => self.show_problem(p),
            Err(_) => self.show_problem(Problem {
                plain: text(
                    "Something stopped unexpectedly. If it was a repair, open History to undo it.",
                    "توقف شيء ما بشكل غير متوقع. إذا كان ذلك إصلاحاً، فافتح السجل للتراجع عنه.",
                ),
                technical: "the job crashed, see crash.log".into(),
            }),
        }
        let _order = locked(&self.showing);
        let problem = match catch_unwind(AssertUnwindSafe(|| self.state())) {
            Ok(Ok(state)) => return self.show(state),
            Ok(Err(e)) => e,
            Err(_) => "the saved data couldn't be shown, see crash.log".into(),
        };
        self.show_problem(problem.into());
        if !self.busy.load(Ordering::SeqCst) {
            self.show(json!({"type": "idle"}));
        }
    }

    fn show_problem(&self, p: Problem) {
        let p = if self.on_phone() { p.on_a_phone() } else { p };
        self.show(json!({"type": "error", "text": p.plain, "technical": p.technical}));
    }

    fn run(&self, command: &Value) -> Done {
        let word = |key: &str| command[key].as_str().unwrap_or_default();
        let number = |key: &str| command[key].as_i64().ok_or_else(|| Problem::from(format!("{key} is missing")));
        match word("do") {
            "save_login" if self.on_phone() => self.save_phone_login(command),
            "remove_login" if self.on_phone() => self.one_login(command, false),
            "forget_logins" if self.on_phone() => self.forget_logins(),
            "show_login" if self.on_phone() => self.one_login(command, true),
            "restore" if self.on_phone() => Err(Problem {
                plain: text("This isn't possible on a phone.", "هذا غير ممكن على الهاتف."),
                technical: format!("{} on a phone", word("do")),
            }),
            "show" => Ok(()),
            "check" => self.check_for(command["quick"] == true, command["goal"].as_str()),
            "tell" if self.on_phone() => {
                let answer = &command["answer"];
                if !answer.is_null() && !answer.is_string() {
                    return Err(Problem::from("the answer isn't a word".to_string()));
                }
                self.tell(number("scan_id")?, word("question"), answer.as_str())
            }
            "fix" if self.on_phone() && !command["action"].is_null() => self.fix_chosen(command),
            "fix" => self.fix(word("finding_id"), command["again"] == true).map(drop),
            "undo" if self.on_phone() => self.undo_in_router(number("fix_id")?),
            "undo" => self.undo_after_asking(number("fix_id")?),
            "restore" => {
                let result = self.restore(number("scan_id")?, command["put_back"] == true)?;
                self.show(result);
                Ok(())
            }
            "settings" => self.change_settings(command),
            "forget_router" if self.on_phone() => self.forget_router(),
            "share" | "case_answer" | "case_drop" if self.on_phone() => self.help_command(command),
            "ai" if self.on_phone() => self.ai_command(command),
            "routers" if self.on_phone() => self.routers_command(command),
            "auto" if self.on_phone() => self.auto_fix(word("finding_id")),
            "home" if self.on_phone() => self.home_command(command),
            "isp" if self.on_phone() => self.company_command(command),
            "plan" if self.on_phone() => self.plan_command(command),
            "close_notice" => {
                *locked(&self.notice) = None;
                Ok(())
            }
            "save_login" => {
                let word = |key: &str| word(key).trim().to_string();
                // A space at the end of a password may be meant.
                let password = command["password"].as_str().unwrap_or_default().to_string();
                let login = Login { device: word("device"), username: word("username"), password, ..Login::default() };
                Ok(self.vault()?.set(login)?)
            }
            "remove_login" => Ok(self.vault()?.remove(word("device")).map(drop)?),
            other => Err(Problem::from(format!("unknown command {other:?}"))),
        }
    }

    /// Starts a check when it's time, if the customer switched that on.
    /// Returns whether it did.
    pub fn check_if_due(&self) -> Result<bool, Problem> {
        let hours = self.settings()["check_every_hours"].as_i64().unwrap_or(0);
        let paused = locked(&self.pause).is_some_and(|until| Instant::now() < until);
        if hours == 0 || paused || self.busy.load(Ordering::SeqCst) {
            return Ok(false);
        }
        // Until this one ends well. One that fails would come back every minute.
        *locked(&self.pause) = Some(Instant::now() + PAUSE);
        let due = match self.cache()?.scan_times(1)?.pop() {
            None => true,
            Some((_, at)) => chrono::DateTime::parse_from_rfc3339(&at).is_ok_and(|at| {
                let age = chrono::Utc::now().signed_duration_since(at);
                // A clock that was set back must not stop the checks.
                age >= chrono::Duration::hours(hours) || age < chrono::Duration::zero()
            }),
        };
        // Not if a button was just quicker.
        let busy = if due { self.start().ok() } else { None };
        if busy.is_some() {
            self.check_now(false, true, None, None)?;
        }
        *locked(&self.pause) = None;
        Ok(busy.is_some())
    }
}

/// What helps besides the rules. The jobs above call these, at moments that both blocks
/// below share, and each of these calls A7's part and then AI1's.
///
/// They run in the middle of a job, so a part only notes something and returns. What takes
/// longer, or needs the internet, belongs on a thread that `start_helpers` started, and has
/// to give way as soon as `busy` is set.
impl Manager {
    /// Only for phones. Whatever goes wrong in there is dropped, also a crash: no check and no
    /// repair ever suffers from it.
    fn aside<T: Default>(&self, part: impl FnOnce() -> Result<T, String>) -> T {
        if !self.on_phone() {
            return T::default();
        }
        catch_unwind(AssertUnwindSafe(part)).ok().and_then(Result::ok).unwrap_or_default()
    }

    /// The report on the latest check was written, after a check or an answer.
    fn after_report(&self, scan_id: i64) {
        self.aside(|| self.routers_after_report(scan_id));
        self.aside(|| self.help_after_report(scan_id));
        self.aside(|| self.ai_after_report(scan_id));
    }

    /// Something was tried, and this is how it ended. `action` is its name in A6. Not called
    /// if the person said no.
    fn after_repair(&self, scan_id: i64, action: &str, status: Status) {
        if status != Status::NeedsYes {
            self.aside(|| self.help_after_repair(scan_id, action, status));
            self.aside(|| self.ai_after_repair(scan_id, action, status));
        }
    }

    /// The app has started. Called once.
    pub fn start_helpers(self: &Arc<Self>) {
        self.aside(|| self.start_knowing());
        self.aside(|| self.start_helping());
        self.aside(|| self.start_thinking());
    }

    /// The person left the app. It may be ended at any moment from now on.
    pub fn leaving(&self) {
        self.aside(|| self.stop_helping());
        self.aside(|| self.stop_model());
    }

    /// The app is on the screen again.
    pub fn back(&self) {
        self.aside(|| self.go_on_with_model());
    }
}

// ---- What is known about the routers of this network (A7's packs) ----
// A check says which routers there are. What is known about exactly these is loaded in the background, and
// goes again a month after the last check that saw the router. A2's words, AI1 and the page use it.

#[derive(Default)]
struct Knowing {
    /// Wakes the thread that loads.
    bell: Mutex<Option<Sender<()>>>,
    /// Held while `ROUTERS` is read, changed and saved.
    noting: Mutex<()>,
}

/// Their names in A6. The shelf is only read when it's needed: it's much larger.
const ROUTERS: &str = "routers";
const SHELF: &str = "router_shelf";

impl Manager {
    fn known_routers(cache: &Cache) -> Result<packs::Kept, String> {
        Ok(cache.kept(ROUTERS)?.and_then(|kept| serde_json::from_value(kept).ok()).unwrap_or_default())
    }

    fn router_shelf(cache: &Cache) -> Result<packs::Shelf, String> {
        Ok(cache.kept(SHELF)?.and_then(|kept| serde_json::from_value(kept).ok()).unwrap_or_default())
    }

    fn note_routers(&self, change: impl FnOnce(&mut packs::Kept)) -> Result<(), String> {
        let _alone = locked(&self.knowing.noting);
        let cache = self.cache()?;
        let before = Manager::known_routers(&cache)?;
        let mut kept = before.clone();
        change(&mut kept);
        if kept != before {
            cache.keep(ROUTERS, &json!(kept))?;
        }
        if before.all && !kept.all {
            cache.keep(SHELF, &json!({}))?;
        }
        let none = packs::Shelf::new();
        if kept.texts(&none) != before.texts(&none) || kept.all != before.all || kept.files != before.files {
            router::use_packs(&kept.texts(&if kept.all { Manager::router_shelf(&cache)? } else { none }));
        }
        Ok(())
    }

    /// Takes what was loaded earlier, and starts the thread that loads what's missing.
    fn start_knowing(self: &Arc<Self>) -> Result<(), String> {
        let cache = self.cache()?;
        let kept = Manager::known_routers(&cache)?;
        let shelf = if kept.all { Manager::router_shelf(&cache)? } else { packs::Shelf::new() };
        if !kept.texts(&shelf).is_empty() {
            router::use_packs(&kept.texts(&shelf));
        }
        let (bell, rings) = channel();
        *locked(&self.knowing.bell) = Some(bell);
        let manager = Arc::downgrade(self);
        std::thread::spawn(move || {
            while rings.recv().is_ok() {
                rings.try_iter().for_each(drop);
                let Some(manager) = manager.upgrade() else { return };
                manager.aside(|| {
                    manager.wait_until_free();
                    manager.load_packs()
                });
            }
        });
        Ok(())
    }

    fn load_packs(&self) -> Result<(), String> {
        let cache = self.cache()?;
        let (mut kept, scan) = (Manager::known_routers(&cache)?, cache.scans(1)?.pop());
        let proxy = scan.and_then(|s| a1_discovery::probes::proxy_for("https", &s.discovery["system_proxy_config"]));
        let homes = packs::homes(&self.folder);
        let still = || Manager::known_routers(&cache).is_ok_and(|kept| !kept.off);
        // Silent without internet: the next check tries again.
        let mut changed =
            kept.load(&homes, proxy.as_deref(), self.machine.now(), &router::check_pack, &still) == Ok(true);
        let mut files = None;
        if kept.all {
            let mut shelf = Manager::router_shelf(&cache)?;
            let all = || Manager::known_routers(&cache).is_ok_and(|kept| kept.all);
            if kept.fill(&mut shelf, &homes, proxy.as_deref(), &router::check_pack, &all) && all() {
                cache.keep(SHELF, &json!(shelf))?;
                (changed, files) = (true, Some(shelf.len()));
            }
        }
        if changed {
            self.note_routers(|now| {
                now.take(kept);
                now.files = files.filter(|_| now.all).unwrap_or(now.files);
            })?;
            let routers = self.routers_for_page(&cache)?;
            self.show(json!({"type": "routers", "routers": routers}));
        }
        Ok(())
    }

    fn routers_after_report(&self, scan_id: i64) -> Result<(), String> {
        let Some(scan) = self.cache()?.scan(scan_id)? else { return Ok(()) };
        let seen: Vec<_> =
            router::in_network(&scan.discovery).into_iter().map(|its| (its.maker, its.model, its.name)).collect();
        self.note_routers(|kept| kept.saw(&seen, self.machine.now()))?;
        if scan.discovery["internet"]["reachable"] == true {
            self.ring_for_packs();
        }
        Ok(())
    }

    fn ring_for_packs(&self) {
        if let Some(bell) = &*locked(&self.knowing.bell) {
            let _ = bell.send(());
        }
    }

    /// The command "routers": `what` is "on" (only the files for the routers that were seen), "all" or "off".
    fn routers_command(&self, command: &Value) -> Done {
        let (on, all) = match command["what"].as_str() {
            Some("on") => (true, false),
            Some("all") => (true, true),
            Some("off") => (false, false),
            _ => return Err(format!("unknown command {} {}", command["do"], command["what"]).into()),
        };
        self.note_routers(|kept| kept.switch(on, all))?;
        if on {
            self.ring_for_packs();
        }
        Ok(())
    }

    /// `routers` in the state: whether the app loads anything, each router that it saw in the last month and what
    /// is there for it ("model", "maker" or null), and what is known about the one of the last check.
    fn routers_for_page(&self, cache: &Cache) -> Result<Value, String> {
        let kept = Manager::known_routers(cache)?;
        let one = |its: &packs::Router| {
            let has = its.pack.as_ref().map(|pack| if pack.exact { "model" } else { "maker" });
            json!({"name": its.name, "last": its.last, "has": has})
        };
        let scan = cache.scans(1)?.pop().map(|scan| scan.discovery).unwrap_or_default();
        let facts = router::facts(&scan["router"]).map(|its| {
            let name = format!("{} {}", its.maker, scan["router"]["model"].as_str().unwrap_or_default());
            json!({"name": name, "lights": its.lights, "faults": its.faults, "starts_s": its.starts_s})
        });
        Ok(
            json!({"on": !kept.off, "all": kept.all, "files": kept.files, "seen": kept.routers.values().map(one).collect::<Vec<_>>(), "facts": facts}),
        )
    }
}

// ---- The speed of the subscription ----
// Nothing on a phone says what the person pays for, so they type it once for each home. From then on a whole check
// measures for some seconds, and A2 compares.

/// Its name in A6: {"plans": {home: Mbps}, "past": [{"home", "at", "mbps"}]}, the newest first. Where the phone can't
/// tell which home it is in, the home is "".
const SPEED: &str = "speed";
const FASTEST: u64 = 10_000;

impl Manager {
    fn home_now(cache: &Cache, scan: &Value) -> Result<String, String> {
        Ok(place_in(&cache.kept(HOMES)?.unwrap_or_default(), scan, &Value::Null, &[]).unwrap_or_default())
    }

    fn plan_in(kept: &Value, home: &str) -> Option<u32> {
        let plan = |home: &str| kept["plans"][home].as_u64().and_then(|plan| u32::try_from(plan).ok());
        plan(home).or_else(|| plan(""))
    }

    /// What the person pays for where the last check was. The next one is most probably there too.
    fn plan_at_last(&self) -> Option<u32> {
        let cache = self.cache().ok().filter(|_| self.on_phone())?;
        let scan = cache.scans(1).ok()?.pop()?;
        Manager::plan_in(&cache.kept(SPEED).ok()??, &Manager::home_now(&cache, &scan.discovery).ok()?)
    }

    /// Writes into the check what is paid for in this home, and keeps what was measured.
    fn compare_speed(&self, scan: &mut Value) -> Result<(), String> {
        if !self.on_phone() || scan["throughput"]["full"] != true || !history::is_on_wifi(scan) {
            return Ok(());
        }
        let cache = self.cache()?;
        let mut kept = cache.kept(SPEED)?.unwrap_or_default();
        let home = Manager::home_now(&cache, scan)?;
        scan["throughput"]["plan_mbps"] = json!(Manager::plan_in(&kept, &home));
        let now = json!({"home": home, "at": self.machine.now().to_rfc3339(), "mbps": scan["throughput"]["mbps"]});
        let old = kept["past"].as_array().cloned().unwrap_or_default();
        kept["past"] = [now].into_iter().chain(old).take(40).collect();
        cache.keep(SPEED, &kept)
    }

    /// The command "plan": {"mbps": what the person pays for here, or null}.
    fn plan_command(&self, command: &Value) -> Done {
        let plan = match &command["mbps"] {
            Value::Null => None,
            its => Some(its.as_u64().filter(|mbps| (1..=FASTEST).contains(mbps)).ok_or("no such speed".to_string())?),
        };
        let cache = self.cache()?;
        let scan = cache.scans(1)?.pop().map(|scan| scan.discovery).unwrap_or_default();
        let (home, mut kept) = (Manager::home_now(&cache, &scan)?, cache.kept(SPEED)?.unwrap_or_default());
        if let Some(plans) = kept["plans"].as_object_mut() {
            plans.retain(|its, _| *its != home && (plan.is_some() || !its.is_empty()));
        }
        if let Some(plan) = plan {
            kept["plans"][&home] = json!(plan);
        }
        Ok(cache.keep(SPEED, &kept)?)
    }

    /// `speed` in the state: {"plan": Mbps or null, "past": [{"at", "mbps"}]}, of this home and the newest first.
    fn speed_for_page(&self, cache: &Cache) -> Result<Value, String> {
        let Some(scan) = cache.scans(1)?.pop().filter(|_| self.on_phone()) else { return Ok(Value::Null) };
        let (home, kept) = (Manager::home_now(cache, &scan.discovery)?, cache.kept(SPEED)?.unwrap_or_default());
        let past = kept["past"].as_array().into_iter().flatten().filter(|one| one["home"] == *home).take(8);
        let past: Vec<Value> = past.map(|one| json!({"at": one["at"], "mbps": one["mbps"]})).collect();
        Ok(json!({"plan": Manager::plan_in(&kept, &home), "past": past}))
    }
}

// ---- Helping others (A7) ----
// What a fault was and what helped goes to our server if the person said yes, and newer cards
// for A2 come from there. A7 does both; this block says when, and tells it what happened.

/// What A7's part has to remember while the app runs.
struct Helping {
    /// None: the app was built without one. Then nobody sees anything of this, and nothing
    /// is noted or sent.
    server: Option<a7_sync::Server>,
    /// Wakes the thread that talks with the server.
    bell: Mutex<Option<Sender<()>>>,
}

impl Default for Helping {
    fn default() -> Helping {
        Helping { server: a7_sync::Server::built_in(), bell: Mutex::new(None) }
    }
}

/// How long after the start of the app the first round with the server is.
const FIRST_ROUND: Duration = Duration::from_secs(10);

impl Manager {
    /// Takes the newest cards that this phone has, and starts the thread that talks with the
    /// server: soon after the start, after a check that found internet, and after a yes.
    fn start_helping(self: &Arc<Self>) -> Result<(), String> {
        let Some(server) = &self.helping.server else { return Ok(()) };
        // The first that A2 takes stays. The built-in one wins if it's newer.
        let stored = self.with_store(|store| a7_sync::stored_libraries(server, store));
        let _ = stored.map(|all| all.iter().any(|cards| a2_rules::install(&cards.library, cards.by_spare).is_ok()));

        let (bell, rings) = channel();
        *locked(&self.helping.bell) = Some(bell);
        // It holds the manager only while it works, so it ends together with it.
        let manager = Arc::downgrade(self);
        std::thread::spawn(move || {
            let mut rang = rings.recv_timeout(FIRST_ROUND);
            while rang != Err(RecvTimeoutError::Disconnected) {
                let Some(manager) = manager.upgrade() else { return };
                manager.aside(|| {
                    manager.wait_until_free();
                    rings.try_iter().for_each(drop); // One round is enough for all of them.
                    manager.sync()
                });
                drop(manager);
                rang = rings.recv().map_err(|_| RecvTimeoutError::Disconnected);
            }
        });
        Ok(())
    }

    /// Nothing to do: everything is in A6 already, and a round that is cut off comes again.
    fn stop_helping(&self) -> Result<(), String> {
        Ok(())
    }

    /// It's time for a round with the server.
    fn ring(&self) {
        if let Some(bell) = &*locked(&self.helping.bell) {
            let _ = bell.send(());
        }
    }

    /// Checks and repairs come first.
    fn wait_until_free(&self) {
        while self.busy.load(Ordering::SeqCst) {
            std::thread::sleep(Duration::from_millis(200));
        }
    }

    fn with_store<T>(&self, work: impl FnOnce(&a7_sync::Store) -> Result<T, String>) -> Result<T, String> {
        check_folder(&self.folder)?;
        work(&a7_sync::Store { db: &self.db(), key: &self.key() })
    }

    /// One round with the server, if it's time for one and the last check found internet. New
    /// cards count from the next check on.
    fn sync(&self) -> Result<(), String> {
        let Some(server) = self.helping.server.clone() else { return Ok(()) };
        let scan = self.cache()?.scans(1)?.pop().map(|scan| scan.discovery);
        if scan.as_ref().is_some_and(|scan| scan["internet"]["reachable"] != true) {
            return Ok(());
        }
        let now = self.machine.now();
        if !self.with_store(|store| a7_sync::is_due(store, now))? {
            return Ok(());
        }
        let proxy = scan.and_then(|scan| a1_discovery::probes::proxy_for("https", &scan["system_proxy_config"]));
        let round = self.with_store(|store| {
            let server = server.through(proxy);
            Ok(a7_sync::sync(&server, store, now, a2_rules::library_version(), &a2_rules::check))
        })?;
        match round {
            Ok(a7_sync::Synced { library: Some(cards), .. }) => {
                a2_rules::install(&cards.library, cards.by_spare).map(drop)
            }
            // Silent: the next round tries again.
            Ok(_) | Err(a7_sync::Trouble::Offline | a7_sync::Trouble::Refused) => Ok(()),
            Err(trouble) => {
                eprintln!("A7: {trouble:?}");
                Ok(())
            }
        }
    }

    fn help_after_report(&self, scan_id: i64) -> Result<(), String> {
        if self.helping.server.is_none() {
            return Ok(());
        }
        let cache = self.cache()?;
        let Some(scan) = cache.scan(scan_id)? else { return Ok(()) };
        let works = scan.discovery["internet"]["reachable"] == true;
        if works {
            self.ring();
        }
        let verdict = cache.verdict(scan_id)?.unwrap_or_default();
        // Without a verdict it's only over if the internet is really there.
        if verdict.is_null() && !works {
            return Ok(());
        }
        let (answers, usual) = (cache.answers(scan_id)?, usual_wifi(&cache, &scan)?);
        let Some(place) = place_of(&cache, &scan.discovery, &answers, &usual)? else { return Ok(()) };
        let library = verdict["library"].as_u64().and_then(|n| u32::try_from(n).ok());
        let seen = a7_sync::cases::Seen {
            scan: scan_id,
            place: &place,
            app: self.machine.version(),
            library: library.unwrap_or_else(a2_rules::library_version),
            router: router::for_case(&scan.discovery["router"]),
            signs: a2_rules::signs_of(&scan.discovery, &answers, &usual),
            verdict: &verdict,
        };
        self.with_store(|store| a7_sync::cases::note_check(store, &seen, self.machine.now()))
    }

    fn help_after_repair(&self, scan_id: i64, action: &str, status: Status) -> Result<(), String> {
        if self.helping.server.is_none() {
            return Ok(());
        }
        let cache = self.cache()?;
        let Some(scan) = cache.scan(scan_id)? else { return Ok(()) };
        // An older fault can be open at this place. Switching the Wi-Fi on again doesn't solve that one.
        let verdict = cache.verdict(scan_id)?.unwrap_or_default();
        if verdict.is_null() || a7_sync::cases::NO_CASE.iter().any(|card| verdict["card"] == *card) {
            return Ok(());
        }
        let usual = usual_wifi(&cache, &scan)?;
        let Some(place) = place_of(&cache, &scan.discovery, &cache.answers(scan_id)?, &usual)? else { return Ok(()) };
        self.with_store(|store| a7_sync::cases::note_repair(store, &place, action, status.name()))
    }

    /// The commands "share", "case_answer" and "case_drop". Anything that isn't exactly one of
    /// them does nothing.
    fn help_command(&self, command: &Value) -> Done {
        use a7_sync::cases;
        if self.helping.server.is_none() {
            return Err(Problem::from(format!("unknown command {}", command["do"])));
        }
        let now = self.machine.now();
        let case = || command["case"].as_i64().ok_or("the case is missing".to_string());
        match command["do"].as_str().unwrap_or_default() {
            "share" => {
                let yes = command["yes"].as_bool().ok_or("neither yes nor no".to_string())?;
                self.with_store(|store| cases::agree(store, yes, now))?;
                if yes {
                    self.ring();
                }
            }
            "case_answer" => {
                let (case, word) = (case()?, command.get("answer").ok_or("the answer is missing".to_string())?);
                if !word.is_null() && !word.is_string() {
                    return Err(Problem::from("the answer isn't a word".to_string()));
                }
                self.with_store(|store| cases::answer(store, case, word.as_str(), now))?;
            }
            "case_drop" => {
                let case = case()?;
                self.with_store(|store| cases::drop_waiting(store, case))?;
            }
            _ => return Err(Problem::from(format!("unknown command {}", command["do"]))),
        }
        Ok(())
    }

    /// Whether the report on the screen is about another fault than this question. Then the
    /// question has to stand behind.
    fn found_another_fault(&self, cache: &Cache, question: &Value) -> Result<bool, String> {
        let Some(scan) = cache.scans(1)?.pop() else { return Ok(false) };
        let Some(verdict) = cache.verdict(scan.id)? else { return Ok(false) };
        let usual = usual_wifi(cache, &scan)?;
        let place = place_of(cache, &scan.discovery, &cache.answers(scan.id)?, &usual)?;
        let same = question["kind"] == "is_it_back" && place.is_some_and(|place| question["place"] == *place);
        Ok(!same || a7_sync::cases::NO_CASE.iter().any(|card| verdict["card"] == *card))
    }

    /// `help` in the state. Null: the app was built without a server. Every case comes as A5's
    /// rows, and as `raw`: letter for letter what is sent.
    fn help_for_page(&self, cache: &Cache) -> Result<Value, String> {
        use a7_sync::cases;
        if self.helping.server.is_none() {
            return Ok(Value::Null);
        }
        let now = self.machine.now();
        // It may finish a case that nobody answered for, so it comes first.
        let question = self.with_store(|store| cases::question(store, now))?;
        let question = match question {
            None => Value::Null,
            Some(question) => {
                let kind = question["kind"].as_str().unwrap_or_default();
                let words = a5_report::describe_case_question(kind, &cases::answers(kind));
                json!({"case": question["case"], "kind": kind, "text": words["text"], "answers": words["answers"],
                       "under": self.found_another_fault(cache, &question)?})
            }
        };
        let all = self.with_store(cases::overview)?;
        let rows = |case: &Value| json!(a5_report::describe_case(case));
        let list = |key: &str| all[key].as_array().cloned().unwrap_or_default();
        let waiting =
            |one: &Value| json!({"id": one["id"], "rows": rows(&one["case"]), "raw": one["case"].to_string()});
        let newest = Some(&all["newest"]).filter(|case| case.is_object());
        let version = a2_rules::library_version();
        Ok(json!({
            "share": all["share"],
            "ask": all["share"].is_null() && newest.is_some(),
            "question": question,
            "newest": newest.map(rows),
            "newest_raw": newest.map(Value::to_string),
            "waiting": list("waiting").iter().map(waiting).collect::<Vec<_>>(),
            "sent": list("sent").iter().map(rows).collect::<Vec<_>>(),
            "sent_count": all["sent_count"],
            // New: it came from the server, and this app was built with an older one.
            "library": {"version": version, "new": a2_rules::check(a2_rules::BUILT_IN.as_bytes()).is_ok_and(|its| version > its)},
        }))
    }
}

// ---- What to try next (AI1) ----

/// For how long earlier checks can belong to one fault.
const SAME_FAULT: chrono::TimeDelta = chrono::TimeDelta::hours(24);
/// How long an answer also counts for the next check.
const STILL_TRUE: chrono::TimeDelta = chrono::TimeDelta::hours(1);
/// The same for what the neighbours have: a cut for everybody is often over soon.
const OTHERS_TRUE: chrono::TimeDelta = chrono::TimeDelta::minutes(30);
/// After such an end the router can only be restarted by hand.
const BY_HAND: [router::Trouble; 2] = [router::Trouble::NotUnderstood, router::Trouble::Refused];

/// What AI1's part has to remember while the app runs.
#[derive(Default)]
struct Advising {
    /// The last check, if it was a quick one.
    quick: Mutex<Option<i64>>,
}

/// What happened in the earlier checks of the same fault.
#[derive(Default)]
struct Past {
    checks: Vec<i64>,
    /// What AI1 picked in them.
    picked: Vec<String>,
    /// The cards that they ended with.
    cards: Vec<String>,
}

/// What is known about the fault of the latest check, for AI1.
struct Facts {
    /// The first problem of the report.
    first: Value,
    verdict: Value,
    answers: Value,
    signs: Vec<String>,
    place: Option<String>,
    nearly: Vec<Value>,
    tried: Vec<Value>,
    offers: Vec<a3_fix::Offer>,
    quick: bool,
    again: bool,
    past: Past,
}

impl Facts {
    fn situation<'a>(&'a self, offers: &'a [&'a str]) -> ai1_advisor::Situation<'a> {
        ai1_advisor::Situation {
            signs: &self.signs,
            verdict: &self.verdict,
            offers,
            nearly: &self.nearly,
            tried: &self.tried,
            quick: self.quick,
            picked: &self.past.picked,
            again: self.again,
        }
    }
}

/// Whether `then` was at most this long before `now`. Both are times of A6.
fn within(then: &str, now: &str, limit: chrono::TimeDelta) -> bool {
    let time = |at: &str| DateTime::parse_from_rfc3339(at).ok();
    let (Some(then), Some(now)) = (time(then), time(now)) else { return false };
    (chrono::TimeDelta::zero()..=limit).contains(&(now - then))
}

impl Manager {
    fn ai_after_report(&self, scan_id: i64) -> Result<(), String> {
        // Nobody sees a suggestion during a run. One comes at its end.
        if self.is_running() {
            return Ok(());
        }
        self.ring_for_model(); // After the first check one is chosen.
        self.advise(scan_id)
    }

    fn ai_after_repair(&self, scan_id: i64, _action: &str, _status: Status) -> Result<(), String> {
        self.ai_after_report(scan_id)
    }

    /// Lets AI1 pick the next step for this check, and writes it into A6 and into the case. Null
    /// if there's nothing to suggest, so that an older suggestion goes.
    fn advise(&self, scan_id: i64) -> Result<(), String> {
        let cache = self.cache()?;
        let Some(scan) = cache.scan(scan_id)? else { return Ok(()) };
        let advice = self.next_step(&cache, &scan)?;
        let source = format!("ai1_advisor v{} (Rust)", ai1_advisor::VERSION);
        cache.write_advice(scan_id, &source, &advice)?;
        if self.helping.server.is_none() || !advice.is_object() || advice["pick"] == ai1_advisor::NONE {
            return Ok(());
        }
        let usual = usual_wifi(&cache, &scan)?;
        let Some(place) = place_of(&cache, &scan.discovery, &cache.answers(scan_id)?, &usual)? else { return Ok(()) };
        self.with_store(|store| a7_sync::cases::note_advice(store, &place, &advice))
    }

    /// Everything that AI1 is asked with about the latest check. None: the report names no problem.
    fn facts_of(&self, cache: &Cache, scan: &Scan) -> Result<Option<Facts>, String> {
        let report = cache.report(scan.id)?.unwrap_or_default();
        let (first, verdict) = (report["problems"][0].clone(), cache.verdict(scan.id)?.unwrap_or_default());
        if first.is_null() {
            return Ok(None);
        }
        let (answers, usual) = (cache.answers(scan.id)?, usual_wifi(cache, scan)?);
        let signs = a2_rules::signs_of(&scan.discovery, &answers, &usual);
        let place = place_of(cache, &scan.discovery, &answers, &usual)?;
        let past = place.as_ref().map_or(Ok(Past::default()), |place| self.past_of(cache, scan, place, &usual))?;

        let its = |fix: &Fix| {
            let check = fix.details["scan_id"].as_i64();
            check.is_some_and(|id| id == scan.id || past.checks.contains(&id))
        };
        let mut fixes: Vec<Fix> = cache.fixes(None, 200)?.into_iter().filter(its).collect();
        fixes.reverse(); // Oldest first.
        let tried: Vec<Value> = fixes
            .iter()
            .filter(|fix| a7_sync::cases::TRIED.contains(&&*fix.action))
            .filter_map(|fix| {
                // Another DNS that was put back, by the app or later by the person, was tried too.
                let back = ["rolled-back", "undo-failed", "undone"].contains(&&*fix.status);
                let end = if back { Status::NoHelp.name() } else { &fix.status };
                a7_sync::cases::ENDS.contains(&end).then(|| json!({"what": fix.action, "end": end}))
            })
            .collect();
        let by_hand = fixes.iter().rfind(|fix| fix.action == a3_fix::RESTART_ROUTER).is_some_and(|fix| {
            let reason = &fix.details["reason"];
            *reason == a3_fix::STILL_ON || BY_HAND.iter().any(|trouble| *reason == trouble.name())
        });
        let mut offers = self.offers_for(cache, scan, &first)?;
        offers.retain(|offer| !(by_hand && offer.needs_password));
        Ok(Some(Facts {
            nearly: a2_rules::nearly(&signs),
            quick: *locked(&self.advising.quick) == Some(scan.id),
            again: past.cards.iter().any(|card| verdict["card"] == **card),
            first,
            verdict,
            answers,
            signs,
            place,
            tried,
            offers,
            past,
        }))
    }

    fn next_step(&self, cache: &Cache, scan: &Scan) -> Result<Value, String> {
        // The first problem has no verdict if there's no fault, or if a repair has helped.
        let has_fault = |facts: &Facts| !facts.first["verdict"].is_null() && !facts.verdict.is_null();
        let Some(facts) = self.facts_of(cache, scan)?.filter(has_fault) else { return Ok(Value::Null) };
        // The rest in the router only comes in a run, after a look inside.
        let offers = facts.offers.iter().filter(|offer| offer.button != Button::Router);
        let offers: Vec<&str> = offers.map(|offer| offer.action).collect();
        let s = facts.situation(&offers);
        let mut advice = ai1_advisor::advise(&s);
        let mut by = ai1_advisor::PICKER.to_string();
        if let Some(rule) = &advice
            && let Some((model, pick)) = self.model_for_person(scan, &s)
        {
            by = model;
            advice = Some(ai1_advisor::instead(&s, rule, pick));
        }
        let restarted =
            facts.tried.iter().rev().any(|t| t["what"] == a3_fix::RESTART_ROUTER && (t["end"] == "no-help"));
        Ok(advice.map_or(Value::Null, |advice| {
            let known = ai1_advisor::is_true(&advice.pick, &facts.signs);
            json!({"known": known, "pick": advice.pick, "sure": advice.sure.name(), "model": by, "tell": advice.tell,
                   "restarted": restarted, "answers": facts.answers})
        }))
    }

    /// What A3 offers for the first problem of the report right now.
    fn offers_for(&self, cache: &Cache, scan: &Scan, first: &Value) -> Result<Vec<a3_fix::Offer>, String> {
        let rule = first["rule_id"].as_str().unwrap_or_default();
        let blocked = a3_fix::blocked(cache, &scan.discovery)?;
        let mut offers = a3_fix::offers(self.machine.os(), rule, &first["verdict"], &scan.discovery, blocked);
        if a3_fix::had_channel(cache, &scan.discovery)? {
            offers.retain(|offer| offer.action != a3_fix::WIFI_CHANNEL);
        }
        Ok(offers)
    }

    /// The earlier checks of the fault that this check found: at the same place, not long ago,
    /// and never without a fault in between.
    fn past_of(&self, cache: &Cache, scan: &Scan, place: &str, usual: &[String]) -> Result<Past, String> {
        let mut past = Past::default();
        // Mostly only a few, and to read one takes a while.
        let times = cache.scan_times(KEEP_SCANS)?;
        let many =
            times.iter().rposition(|(_, at)| within(at, &scan.scanned_at, SAME_FAULT)).map_or(0, |last| last + 1);
        // What was picked at the end of a restart nobody saw: the next check came at once.
        let restarted = |id: i64| Ok::<_, String>(cache.answers(id)?[a2_rules::RESTARTED].is_string());
        let mut unseen = restarted(scan.id)?;
        let run = self.latest_run(cache)?;
        let mut in_run: Vec<i64> = run["scans"].as_array().into_iter().flatten().filter_map(Value::as_i64).collect();
        in_run.retain(|id| Some(*id) != run["scans"].as_array().and_then(|all| all.last()?.as_i64()));
        let homes = cache.kept(HOMES)?.unwrap_or_default();
        for earlier in cache.scans(many as u32)?.into_iter().filter(|earlier| earlier.id < scan.id) {
            if !within(&earlier.scanned_at, &scan.scanned_at, SAME_FAULT) {
                break;
            }
            if place_in(&homes, &earlier.discovery, &cache.answers(earlier.id)?, usual).as_deref() != Some(place) {
                continue; // Another network says nothing about this one.
            }
            let Some(verdict) = cache.verdict(earlier.id)? else { break };
            past.checks.push(earlier.id);
            if in_run.contains(&earlier.id) {
                unseen = restarted(earlier.id)?;
                continue; // The person only saw how the run ended, and had no time to do anything.
            }
            past.cards.extend(verdict["card"].as_str().map(String::from));
            let advice = cache.advice(earlier.id)?.unwrap_or_default();
            past.picked.extend(advice["pick"].as_str().filter(|_| !unseen).map(String::from));
            unseen = restarted(earlier.id)?;
        }
        Ok(past)
    }

    /// What the earlier checks say about this one, as answers that only the app itself gives. Only on a
    /// Wi-Fi: nothing else is known again.
    fn write_history(&self, cache: &Cache, scan_id: i64, scan: &Value) -> Result<(), String> {
        if !self.on_phone() || !history::is_on_wifi(scan) {
            return Ok(());
        }
        // The automatic checks alone can be more than 30 in a day.
        let times = cache.scan_times(KEEP_SCANS)?;
        let Some((_, now)) = times.iter().find(|(id, _)| *id == scan_id) else { return Ok(()) };
        let day = times.iter().filter(|(_, at)| within(at, now, SAME_FAULT)).count();
        let checks = cache.scans(USUAL_SCANS.max(day as u32))?;
        let checks: Vec<Scan> = checks.into_iter().skip_while(|scan| scan.id != scan_id).collect();
        let Some((now, earlier)) = checks.split_first() else { return Ok(()) };
        cache.write_answer(scan_id, ROUTER_HISTORY, history::of_router(now, earlier))?;

        let homes = cache.kept(HOMES)?.unwrap_or_default();
        let place = |scan: &Scan| place_in(&homes, &scan.discovery, &Value::Null, &[]);
        let Some(here) = place(now) else { return Ok(()) };
        let today = |scan: &&Scan| within(&scan.scanned_at, &now.scanned_at, SAME_FAULT);
        let checks: Vec<&Scan> =
            checks.iter().filter(today).filter(|scan| place(scan).as_ref() == Some(&here)).collect();
        let run = self.latest_run(cache)?;
        let in_run: Vec<i64> = run["scans"].as_array().into_iter().flatten().filter_map(Value::as_i64).collect();
        let sent = cache.fixes(None, 200)?.into_iter().filter(|fix| a3_fix::IN_ROUTER.contains(&&*fix.action));
        let sent: Vec<String> = sent.filter_map(|fix| fix.details["sent_at"].as_str().map(String::from)).collect();
        cache.write_answer(scan_id, LINE_HISTORY, history::drops(&checks, &in_run, &sent).then_some("drops"))
    }

    /// Answers to questions that would only be asked again: what the person said a moment ago
    /// about the same fault still counts. `restarted`: the app has just restarted the router.
    fn keep_answers(&self, cache: &Cache, scan_id: i64, restarted: bool) -> Result<(), String> {
        let mut latest = cache.scans(3)?.into_iter().skip_while(|scan| scan.id != scan_id);
        let (Some(scan), Some(last)) = (latest.next(), latest.next()) else { return Ok(()) };
        if !within(&last.scanned_at, &scan.scanned_at, STILL_TRUE) || cache.verdict(last.id)?.is_none() {
            return Ok(());
        }
        let (now, then) = (cache.answers(scan_id)?, cache.answers(last.id)?);
        let usual = usual_wifi(cache, &scan)?;
        let its = place_of(cache, &scan.discovery, &now, &usual)?;
        if its.is_none() || its != place_of(cache, &last.discovery, &then, &usual)? {
            return Ok(());
        }
        // The phone was somewhere else in between.
        let left = [router::Trouble::Stopped.name(), a3_fix::OTHER_NETWORK];
        let been_away = |fix: &Fix| {
            fix.details["scan_id"] == last.id && left.iter().any(|reason| fix.details["reason"] == **reason)
        };
        if cache.fixes(None, 20)?.iter().any(been_away) {
            return Ok(());
        }
        // A run that only looks solves nothing that a check could see.
        if self.is_running()
            && let Some(answer) = then["trouble"].as_str().filter(|answer| ["join", "drops"].contains(answer))
        {
            cache.write_answer(scan_id, "trouble", Some(answer))?;
        }
        // That the person isn't at home has probably changed: otherwise they wouldn't look again.
        if off_wifi(&scan.discovery)
            && let Some(answer) = then["at_home"].as_str().filter(|answer| *answer != "no")
        {
            cache.write_answer(scan_id, "at_home", Some(answer))?;
        }
        if scan.discovery["internet"]["reachable"] == false {
            // Nobody has to ask the neighbours at every check. Who checks again after "it ended" may have paid.
            let others = then["others"].as_str().filter(|_| within(&last.scanned_at, &scan.scanned_at, OTHERS_TRUE));
            let paid = then["paid"].as_str().filter(|answer| *answer != "ended");
            for (question, answer) in [("others", others), ("paid", paid)] {
                if answer.is_some() {
                    cache.write_answer(scan_id, question, answer)?;
                }
            }
        }
        if scan.discovery["internet"]["reachable"] == false
            && !off_wifi(&scan.discovery)
            && let Some(answer) = then["light"].as_str()
        {
            // After a second restart it's time to look at the light again.
            let before = latest.next().map(|scan| cache.answers(scan.id)).transpose()?.unwrap_or_default();
            if !(restarted && before["light"] == answer) {
                cache.write_answer(scan_id, "light", Some(answer))?;
            }
        }
        Ok(())
    }

    /// The command "fix" with an `action` of its own, that A3 has to offer at this moment.
    fn fix_chosen(&self, command: &Value) -> Done {
        let (Some(finding_id), Some(action)) = (command["finding_id"].as_str(), command["action"].as_str()) else {
            return Err(Problem::from(format!("{} isn't offered now", command["action"])));
        };
        self.fix_with(finding_id, command["again"] == true, Some(action)).map(drop)
    }

    /// `problems[0].advice` in the state: A5's words for what AI1 suggests, with `pick`, `action`
    /// for a repair, and `own` if the report shows that very question or button already. Null:
    /// there's none.
    fn advice_for_page(&self, cache: &Cache, scan_id: i64) -> Result<Value, String> {
        let advice = cache.advice(scan_id)?.unwrap_or_default();
        let (Some(pick), Some(scan)) = (advice["pick"].as_str(), cache.scan(scan_id)?) else { return Ok(Value::Null) };
        let report = cache.report(scan_id)?.unwrap_or_default();
        let (first, verdict) = (&report["problems"][0], cache.verdict(scan_id)?.unwrap_or_default());
        // The app can be ended after an answer was saved, and before AI1 was asked again.
        let is_older = advice["answers"] != cache.answers(scan_id)?;
        if first["verdict"].is_null() || verdict.is_null() || is_older {
            return Ok(Value::Null);
        }
        let offers = self.offers_for(cache, &scan, first)?;
        let (kind, id) = pick.split_once(':').unwrap_or((pick, ""));
        if kind == "do" && !offers.iter().any(|offer| offer.action == id) {
            return Ok(Value::Null); // Something has changed since then.
        }
        let own = match kind {
            "ask" => verdict["question"] == id,
            "do" => verdict["question"].is_null() && offers.first().is_some_and(|offer| offer.action == id),
            _ => false,
        };
        let card = (kind == "card").then_some(id).and_then(a2_rules::card_text).unwrap_or_default();
        let rule = first["rule_id"].as_str().unwrap_or_default();
        let company = a5_report::company_of(cache.kept("isp_name")?, scan_id);
        let mut said = a5_report::describe_advice(&advice, &card, &verdict, rule, &scan.scanned_at, company.as_ref());
        if said.is_object() {
            (said["pick"], said["own"]) = (json!(pick), json!(own));
            said["action"] = json!((kind == "do").then_some(id));
        }
        Ok(said)
    }
}

// ---- What earlier checks say ----

/// Answers that the app gives itself. The router, by the earlier checks: "home", "moved" or "reset".
const ROUTER_HISTORY: &str = "router_history";
/// The line in the last 24 hours: "drops".
const LINE_HISTORY: &str = "line_history";
/// What else a look inside the router showed, one word: see `more_inside`.
const ROUTER_MORE: &str = "router_more";

/// What a look inside the router says besides its line. What stands in the way most comes first.
fn more_inside(told: &Value) -> Option<&'static str> {
    let words = [
        (told["why"] == "no_sim", "no_sim"),
        (told["why"] == "same_addresses", "clash"),
        (told["wifi_timer"] == true, "timer"),
        (told["filter_on"] == true, "filter"),
    ];
    words.into_iter().find(|(is, _)| *is).map(|(_, word)| word)
}

// ---- While the app is on the screen ----
// It looks for new devices and keeps a backup of the router's settings. Only then, and never while
// anything else goes on (Ammar, 2027-01-02).

#[derive(Default)]
struct Synchronizing {
    /// Held while the app is signed in to the router for the backup. Every other job waits for that.
    signed_in: Mutex<()>,
    /// Somebody wants to do something else.
    stop: AtomicBool,
    /// A backup is wanted: the app was opened, or the password was saved.
    wanted: AtomicBool,
    /// Shown as "Synchronizing".
    going_on: AtomicBool,
}

/// The names in A6: devices that came after the last check, and the routers' settings.
const NEWCOMERS: &str = "newcomers";
const BACKUPS: &str = a3_fix::BACKUPS;
/// A router lets only one person in at a time, so it isn't asked at every opening.
const BACKUP_EVERY: chrono::TimeDelta = chrono::TimeDelta::hours(1);
const BACKUPS_KEPT: usize = 10;
/// What counts as a setting. The rest of a snapshot is only how things are right now.
const SETTINGS: [&str; 9] =
    ["kind", "dns", "dns_by_hand", "lan_dhcp", "wifi_on", "wifi_timer", "filter_on", "channel", "wps"];

/// The check with the devices that came since.
fn with_newcomers(cache: &Cache, scan_id: i64, scan: &Value) -> Result<Value, String> {
    let (kept, mut all) = (cache.kept(NEWCOMERS)?.unwrap_or_default(), scan.clone());
    if kept["scan_id"] == scan_id {
        for key in ["devices", "mdns_devices"] {
            let new = kept[key].as_array().cloned().unwrap_or_default();
            match all[key].as_array_mut() {
                Some(list) => list.extend(new),
                None => all[key] = json!(new),
            }
        }
    }
    Ok(all)
}

impl Manager {
    pub fn wants_backup(&self) {
        self.syncing.wanted.store(true, Ordering::SeqCst);
    }

    fn is_free(&self) -> bool {
        !self.busy.load(Ordering::SeqCst) && !self.is_running() && !self.closing.load(Ordering::SeqCst)
    }

    /// One round, as long as nothing else goes on.
    pub fn synchronize(&self) {
        let shown = self.syncing.wanted.load(Ordering::SeqCst) && self.is_free();
        if shown {
            self.syncing.going_on.store(true, Ordering::SeqCst);
            self.show(json!({"type": "sync", "running": true}));
        }
        let moved = catch_unwind(AssertUnwindSafe(|| self.aside(|| self.look_around()))).unwrap_or_default();
        if moved {
            // The phone is on another router now. Nobody has to ask for that.
            self.job(|| if self.is_free() { self.check(true, true).map(|()| true) } else { Ok(false) });
        }
        let _ = catch_unwind(AssertUnwindSafe(|| self.aside(|| self.back_up())));
        if shown {
            self.syncing.going_on.store(false, Ordering::SeqCst);
            self.show(json!({"type": "sync", "running": false}));
            self.show_if_free();
        }
    }

    /// What a state says while a job goes on is that job's to say.
    fn show_if_free(&self) {
        let _order = locked(&self.showing);
        if self.is_free()
            && let Ok(state) = self.state()
        {
            self.show(state);
        }
    }

    /// Adds who came since the last check. Returns whether the phone is on another router now.
    fn look_around(&self) -> Result<bool, String> {
        if !self.is_free() {
            return Ok(false);
        }
        let Some(scan) = self.cache()?.scans(1)?.pop() else { return Ok(false) };
        let Some(now) = self.machine.glance().filter(|now| now["gateway"].is_string()) else { return Ok(false) };
        // A check may have begun meanwhile.
        let cache = self.cache()?;
        if !self.is_free() || cache.scan_times(1)?.first().is_none_or(|(id, _)| *id != scan.id) {
            return Ok(false);
        }
        if !history::is_on_wifi(&scan.discovery) {
            return Ok(false);
        }
        if is_elsewhere(&home_of(&scan.discovery), &now) {
            return Ok(true);
        }
        let known = with_newcomers(&cache, scan.id, &scan.discovery)?;
        let is_new =
            |key: &str, d: &&Value| !known[key].as_array().into_iter().flatten().any(|old| old["ip"] == d["ip"]);
        let new = |key: &str| -> Vec<Value> {
            now[key].as_array().into_iter().flatten().filter(|d| is_new(key, d)).cloned().collect()
        };
        let (devices, named) = (new("devices"), new("mdns_devices"));
        if devices.is_empty() {
            return Ok(false);
        }
        let mut all = cache.kept(NEWCOMERS)?.filter(|kept| kept["scan_id"] == scan.id).unwrap_or_default();
        for (key, new) in [("devices", devices), ("mdns_devices", named)] {
            let old = all[key].as_array().cloned().unwrap_or_default();
            all[key] = json!(old.into_iter().chain(new).collect::<Vec<_>>());
        }
        all["scan_id"] = json!(scan.id);
        cache.keep(NEWCOMERS, &all)?;
        self.show_if_free();
        Ok(false)
    }

    /// Signs in to the router with its saved password and keeps how it's set.
    fn back_up(&self) -> Result<(), String> {
        if !self.syncing.wanted.load(Ordering::SeqCst) || !self.is_free() {
            return Ok(());
        }
        self.syncing.wanted.store(false, Ordering::SeqCst);
        let cache = self.cache()?;
        let Some(found) = cache.scans(1)?.pop().map(|scan| scan.discovery) else { return Ok(()) };
        let (Some(key), Some(login)) = (router_key(&found), self.login_for_itself(&found)) else { return Ok(()) };
        let mut all = cache.kept(BACKUPS)?.filter(Value::is_array).unwrap_or_else(|| json!([]));
        let list = all.as_array_mut().ok_or("the backups aren't a list")?;
        let its = list.iter().position(|one| router::is_surely(one["key"].as_str().unwrap_or_default(), &key));
        let before = its.map(|i| list.remove(i)).unwrap_or_default();
        let now = self.machine.now();
        let soon = |at: &Value| {
            let at = DateTime::parse_from_rfc3339(at.as_str().unwrap_or_default());
            at.is_ok_and(|at| now.signed_duration_since(at).abs() < BACKUP_EVERY)
        };
        if soon(&before["at"])
            || !router::can_look(&found["router"])
            || soon(&before["tried"])
            || a3_fix::blocked(&cache, &found)?.is_some_and(|why| why != "twice")
        {
            return Ok(());
        }
        // Also a try that fails counts: a router locks itself after a few.
        let mut its = before.clone();
        (its["key"], its["tried"]) = (json!(key), json!(now.to_rfc3339()));
        list.insert(0, its);
        cache.keep(BACKUPS, &all)?;
        let told = {
            let _signed_in = locked(&self.syncing.signed_in);
            self.syncing.stop.store(false, Ordering::SeqCst);
            if !self.is_free() {
                return Ok(());
            }
            let (computer, stop) = (self.machine.computer(), || self.syncing.stop.load(Ordering::SeqCst));
            let engine = Engine { pc: computer.as_ref(), cache: &cache, ask: &|_| false, say: &|_| {}, stop: &stop };
            engine.back_up_router(&found, &login)
        };
        let told = match told {
            Ok(told) => told,
            Err(router::Trouble::Stopped) => {
                all[0]["tried"] = Value::Null; // The next time.
                return cache.keep(BACKUPS, &all);
            }
            Err(trouble) => {
                let misses = all[0]["misses"].as_array().cloned().unwrap_or_default();
                let now = json!({"at": now.to_rfc3339(), "reason": trouble.name()});
                all[0]["misses"] = json!([now].into_iter().chain(misses).take(5).collect::<Vec<_>>());
                cache.keep(BACKUPS, &all)?;
                if trouble == router::Trouble::WrongPassword {
                    self.drop_refused(&found, &login);
                    *locked(&self.notice) = Some(a5_report::describe_backup_refused());
                }
                return Ok(());
            }
        };
        let settings: Value = SETTINGS.iter().map(|key| (key.to_string(), told[*key].clone())).collect();
        // One that isn't told this time isn't a change.
        let changed = |key: &&&str| {
            let (old, new) = (&before["settings"][**key], &settings[**key]);
            !old.is_null() && !new.is_null() && old != new
        };
        let changes: Vec<Value> = SETTINGS
            .iter()
            .filter(changed)
            .map(|key| json!({"key": key, "old": before["settings"][*key], "new": settings[*key], "at": now.to_rfc3339()}))
            .collect();
        let changes = if changes.is_empty() { before["changes"].clone() } else { json!(changes) };
        let list = all.as_array_mut().ok_or("the backups aren't a list")?;
        list[0] = json!({"key": key, "at": now.to_rfc3339(), "settings": settings, "changes": changes});
        list.truncate(BACKUPS_KEPT);
        cache.keep(BACKUPS, &all)
    }

    /// `sync` in the state: {"running", "can": "yes" | "password" | "no", "at", "settings": [Text pair], "changes"}.
    /// Null on a computer, and if the last check saw no router.
    fn sync_for_page(&self, cache: &Cache, scan: &Value) -> Result<Value, String> {
        let Some(key) = router_key(scan).filter(|_| self.on_phone() && history::is_on_wifi(scan)) else {
            return Ok(Value::Null);
        };
        let can = match (router::can_look(&scan["router"]), router::has_id(&key), self.login_for_itself(scan)) {
            (true, true, Some(_)) => "yes",
            (true, true, None) => "password",
            _ => "no",
        };
        let all = cache.kept(BACKUPS)?.unwrap_or_default();
        let is_its = |one: &&Value| router::is_surely(one["key"].as_str().unwrap_or_default(), &key);
        let its = all.as_array().into_iter().flatten().find(is_its).cloned().unwrap_or_default();
        Ok(json!({
            "running": self.syncing.going_on.load(Ordering::SeqCst), "can": can, "at": its["at"],
            "settings": a5_report::describe_backup(&its["settings"]), "changes": a5_report::describe_backup_changes(&its["changes"]),
        }))
    }
}

/// Which Wi-Fi networks belong to one home. Houses have several routers, each with a network of its own, and all
/// of them get the internet from one box. The phone moving from one to the other is still at home.
///
/// A6 keeps it as "homes": `{"homes": [home], "apart": [[place, place]], "ask": {"here", "home"} | null}`. A
/// home is `{"name", "places", "routers", "ids", "things", "front", "public", "at"}`. A place is what
/// `a2_rules::place` says, and the home's name is its first place.
mod homes {
    use super::a1_discovery::isp;
    use super::{a2_rules, history, router};
    use chrono::{DateTime, TimeDelta};
    use serde_json::{Value, json};

    const KEPT: usize = 12;
    /// Of routers and of names of devices, in one home.
    const MOST: usize = 20;
    /// The phone joined the other Wi-Fi so soon after this one that it can't have gone far.
    const NEXT_DOOR: TimeDelta = TimeDelta::minutes(5);
    /// So long a public address says something.
    const SAME_LINE: TimeDelta = TimeDelta::hours(24);

    fn list(value: &Value) -> &[Value] {
        value.as_array().map_or(&[], Vec::as_slice)
    }

    fn within(a: &Value, b: &Value, limit: TimeDelta) -> bool {
        let at = |v: &Value| DateTime::parse_from_rfc3339(v.as_str()?).ok();
        matches!((at(a), at(b)), (Some(a), Some(b)) if (a - b).abs() <= limit)
    }

    /// The home that this place belongs to, by its name. A place that isn't known is its own.
    pub fn name(store: &Value, place: &str) -> String {
        home_of(store, place).and_then(|home| home["name"].as_str()).unwrap_or(place).into()
    }

    pub fn home_of<'a>(store: &'a Value, place: &str) -> Option<&'a Value> {
        list(&store["homes"]).iter().find(|home| list(&home["places"]).iter().any(|its| its == place))
    }

    /// What this check says about where the phone is. None if the place has no name of its own, such as
    /// one that is only known by an address that a million routers have, and for another phone's hotspot.
    pub fn seen(scan: &Value, at: &str) -> Option<Value> {
        let name = scan["wifi_connection"]["ssid"].as_str().filter(|name| !name.is_empty());
        let id = scan["router"]["id"].as_str();
        let hotspot = scan["phone"]["metered"] == true || scan["gateway"] == "172.20.10.1";
        if !history::is_on_wifi(scan) || hotspot || name.or(id).is_none() {
            return None;
        }
        let place = a2_rules::place(scan, &Value::Null, &[])?;
        let is_router = |d: &Value| {
            let kind = d["device_type"].as_str().unwrap_or_default();
            ["InternetGateway", "AccessPoint", "WFADevice"].iter().any(|k| kind.contains(k))
        };
        let (routers, things): (Vec<&Value>, Vec<&Value>) =
            list(&scan["upnp_devices"]).iter().take(100).partition(|d| is_router(d));
        let ids = |all: Vec<&Value>| all.into_iter().map(|d| d["udn_hash"].clone()).filter(Value::is_string).collect();
        let (mut routers, things): (Vec<Value>, Vec<Value>) = (ids(routers), ids(things));
        routers.extend(id.map(Value::from));
        let public = [&scan["nat_type"]["public_ip"], &scan["upnp_gateway"]["external_ip"]]
            .into_iter()
            .find(|ip| ip.as_str().and_then(|ip| ip.parse().ok()).is_some_and(isp::is_public));
        let named = |router: &Value| Some(router::name(router)).filter(|name| !name.is_empty());
        let front = &scan["front_box"];
        Some(json!({
            "place": place, "ids": routers, "things": things, "public": public, "at": at,
            "front": front["ip"].is_string().then(|| json!({"ip": front["ip"], "name": named(&front["router"])})),
            "router": {"place": place, "wifi": name, "ip": scan["gateway"], "name": named(&scan["router"]), "id": id, "at": at},
        }))
    }

    /// How sure it is that what was seen now is in this home: 2 is enough, 1 is worth a question. Only what nobody
    /// else has can be enough, or the same box in front only minutes later. Friends with the same company can have its
    /// same box and public address too.
    fn strength(home: &Value, now: &Value) -> usize {
        let both = |key: &str| list(&now[key]).iter().filter(|its| list(&home[key]).contains(its)).count();
        if both("ids") > 0 {
            return 2; // The same router is seen from both.
        }
        // One box is in front of the other: the second router is connected to the first.
        let is_front = |front: &Value, routers: &[Value]| {
            let is = |r: &Value| front["name"].is_string() && front["ip"] == r["ip"] && front["name"] == r["name"];
            front.is_object() && routers.iter().any(is)
        };
        let signs = [
            now["front"].is_object() && now["front"]["name"].is_string() && now["front"] == home["front"],
            is_front(&now["front"], list(&home["routers"]))
                || is_front(&home["front"], std::slice::from_ref(&now["router"])),
            now["public"].is_string() && now["public"] == home["public"] && within(&home["at"], &now["at"], SAME_LINE),
            within(&home["at"], &now["at"], NEXT_DOOR),
        ];
        let [same_box, behind, _, next_door] = signs;
        let sure = next_door && (same_box || behind);
        both("things").min(2) + usize::from(signs.contains(&true)) + usize::from(sure)
    }

    /// The newest first, each only once.
    fn add(to: &mut Value, new: &[Value], same: impl Fn(&Value, &Value) -> bool) {
        let old: Vec<Value> = list(to).iter().filter(|old| !new.iter().any(|new| same(old, new))).cloned().collect();
        *to = new.iter().cloned().chain(old).take(MOST).collect();
    }

    fn same_router(a: &Value, b: &Value) -> bool {
        // With its number it's the same one wherever it is now.
        if a["id"].is_string() && b["id"].is_string() {
            a["id"] == b["id"]
        } else {
            a["place"] == b["place"] && a["ip"] == b["ip"]
        }
    }

    fn update(home: &mut Value, now: &Value) {
        add(&mut home["places"], &[now["place"].clone()], |a, b| a == b);
        for key in ["ids", "things"] {
            add(&mut home[key], list(&now[key]), |a, b| a == b);
        }
        add(&mut home["routers"], std::slice::from_ref(&now["router"]), same_router);
        for key in ["front", "public"] {
            if !now[key].is_null() {
                home[key] = now[key].clone();
            }
        }
        home["at"] = now["at"].clone();
    }

    fn join(into: &mut Value, other: &Value) {
        for key in ["places", "ids", "things"] {
            add(&mut into[key], list(&other[key]), |a, b| a == b);
        }
        add(&mut into["routers"], list(&other["routers"]), same_router);
    }

    fn are_apart(store: &Value, a: &str, b: &Value) -> bool {
        let pair = |one: &Value| {
            let is = |place: &Value| *place == a || list(&b["places"]).contains(place);
            list(one).len() == 2 && is(&one[0]) && is(&one[1]) && (one[0] == a || one[1] == a)
        };
        list(&store["apart"]).iter().any(pair)
    }

    /// Takes in what a check saw. If that shows that two homes are one, it returns the name that is no
    /// longer used and the home's.
    pub fn learn(store: &mut Value, now: &Value) -> Option<(String, String)> {
        if !store.is_object() {
            *store = json!({"homes": [], "apart": [], "ask": null});
        }
        store["ask"] = Value::Null;
        let place = now["place"].as_str()?.to_string();
        let mut homes = list(&store["homes"]).to_vec();
        let own = homes.iter().position(|home| list(&home["places"]).iter().any(|its| *its == *place));
        let is_new = own.is_none();
        let mut own = own.map_or_else(
            || json!({"name": place, "places": [], "routers": [], "ids": [], "things": []}),
            |i| homes.remove(i),
        );
        let others = homes.iter().enumerate().filter(|(_, home)| !are_apart(store, &place, home));
        let best =
            others.map(|(i, home)| (strength(home, now), i)).max_by_key(|(sure, i)| (*sure, std::cmp::Reverse(*i)));
        update(&mut own, now);
        let joined = match best {
            Some((2.., i)) => {
                let mut home = homes.remove(i);
                join(&mut home, &own);
                update(&mut home, now);
                let names = (text(&own["name"]), text(&home["name"]));
                own = home;
                Some(names)
            }
            // Asked when the phone comes to a place that it doesn't know yet, and until there's an answer.
            Some((1, i)) if is_new || own["ask"] == homes[i]["name"] => {
                own["ask"] = homes[i]["name"].clone();
                store["ask"] = json!({"here": place, "home": homes[i]["name"]});
                None
            }
            _ => None,
        };
        homes.insert(0, own);
        homes.truncate(KEPT);
        store["homes"] = json!(homes);
        joined
    }

    fn text(value: &Value) -> String {
        value.as_str().unwrap_or_default().into()
    }

    /// The person's answer to the question, or what they say about a place later.
    pub fn answer(store: &mut Value, same: bool) -> Option<(String, String)> {
        let ask = store["ask"].take();
        let (here, home) = (ask["here"].as_str()?, ask["home"].as_str()?);
        let mut homes = list(&store["homes"]).to_vec();
        let at =
            |homes: &[Value], place: &str| homes.iter().position(|h| list(&h["places"]).iter().any(|its| its == place));
        if !same {
            part(store, here, home);
            return None;
        }
        let other = homes.remove(at(&homes, here)?);
        let i = at(&homes, home)?;
        join(&mut homes[i], &other);
        homes[i]["at"] = other["at"].clone();
        let names = (text(&other["name"]), text(&homes[i]["name"]));
        store["homes"] = json!(homes);
        Some(names)
    }

    fn part(store: &mut Value, a: &str, b: &str) {
        let pair = json!([a, b]);
        add(&mut store["apart"], &[pair], |a, b| a == b);
        for home in store["homes"].as_array_mut().into_iter().flatten() {
            home["ask"] = Value::Null;
        }
    }

    /// The person says that this place isn't a part of the home it's in.
    pub fn leave(store: &mut Value, place: &str) -> bool {
        let Some(home) = home_of(store, place).filter(|home| list(&home["places"]).len() > 1) else { return false };
        let others: Vec<String> = list(&home["places"]).iter().map(text).filter(|its| its != place).collect();
        let name = home["name"].clone();
        for other in &others {
            part(store, place, other);
        }
        for home in store["homes"].as_array_mut().into_iter().flatten().filter(|home| home["name"] == name) {
            for key in ["places", "routers"] {
                let all = home[key].as_array_mut().into_iter();
                all.for_each(|all| all.retain(|one| *one != place && one["place"] != place));
            }
            if name == place {
                home["name"] = json!(others[0]);
            }
            // What was seen from there would bring them together again.
            (home["ids"], home["things"]) = (json!([]), json!([]));
        }
        true
    }

    /// For the page: `{"ask": {"here", "home"} | null, "routers": [{"place", "wifi", "ip", "name", "here"}]}`.
    pub fn for_page(store: &Value, scan: &Value) -> Value {
        let Some(place) = a2_rules::place(scan, &Value::Null, &[]) else { return Value::Null };
        let Some(home) = home_of(store, &place) else { return Value::Null };
        let called = |place: &Value| {
            let home = home_of(store, place.as_str().unwrap_or_default());
            let its = home.and_then(|home| list(&home["routers"]).iter().find(|r| r["place"] == *place));
            its.map(|r| r["wifi"].clone()).filter(Value::is_string).unwrap_or_else(|| place.clone())
        };
        let ask = Some(&store["ask"]).filter(|ask| ask["here"] == *place);
        let routers = list(&home["routers"]).iter().map(|r| {
            let here = r["place"] == *place && r["ip"] == scan["gateway"];
            json!({"place": r["place"], "wifi": r["wifi"], "ip": r["ip"], "name": r["name"], "here": here})
        });
        json!({
            "ask": ask.map(|ask| json!({"here": called(&ask["here"]), "home": called(&ask["home"])})),
            "routers": routers.collect::<Vec<_>>(),
        })
    }
}

/// Signs that no single check can have. All lists are newest first.
mod history {
    use super::a1_discovery::util::re;
    use super::{Scan, a2_rules, within};
    use serde_json::Value;
    use std::collections::BTreeSet;

    /// A check on the phone's Wi-Fi where the router can be seen.
    pub fn is_on_wifi(scan: &Value) -> bool {
        scan["phone"]["checked"] == "wifi" && scan["phone"]["vpn"] != true && scan["gateway"].is_string()
    }

    fn name(scan: &Scan) -> Option<&str> {
        scan.discovery["wifi_connection"]["ssid"].as_str().filter(|name| !name.is_empty())
    }

    fn works(scan: &Scan) -> bool {
        scan.discovery["internet"]["reachable"] == true && scan.discovery["captive_portal"]["portal_detected"] != true
    }

    /// Another phone's hotspot gets a new address each time, and an open Wi-Fi is nobody's home.
    fn is_private(scan: &Scan) -> bool {
        let phone = &scan.discovery["phone"];
        phone["metered"] != true && phone["wifi"]["open"] != true
    }

    /// What is known of this Wi-Fi's router: "reset" if it has the factory's name again, "moved" if it has
    /// another address than usual, "home" if this Wi-Fi had internet on at least two days.
    pub fn of_router(now: &Scan, earlier: &[Scan]) -> Option<&'static str> {
        let here = name(now).filter(|_| is_private(now))?;
        let earlier: Vec<&Scan> = earlier.iter().filter(|scan| is_on_wifi(&scan.discovery)).collect();
        if is_reset(now, here, &earlier) {
            return Some("reset");
        }
        let good: Vec<&&Scan> = earlier.iter().filter(|scan| name(scan) == Some(here) && works(scan)).collect();
        let usual: Vec<&Value> = good.iter().take(3).map(|scan| &scan.discovery["gateway"]).collect();
        // One check alone is no habit.
        let its = |scan: &Scan| scan.discovery["router"]["id"].as_str().map(String::from);
        let another = its(now).is_some_and(|id| good.iter().take(3).any(|scan| its(scan).is_some_and(|its| its != id)));
        if another {
            return None; // A second router of the home can have the same name.
        }
        if usual.len() >= 2 && usual.iter().all(|at| *at == usual[0]) && now.discovery["gateway"] != *usual[0] {
            return Some("moved");
        }
        let days: BTreeSet<&str> = good.iter().filter_map(|scan| scan.scanned_at.get(..10)).collect();
        (days.len() >= 2).then_some("home")
    }

    /// The same router had a name of its own before, and has had no internet since it has the factory's.
    fn is_reset(now: &Scan, here: &str, earlier: &[&Scan]) -> bool {
        let id = &now.discovery["router"]["id"];
        let from_factory = re!(r"^(?:TP-Link|Tenda|Mercusys)_[0-9A-Fa-f]{4,6}(?:_5G)?$");
        if !id.is_string() || !from_factory.is_match(here) {
            return false;
        }
        let same_name = |scan: &&Scan| name(scan).is_some_and(|name| a2_rules::family(name) == a2_rules::family(here));
        let its = earlier.iter().filter(|scan| scan.discovery["router"]["id"] == *id && name(scan).is_some());
        let its: Vec<&Scan> = its.copied().collect();
        let (since, before) = its.split_at(its.iter().take_while(|scan| same_name(scan)).count());
        // A name that comes and goes is that of its other band.
        !before.is_empty() && !before.iter().any(|scan| same_name(&scan)) && !since.iter().any(|scan| works(scan))
    }

    /// Whether the internet came and went at least 3 times, and the router answered each time. `checks` are
    /// those of this place. Those of one auto fix run (`in_run`) count as one, the last of them, and so do
    /// those within 10 minutes after the app `sent` something to the router.
    pub fn drops(checks: &[&Scan], in_run: &[i64], sent: &[String]) -> bool {
        let answers = |scan: &Scan| {
            let latency = &scan.discovery["gateway_latency"];
            latency["received"].as_f64().is_some_and(|n| n > 0.0) || latency["answers_tcp"] == true
        };
        let group = |scan: &Scan| {
            let after = |at: &String| within(at, &scan.scanned_at, chrono::TimeDelta::minutes(10));
            in_run.contains(&scan.id).then_some(0).or(sent.iter().position(after).map(|at| at + 1))
        };
        let mut states: Vec<(Option<usize>, bool)> = Vec::new();
        for scan in checks.iter().filter(|scan| scan.discovery["captive_portal"]["portal_detected"] != true) {
            let Some(up) = scan.discovery["internet"]["reachable"].as_bool() else { continue };
            if !answers(scan) {
                return false;
            }
            let its = group(scan);
            if its.is_none() || states.last().is_none_or(|(last, _)| *last != its) {
                states.push((its, up));
            }
        }
        states.windows(2).filter(|pair| pair[0].1 != pair[1].1).count() >= 3
    }
}

// ---- The auto fix run ----
// The steps that need nobody, one after the other, after one question. AI1 says which
// (`ai1_advisor::alone`), and A3 and the checks do them, with all the limits that they have for the
// buttons. A6 keeps the run, encrypted and without any password, before every step. So a run that
// Android cut off can go on, and nothing is ever sent twice.

/// Its name in A6.
const RUN: &str = "run";
const RUN_STEPS: usize = 6;
const RUN_LIMIT: chrono::TimeDelta = chrono::TimeDelta::minutes(15);
/// A run that was cut off longer ago than this doesn't go on.
const RUN_AGE: chrono::TimeDelta = chrono::TimeDelta::minutes(10);
/// Where the phone can do nothing by itself: a setting or a card in the phone, the distance to the
/// router, the company's line, a network of somebody else. VPN: then nothing is seen of the router.
/// Or a complaint about something that no step of the app can change.
const NOT_ALONE: [&str; 52] = [
    "kept_out",
    "fixed_address",
    "private_dns",
    "choose_goal",
    "too_far",
    "airplane",
    "vpn",
    "home_wifi_off",
    "away",
    "no_sim",
    "sim_locked",
    "mobile_data_off",
    "mobile_no_signal",
    "bundle_used_up",
    "mobile_weak",
    "mobile_down",
    "sign_in",
    "hotspot",
    "fibre_cut",
    "line_cable_out",
    "line_refused",
    "roaming_off",
    "mobile_out",
    "mobile_slow",
    "home_page",
    "sub_ended",
    "area_out",
    "box_dark",
    "lan_clash",
    "router_reset",
    "two_routers",
    "sim_router_empty",
    "join_password",
    "join_address",
    "join_other",
    "kept_out_inside",
    "dhcp_off",
    "wifi_sleeps",
    "saver_on",
    "vpn_slow",
    "sticks_far",
    "far_fast_wifi",
    "far",
    "phone_loads",
    "take_fast_wifi",
    "link_slow",
    "old_port",
    "near_router",
    "busy_home",
    "some_apps",
    "one_place",
    "this_phone",
];
/// Those that only the internet company can end.
const ONLY_COMPANY: [&str; 4] = ["fibre_cut", "line_refused", "area_out", "router_reset"];
const LOOK_ROUTER: &str = "look:router";
const FULL_CHECK: &str = "check:full";
const WAIT_ROUTER: &str = "wait:router";
const WAIT_LINE: &str = "wait:line";
/// The ends of a job in the router after which the problem was gone.
const WORKS_AGAIN: [&str; 5] =
    [a3_fix::SOLVED, a3_fix::WORKS, a3_fix::LINE_BACK, a3_fix::CHANNEL_BETTER, a3_fix::CHANNEL_QUIETER];
/// Those after which it's still there, and a check can show something new.
const CHANGED_NOTHING_YET: [&str; 16] = [
    a3_fix::NO_INTERNET,
    a3_fix::STILL_SLOW,
    a3_fix::NOT_BACK,
    a3_fix::LINE_STILL_DOWN,
    a3_fix::DNS_BACK,
    a3_fix::DNS_LEFT,
    a3_fix::DNS_OTHER,
    a3_fix::DNS_UNKNOWN,
    a3_fix::CHANNEL_BACK,
    a3_fix::CHANNEL_LEFT,
    a3_fix::CHANNEL_OTHER,
    a3_fix::CHANNEL_UNKNOWN,
    a3_fix::SWITCHED,
    a3_fix::SWITCH_BACK,
    a3_fix::SWITCH_OTHER,
    a3_fix::SWITCH_UNKNOWN,
];
/// Why a step or a run ended, besides the words of a restart. A5 has the sentences.
const WITHOUT: &str = "without";
const NOT_SENT: &str = "not_sent";
const STOPPED: &str = "stopped";
const STILL_RESTARTING: &str = "still_restarting";

/// What the run has to remember while the app runs.
#[derive(Default)]
struct Running {
    /// The person doesn't want to go on. Only true during a run.
    stop: AtomicBool,
    /// The latest run as far as it is, or null.
    run: Mutex<Value>,
    /// One that Android cut off and that goes on now.
    cut_off: Mutex<Option<Value>>,
}

/// What came of a step.
#[derive(Default)]
struct Did {
    /// The problem was seen to be over.
    works: bool,
    /// It was over before anything was done.
    by_itself: bool,
    /// Something may be different from the last check.
    changed: bool,
    /// The step was a check.
    checked: bool,
    /// A word for `a5_report::describe_run_said`.
    reason: String,
    /// The phone isn't where the router is.
    away: Option<&'static str>,
}

/// Ends a run that a crash left in the middle, and forgets the wish to stop.
struct Run<'a>(&'a Manager);

impl Drop for Run<'_> {
    fn drop(&mut self) {
        self.0.running.stop.store(false, Ordering::SeqCst);
        self.0.unload_model(); // Its memory is only needed here.
        let mut run = locked(&self.0.running.run);
        if run["running"] == true {
            close_rows(&mut run, "cut_off");
            run["running"] = json!(false);
            run["end"] = json!({"kind": "cut_off", "word": "", "by_step": null, "open": null});
        }
    }
}

/// What tells this home from another one, as far as the check knows it.
fn home_of(scan: &Value) -> Value {
    json!({"gateway": scan["gateway"], "ssid": scan["wifi_connection"]["ssid"], "id": scan["router"]["id"],
           "brand": scan["router"]["brand"], "network": scan["phone"]["network"],
           "key": router::key(scan["gateway"].as_str().unwrap_or_default(), &scan["router"])})
}

/// Whether this check's router is the one that the person gave the password for, as far as it can
/// be known. One that says which one it is proves it. If it never did, the phone must still be on
/// the same Wi-Fi: another router of this model can have the same address.
fn is_its_router(home: &Value, scan: &Value) -> bool {
    let here = home_of(scan);
    let [then, now] = [home, &here].map(|its| its["key"].as_str().unwrap_or_default());
    let known = |key: &str| home[key].is_string() && home[key] == here[key];
    let same_wifi = || known("network") || known("ssid");
    router::is_same(then, now) && if router::has_id(then) { router::has_id(now) } else { same_wifi() }
}

/// Whether this check was surely about another network. A router doesn't always say everything.
fn is_elsewhere(home: &Value, scan: &Value) -> bool {
    let here = home_of(scan);
    let names = [home["ssid"].as_str(), here["ssid"].as_str()].map(|name| name.map(a2_rules::family));
    let differ = |key: &str| home[key].is_string() && here[key].is_string() && home[key] != here[key];
    if home["id"].is_string() && home["id"] == here["id"] {
        return false; // The same router, over an access point with another name or after it got another address.
    }
    home["gateway"].is_string() && differ("gateway")
        || matches!(&names, [Some(a), Some(b)] if a != b)
        || differ("id")
        || differ("brand")
}

/// Why nothing can be said about that home from where the phone was in this check.
fn away_in(home: &Value, scan: &Value) -> Option<&'static str> {
    let phone = &scan["phone"];
    if phone["vpn"] == true {
        return Some(a3_fix::VPN_ON);
    }
    (phone["checked"] != "wifi" || is_elsewhere(home, scan)).then_some(a3_fix::OTHER_NETWORK)
}

/// A3's action for a step that changes or restarts something in the router.
fn router_action(step: &str) -> Option<&'static str> {
    let action = step.strip_prefix("do:")?;
    a3_fix::IN_ROUTER.into_iter().find(|its| *its == action)
}

/// Whether the latest job of this kind made the router restart.
fn has_restarted(cache: &Cache, action: &str) -> Result<bool, String> {
    Ok(cache.fixes(None, 20)?.iter().find(|fix| fix.action == action).is_some_and(a3_fix::has_restarted))
}

/// The steps that the run has done, oldest first. One that was left out wasn't done.
fn done_in(run: &Value) -> Vec<String> {
    let steps = run["steps"].as_array().into_iter().flatten();
    let all = steps.flat_map(|step| match step["picked"].as_array() {
        Some(picked) => picked.iter().collect(),
        None => vec![step],
    });
    let done = all.filter(|step| step["state"] != "waiting" && step["state"] != "skipped");
    done.filter_map(|step| step["id"].as_str().map(String::from)).collect()
}

/// Notes how far a step is, in its row.
fn mark(run: &mut Value, id: &str, state: &str, reason: &str) {
    let steps = run["steps"].as_array_mut().into_iter().flatten();
    for step in steps {
        let row = match step["picked"].as_array_mut() {
            Some(picked) => picked.iter_mut().rfind(|step| step["id"] == id),
            None => Some(step),
        };
        if let Some(row) = row.filter(|row| row["id"] == id) {
            (row["state"], row["reason"]) = (json!(state), json!(reason));
        }
    }
}

/// The row with the steps that were picked. It's always the last one.
fn picked_row(run: &mut Value) -> Option<&mut Value> {
    run["steps"].as_array_mut()?.last_mut()
}

/// Every step of the question that was waiting, or was cut off, won't come any more.
fn leave_out_the_rest(run: &mut Value, reason: &str) {
    for step in run["steps"].as_array_mut().into_iter().flatten().filter(|step| step["kind"] == "ready") {
        if ["waiting", "now"].iter().any(|state| step["state"] == *state) {
            (step["state"], step["reason"]) = (json!("skipped"), json!(reason));
        }
    }
}

/// The same for all rows, at the end of a run.
fn close_rows(run: &mut Value, kind: &str) {
    let reason = match kind {
        STOPPED => STOPPED,
        "cut_off" => a3_fix::CUT_OFF,
        _ => "",
    };
    leave_out_the_rest(run, reason);
    let Some(row) = picked_row(run) else { return };
    let mut states = vec![];
    for step in row["picked"].as_array_mut().into_iter().flatten() {
        if step["state"] == "now" {
            (step["state"], step["reason"]) = (json!("skipped"), json!(reason));
        }
        states.extend(step["state"].as_str().map(String::from));
    }
    let any = |state: &str| states.iter().any(|its| its == state);
    let state = if any("yes") {
        "yes"
    } else if any("no") {
        "no"
    } else {
        "skipped"
    };
    (row["state"], row["reason"]) = (json!(state), json!(if state == "skipped" { reason } else { "" }));
}

/// The first problem of the report, and A2's finding for it. A verdict can stand for a problem of
/// which A2 has none: then the missing internet counts.
fn first_finding(cache: &Cache, scan: &Scan) -> Result<Option<(Value, Value)>, String> {
    let report = cache.report(scan.id)?.unwrap_or_default();
    let first = &report["problems"][0];
    let id = first["finding_id"].clone();
    let findings = a3_fix::findings_of(cache, scan.id)?;
    let its = findings.iter().find(|f| f["finding_id"] == id);
    let finding = its.or(findings.iter().find(|f| f["rule_id"] == "internet_unreachable")).cloned();
    // Or only the person has seen it, for example that another device can't join.
    let told = || json!({"finding_id": id, "rule_id": first["rule_id"], "summary": first["title"]["en"]});
    let finding = finding.or_else(|| first["verdict"].is_object().then(told));
    Ok(finding.map(|finding| (id, finding)))
}

impl Manager {
    fn run_stopped(&self) -> bool {
        self.running.stop.load(Ordering::SeqCst)
    }

    fn is_running(&self) -> bool {
        locked(&self.running.run)["running"] == true
    }

    /// The command "auto_stop". It comes while the run is going on, and must not wait.
    fn stop_run(&self) {
        if self.is_running() {
            self.running.stop.store(true, Ordering::SeqCst);
        }
    }

    /// The latest run, also one from before the app was started. Null: there was none.
    fn latest_run(&self, cache: &Cache) -> Result<Value, String> {
        let run = locked(&self.running.run).clone();
        if run.is_null() { Ok(cache.kept(RUN)?.unwrap_or_default()) } else { Ok(run) }
    }

    /// The command "auto": asks once, and then works through the steps.
    fn auto_fix(&self, finding_id: &str) -> Done {
        let _busy = self.start()?;
        let cache = self.cache()?;
        let scan = cache.scans(1)?.pop().ok_or("there is no check yet".to_string())?;
        let report = cache.report(scan.id)?.unwrap_or_default();
        let first = &report["problems"][0];
        if first["finding_id"] != finding_id {
            return Err(Problem::from(format!("the latest check doesn't start with the problem {finding_id}")));
        }
        let mut run = self.plan_run(&cache, &scan, first)?;
        if run["can"] != true {
            let why = run["why"].as_str().unwrap_or_default();
            return Err(Problem { plain: a5_report::describe_no_run(why), technical: format!("no run: {why}") });
        }

        let found = &scan.discovery;
        let wants_key = run["steps"].as_array().into_iter().flatten().any(|step| step["kind"] == "ready");
        let saved = if wants_key { self.router_login(found) } else { None };
        // The run changes only what the question names.
        let channel = self.offers_for(&cache, &scan, first)?.iter().any(|offer| offer.action == a3_fix::WIFI_CHANNEL);
        run["channel"] = json!(wants_key && channel);
        let words = a5_report::describe_run_question(wants_key, channel);
        let login = wants_key.then(|| self.about_login(found, saved.is_some()));
        let question = json!({
            "type": "question", "kind": "auto", "undo": false, "finding_id": finding_id, "text": words["text"],
            "about": words["about"], "yes": words["yes"], "without": words["without"], "restart": login,
        });
        let answer = self.ask_for(question, wants_key, wants_key && saved.is_none());
        if !answer.yes {
            return Ok(());
        }
        let key = if answer.without { None } else { Manager::key_of(answer.typed, saved) };
        if key.is_none() {
            leave_out_the_rest(&mut run, WITHOUT);
        }
        let now = self.machine.now();
        (run["running"], run["started_at"]) = (json!(true), json!(now.to_rfc3339()));
        run["id"] = json!(format!("{}-{}", scan.id, now.timestamp_millis()));
        *locked(&self.running.run) = run.clone();
        let _run = Run(self);
        self.go_on(&cache, &mut run, key, None)
    }

    /// The run that is possible for this problem: its steps, and whether it makes sense at all
    /// (`can`), or `why` not. Null: there's no fault.
    fn plan_run(&self, cache: &Cache, scan: &Scan, first: &Value) -> Result<Value, String> {
        let Some(facts) = self.facts_of(cache, scan)? else { return Ok(Value::Null) };
        let unsure = first["rule_id"] == "phone_android_unsure";
        if first["verdict"].is_null() && !unsure || first["solved"] == true {
            return Ok(Value::Null);
        }
        // What an earlier run for this fault has waited for. A3's list knows what was repaired.
        let last = self.latest_run(cache)?;
        let same = last["place"].is_string() && last["place"] == json!(facts.place);
        let recent = same
            && last["scan_id"].as_i64().is_some_and(|id| id == scan.id || facts.past.checks.contains(&id))
            && last["started_at"].as_str().is_some_and(|at| within(at, &self.machine.now().to_rfc3339(), SAME_FAULT));
        let before: Vec<String> = if recent {
            let kept = last["before"].as_array().into_iter().flatten().filter_map(|step| step.as_str());
            let all = kept.map(String::from).chain(done_in(&last));
            all.filter(|step| step.starts_with("wait:")).collect()
        } else {
            vec![]
        };

        let mut offers: Vec<&str> = facts.offers.iter().map(|offer| offer.action).collect();
        offers.extend(self.can_look(cache, scan, first)?.then_some(a3_fix::LOOK_ROUTER));
        let steps = ai1_advisor::alone(&ai1_advisor::Situation { picked: &before, ..facts.situation(&offers) });
        // With what it sees there AI1 picks the steps in the router that come after it.
        let waiting = |step: &String| json!({"id": step, "kind": "ready", "state": "waiting", "reason": ""});
        let mut rows: Vec<Value> = steps.iter().filter(|step| *step == LOOK_ROUTER).map(waiting).collect();
        let rows_by_name = rows.len();
        rows.push(json!({"id": "ai", "kind": "ai", "state": "waiting", "reason": "", "picked": []}));

        let card = facts.verdict["card"].as_str().unwrap_or_default();
        let why = if ONLY_COMPANY.contains(&card) {
            Some("company")
        } else if NOT_ALONE.contains(&card) {
            Some("you")
        } else if away_in(&Value::Null, &scan.discovery).is_some() {
            Some("wifi")
        } else {
            (steps.len() < 2).then_some("done")
        };
        Ok(json!({
            "id": null, "finding_id": first["finding_id"], "can": why.is_none(), "why": why, "running": false,
            "by": self.picker_for(&steps, rows_by_name), "steps": rows, "end": null, "before": before, "place": facts.place,
            "home": home_of(&scan.discovery), "scans": [scan.id], "scan_id": scan.id, "answers": facts.answers,
            "started_at": null, "at": null, "seconds": 0, "changed": false, "restarted": null, "last_fix": null,
            "looked": null, "sent": false,
        }))
    }

    /// Whether the app may look inside this router for this problem.
    fn can_look(&self, cache: &Cache, scan: &Scan, first: &Value) -> Result<bool, String> {
        let blocked = a3_fix::blocked(cache, &scan.discovery)?;
        Ok(a3_fix::can_look(self.machine.os(), &first["verdict"], &scan.discovery, blocked))
    }

    /// Notes how far the run is, then tells the page. What isn't noted isn't done.
    fn save_run(&self, cache: &Cache, run: &mut Value) -> Result<(), String> {
        run["at"] = json!(self.machine.now().to_rfc3339());
        *locked(&self.running.run) = run.clone();
        cache.keep(RUN, run)?;
        self.show(json!({"type": "run", "run": self.run_page(run, true, &Value::Null)}));
        Ok(())
    }

    fn age_of(&self, run: &Value) -> chrono::TimeDelta {
        let start = run["started_at"].as_str().and_then(|at| DateTime::parse_from_rfc3339(at).ok());
        // A clock that was set back must not make it negative.
        start.map_or(chrono::TimeDelta::zero(), |start| {
            self.machine.now().signed_duration_since(start).max(chrono::TimeDelta::zero())
        })
    }

    /// Works through the steps until the fault is gone or nothing is left. `resumed`: a step that
    /// was watched to its end after the app was closed.
    fn go_on(&self, cache: &Cache, run: &mut Value, key: Option<RouterKey>, resumed: Option<(String, Did)>) -> Done {
        struct Awake(Box<dyn Computer>);
        impl Drop for Awake {
            fn drop(&mut self) {
                self.0.awake(false);
            }
        }
        let awake = Awake(self.machine.computer());
        let result = self.work_through(cache, run, key, resumed, &*awake.0);
        if result.is_err() && run["running"] == true {
            // The person hears how the last step ended even if nothing can be saved any more.
            let solved = run["solved_by"].as_str().map(String::from);
            let kind = if solved.is_some() { "solved" } else { "cut_off" };
            self.end_run(cache, run, kind, solved.as_deref().unwrap_or_default(), Value::Null);
        }
        result
    }

    fn work_through(
        &self,
        cache: &Cache,
        run: &mut Value,
        mut key: Option<RouterKey>,
        resumed: Option<(String, Did)>,
        computer: &dyn Computer,
    ) -> Done {
        if let Some((step, did)) = resumed
            && self.step_over(cache, run, &step, did)?
        {
            return Ok(());
        }
        loop {
            if self.run_stopped() {
                self.end_run(cache, run, STOPPED, "", Value::Null);
                return Ok(());
            }
            let scan = cache.scans(1)?.pop().ok_or("there is no check any more".to_string())?;
            let has_key = key.is_some() && is_its_router(&run["home"], &scan.discovery);
            let Some(step) = self.next_in_run(cache, run, &scan, has_key)? else {
                // Before the last word: after a job in the router its line may say something else.
                if run["sent"] == true && has_key && self.age_of(run) < RUN_LIMIT {
                    run["sent"] = json!(false);
                    self.look_inside(cache, run, &scan, &mut key)?;
                    continue;
                }
                let (kind, word, open) = self.what_is_left(cache, run, &scan)?;
                self.end_run(cache, run, kind, &word, open);
                return Ok(());
            };
            run["last_fix"] = json!(cache.fixes(None, 1)?.first().map(|fix| fix.id));
            mark(run, &step, "now", "");
            self.save_run(cache, run)?;
            computer.awake(true); // A3 lets the screen go off after a restart.
            let did = self.take_step(cache, run, &step, &scan, &mut key)?;
            if self.step_over(cache, run, &step, did)? {
                return Ok(());
            }
        }
    }

    /// What comes next: first what was asked for by name, then what AI1 picks. None: nothing is left,
    /// or it's enough.
    /// `has_key`: the person agreed to what the app does in the router, and its password is there.
    fn next_in_run(
        &self,
        cache: &Cache,
        run: &mut Value,
        scan: &Scan,
        has_key: bool,
    ) -> Result<Option<String>, String> {
        if done_in(run).len() >= RUN_STEPS || self.age_of(run) >= RUN_LIMIT {
            return Ok(None);
        }
        let mut ready = run["steps"].as_array().into_iter().flatten().filter(|step| step["kind"] == "ready");
        if let Some(step) = ready.find(|step| step["state"] == "waiting") {
            return Ok(step["id"].as_str().map(String::from));
        }
        let Some(facts) = self.facts_of(cache, scan)? else { return Ok(None) };
        if NOT_ALONE.iter().any(|card| facts.verdict["card"] == *card) {
            return Ok(None);
        }
        let may = |offer: &&a3_fix::Offer| {
            (has_key || !offer.needs_password) && (offer.action != a3_fix::WIFI_CHANNEL || run["channel"] == true)
        };
        let mut offers: Vec<&str> = facts.offers.iter().filter(may).map(|offer| offer.action).collect();
        let looks = has_key && self.can_look(cache, scan, &facts.first)?;
        offers.extend(looks.then_some(a3_fix::LOOK_ROUTER));
        let before = run["before"].as_array().into_iter().flatten().filter_map(|step| step.as_str().map(String::from));
        let picked: Vec<String> = before.chain(done_in(run)).collect();
        let quick = facts.quick || run["changed"] == true;
        let s = ai1_advisor::Situation { quick, picked: &picked, ..facts.situation(&offers) };
        let choices = ai1_advisor::alone(&s);
        if choices.len() < 2 {
            return Ok(None);
        }
        let by_model = self.picked_by_model(&s, &choices, true, &scan.discovery["router"]);
        self.note_picker(run, &choices, by_model.as_ref().map(|(model, _)| &**model));
        let pick = by_model.map(|(_, pick)| pick).or_else(|| ai1_advisor::pick_alone(&s, &choices));
        let Some(pick) = pick.filter(|pick| pick != ai1_advisor::NONE) else { return Ok(None) };
        if let Some(row) = picked_row(run) {
            row["state"] = json!("now");
            if let Some(all) = row["picked"].as_array_mut() {
                all.push(json!({"id": pick, "state": "now", "reason": ""}));
            }
        }
        Ok(Some(pick))
    }

    /// Does one step, through the same functions as the buttons.
    fn take_step(
        &self,
        cache: &Cache,
        run: &mut Value,
        step: &str,
        scan: &Scan,
        key: &mut Option<RouterKey>,
    ) -> Result<Did, Problem> {
        if step == FULL_CHECK {
            return Ok(Did { checked: self.check_in_run(run, false)?, ..Did::default() });
        }
        if step == LOOK_ROUTER {
            return self.look_inside(cache, run, scan, key);
        }
        let Some((id, finding)) = first_finding(cache, scan)? else { return Ok(Did::default()) };
        let (id, finding) = (&id, &finding);
        let stop = || self.run_stopped();
        let limit = |most: Duration| most.min((RUN_LIMIT - self.age_of(run)).to_std().unwrap_or_default());
        if let Some(action) = router_action(step) {
            let its = is_its_router(&run["home"], &scan.discovery);
            let Some(key) = key.as_ref().filter(|_| its) else { return Ok(Did::default()) };
            let _lock = self.start_changing()?;
            let (status, reason) = self.do_in_router(cache, finding, scan, action, key, &stop)?;
            return Ok(self.router_in_run(cache, run, id, &scan.discovery["gateway"], action, status, reason));
        }
        match step {
            "do:retest" => {
                let _lock = self.start_changing()?;
                let status = self.repair(cache, finding, &|_| false)?;
                let _ = self.report(scan.id);
                self.after_repair(scan.id, "retest", status);
                let (by_itself, works) = (status == Status::AlreadyGone, status == Status::Fixed);
                Ok(Did { works: works || by_itself, by_itself, changed: true, ..Did::default() })
            }
            WAIT_LINE | WAIT_ROUTER => {
                let now = &a5_report::describe_run_step(step, false)["now"];
                self.show(json!({"type": "repair", "finding_id": id, "text": now}));
                let computer = self.machine.computer();
                let engine = Engine { pc: computer.as_ref(), cache, ask: &|_| false, say: &|_| {}, stop: &stop };
                let mut did = Did::default();
                if step == WAIT_LINE {
                    did.works = matches!(engine.watch_line(finding, limit(a3_fix::LINE_LIMIT)), Check::Gone);
                } else {
                    did.changed = engine.watch_router(finding, &scan.discovery, limit(a3_fix::ROUTER_LIMIT));
                    did.reason = if did.changed { "back".into() } else { String::new() };
                }
                if !did.works && !did.changed && !stop() {
                    did.away = engine.is_away(&scan.discovery);
                }
                Ok(did)
            }
            other => Err(Problem::from(format!("a run can't do {other}"))),
        }
    }

    /// Looks inside the router and lets A2 judge anew with what it says. Without an answer, or with a
    /// password that it didn't take, the run goes on without the router.
    fn look_inside(
        &self,
        cache: &Cache,
        run: &mut Value,
        scan: &Scan,
        key: &mut Option<RouterKey>,
    ) -> Result<Did, Problem> {
        run["looked"] = Value::Null;
        self.write_look(cache, scan.id, &Value::Null)?;
        let found = &scan.discovery;
        // After a restart the verdict offers no other, but the router can still be asked.
        let may = router::can_look(&found["router"])
            && [None, Some("twice")].contains(&a3_fix::blocked(cache, found)?)
            && away_in(&run["home"], found).is_none()
            && is_its_router(&run["home"], found);
        let (Some(login), Some((_, finding)), true) = (key.as_ref(), first_finding(cache, scan)?, may) else {
            self.report(scan.id)?;
            return Ok(Did::default());
        };
        let stop = || self.run_stopped();
        let lock = self.start_changing()?;
        let job = |engine: &Engine, accepted: &dyn Fn()| engine.look_router(&finding, found, &login.login, accepted);
        let (told, taken) = self.with_key(cache, &finding, found, login, &stop, &job)?;
        drop(lock);
        let told = match told {
            Ok(told) => told,
            Err(reason) => {
                self.forget_wrong(found, login, reason);
                if !taken {
                    *key = None;
                }
                self.report(scan.id)?;
                let away = (reason == router::Trouble::Stopped.name())
                    .then(|| {
                        let computer = self.machine.computer();
                        let engine =
                            Engine { pc: computer.as_ref(), cache, ask: &|_| false, say: &|_| {}, stop: &stop };
                        engine.is_away(found)
                    })
                    .flatten();
                return Ok(Did { reason: reason.into(), away, ..Did::default() });
            }
        };
        let (looked, reason) = self.seen_there(&finding, found, &told);
        run["looked"] = looked;
        self.write_look(cache, scan.id, &run["looked"])?;
        self.report(scan.id)?;
        Ok(Did { reason: reason.into(), ..Did::default() })
    }

    /// What the router told, in A2's words, and the most important of them.
    fn seen_there(&self, finding: &Value, found: &Value, told: &Value) -> (Value, &'static str) {
        let names_down = finding["rule_id"] == "dns_not_resolving" && found["internet"]["reachable"] == true;
        // The servers that the router uses, except itself: that one is asked already.
        let its: Vec<String> =
            told["dns"].as_array().into_iter().flatten().filter_map(|ip| ip.as_str()).map(String::from).collect();
        let others: Vec<String> = its.into_iter().filter(|ip| found["gateway"] != **ip).collect();
        let answer =
            (names_down && !others.is_empty()).then(|| !self.machine.computer().working_dns(&others).is_empty());
        let mut seen = a2_rules::seen_inside(told, names_down, answer);
        seen.extend(more_inside(told).map(|word| (ROUTER_MORE, word)));
        let word = |question: &str| seen.iter().find(|(its, _)| *its == question).map(|(_, word)| *word);
        let reason = word(a2_rules::NAMES_INSIDE).or(word(a2_rules::LINE_INSIDE)).unwrap_or_default();
        (json!(seen.iter().copied().collect::<std::collections::BTreeMap<_, _>>()), reason)
    }

    /// Without internet, the app signs in to the router by itself and looks why, before it says what's wrong (Ammar,
    /// 2027-01-02). Only with a saved password whose owner knows that the app uses it, and it changes nothing.
    fn look_by_itself(&self, cache: &Cache, scan_id: i64) -> Result<(), String> {
        let Some(scan) = cache.scan(scan_id)?.filter(|_| self.on_phone() && !self.is_running()) else { return Ok(()) };
        let found = &scan.discovery;
        let Some((_, finding)) = first_finding(cache, &scan)? else { return Ok(()) };
        let broken = found["internet"]["reachable"] == false || finding["rule_id"] == "dns_not_resolving";
        if !broken || !a3_fix::may_look(self.machine.os(), found, a3_fix::blocked(cache, found)?) {
            return Ok(());
        }
        let Some(login) = self.login_for_itself(found) else { return Ok(()) };
        self.show(json!({"type": "check", "stage": "inside"}));
        let key = RouterKey { login, typed: false, remember: false };
        let _lock = self.start_changing()?;
        let stop = || self.closing.load(Ordering::SeqCst);
        let job = |engine: &Engine, accepted: &dyn Fn()| engine.look_router(&finding, found, &key.login, accepted);
        match self.with_key(cache, &finding, found, &key, &stop, &job)?.0 {
            Ok(told) => self.write_look(cache, scan_id, &self.seen_there(&finding, found, &told).0)?,
            Err(reason) => self.forget_wrong(found, &key, reason),
        }
        self.report(scan_id).map(|_| ())
    }

    /// Writes what was seen inside the router to a check, or takes it away.
    fn write_look(&self, cache: &Cache, scan_id: i64, looked: &Value) -> Result<(), String> {
        for question in [a2_rules::LINE_INSIDE, a2_rules::NAMES_INSIDE, a2_rules::DHCP_INSIDE, ROUTER_MORE] {
            cache.write_answer(scan_id, question, looked[question].as_str())?;
        }
        Ok(())
    }

    /// What a run has seen inside the router also counts for its next check, as long as it has sent
    /// nothing there since.
    fn keep_look(&self, cache: &Cache, scan_id: i64, scan: &Value) -> Result<(), String> {
        let run = locked(&self.running.run).clone();
        let here = run["running"] == true && away_in(&run["home"], scan).is_none();
        if here && run["looked"].is_object() { self.write_look(cache, scan_id, &run["looked"]) } else { Ok(()) }
    }

    /// A whole check, or a quick one that only looks whether it works now. False: it was stopped.
    fn check_in_run(&self, run: &mut Value, quick: bool) -> Result<bool, Problem> {
        let newest = || Ok::<_, String>(self.cache()?.scan_times(1)?.pop().map(|(id, _)| id));
        let before = newest()?;
        self.check_now(quick, false, None, run["restarted"].as_str())?;
        let after = newest()?.filter(|id| Some(*id) != before);
        if let (Some(id), Some(scans)) = (after, run["scans"].as_array_mut()) {
            scans.push(json!(id));
            (run["scan_id"], run["changed"]) = (json!(id), json!(false));
            *locked(&self.running.run) = run.clone();
        }
        Ok(after.is_some())
    }

    /// Notes a job in the router like the one of the button, and says what it means for the run.
    #[allow(clippy::too_many_arguments)]
    fn router_in_run(
        &self,
        cache: &Cache,
        run: &mut Value,
        finding_id: &Value,
        gateway: &Value,
        action: &str,
        status: Status,
        reason: &str,
    ) -> Did {
        // If the disk is full, saving the run fails next, and says so.
        let _ = self.note_router(cache, finding_id, action, status, reason);
        let by_itself = status == Status::AlreadyGone;
        let nothing = [Status::Failed, Status::AlreadyGone, Status::NeedsYes];
        let sent = !nothing.contains(&status);
        if sent {
            (run["looked"], run["sent"]) = (Value::Null, json!(true));
        }
        if sent && reason != a3_fix::WORKS && has_restarted(cache, action).unwrap_or(false) {
            run["restarted"] = gateway.clone();
        }
        Did {
            works: by_itself || WORKS_AGAIN.contains(&reason),
            by_itself,
            // It may have stopped because the problem had changed.
            changed: sent || reason == router::Trouble::Stopped.name(),
            checked: false,
            reason: reason.into(),
            away: [a3_fix::OTHER_NETWORK, a3_fix::VPN_ON].into_iter().find(|away| *away == reason),
        }
    }

    /// Whether the fault is gone: the last check was at home, found internet and no fault.
    fn is_solved(&self, cache: &Cache, run: &Value, scan: &Scan) -> Result<bool, String> {
        let report = cache.report(scan.id)?.unwrap_or_default();
        let gone = !a3_fix::findings_of(cache, scan.id)?.iter().any(|f| f["finding_id"] == run["finding_id"]);
        let works = scan.discovery["internet"]["reachable"] == true && report["problems"][0]["verdict"].is_null();
        Ok(gone && works && away_in(&run["home"], &scan.discovery).is_none())
    }

    /// Looks what the step changed, and ends the run if that was the last one. Returns whether it did.
    fn step_over(&self, cache: &Cache, run: &mut Value, step: &str, did: Did) -> Result<bool, Problem> {
        let in_router = router_action(step).is_some();
        let solved_by = match &did {
            // Nobody did anything.
            Did { by_itself: true, .. } => "",
            _ if in_router && ![a3_fix::SOLVED, a3_fix::LINE_BACK, a3_fix::CHANNEL_BETTER].contains(&&*did.reason) => {
                "works"
            }
            _ => step,
        };
        // A look solves nothing, but it can succeed.
        let seen = step == LOOK_ROUTER && run["looked"].is_object();
        mark(run, step, if did.works || seen { "yes" } else { "no" }, &did.reason);
        run["changed"] = json!(did.changed || run["changed"] == true && !did.checked);
        run["solved_by"] = if did.works { json!(solved_by) } else { Value::Null };

        let mut checked = did.checked;
        let whole_is_over = done_in(run).iter().any(|done| done == FULL_CHECK);
        if !checked && !self.run_stopped() && did.away.is_none() && (did.works || did.changed && whole_is_over) {
            checked = self.check_in_run(run, true)?;
        }
        let scan = cache.scans(1)?.pop().ok_or("there is no check any more".to_string())?;
        // If the person stopped before the check, what A3 has seen counts.
        let solved = if checked { self.is_solved(cache, run, &scan)? } else { did.works };
        if solved {
            // A step that only came at the right moment didn't do it.
            mark(run, step, if did.by_itself { "skipped" } else { "yes" }, &did.reason);
            run["solved_by"] = if did.by_itself { Value::Null } else { json!(step) };
            self.end_run(cache, run, "solved", solved_by, Value::Null);
            return Ok(true);
        }
        run["solved_by"] = Value::Null;
        if did.works {
            mark(run, step, "no", ""); // It looked so for a moment.
        }
        if self.run_stopped() {
            // What was sent to the router can't be taken back.
            let quick = [a3_fix::WIFI_CHANNEL, a3_fix::ROUTER_DHCP];
            let restarts = router_action(step).is_some_and(|action| !quick.contains(&action));
            let sent = restarts && did.changed && did.reason == a3_fix::CUT_OFF;
            if sent {
                mark(run, step, "no", STILL_RESTARTING);
            } else if !did.changed && !did.checked && !seen && (!in_router || did.reason == a3_fix::CUT_OFF) {
                mark(run, step, "skipped", STOPPED);
            }
            self.end_run(cache, run, STOPPED, if sent { STILL_RESTARTING } else { "" }, Value::Null);
            return Ok(true);
        }
        let away = did.away.or(if checked { away_in(&run["home"], &scan.discovery) } else { None });
        if let Some(away) = away {
            self.end_run(cache, run, "cut_off", away, Value::Null);
            return Ok(true);
        }
        Ok(false)
    }

    /// What is left for the person when the app can do no more: the kind of end, the word for A5, and
    /// the one thing that the page opens. It's AI1's pick from everything there is, or what the
    /// verdict says.
    fn what_is_left(&self, cache: &Cache, run: &Value, scan: &Scan) -> Result<(&'static str, String, Value), String> {
        *locked(&self.running.run) = run.clone(); // So that its checks don't count as the person's tries.
        let advice = self.next_step(cache, scan)?;
        let report = cache.report(scan.id)?.unwrap_or_default();
        let (first, verdict) = (&report["problems"][0], cache.verdict(scan.id)?.unwrap_or_default());
        let mut pick = advice["pick"].clone();
        let mut tell = advice["tell"].clone();
        if advice.is_null() {
            let question = &verdict["question"];
            pick = question.as_str().map_or(Value::Null, |question| json!(format!("ask:{question}")));
            let only_they = ["company", "mobile"].iter().any(|who| verdict["who"] == *who);
            tell = if pick.is_null() && only_they { verdict["tell"].clone() } else { Value::Null };
        } else if let Some(card) = pick.as_str().and_then(|pick| pick.strip_prefix("card:")) {
            // With a loose wire the person looks first, and only then calls.
            let who = a2_rules::nearly(&self.signs_now(cache, scan)?);
            let who = who.iter().find(|its| its["id"] == card).map(|its| its["who"].clone()).unwrap_or_default();
            if who != "company" && who != "mobile" {
                tell = Value::Null;
            }
        }
        let called = tell == "company" || tell == "mobile";
        let view = match pick.as_str() {
            _ if called => "message",
            Some(pick) if pick.starts_with("ask:") => "question",
            _ => "guide",
        };
        let open = json!({"view": view, "finding_id": first["finding_id"], "pick": pick, "tell": tell});
        let word = tell.as_str().unwrap_or_default().to_string();
        Ok((if called { "company" } else { "only_you" }, word, open))
    }

    fn signs_now(&self, cache: &Cache, scan: &Scan) -> Result<Vec<String>, String> {
        Ok(a2_rules::signs_of(&scan.discovery, &cache.answers(scan.id)?, &usual_wifi(cache, scan)?))
    }

    /// Ends the run, whatever can still be saved of it.
    fn end_run(&self, cache: &Cache, run: &mut Value, kind: &str, word: &str, open: Value) {
        close_rows(run, kind);
        if run["model_picked"] != true {
            run["by"] = json!(ai1_advisor::PICKER);
        }
        let by_step = if kind == "solved" { run["solved_by"].clone() } else { Value::Null };
        run["end"] =
            json!({"kind": kind, "word": word, "by_step": by_step.as_str().filter(|by| !by.is_empty()), "open": open});
        run["running"] = json!(false);
        run["seconds"] = json!(self.age_of(run).num_seconds());
        run["at"] = json!(self.machine.now().to_rfc3339());
        if let Some(id) = run["scan_id"].as_i64() {
            run["answers"] = cache.answers(id).unwrap_or_default();
        }
        *locked(&self.running.run) = run.clone();
        let _ = cache.keep(RUN, run);
        if let Some(id) = run["scan_id"].as_i64() {
            self.aside(|| self.advise(id)); // What to try next, which waited for this.
        }
        self.show(json!({"type": "run", "run": self.run_page(run, false, &Value::Null)}));
    }

    /// Looks for a run that the end of the app cut off. A young one goes on in `resume`.
    fn find_cut_off_run(&self, cache: &Cache) -> Result<(), String> {
        let Some(mut run) = cache.kept(RUN)?.filter(|run| run["running"] == true) else { return Ok(()) };
        let now = self.machine.now().to_rfc3339();
        let young = run["at"].as_str().is_some_and(|at| within(at, &now, RUN_AGE));
        if young || locked(&self.unfinished).is_some() {
            *locked(&self.notice) = None; // The run itself says it.
            *locked(&self.running.cut_off) = Some(run);
        } else {
            run["scan_id"] = json!(cache.scan_times(1)?.pop().map(|(id, _)| id));
            self.end_run(cache, &mut run, "cut_off", "", Value::Null);
        }
        Ok(())
    }

    /// Goes on with a run after the app was closed in the middle. The password is gone, so nothing is
    /// sent to the router any more. `fix` is a restart that is still going on.
    fn resume_run(&self, mut run: Value, fix: Option<Fix>) -> Done {
        let _run = Run(self);
        let cache = self.cache()?;
        // The app may have ended between a check and the next note about the run.
        if let Some((id, _)) = cache.scan_times(1)?.pop()
            && run["scan_id"] != id
            && let Some(scans) = run["scans"].as_array_mut()
        {
            scans.push(json!(id));
            run["scan_id"] = json!(id);
        }
        // The step that was going on in the router, if any.
        let steps = run["steps"].as_array().into_iter().flatten();
        let all = steps.flat_map(|step| std::iter::once(step).chain(step["picked"].as_array().into_iter().flatten()));
        let cut_off = all.filter(|step| step["state"] == "now").find_map(|step| router_action(step["id"].as_str()?));
        let resumed = if let Some(action) = cut_off {
            let last = run["last_fix"].as_i64();
            let its = |fix: &Fix| fix.action == action && last.is_none_or(|last| fix.id > last);
            match fix {
                Some(fix) => {
                    let _lock = self.start_changing()?;
                    let (status, reason) = self.watch_again(&cache, &fix, &|| self.run_stopped());
                    let (id, gateway) = (json!(fix.finding_id), fix.details["gateway"].clone());
                    Some(self.router_in_run(&cache, &mut run, &id, &gateway, action, status, reason))
                }
                // It was over, and only the run didn't know it yet.
                None => cache.fixes(None, 20)?.into_iter().find(its).and_then(|fix| {
                    let status = [
                        Status::Fixed,
                        Status::NoHelp,
                        Status::Unconfirmed,
                        Status::Failed,
                        Status::RolledBack,
                        Status::UndoFailed,
                    ];
                    // The app put the earlier DNS back, and was closed before it could say so.
                    let status = if fix.status == "undone" {
                        Status::NoHelp
                    } else {
                        status.into_iter().find(|status| status.name() == fix.status)?
                    };
                    let reason = fix.details["reason"].as_str()?;
                    let never_sent = status == Status::Failed && reason == a3_fix::CUT_OFF;
                    let (id, gateway) = (json!(fix.finding_id), fix.details["gateway"].clone());
                    (!never_sent).then(|| self.router_in_run(&cache, &mut run, &id, &gateway, action, status, reason))
                }),
            }
        } else {
            None
        };
        let resumed = resumed.zip(cut_off).map(|(did, action)| (format!("do:{action}"), did));
        if let Some((step, _)) = &resumed {
            mark(&mut run, step, "no", "");
        }
        // A wait or a check starts over, if AI1 still wants it. So does nothing in the router.
        if let Some(row) = picked_row(&mut run)
            && let Some(picked) = row["picked"].as_array_mut()
        {
            picked.retain(|step| step["state"] != "now");
        }
        leave_out_the_rest(&mut run, NOT_SENT);
        self.go_on(&cache, &mut run, None, resumed)
    }

    /// `run` in the state: the one that is going on, or the last one as long as the report is still the
    /// one it ended with, or else what a run would do. Null: there's no fault, so none is offered.
    fn run_for_page(&self, cache: &Cache) -> Result<Value, String> {
        if self.is_running() {
            let run = locked(&self.running.run).clone();
            return Ok(self.run_page(&run, true, &Value::Null));
        }
        let Some(scan) = cache.scans(1)?.pop() else { return Ok(Value::Null) };
        let report = cache.report(scan.id)?.unwrap_or_default();
        let plan = self.plan_run(cache, &scan, &report["problems"][0])?;
        let last = self.latest_run(cache)?;
        let is_its =
            last["scan_id"] == scan.id && last["end"].is_object() && last["answers"] == cache.answers(scan.id)?;
        let run = if is_its { &last } else { &plan };
        Ok(if run.is_null() { Value::Null } else { self.run_page(run, plan["can"] == true, &plan["why"]) })
    }

    /// A run with A5's words, as the page gets it.
    fn run_page(&self, run: &Value, can: bool, why: &Value) -> Value {
        let by_model = run["by"] != ai1_advisor::PICKER;
        let word = |value: &Value| value.as_str().unwrap_or_default().to_string();
        let row = |step: &Value| {
            let (id, state, reason) = (word(&step["id"]), word(&step["state"]), word(&step["reason"]));
            let mut row = a5_report::describe_run_step(&id, by_model);
            row["said"] = json!(a5_report::describe_run_said(&id, &state, &reason));
            (row["id"], row["state"]) = (json!(id), json!(state));
            row
        };
        let steps = run["steps"].as_array().into_iter().flatten().map(|step| {
            let mut its = row(step);
            its["kind"] = step["kind"].clone();
            if let Some(picked) = step["picked"].as_array() {
                its["picked"] = json!(picked.iter().map(row).collect::<Vec<_>>());
            } else if let Some(action) = its["id"].as_str().and_then(|id| id.strip_prefix("do:")) {
                its["id"] = json!(action);
            }
            its
        });
        let end = &run["end"];
        let end = end.is_object().then(|| {
            json!({"kind": end["kind"], "text": a5_report::describe_run_end(&word(&end["kind"]), &word(&end["word"])),
                   "by_step": end["by_step"], "open": end["open"]})
        });
        let running = run["running"] == true;
        let since = if running { self.age_of(run).num_seconds() } else { run["seconds"].as_i64().unwrap_or(0) };
        json!({
            "id": run["id"], "finding_id": run["finding_id"], "can": can,
            "why": why.as_str().map(a5_report::describe_no_run), "running": running, "since_s": since,
            "by": run["by"], "steps": steps.collect::<Vec<_>>(), "end": end,
        })
    }
}

// ---- The internet company ----
// Its name, from the home's address on the internet (isp.rs) or from the person, whose word
// always wins. It's kept for each network, and never goes into a case: what a person typed
// could name a street.

/// What this part has to remember while the app runs: nothing, all of it is in A6.
#[derive(Default)]
struct Company {}

/// Of so many networks the company is kept.
const COMPANIES_KEPT: usize = 10;
/// In place of a company's id: the person says that it's another one, and not which.
const ANOTHER_COMPANY: &str = "another";

impl Manager {
    /// A check was saved. It comes before the report, which can name the company.
    fn company_after_check(&self, cache: &Cache, scan_id: i64, scan: &Value) -> Result<(), String> {
        let phone = &scan["phone"];
        let hotspot = phone["metered"] == true || scan["gateway"] == "172.20.10.1"; // An iPhone's.
        let at_home = phone["checked"] == "wifi"
            && phone["vpn"] == false
            && !hotspot
            && scan["internet"]["reachable"] == true
            && scan["captive_portal"]["portal_detected"] != true;
        let public = |value: &Value| value.as_str().and_then(|ip| ip.parse().ok()).filter(|ip| isp::is_public(*ip));
        // The router's own word can be wrong, so it only counts if nobody else says anything.
        let address = public(&scan["nat_type"]["public_ip"]).or_else(|| public(&scan["upnp_gateway"]["external_ip"]));
        if let (true, Some(address), Some(place)) = (at_home, address, self.company_place(cache, scan_id)?) {
            let mut all = cache.kept("isp")?.filter(Value::is_object).unwrap_or_else(|| json!({}));
            let id = isp::name_of(address).map(|company| company.id.as_str());
            let said = all[&place]["said"].clone();
            keep_company(
                cache,
                &mut all,
                place,
                json!({"id": id, "said": said, "at": self.machine.now().to_rfc3339()}),
            )?;
        }
        self.name_for_report(cache, scan_id)
    }

    /// The network that a check was about, if it's one at home. None for mobile data.
    fn company_place(&self, cache: &Cache, scan_id: i64) -> Result<Option<String>, String> {
        let Some(scan) = cache.scan(scan_id)? else { return Ok(None) };
        let (answers, usual) = (cache.answers(scan_id)?, usual_wifi(cache, &scan)?);
        Ok(place_of(cache, &scan.discovery, &answers, &usual)?.filter(|place| place != "mobile"))
    }

    /// What A5 needs for the ready message of this check.
    fn name_for_report(&self, cache: &Cache, scan_id: i64) -> Result<(), String> {
        let all = cache.kept("isp")?.unwrap_or_default();
        let name = self.company_place(cache, scan_id)?.and_then(|place| company_name(&all[&place]));
        cache.keep("isp_name", &json!({"scan_id": scan_id, "name": name.map(|(name, _)| name)}))
    }

    /// The command "isp": the person says which company it is, or takes that back.
    /// `id`: one of the table, `another`, or null. Or `name`: as they typed it.
    fn company_command(&self, command: &Value) -> Done {
        let said = match (&command["id"], &command["name"]) {
            (Value::Null, Value::Null) => Value::Null,
            (Value::Null, Value::String(name)) => match isp::clean_name(name) {
                Some(name) => json!({"name": name}),
                None => return Err(Problem::from("the name has no letters".to_string())),
            },
            (Value::String(id), Value::Null) if id == ANOTHER_COMPANY || isp::company(id).is_some() => {
                json!({"id": id})
            }
            _ => return Err(Problem::from("no such company".to_string())),
        };
        let cache = self.cache()?;
        let Some((scan_id, _)) = cache.scan_times(1)?.pop() else { return Ok(()) };
        let Some(place) = self.company_place(&cache, scan_id)? else {
            return Err(Problem::from("the last check wasn't about a network at home".to_string()));
        };
        let mut all = cache.kept("isp")?.filter(Value::is_object).unwrap_or_else(|| json!({}));
        let id = all[&place]["id"].clone();
        keep_company(&cache, &mut all, place, json!({"id": id, "said": said, "at": self.machine.now().to_rfc3339()}))?;
        self.name_for_report(&cache, scan_id)?;
        // A check that's going on writes its own report.
        if !self.busy.load(Ordering::SeqCst) {
            self.report_again(&cache)?
        }
        Ok(())
    }

    /// `isp` in the state: {"name":{}|null,"from":"person"|"address"|null,"choices":[{"id","en","ar"}]}.
    /// Null: the last check wasn't about a network at home.
    fn company_for_page(&self, cache: &Cache) -> Result<Value, String> {
        let Some((scan_id, _)) = cache.scan_times(1)?.pop() else { return Ok(Value::Null) };
        let Some(place) = self.company_place(cache, scan_id)? else { return Ok(Value::Null) };
        let entry = cache.kept("isp")?.unwrap_or_default()[&place].clone();
        let name = company_name(&entry);
        let from = if entry["said"].is_object() { Some("person") } else { name.as_ref().map(|(_, from)| *from) };
        let choice = |c: &isp::Company| json!({"id": c.id, "en": c.en, "ar": c.ar});
        let choices: Vec<Value> = isp::companies().iter().map(choice).collect();
        Ok(json!({"name": name.map(|(name, _)| name), "from": from, "choices": choices}))
    }
}

/// The name that goes with an entry of "isp" in A6, and who says so. The person's word wins,
/// also if it's only "another one".
fn company_name(entry: &Value) -> Option<(Value, &'static str)> {
    let known = |id: &Value| {
        let company = isp::company(id.as_str()?)?;
        Some(json!({"en": company.en, "ar": company.ar}))
    };
    let said = &entry["said"];
    if said.is_object() {
        let typed = said["name"].as_str().map(|name| json!({"en": name, "ar": name}));
        return typed.or_else(|| known(&said["id"])).map(|name| (name, "person"));
    }
    known(&entry["id"]).map(|name| (name, "address"))
}

/// Two homes turned out to be one: what the person said about the company goes with them.
fn one_home(cache: &Cache, old: &str, home: &str) -> Result<(), String> {
    let mut all = cache.kept("isp")?.filter(Value::is_object).unwrap_or_else(|| json!({}));
    let Some(entry) = all.as_object_mut().and_then(|all| all.remove(old)) else { return Ok(()) };
    let its = &all[home];
    let keep = if its["said"].is_null() && !entry["said"].is_null() || its.is_null() { entry } else { its.clone() };
    keep_company(cache, &mut all, home.into(), keep)
}

/// Writes one network's entry into A6, and lets the oldest ones go.
fn keep_company(cache: &Cache, all: &mut Value, place: String, entry: Value) -> Result<(), String> {
    all[&place] = entry;
    let places = all.as_object_mut().ok_or("the companies aren't an object")?;
    while places.len() > COMPANIES_KEPT {
        let age = |(name, entry): &(&String, &Value)| (**name != place, entry["at"].as_str().map(String::from));
        // Never the one that was just written: the clock can have been wrong before.
        let others = places.iter().filter(|one| age(one).0);
        let Some(oldest) = others.min_by_key(|one| age(one).1).map(|(name, _)| name.clone()) else { break };
        places.remove(&oldest);
    }
    cache.keep("isp", all)
}

// ---- The model ----
// A model on the phone can pick AI1's next step in place of the rule, but only during an auto fix
// run, and only from the list that the rules made. It's loaded by itself after the first check, over a
// Wi-Fi that costs nothing (Ammar, 2027-01-02: "it must not be optional"). The rules stay the safety net:
// no model, no answer, a strange one or a late one means that the rule picks.

use a7_sync::{Trouble, model, packs};

/// What is kept of it in A6: {"id": the model for this phone, "want": whether it's to be loaded or tried,
/// "any": also over a connection that costs something, "ready": it passed its trial, "why": "too_slow" or
/// "broken", "because": "slow", "memory" or "failed", "said": the library's own words for it, "failures":
/// answers in a row that didn't come, "trials": trials after such failures, "deaths": how often its process
/// ended during a trial, "wrong": files that weren't the right one, "slow": the models that don't work
/// here, "took_s": how long its second answer took}.
const AI: &str = "ai";
/// So many questions in a row without an answer, and it has to pass its trial again.
const MOST_FAILURES: u64 = 3;
/// So often the process may end during a trial. Android does that when other apps need the memory.
const MOST_DEATHS: u64 = 3;
/// So long the app waits for a connection or for memory while it isn't on the screen.
const WAIT_MOST: Duration = Duration::from_secs(10 * 60);
/// How soon a download looks again whether it can go on.
const LOOK_AGAIN: Duration = Duration::from_millis(if cfg!(test) { 100 } else { 10_000 });
/// At most so often the page hears how far it is.
const TELL_AGAIN: Duration = Duration::from_millis(if cfg!(test) { 0 } else { 1000 });

/// What this part has to remember while the app runs.
#[derive(Default)]
struct Thinking {
    /// Wakes the thread that loads the model.
    bell: Mutex<Option<Sender<()>>>,
    /// The app isn't on the screen.
    left: AtomicBool,
    /// Android lets it go on nevertheless.
    stays: AtomicBool,
    /// Since when it waits for something.
    waiting: Mutex<Option<Instant>>,
    /// The person said stop, until the thread has seen it.
    pause: AtomicBool,
    /// Held while `AI` is read, changed and saved.
    noting: Mutex<()>,
    /// What the thread does now ("getting", "checking", "trying"), and a word for what it waits for.
    doing: Mutex<(&'static str, &'static str)>,
    /// One question at a time.
    asking: Mutex<()>,
    /// The model is in the memory of the other process.
    loaded: AtomicBool,
    /// What it picked for the person in the last check: the check, the choices, the model and the pick.
    picked: Mutex<Option<Picked>>,
}

type Picked = (i64, Vec<String>, String, String);

/// What came of a question to the model.
enum Said {
    /// The word it answered, and the seconds it took, without loading.
    Word(String, f64),
    /// It took too long.
    Late,
    /// The process has ended.
    Died,
    /// What the library says went wrong.
    Failed(String),
    /// Something else comes first, which isn't the model's fault.
    Stopped,
}

/// How a trial ended.
enum Trial {
    /// It works, and the second answer took so many seconds.
    Passed(f64),
    Late,
    Died,
    Failed(String),
    Stopped,
}

impl Manager {
    /// Starts the thread that loads a model, if this phone can have one.
    fn start_thinking(self: &Arc<Self>) -> Result<(), String> {
        if self.machine.strength().is_none_or(|strength| strength["library"].is_null()) {
            return Ok(());
        }
        let cache = self.cache()?;
        let kept = cache.kept(AI)?.unwrap_or_default();
        // A newer app can have another one, or none any more.
        if kept["id"].is_string() && self.chosen(&kept).is_none() {
            model::remove(&self.folder)?;
            cache.keep(AI, &json!({"slow": kept["slow"]}))?;
        }
        // There may be more memory today.
        if kept["because"] == "memory" {
            self.note_model(Self::try_again)?;
        }
        let (bell, rings) = channel();
        let _ = bell.send(()); // One that was being loaded goes on by itself.
        *locked(&self.thinking.bell) = Some(bell);
        let manager = Arc::downgrade(self);
        std::thread::spawn(move || {
            let mut again = false;
            loop {
                let rang = if again { rings.recv_timeout(LOOK_AGAIN) } else { rings.recv().map_err(Into::into) };
                let Some(manager) = manager.upgrade().filter(|_| rang != Err(RecvTimeoutError::Disconnected)) else {
                    return;
                };
                rings.try_iter().for_each(drop);
                again = manager.aside(|| {
                    manager.choose_model()?;
                    manager.get_model()
                });
                again = manager.stay_or_not(again);
            }
        });
        Ok(())
    }

    fn ring_for_model(&self) {
        if let Some(bell) = &*locked(&self.thinking.bell) {
            let _ = bell.send(());
        }
    }

    /// The app was left. If Android lets it, the loading and the trial go on. Otherwise a part that is being
    /// loaded ends, and the memory gets free.
    fn stop_model(&self) -> Result<(), String> {
        self.thinking.left.store(true, Ordering::SeqCst);
        if !self.thinking.stays.load(Ordering::SeqCst) || locked(&self.thinking.doing).0 != "trying" {
            self.unload_model();
        }
        Ok(())
    }

    fn go_on_with_model(&self) -> Result<(), String> {
        if self.thinking.left.swap(false, Ordering::SeqCst) {
            *locked(&self.thinking.waiting) = None;
            self.ring_for_model();
        }
        Ok(())
    }

    /// Nothing may go on any more: the person said stop, or the app was left and Android doesn't let it.
    fn model_stops(&self) -> bool {
        let thinking = &self.thinking;
        thinking.pause.load(Ordering::SeqCst)
            || thinking.left.load(Ordering::SeqCst) && !thinking.stays.load(Ordering::SeqCst)
    }

    /// Asks Android to let the app go on when it's left, and says in the notice what it does.
    fn stay(&self, ai: &Value) {
        let arabic = self.settings()["lang"] == "ar";
        let size = |mb: &Value| {
            let gb = mb.as_f64().unwrap_or(0.0) / 1000.0;
            if arabic { format!("{gb:.1} غيغابايت") } else { format!("{gb:.1} GB") }
        };
        let say = |en: &str, ar: &str| if arabic { ar.to_string() } else { en.to_string() };
        let (have, all) = (size(&ai["have_mb"]), size(&ai["size_mb"]));
        let percent = 100 * ai["have_mb"].as_u64().unwrap_or(0) / ai["size_mb"].as_u64().unwrap_or(0).max(1);
        let (text, percent) = match (ai["state"].as_str().unwrap_or_default(), ai["why"].as_str()) {
            (_, Some("wifi")) => (say("Waiting for Wi-Fi", "بانتظار الواي فاي"), Value::Null),
            (_, Some("offline")) => (say("Waiting for the internet", "بانتظار الإنترنت"), Value::Null),
            ("loaded", _) => (say("Waiting for free memory", "بانتظار ذاكرة فارغة"), Value::Null),
            ("getting", _) => (say(&format!("{have} of {all}"), &format!("{have} من {all}")), json!(percent)),
            _ => (say("Testing it on this phone", "جارٍ تجربته على هذا الهاتف"), Value::Null),
        };
        let title = say("The AI is being loaded", "جارٍ تنزيل الذكاء الاصطناعي");
        let stays = self.machine.background(Some(&json!({"title": title, "text": text, "percent": percent})));
        self.thinking.stays.store(stays, Ordering::SeqCst);
    }

    /// After each turn of the thread. `again`: it waits for something and wants to look again soon. Returns
    /// whether it may.
    fn stay_or_not(&self, again: bool) -> bool {
        let thinking = &self.thinking;
        let since = {
            let mut waiting = locked(&thinking.waiting);
            *waiting = again.then(|| waiting.unwrap_or_else(Instant::now));
            *waiting
        };
        if thinking.stays.load(Ordering::SeqCst) {
            if since.is_some_and(|since| since.elapsed() < WAIT_MOST) {
                self.stay(&self.aside(|| self.ai_for_page(&self.cache()?)));
            } else {
                let works = self.model_in_use().is_some() && thinking.left.load(Ordering::SeqCst);
                let arabic = self.settings()["lang"] == "ar";
                let (title, text) = if arabic {
                    ("تم تنزيل الذكاء الاصطناعي بنجاح", "وقد أجاب عن سؤالي التجربة على هذا الهاتف.")
                } else {
                    ("The AI loaded successfully", "It answered both test questions on this phone.")
                };
                let over = json!({"title": title, "text": text, "percent": null, "over": true});
                thinking.stays.store(false, Ordering::SeqCst);
                self.machine.background(works.then_some(&over));
            }
        }
        again && !self.model_stops()
    }

    fn unload_model(&self) {
        if self.thinking.loaded.swap(false, Ordering::SeqCst) {
            self.machine.stop_thinking();
        }
    }

    /// Changes what is kept of the model.
    fn note_model(&self, change: impl FnOnce(&mut Value)) -> Result<(), String> {
        let _one = locked(&self.thinking.noting);
        let cache = self.cache()?;
        let mut kept = cache.kept(AI)?.filter(Value::is_object).unwrap_or_else(|| json!({}));
        change(&mut kept);
        cache.keep(AI, &kept)
    }

    /// The model that the person wanted, if this app still offers it.
    fn chosen(&self, kept: &Value) -> Option<model::Model> {
        let fine = |m: &model::Model| kept["id"] == *m.id && m.is_complete() && m.is_shown();
        model::all(&self.folder).into_iter().find(fine)
    }

    /// The model for this phone, without those that were too slow here.
    fn model_to_offer(&self, kept: &Value, strength: &Value) -> Option<model::Model> {
        let mut all = model::all(&self.folder);
        all.retain(|m| !kept["slow"].as_array().into_iter().flatten().any(|slow| *slow == *m.id));
        model::best_for(strength, &all).cloned()
    }

    /// It doesn't work on this phone.
    fn give_up(kept: &mut Value, because: &str, said: &str) {
        (kept["want"], kept["why"]) = (json!(false), json!("too_slow"));
        (kept["because"], kept["said"]) = (json!(because), json!(said));
        let mut slow = kept["slow"].as_array().cloned().unwrap_or_default();
        slow.push(kept["id"].clone());
        kept["slow"] = json!(slow);
    }

    fn try_again(kept: &mut Value) {
        for key in ["why", "because", "said", "slow", "wrong", "deaths", "failures", "trials"] {
            kept[key] = Value::Null;
        }
        kept["want"] = json!(true);
    }

    /// The best model for this phone, after the first check: that says whether the network needs a proxy, and comes
    /// after the greeting. If one doesn't work here, the next smaller one.
    fn choose_model(&self) -> Result<(), String> {
        let cache = self.cache()?;
        let kept = cache.kept(AI)?.unwrap_or_default();
        let fails = kept["why"] == "too_slow";
        if self.chosen(&kept).is_some() && !fails || cache.scan_times(1)?.is_empty() {
            return Ok(());
        }
        let strength = self.machine.strength().unwrap_or_default();
        let Some(m) = self.model_to_offer(&kept, &strength) else { return Ok(()) };
        model::remove(&self.folder)?;
        self.note_model(|kept| *kept = json!({"id": m.id, "want": true, "slow": kept["slow"]}))
    }

    /// Loads the model for this phone, part by part, then checks and tries it. It gives way to
    /// everything else. Returns whether to look again soon.
    fn get_model(&self) -> Result<bool, String> {
        struct Over<'a>(&'a Manager);
        impl Drop for Over<'_> {
            fn drop(&mut self) {
                locked(&self.0.thinking.doing).0 = "";
                self.0.tell_about_model(false);
                if !self.0.busy.load(Ordering::SeqCst) {
                    self.0.machine.computer().awake(false);
                }
            }
        }
        let thinking = &self.thinking;
        let free = || !self.busy.load(Ordering::SeqCst);
        let gone = || self.model_stops();
        let stop = || !free() || gone();
        let waits = |for_what: &'static str| *locked(&thinking.doing) = ("", for_what);
        if thinking.pause.swap(false, Ordering::SeqCst) {
            waits("");
        }
        let cache = self.cache()?;
        if cache.kept(AI)?.unwrap_or_default()["want"] != true {
            return Ok(false);
        }
        let proxy = cache.scans(1)?.pop().map(|scan| scan.discovery);
        let proxy = proxy.and_then(|scan| a1_discovery::probes::proxy_for("https", &scan["system_proxy_config"]));
        let loader = model::Loader::new(proxy.as_deref());
        let (mut troubles, mut told) = (0, None::<Instant>);
        let _over = Over(self);
        loop {
            while !free() && !gone() {
                std::thread::sleep(Duration::from_millis(200));
            }
            let kept = cache.kept(AI)?.unwrap_or_default();
            let Some(m) = self.chosen(&kept).filter(|_| kept["want"] == true && !gone()) else { return Ok(false) };
            let strength = self.machine.strength().unwrap_or_default();
            let have = model::have(&self.folder, &m);
            if !model::is_ready(&self.folder, &m) && !m.has_room(&strength, have) {
                waits("space");
                return Ok(true);
            }
            if have != m.size {
                *locked(&thinking.doing) = ("getting", "");
                if told.is_none_or(|told| told.elapsed() >= TELL_AGAIN) {
                    self.tell_about_model(true);
                    told = Some(Instant::now());
                }
                let part = &mut || loader.next_part(&self.folder, &m, troubles, &stop);
                match self.machine.on_network(kept["any"] == true, part) {
                    None => {
                        waits(if kept["any"] == true { "offline" } else { "wifi" });
                        return Ok(true);
                    }
                    Some(Ok(_)) => troubles = 0,
                    Some(Err(Trouble::Stopped | Trouble::NotGenuine)) => {}
                    Some(Err(Trouble::DiskFull)) => {
                        waits("space");
                        return Ok(true);
                    }
                    // The other address is next. After both of them it's time for a rest.
                    Some(Err(_)) if troubles + 1 < m.urls.len() => troubles += 1,
                    Some(Err(_)) => {
                        waits("offline");
                        return Ok(true);
                    }
                }
                continue;
            }
            if !model::is_ready(&self.folder, &m) {
                *locked(&thinking.doing) = ("checking", "");
                self.tell_about_model(true);
                match model::finish(&self.folder, &m, &stop) {
                    Ok(_) | Err(Trouble::Stopped) => {}
                    // It's deleted. Once more, and then it's not the connection's fault.
                    Err(Trouble::NotGenuine) => self.note_model(|kept| {
                        let wrong = kept["wrong"].as_u64().unwrap_or(0) + 1;
                        kept["wrong"] = json!(wrong);
                        if wrong > 1 {
                            (kept["want"], kept["why"]) = (json!(false), json!("broken"));
                        }
                    })?,
                    Err(_) => {
                        waits("space");
                        return Ok(true);
                    }
                }
                continue;
            }
            if strength["free_ram_mb"].as_u64().is_none_or(|free| free < m.free_ram_mb) {
                waits("memory");
                return Ok(true);
            }
            *locked(&thinking.doing) = ("trying", "");
            self.tell_about_model(true);
            let (because, said) = match self.try_model(&m, &stop) {
                Trial::Stopped => continue, // A check came first.
                Trial::Passed(seconds) => {
                    self.unload_model();
                    self.note_model(|kept| {
                        for key in ["why", "because", "said", "deaths", "failures"] {
                            kept[key] = Value::Null;
                        }
                        (kept["want"], kept["ready"]) = (json!(false), json!(true));
                        kept["took_s"] = json!((seconds * 10.0).round() / 10.0);
                    })?;
                    continue;
                }
                Trial::Died => ("memory", String::new()),
                Trial::Late => ("slow", String::new()),
                Trial::Failed(said) => ("failed", said),
            };
            self.unload_model();
            let mut waits_for_memory = false;
            self.note_model(|kept| {
                if because == "memory" {
                    let deaths = kept["deaths"].as_u64().unwrap_or(0) + 1;
                    kept["deaths"] = json!(deaths);
                    waits_for_memory = deaths < MOST_DEATHS;
                }
                if !waits_for_memory {
                    Self::give_up(kept, because, &said);
                }
            })?;
            if waits_for_memory {
                waits("memory");
                return Ok(true);
            }
            self.choose_model()?;
        }
    }

    /// Two questions: does it work here, is it quick enough, and does it answer with a letter of the list?
    fn try_model(&self, m: &model::Model, stop: &dyn Fn() -> bool) -> Trial {
        let mut seconds = 0.0;
        // The very first start takes longer: the library prepares the file for this phone.
        let mut load_s = 3 * m.load_s;
        for (text, choices, right) in ai1_advisor::trial(&m.speaks) {
            let good = |word: &str| {
                let pick = ai1_advisor::read_letter(word, &choices);
                pick.is_some_and(|pick| right.is_none_or(|right| pick == right))
            };
            match self.ask_model(m, (&text, choices.len()), load_s, Duration::MAX, stop) {
                Said::Stopped => return Trial::Stopped,
                Said::Word(word, took) if good(&word) => seconds = took,
                Said::Word(word, _) => {
                    return Trial::Failed(format!("the answer was {:?}", word.chars().take(40).collect::<String>()));
                }
                Said::Late => return Trial::Late,
                Said::Died => return Trial::Died,
                Said::Failed(said) => return Trial::Failed(said),
            }
            load_s = m.load_s;
        }
        Trial::Passed(seconds)
    }

    /// Asks the model, in the other process. `load_s`: so many seconds more if it isn't in the memory yet. `most`: no
    /// longer than this, whatever the model may take.
    fn ask_model(
        &self,
        m: &model::Model,
        asked: (&str, usize),
        load_s: u64,
        most: Duration,
        stop: &dyn Fn() -> bool,
    ) -> Said {
        let _one = locked(&self.thinking.asking);
        let Some(strength) = self.machine.strength() else { return Said::Died };
        let cache = self.folder.join(model::FOLDER).join("cache");
        let _ = std::fs::create_dir_all(&cache);
        let job = json!({
            "library": strength["library"], "model": model::path(&self.folder, m).to_string_lossy(),
            "cache": cache.to_string_lossy(), "text": asked.0, "form": m.speaks, "choices": asked.1,
        });
        let was_loaded = self.thinking.loaded.load(Ordering::SeqCst);
        let most_of = |load_s: u64| Duration::from_secs(m.answer_s + load_s).min(most);
        let said = self.ask_once(&job, most_of(if was_loaded { 0 } else { load_s }), stop);
        match said {
            // Android may have taken its memory back meanwhile.
            Said::Died | Said::Late | Said::Failed(_) if was_loaded => self.ask_once(&job, most_of(load_s), stop),
            said => said,
        }
    }

    fn ask_once(&self, job: &Value, most: Duration, stop: &dyn Fn() -> bool) -> Said {
        let end = Instant::now() + most;
        let (send, answer) = channel();
        let (machine, job) = (self.machine.clone(), job.clone());
        self.thinking.loaded.store(true, Ordering::SeqCst);
        std::thread::spawn(move || send.send(machine.think(&job)));
        let said = loop {
            match answer.recv_timeout(Duration::from_millis(50)) {
                Ok(Some(said)) => {
                    let said: Value = serde_json::from_str(&said).unwrap_or_default();
                    if let Some(word) = said["answer"].as_str() {
                        return Said::Word(word.into(), said["answer_ms"].as_f64().unwrap_or(0.0) / 1000.0);
                    }
                    break Said::Failed(said["error"].as_str().unwrap_or("no answer").chars().take(200).collect());
                }
                // Also when it was just ended for that reason.
                _ if stop() => break Said::Stopped,
                Err(RecvTimeoutError::Timeout) if Instant::now() < end => {}
                Err(RecvTimeoutError::Timeout) => break Said::Late,
                _ => break Said::Died,
            }
        };
        self.unload_model();
        said
    }

    /// The model that may pick now.
    fn model_in_use(&self) -> Option<model::Model> {
        let kept = self.cache().ok()?.kept(AI).ok()??;
        if kept["ready"] != true {
            return None;
        }
        self.chosen(&kept).filter(|m| model::is_ready(&self.folder, m))
    }

    /// The model's id and its pick, which is always one of the choices and never `NONE`. None: there's no
    /// model, or no good answer in time, and then the rule picks. `by_itself`: the choices are those of
    /// `ai1_advisor::alone`. `its_router` is what the scan says about the router.
    fn picked_by_model(
        &self,
        s: &ai1_advisor::Situation,
        choices: &[String],
        by_itself: bool,
        its_router: &Value,
    ) -> Option<(String, String)> {
        if !has_a_choice(choices) || self.run_stopped() {
            return None;
        }
        let m = self.model_in_use()?;
        let free = self.machine.strength()?["free_ram_mb"].as_u64()?;
        if free < m.free_ram_mb && !self.thinking.loaded.load(Ordering::SeqCst) {
            return None; // Not its fault, and the next time there may be more.
        }
        let (maker, kind) = router_for_model(its_router);
        let text = ai1_advisor::question(&m.speaks, s, (&maker, kind), choices, by_itself);
        let left = self.thinking.left.load(Ordering::SeqCst);
        let most = (RUN_LIMIT - self.age_of(&locked(&self.running.run).clone())).to_std().unwrap_or_default();
        let said = self.ask_model(&m, (&text, choices.len()), m.load_s, most, &|| {
            self.run_stopped() || !left && self.thinking.left.load(Ordering::SeqCst)
        });
        let pick = match said {
            Said::Stopped => return None,
            Said::Word(word, _) => ai1_advisor::read_letter(&word, choices),
            Said::Late | Said::Died | Said::Failed(_) => None,
        };
        let failed = pick.is_none();
        self.aside(|| {
            self.note_model(|kept| {
                let failures = if failed { kept["failures"].as_u64().unwrap_or(0) + 1 } else { 0 };
                kept["failures"] = json!(failures);
                if failures >= MOST_FAILURES {
                    // Another trial by itself. If that doesn't help either, it doesn't work on this phone.
                    let trials = kept["trials"].as_u64().unwrap_or(0) + 1;
                    (kept["ready"], kept["failures"]) = (json!(false), json!(0));
                    if trials > 1 {
                        Self::give_up(kept, "failed", "");
                    } else {
                        (kept["trials"], kept["want"]) = (json!(trials), json!(true));
                    }
                }
            })?;
            self.ring_for_model();
            Ok(())
        });
        Some((m.id, pick.filter(|pick| pick != ai1_advisor::NONE)?))
    }

    /// The same for the one thing that is left for the person at the end of a run. What it picked there also
    /// counts for the page afterwards, as long as it's about the same.
    fn model_for_person(&self, scan: &Scan, s: &ai1_advisor::Situation) -> Option<(String, String)> {
        let choices = ai1_advisor::choices(s);
        if self.is_running() {
            let found = self.picked_by_model(s, &choices, false, &scan.discovery["router"]);
            *locked(&self.thinking.picked) = found.clone().map(|(model, pick)| (scan.id, choices, model, pick));
            return found;
        }
        let picked = locked(&self.thinking.picked).clone();
        picked.filter(|its| its.0 == scan.id && its.1 == choices).map(|its| (its.2, its.3))
    }

    /// Who will pick the steps of a run that starts now, for its row on the page. `by_name`: so many of them are
    /// asked for by name, and nobody picks those.
    fn picker_for(&self, steps: &[String], by_name: usize) -> String {
        let rest = steps.get(by_name..).unwrap_or_default();
        let model = if has_a_choice(rest) { self.model_in_use() } else { None };
        model.map_or(ai1_advisor::PICKER.into(), |m| m.id)
    }

    /// Notes who picked the next step. A run is the model's as soon as it picked one, and the rule's if the model
    /// gave no answer before.
    fn note_picker(&self, run: &mut Value, choices: &[String], model: Option<&str>) {
        if let Some(model) = model {
            (run["by"], run["model_picked"]) = (json!(model), json!(true));
        } else if has_a_choice(choices) && run["model_picked"] != true {
            run["by"] = json!(ai1_advisor::PICKER);
        }
    }

    /// The command "ai". `what`: "get" (go on, or try again; and "metered": also over a connection that costs
    /// something), "pause" or "terms".
    fn ai_command(&self, command: &Value) -> Done {
        let unknown = || Problem::from(format!("unknown command {} {}", command["do"], command["what"]));
        let strength = self.machine.strength().filter(|its| its["library"].is_string()).ok_or_else(unknown)?;
        let kept = self.cache()?.kept(AI)?.unwrap_or_default();
        let m = self.chosen(&kept).or_else(|| self.model_to_offer(&kept, &strength)).ok_or_else(unknown)?;
        match command["what"].as_str().unwrap_or_default() {
            "get" => {
                if kept["ready"] == true {
                    return Ok(());
                }
                self.note_model(|kept| {
                    Self::try_again(kept);
                    (kept["id"], kept["any"]) = (json!(m.id), json!(command["metered"] == true));
                })?;
                self.thinking.pause.store(false, Ordering::SeqCst);
                *locked(&self.thinking.doing) = ("", "");
                self.ring_for_model();
            }
            "pause" if kept["want"] == true => {
                self.note_model(|kept| (kept["want"], kept["any"]) = (json!(false), json!(false)))?;
                self.thinking.pause.store(true, Ordering::SeqCst);
                self.ring_for_model();
            }
            "pause" => {}
            "terms" => {
                let texts: Vec<Value> =
                    m.licence.texts().iter().map(|(title, text)| json!({"title": title, "text": text})).collect();
                self.show(json!({"type": "terms", "id": m.id, "texts": texts}));
            }
            _ => return Err(unknown()),
        }
        Ok(())
    }

    /// Tells the page, and with `works` also Android, which then lets it go on when the app is left.
    fn tell_about_model(&self, works: bool) {
        let ai = self.aside(|| self.ai_for_page(&self.cache()?));
        if works {
            self.stay(&ai);
            // Without that, leaving the app would end it, so the screen stays on.
            self.machine.computer().awake(!self.thinking.stays.load(Ordering::SeqCst));
        }
        self.show(json!({"type": "ai", "ai": ai}));
    }

    /// `ai` in the state. Null: this phone has no model, and then the page doesn't mention it.
    /// `state`: "soon" (after the first check), "getting", "checking", "loaded" (the whole file is there, and it waits for
    /// its trial), "trying", "paused", "ready" (it passed the trial), "too_slow" or "broken". `why`: a word for what it waits
    /// for, or why it doesn't work, and `said` the library's own words for that.
    fn ai_for_page(&self, cache: &Cache) -> Result<Value, String> {
        let Some(strength) = self.machine.strength().filter(|its| its["library"].is_string()) else {
            return Ok(Value::Null);
        };
        let kept = cache.kept(AI)?.unwrap_or_default();
        let chosen = self.chosen(&kept);
        let Some(m) = chosen.clone().or_else(|| self.model_to_offer(&kept, &strength)) else { return Ok(Value::Null) };
        let have = if chosen.is_some() { model::have(&self.folder, &m) } else { 0 };
        let (doing, waits) = *locked(&self.thinking.doing);
        let fails = kept["why"].as_str().filter(|why| ["too_slow", "broken"].contains(why));
        let (state, why) = if chosen.is_none() {
            ("soon", if m.has_room(&strength, 0) { "" } else { "space" })
        } else if let Some(fails) = fails {
            (fails, kept["because"].as_str().unwrap_or_default())
        } else if kept["want"] == true {
            let whole = have == m.size;
            (
                if !doing.is_empty() {
                    doing
                } else if whole {
                    "loaded"
                } else {
                    "getting"
                },
                waits,
            )
        } else if kept["ready"] == true {
            ("ready", "")
        } else {
            ("paused", "")
        };
        Ok(json!({
            "state": state, "why": Some(why).filter(|why| !why.is_empty()), "id": m.id, "name": m.name,
            "said": kept["said"].as_str().filter(|said| fails.is_some() && !said.is_empty()),
            // Also when the app is left meanwhile.
            "goes_on": self.thinking.stays.load(Ordering::SeqCst),
            "took_s": if state == "ready" { kept["took_s"].clone() } else { Value::Null },
            "size_mb": m.size.div_ceil(1_000_000), "have_mb": have / 1_000_000,
            "needs_mb": m.size.saturating_sub(have).div_ceil(1_000_000) + m.spare_mb,
            "licence": if m.licence == model::Licence::Gemma { "gemma" } else { "apache" },
        }))
    }
}

/// Whether there's anything to pick: two steps or more, besides `NONE`.
fn has_a_choice(choices: &[String]) -> bool {
    choices.iter().filter(|choice| *choice != ai1_advisor::NONE).count() > 1
}

/// The router's maker and kind in the words of a model's question. The models learned only makers
/// whose kind was known too, so without it neither is said.
fn router_for_model(its: &Value) -> (String, &'static str) {
    let family = its["family"].as_str();
    let kind = match router::facts(its) {
        Some(known) => &*known.kind,
        None if family == Some("tplink_mr") => "sim_router",
        None if family.is_some_and(|family| a2_rules::FAMILIES.contains(&family)) => "router",
        None => ai1_advisor::UNKNOWN,
    };
    let maker = router::for_case(its)["brand"].as_str().map(str::to_lowercase);
    match maker {
        Some(maker) if kind != ai1_advisor::UNKNOWN => (maker, kind),
        _ => (ai1_advisor::UNKNOWN.into(), ai1_advisor::UNKNOWN),
    }
}

/// A phone that isn't on the Wi-Fi, so that only its owner knows what they want to
/// fix. Behind a VPN it can't be told.
fn off_wifi(scan: &Value) -> bool {
    let phone = &scan["phone"];
    phone["vpn"] != true && ["mobile", "none"].iter().any(|c| phone["checked"] == **c)
}

/// The name in A6 under which the networks of each home are kept.
const HOMES: &str = "homes";

/// The home that a check was about: every Wi-Fi of one house has the same name here.
fn place_in(homes: &Value, scan: &Value, answers: &Value, usual: &[String]) -> Option<String> {
    a2_rules::place(scan, answers, usual).map(|place| homes::name(homes, &place))
}

fn place_of(cache: &Cache, scan: &Value, answers: &Value, usual: &[String]) -> Result<Option<String>, String> {
    Ok(place_in(&cache.kept(HOMES)?.unwrap_or_default(), scan, answers, usual))
}

/// The Wi-Fi that this phone was on before this check. Only needed when it isn't on one.
fn usual_wifi(cache: &Cache, scan: &Scan) -> Result<Vec<String>, String> {
    if !off_wifi(&scan.discovery) {
        return Ok(vec![]);
    }
    let earlier = cache.scans(USUAL_SCANS)?.into_iter().filter(|s| s.id < scan.id);
    Ok(a2_rules::usual_wifi(&earlier.map(|s| s.discovery).collect::<Vec<_>>()))
}

fn step_text(step: &Step) -> Text {
    a5_report::describe_action(step.action, &step.what, &json!(step.changes()))
}

/// A router that doesn't say which one it is couldn't be told from another one later.
fn can_remember(scan: &Value) -> bool {
    router_key(scan).is_some_and(|key| router::has_id(&key))
}

/// Why the last restart of this check's router didn't happen.
fn last_trouble(cache: &Cache, scan: &Value) -> Result<Option<router::Trouble>, String> {
    router_key(scan).map_or(Ok(None), |key| a3_fix::last_trouble(cache, &key))
}

/// So many logins are kept on a phone.
const LOGINS: usize = 60;
const UPNP: &str = "upnp:";
const NAME: &str = "name:";

/// What the page calls a login. One from before they had a number is named by what it's for.
fn login_id(login: &Login) -> String {
    if login.id.is_empty() { format!("{}|{}", login.device, login.router) } else { login.id.clone() }
}

/// By what the device at this address can be known again: its number, or a name that nobody else has here.
fn sign_of(scan: &Value, ip: &str) -> Option<String> {
    let all = |key: &str| scan[key].as_array().into_iter().flatten().filter(|d| d["ip"] == ip);
    let number = all("upnp_devices").find_map(|d| d["udn_hash"].as_str()).map(|id| format!("{UPNP}{id}"));
    let name = || {
        let name = all("devices").find_map(|d| d["hostname"].as_str())?;
        Some(format!("{NAME}{name}")).filter(|_| !name.is_empty() && name.to_lowercase() != "unknown")
    };
    number.or_else(name).filter(|sign| address_of(scan, sign).is_some())
}

/// Where the device with this sign is now. None if it isn't here, or if more than one has it.
fn address_of(scan: &Value, sign: &str) -> Option<String> {
    let (list, key, is) = match (sign.strip_prefix(UPNP), sign.strip_prefix(NAME)) {
        (Some(id), _) => ("upnp_devices", "udn_hash", id),
        (_, Some(name)) => ("devices", "hostname", name),
        _ => return None,
    };
    let its = scan[list].as_array()?.iter().filter(|d| d[key] == is).filter_map(|d| d["ip"].as_str());
    let all: std::collections::BTreeSet<&str> = its.collect();
    all.first().filter(|_| all.len() == 1).map(|ip| ip.to_string())
}

/// Which router this check saw. None if none was.
fn router_key(scan: &Value) -> Option<String> {
    let its = &scan["router"];
    its.is_object().then(|| router::key(scan["gateway"].as_str().unwrap_or_default(), its))
}

/// Problems that are solved in the router's own page.
const IN_ROUTER: [&str; 5] =
    ["ip_pool_near_exhaustion", "wifi_channel_recommendation", "pmtu_blackhole", "wps_enabled", "phone_wifi_open"];

/// Only a device in a private network whose web page answered.
fn router_page(scan: &Value) -> Option<String> {
    let router = scan["gateway"].as_str()?;
    let private = router.parse::<std::net::Ipv4Addr>().is_ok_and(|ip| ip.is_private());
    let its = scan["devices"].as_array()?.iter().find(|d| d["ip"] == router)?;
    let answers = its["open_ports"].as_array()?.iter().any(|port| *port == 80);
    (private && answers).then(|| format!("http://{router}/"))
}

/// What a device is, only if it says so itself: these names are only used by one
/// kind of device.
fn device_kind(scan: &Value, device: &Value) -> Option<&'static str> {
    let ip = &device["ip"];
    if ip.is_null() {
        return None;
    }
    if *ip == scan["gateway"] {
        return Some("router");
    }
    if *ip == scan["local_ip"] {
        return Some(if scan["phone"].is_object() { "phone" } else { "computer" });
    }
    let all = |key: &str| scan[key].as_array().into_iter().flatten().filter(move |d| d["ip"] == *ip);
    let services: Vec<&str> = all("mdns_devices")
        .flat_map(|d| d["services"].as_array().into_iter().flatten())
        // "Printer._ipp._tcp.local", or without the device's own name.
        .filter_map(|s| s.as_str()?.split_once("._tcp")?.0.rsplit('.').next())
        .collect();
    [
        ("printer", &["_ipp", "_ipps", "_printer"][..]),
        ("camera", &["_axis-video", "_rtsp"]),
        ("tv", &["_androidtvremote2"]),
        ("storage", &["_adisk"]),
        ("computer", &["_smb", "_afpovertcp"]),
    ]
    .into_iter()
    .find(|(_, names)| services.iter().any(|s| names.contains(s)))
    .map(|(kind, _)| kind)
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
                "kind": device_kind(scan, &d),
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
        "front": front_part(&scan["front_box"]),
        "devices": devices,
    })
}

/// The box in front of the router, for the picture. Null if there's none.
fn front_part(found: &Value) -> Value {
    if !found.is_object() {
        return Value::Null;
    }
    let its = router::for_case(&found["router"]);
    let name = [&its["brand"], &its["model"]].into_iter().filter_map(Value::as_str).collect::<Vec<_>>().join(" ");
    json!({"ip": found["ip"], "name": Some(name).filter(|name| !name.is_empty())})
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
        fn current(&self, d: &Difference) -> Result<Value, String> {
            let on = json!(self.0.load(Ordering::SeqCst));
            Ok(if d.category == "system_proxy_config" { json!({"proxy_enabled": true}) } else { on })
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

    /// Windows removes nothing that is still open, and the thread of a job still draws the page after the
    /// app is free again.
    fn remove(folder: &Path) {
        let end = Instant::now() + Duration::from_secs(20);
        while let Err(e) = std::fs::remove_dir_all(folder) {
            assert!(Instant::now() < end, "{}: {e}", folder.display());
            std::thread::sleep(Duration::from_millis(50));
        }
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
    fn the_map_shows_the_box_in_front_of_the_router() {
        let front = |found: Value| network_map(&json!({"front_box": found}))["front"].clone();
        assert!(front(Value::Null).is_null());
        assert_eq!(front(json!({"ip": null, "router": null})), json!({"ip": null, "name": null}));
        let its = json!({"brand": "Huawei", "model": "HG8245W5"});
        assert_eq!(front(json!({"ip": "192.168.100.1", "router": its}))["ip"], "192.168.100.1");
        assert!(front(json!({"ip": "192.168.100.1", "router": its}))["name"].as_str().unwrap().starts_with("Huawei"));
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

    // ---- Odd and hostile input ----

    const BAD_NAME: &str = "<script>alert(1)</script>\u{202E}\u{0}\n\"'&\u{634}\u{628}\u{643}\u{629}";

    /// Scans that set off every rule there is.
    fn everything_wrong(internet: bool) -> Value {
        let n = BAD_NAME;
        let mut scan = json!({
            "local_ip": "192.168.1.5", "gateway": "192.168.1.1", "internet": {"reachable": internet, "checks": []},
            "wifi_radio_state": {"software": "off", "hardware": "off"},
            "interfaces": [{"name": n, "admin_enabled": false, "connected": false},
                           {"name": "Wi-Fi", "admin_enabled": true, "connected": false},
                           {"name": "LAN", "admin_enabled": true, "connected": true}],
            "interface_network_config": {"LAN": {"ip_assignment_mode": "static", "dns_servers": [],
                                                 "ip_address": "192.168.1.5"}},
            "gateway_latency": {"target": "192.168.1.1", "sent": 4, "received": 2, "loss_percent": 50.0,
                                "avg_ms": 200.5, "jitter_ms": 90.0},
            "pool_usage": {"subnet": "192.168.1.0/24", "percent_used": 97.5, "used": 250, "total_usable": 254},
            "upnp_gateway": {"external_ip": "10.0.0.1", "notes": [n]},
            "devices": [{"ip": "192.168.1.9", "hostname": n, "vendor": n, "mac": "x", "open_ports": [23]},
                        {"ip": "192.168.1.1"}],
            "upnp_devices": [{"ip": "192.168.1.1", "friendly_name": n}],
            "router": {"brand": n, "model": n, "firmware": n, "family": n, "certain": true, "evidence": [n]},
            "channel_recommendation": {"2.4ghz": {"recommended_channel": 6}},
            "dns_servers": ["192.168.1.1"], "dns_scan_errors": [],
            "dns_resolution": {"any_working": false, "servers_tested": [{"server": n}]},
            "firewall_rules": [{"name": n, "direction": "out", "protocol": "all", "service": "ALL", "port": null}],
            "rogue_dhcp_servers": {"count": 2, "responding_servers": ["192.168.1.1", n]},
            "duplicate_ip": {"conflicts": [{"ip": n}], "note": "x"},
            "routing_table": [{"family": "ipv4", "destination": "default"}, {"family": "ipv4", "destination": "0.0.0.0"}],
            "hosts_file": [{"ip": "10.0.0.5", "hostnames": ["example.com"], "active": true, "line_raw": n}],
            "system_proxy_config": {"proxy_enabled": true, "proxy_server": n},
            "vpn_interfaces": [{"name": n}],
            "pmtu_check": {"blackhole_suspected": true, "sizes_tested": [{"size": 1400, "success": true}]},
            "captive_portal": {"portal_detected": true},
            "wifi_connection": {"ssid": n, "signal_dbm": -80, "noise_dbm": -85},
            "wifi_networks": [{"ssid": n, "wps_enabled": true}], "wifi_power_save": "on",
            "clock_drift": {"synchronized": false}, "throughput": {"mbps": 0.1},
        });
        if !internet {
            // The rules that can't be set off together with the others.
            scan["gateway"] = Value::Null;
            scan["dns_servers"] = json!([]);
            scan["gateway_latency"]["loss_percent"] = json!(100.0);
        }
        scan
    }

    /// The same on a phone that is on this kind of network.
    fn everything_wrong_on_a_phone(checked: &str) -> Value {
        let n = BAD_NAME;
        let mut scan = everything_wrong(checked != "none");
        scan["dns_resolution"]["raw_working"] = json!(checked == "wifi");
        scan["phone"] = json!({
            "airplane": false, "wifi_on": true, "checked": checked, "default": "mobile", "vpn": false, "metered": true,
            "data_saver": true, "validated": false, "captive": false,
            "link": {"fixed_address": true, "private_dns_name": n, "proxy": n}, "wifi": {"open": true, "rssi": -80},
        });
        scan["wifi_connection"] =
            json!({"ssid": n, "signal_dbm": -80, "noise_dbm": null, "band": "2.4 GHz", "channel": 3});
        scan
    }

    /// Puts each of a scan's values, one at a time, in place of something else.
    fn each_value(scan: &mut Value, path: String, test: &mut dyn FnMut(&str, &mut dyn FnMut(Value) -> Value)) {
        let keys: Vec<String> = match scan {
            Value::Object(o) => o.keys().map(|k| k.replace('~', "~0").replace('/', "~1")).collect(),
            Value::Array(a) => (0..a.len()).map(|i| i.to_string()).collect(),
            _ => vec![],
        };
        for key in keys {
            let here = format!("{path}/{key}");
            test(&here, &mut |odd| {
                let mut changed = scan.clone();
                *changed.pointer_mut(&format!("/{key}")).unwrap() = odd;
                changed
            });
            let mut inner = scan.pointer(&format!("/{key}")).unwrap().clone();
            let outer = &*scan;
            each_value(&mut inner, here, &mut |path, change| {
                test(path, &mut |odd| {
                    let mut changed = outer.clone();
                    *changed.pointer_mut(&format!("/{key}")).unwrap() = change(odd);
                    changed
                })
            });
        }
    }

    /// What A2, A5 and A3 make of a scan has to be fit to show. Returns the rules.
    fn judge(scan: &Value, about: &str) -> Vec<String> {
        let (findings, _) = a2_rules::evaluate(scan);
        let (at, name) = ("2026-12-30T10:00:00+00:00", |f: &Value| f["rule_id"].as_str().unwrap().to_string());
        let rules = findings.iter().map(name).collect();
        let blank = |t: &str| t.chars().all(|c| c.is_whitespace() || ('\u{2066}'..='\u{2069}').contains(&c));
        for f in &findings {
            let e = a5_report::explain(f);
            for t in [&e.title, &e.meaning].into_iter().chain(e.steps.iter().map(|step| &step.text)) {
                assert!(!blank(&t.en) && t.ar.chars().any(|c| ('\u{600}'..'\u{700}').contains(&c)), "{about}: {t:?}");
            }
            // A1 writes the router notes itself, so they are never empty.
            assert!(!blank(f["summary"].as_str().unwrap()) || f["rule_id"] == "upnp_sanity_note", "{about}: {f}");
            let pc = Pc(Default::default(), Default::default());
            for step in a3_fix::plan(&pc, std::slice::from_ref(f)).unwrap_or_default() {
                let t = step_text(&step);
                assert!(!blank(&t.en) && !blank(&t.ar) && !t.ar.contains(['\u{202E}', '\n']), "{about}: {t:?}");
            }
        }
        let answers = json!({"goal": "home", "at_home": "yes", "home_seen": 5, "light": "red"});
        let verdict = a2_rules::diagnose(scan, &answers, &["MyHome".into()])
            .or_else(|| a2_rules::diagnose(scan, &Value::Null, &[]));
        assert!(verdict.is_none() || scan["phone"].is_object(), "{about}: a computer has no verdict");
        let input = a5_report::Input {
            scan_id: 1,
            scanned_at: at,
            scan,
            findings,
            fixes: vec![],
            rollbacks: vec![],
            verdict,
            goal: None,
            company: None,
        };
        let report = a5_report::build(input);
        for lang in [Lang::En, Lang::Ar] {
            assert!(!a5_report::to_text(&report, lang).is_empty());
            let page = a5_report::to_html(&report, lang);
            // A1 only takes a router that is an address, so its name isn't cleaned.
            let marks = page.contains(['\u{202E}', '\u{0}']) && scan["gateway"] != BAD_NAME;
            assert!(!page.contains("<script") && !marks, "{about}: {page}");
        }
        network_map(scan);
        let _ = router::for_page(scan, "x", None).to_string();
        rules
    }

    #[test]
    fn a_scan_with_anything_in_it_still_makes_a_report() {
        if module_path!() != "manager::tests" {
            return; // Takes some seconds, so not again in the app's own tests.
        }
        let mut rules: Vec<String> = [true, false].iter().flat_map(|i| judge(&everything_wrong(*i), "")).collect();
        rules.extend(judge(&json!({"gateway_latency": {"target": "x", "loss_percent": 100.0}}), ""));
        rules.sort();
        rules.dedup();
        assert_eq!(rules.len(), 31, "every rule, or this test looks at too little: {rules:?}");

        // On a phone each network has its own, and only one of them at a time.
        let phones = ["wifi", "mobile", "none"].map(everything_wrong_on_a_phone);
        let judged = phones.each_ref().map(|scan| judge(scan, ""));
        for (rules, own) in judged.iter().zip([
            &["phone_private_dns_broken", "phone_data_saver"][..],
            &["phone_on_mobile_data", "phone_private_dns_broken", "phone_data_saver"],
            &["phone_not_connected", "phone_data_saver"],
        ]) {
            let phone: Vec<&String> = rules.iter().filter(|r| r.starts_with("phone_")).collect();
            assert_eq!(phone, own);
        }

        let odd = [
            json!(null),
            json!(true),
            json!(-1),
            json!(1e308),
            json!(u64::MAX),
            json!(""),
            json!(" "),
            json!(BAD_NAME),
            json!([]),
            json!({}),
            json!([null, 7, [], {}]),
            json!({"a": {"b": null}, "": 1}),
        ];
        for internet in [true, false] {
            each_value(&mut everything_wrong(internet), String::new(), &mut |path, change| {
                for value in &odd {
                    judge(&change(value.clone()), &format!("{path} = {value}"));
                }
            });
        }
        for mut scan in phones {
            each_value(&mut scan, String::new(), &mut |path, change| {
                // The rest was tried above.
                if ["/phone", "/wifi_connection", "/channel_recommendation", "/gateway_latency"]
                    .iter()
                    .any(|p| path.starts_with(p))
                {
                    for value in &odd {
                        judge(&change(value.clone()), &format!("on a phone, {path} = {value}"));
                    }
                }
            });
        }
        for scan in &odd {
            judge(scan, "the whole scan");
        }
    }

    // ---- What can go wrong while it runs ----

    /// A machine that does what the test says.
    struct Odd<S, P>(S, P);

    impl<S, P> Machine for Odd<S, P>
    where
        S: Fn() -> Value + Send + Sync,
        P: Fn() -> Box<dyn Computer> + Send + Sync,
    {
        fn scan(&self, _: Skip, _: &dyn Fn(&'static str)) -> Value {
            (self.0)()
        }
        fn computer(&self) -> Box<dyn Computer> {
            (self.1)()
        }
    }

    /// The pretend computer, with one thing that goes differently.
    struct Changed(Pc, Box<dyn Fn(&Difference) -> Outcome + Send>);

    impl Computer for Changed {
        fn os(&self) -> Os {
            self.0.os()
        }
        fn check(&self, f: &Value) -> Check {
            self.0.check(f)
        }
        fn connection(&self) -> Connection {
            self.0.connection()
        }
        fn network(&self) -> Value {
            self.0.network()
        }
        fn working_dns(&self, servers: &[String]) -> Vec<String> {
            self.0.working_dns(servers)
        }
        fn current(&self, d: &Difference) -> Result<Value, String> {
            self.0.current(d)
        }
        fn change(&self, d: &Difference) -> Outcome {
            (self.1)(d)
        }
        fn one_off(&self, cache: &Cache, action: &OneOff) -> Outcome {
            self.0.one_off(cache, action)
        }
        fn is_admin(&self) -> bool {
            true
        }
        fn wait(&self, _: u64) {}
    }

    /// A phone whose settings do what the person wants. Remembers how it was scanned.
    struct PhoneLike(Mutex<Vec<Value>>, Arc<Mutex<Vec<Skip>>>);

    impl Machine for PhoneLike {
        fn scan(&self, skip: Skip, _: &dyn Fn(&'static str)) -> Value {
            self.1.lock().unwrap().push(skip);
            let mut scans = self.0.lock().unwrap();
            if scans.len() > 1 { scans.remove(0) } else { scans[0].clone() }
        }
        fn computer(&self) -> Box<dyn Computer> {
            Box::new(Solved)
        }
        fn os(&self) -> Os {
            Os::Android
        }
    }

    struct Solved;

    impl Computer for Solved {
        fn os(&self) -> Os {
            Os::Android
        }
        fn check(&self, _: &Value) -> Check {
            Check::Gone
        }
        fn connection(&self) -> Connection {
            Connection::Nothing
        }
        fn network(&self) -> Value {
            Value::Null
        }
        fn working_dns(&self, _: &[String]) -> Vec<String> {
            vec![]
        }
        fn current(&self, _: &Difference) -> Result<Value, String> {
            Err("no".into())
        }
        fn change(&self, _: &Difference) -> Outcome {
            Err("no".into())
        }
        fn one_off(&self, _: &Cache, _: &OneOff) -> Outcome {
            Err("no".into())
        }
        fn is_admin(&self) -> bool {
            true
        }
        fn wait(&self, _: u64) {}
    }

    // ---- Restarting the router from a phone ----

    const SECRET: &str = "Zq7!geheim";

    /// A home whose internet comes back when its router is restarted, or not.
    struct Home {
        password: &'static str,
        /// Whether a restart helps.
        helps: bool,
        /// Goes away for good.
        dies: bool,
        internet: AtomicBool,
        logins: Mutex<Vec<String>>,
        restarted: Mutex<Option<Instant>>,
        /// This home's own time only passes while A3 waits. So a slow computer that runs the tests can't
        /// miss that the router was away.
        time: Mutex<Instant>,
        restarts: std::sync::atomic::AtomicU32,
        model: Mutex<&'static str>,
        id: Mutex<Option<&'static str>>,
        api: i64,
        wifi: Mutex<String>,
        /// Android's key for the vault. Another number is another key.
        lock: Arc<std::sync::atomic::AtomicU32>,
        /// After so long the internet comes back by itself, in this home's own time.
        line_back: Mutex<Option<Instant>>,
        /// Until then the router doesn't answer.
        starts_until: Mutex<Option<Instant>>,
        /// The phone went to another Wi-Fi.
        elsewhere: AtomicBool,
        /// How long a look at the network really takes.
        slow: Mutex<Duration>,
        /// Waiting takes no real time.
        hurry: bool,
        /// What a look inside the router says, as `router::look_inside` does.
        told: Mutex<Value>,
        /// The router's new line brings the internet back.
        line_helps: bool,
        /// Each job that it did, in order.
        jobs: Mutex<Vec<&'static str>>,
        /// Only names fail, until the router has another DNS or a restart helps.
        names: bool,
        /// What another DNS, or another channel, in the router leads to, and whether the earlier one could be put back.
        dns_helps: bool,
        goes_back: AtomicBool,
        /// Those of the DNS servers that answer the phone.
        dns_answers: Vec<&'static str>,
        /// What else a check sees.
        more: Mutex<Value>,
        /// What a short look at the network says.
        glance: Mutex<Value>,
    }

    impl Home {
        fn new(helps: bool) -> Arc<Home> {
            Arc::new(Home {
                password: SECRET,
                helps,
                dies: false,
                internet: AtomicBool::new(false),
                logins: Default::default(),
                restarted: Default::default(),
                time: Mutex::new(Instant::now()),
                restarts: Default::default(),
                model: Mutex::new("TL-WR840N"),
                id: Mutex::new(Some("0123456789abcdef")),
                api: 36,
                wifi: Mutex::new("MarkerWifi_5G".into()),
                lock: Arc::new(7.into()),
                line_back: Default::default(),
                starts_until: Default::default(),
                elsewhere: Default::default(),
                slow: Default::default(),
                hurry: false,
                told: Mutex::new(json!({"line": null})),
                line_helps: false,
                jobs: Default::default(),
                names: false,
                dns_helps: false,
                goes_back: true.into(),
                dns_answers: vec!["1.1.1.1", "8.8.8.8"],
                more: Mutex::new(json!({})),
                glance: Mutex::default(),
            })
        }
        fn restarts_now(&self) {
            *self.restarted.lock().unwrap() = Some(self.time());
            self.restarts.fetch_add(1, Ordering::SeqCst);
        }
        fn time(&self) -> Instant {
            *self.time.lock().unwrap()
        }
        fn has_internet(&self) -> bool {
            let back = self.line_back.lock().unwrap().is_some_and(|at| self.time() >= at);
            self.internet.fetch_or(back, Ordering::SeqCst) || back
        }
        fn is_starting(&self) -> bool {
            self.starts_until.lock().unwrap().is_some_and(|until| self.time() < until)
        }
        fn is_slow(&self) {
            let time = *self.slow.lock().unwrap();
            std::thread::sleep(time);
        }
        fn passed(&self) -> Duration {
            self.restarted.lock().unwrap().map_or(Duration::MAX, |at| self.time() - at)
        }
    }

    struct HomePhone(Arc<Home>);

    impl Machine for HomePhone {
        fn scan(&self, skip: Skip, _: &dyn Fn(&'static str)) -> Value {
            self.0.is_slow();
            let elsewhere = self.0.elsewhere.load(Ordering::SeqCst);
            let gateway = if elsewhere { "10.0.0.1" } else { "192.168.1.1" };
            let id = self.0.id.lock().unwrap().map(|id| if elsewhere { "eeeeeeeeeeeeeeee" } else { id });
            let received = if self.0.is_starting() { 0 } else { 4 };
            // Like most routers it tells its model only over UPnP.
            let model = (!skip.upnp).then_some(*self.0.model.lock().unwrap());
            let router = json!({"brand": "TP-Link", "model": model, "firmware": null,
                                "family": "tplink_gdpr", "kind": "pkcs1", "certain": true, "evidence": [],
                                "supported": model.is_some(), "id": id});
            let works = self.0.has_internet();
            let mut scan = json!({"gateway": gateway, "gateway_latency": {"received": received}, "router": router,
                   "dns_servers": ["192.168.1.1"],
                   "dns_resolution": {"servers_tested": [{"server": "192.168.1.1", "working": works}],
                                      "any_working": works, "raw_working": works},
                   "internet": {"reachable": works || self.0.names},
                   "phone": {"api": self.0.api, "checked": "wifi", "wifi_on": true, "network": "7",
                             "wifi": {"open": if self.0.api < 31 { Value::Null } else { json!(false) }}}});
            let more = self.0.more.lock().unwrap().clone();
            scan.as_object_mut().unwrap().extend(more.as_object().unwrap().clone());
            scan
        }
        fn computer(&self) -> Box<dyn Computer> {
            Box::new(HomePhone(self.0.clone()))
        }
        fn os(&self) -> Os {
            Os::Android
        }
        fn glance(&self) -> Option<Value> {
            Some(self.0.glance.lock().unwrap().clone()).filter(Value::is_object)
        }
        fn key_lock(&self) -> Box<dyn KeyLock> {
            struct Numbered(u32);
            impl KeyLock for Numbered {
                fn lock(&self, key: &[u8]) -> Result<Vec<u8>, String> {
                    Ok(self.0.to_le_bytes().iter().chain(key).copied().collect())
                }
                fn unlock(&self, stored: &[u8]) -> Result<Vec<u8>, String> {
                    stored.strip_prefix(&self.0.to_le_bytes()).map(<[u8]>::to_vec).ok_or("another key".into())
                }
            }
            Box::new(Numbered(self.0.lock.load(Ordering::SeqCst)))
        }
    }

    impl Computer for HomePhone {
        fn os(&self) -> Os {
            Os::Android
        }
        fn check(&self, f: &Value) -> Check {
            self.0.is_slow();
            if self.0.elsewhere.load(Ordering::SeqCst) {
                return Check::Unknown("the phone isn't on the Wi-Fi right now".into());
            }
            if self.0.has_internet() { Check::Gone } else { Check::Still(vec![f.clone()]) }
        }
        fn another(&self) -> Option<Box<dyn Computer + Send>> {
            Some(Box::new(HomePhone(self.0.clone())))
        }
        fn connection(&self) -> Connection {
            Connection::Nothing
        }
        fn network(&self) -> Value {
            Value::Null
        }
        fn quality(&self, _: bool) -> Option<a3_fix::Quality> {
            let good = self.0.dns_helps && self.channel() == Some(11);
            let (loss, jitter_ms) = if good { (Some(0.0), Some(5.0)) } else { (Some(25.0), Some(60.0)) };
            Some(a3_fix::Quality { channel: self.channel(), loss, jitter_ms, mbps: None })
        }
        fn channel(&self) -> Option<u8> {
            Some(if self.0.jobs.lock().unwrap().last() == Some(&"channel") { 11 } else { 4 })
        }
        fn working_dns(&self, servers: &[String]) -> Vec<String> {
            servers.iter().filter(|ip| self.0.dns_answers.contains(&ip.as_str())).cloned().collect()
        }
        fn current(&self, _: &Difference) -> Result<Value, String> {
            Err("no".into())
        }
        fn change(&self, _: &Difference) -> Outcome {
            Err("no".into())
        }
        fn one_off(&self, _: &Cache, _: &OneOff) -> Outcome {
            Err("no".into())
        }
        fn is_admin(&self) -> bool {
            true
        }
        fn wait(&self, _: u64) {}
        fn now(&self) -> (Instant, SystemTime) {
            (self.0.time(), SystemTime::now())
        }
        fn nap(&self, time: Duration) {
            std::thread::sleep(if self.0.hurry { time / 50 } else { time });
            *self.0.time.lock().unwrap() += time;
        }
        fn restart_router(
            &self,
            _: &a3_fix::Known,
            login: &router::Login,
            signs_in: &dyn Fn() -> bool,
            signed_in: &dyn Fn() -> bool,
        ) -> Result<(), router::Trouble> {
            if !signs_in() {
                return Err(router::Trouble::Stopped);
            }
            self.0.logins.lock().unwrap().push(format!("{}:{}", login.username, login.password));
            if login.password != self.0.password {
                return Err(router::Trouble::WrongPassword);
            }
            if !signed_in() {
                return Err(router::Trouble::Stopped);
            }
            self.0.jobs.lock().unwrap().push("restart");
            self.0.restarts_now();
            Ok(())
        }
        fn in_router(
            &self,
            _: &a3_fix::Known,
            login: &router::Login,
            job: &a3_fix::Job,
            signs_in: &dyn Fn() -> bool,
            signed_in: &dyn Fn(&Value) -> bool,
        ) -> Result<a3_fix::Did, router::Trouble> {
            use a3_fix::Job;
            if !signs_in() {
                return Err(router::Trouble::Stopped);
            }
            self.0.logins.lock().unwrap().push(format!("{}:{}", login.username, login.password));
            if login.password != self.0.password {
                return Err(router::Trouble::WrongPassword);
            }
            let (name, kept) = match job {
                Job::Look => ("look", Value::Null),
                Job::Snapshot => ("snapshot", Value::Null),
                Job::Reconnect => ("line", Value::Null),
                Job::Dns(router::Dns::Use(_)) => {
                    ("dns", json!({"old": {"dns": "10.0.0.1"}, "ours": {"dns": "1.1.1.1"}}))
                }
                Job::Dns(_) => ("dns_back", Value::Null),
                Job::Channel(router::Channel::Use { .. }) => {
                    ("channel", json!({"old": {"Channel": "4"}, "ours": {"Channel": "11"}}))
                }
                Job::Channel(_) => ("channel_back", Value::Null),
                Job::Switch(router::Turn::Use(_)) => ("switch", json!({"old": {"wpsEn": "1"}, "ours": {"wpsEn": "0"}})),
                Job::Switch(_) => ("switch_back", Value::Null),
            };
            if !signed_in(&kept) {
                return Err(router::Trouble::Stopped);
            }
            self.0.jobs.lock().unwrap().push(name);
            Ok(match name {
                "look" | "snapshot" => a3_fix::Did::Told(self.0.told.lock().unwrap().clone()),
                "line" => {
                    self.0.internet.fetch_or(self.0.line_helps, Ordering::SeqCst);
                    a3_fix::Did::Line(router::Again::Line)
                }
                "switch" | "switch_back" => a3_fix::Did::Switch(router::ChangeEnd::Done { restarts: false }),
                "channel" | "channel_back" => a3_fix::Did::Channel(router::ChangeEnd::Done { restarts: false }),
                "dns_back" if !self.0.goes_back.load(Ordering::SeqCst) => a3_fix::Did::Dns(router::ChangeEnd::Unknown),
                _ => {
                    self.0.restarts_now();
                    a3_fix::Did::Dns(router::ChangeEnd::Done { restarts: true })
                }
            })
        }
        fn router_state(&self, _: &a3_fix::Known) -> a3_fix::RouterState {
            if self.0.elsewhere.load(Ordering::SeqCst) {
                return a3_fix::RouterState::Elsewhere;
            }
            if self.0.is_starting() {
                return a3_fix::RouterState::Silent;
            }
            match self.0.passed().as_millis() {
                _ if self.0.restarted.lock().unwrap().is_none() => a3_fix::RouterState::Back,
                ..50 => a3_fix::RouterState::Back,
                _ if self.0.dies => a3_fix::RouterState::Silent,
                50..400 => a3_fix::RouterState::Silent,
                _ => {
                    let dns = self.0.jobs.lock().unwrap().last().is_some_and(|job| *job == "dns");
                    self.0.internet.fetch_or(if dns { self.0.dns_helps } else { self.0.helps }, Ordering::SeqCst);
                    a3_fix::RouterState::Back
                }
            }
        }
    }

    fn drain(events: &Receiver<Value>) {
        while events.try_recv().is_ok() {}
    }

    /// All events until the job is over, with the last state at the end.
    fn until_over(events: &Receiver<Value>) -> Vec<Value> {
        let mut said = vec![];
        loop {
            let event = events.recv_timeout(Duration::from_secs(20)).unwrap();
            let over = event["type"] == "state" && event["busy"] == false;
            said.push(event);
            if over {
                return said;
            }
        }
    }

    fn first(state: &Value) -> &Value {
        &state["report"]["problems"][0]
    }

    /// Presses the button and says yes, and returns the question and what came then.
    fn press(m: &Arc<Manager>, events: &Receiver<Value>, answer: Value) -> (Value, Vec<Value>) {
        drain(events);
        m.handle(json!({"do": "fix", "finding_id": first(&m.state().unwrap())["finding_id"]}));
        let question = wait_for(events, "question");
        let mut command = json!({"do": "answer", "yes": true});
        command.as_object_mut().unwrap().extend(answer.as_object().unwrap().clone());
        m.handle(command);
        (question, until_over(events))
    }

    fn visited(said: &[Value]) -> (&str, &str) {
        let visited = said.iter().find(|e| e["type"] == "visited").unwrap();
        (visited["status"].as_str().unwrap(), visited["text"]["en"].as_str().unwrap())
    }

    /// The button, the question, the password, the waiting and the end. And nothing of
    /// the password is left anywhere but in the vault.
    #[test]
    fn the_restart_button_its_question_and_its_password() {
        let folder = folder("restart");
        let home = Home::new(true);
        let (m, events) = open(&folder, HomePhone(home.clone()));
        m.check(true, false).ok().unwrap();
        let state = m.state().unwrap();
        let label = json!({"en": "Restart the router", "ar": "أعد تشغيل الراوتر"});
        let problem = first(&state);
        assert_eq!(problem["verdict"]["card"], "ask_light");
        assert_eq!(
            (&problem["button"], &problem["can_fix"]),
            (&json!({"kind": "restart", "label": label}), &json!(true))
        );
        assert_eq!(
            problem["restart"],
            json!({"router": "TP-Link TL-WR840N", "saved": false, "asks_name": true, "blocked": null})
        );
        assert_eq!(
            (&state["router_check"]["supported"], &state["router_check"]["saved"]),
            (&json!(true), &json!(false))
        );

        let mut all = vec![];
        drain(&events);
        let fix = json!({"do": "fix", "finding_id": problem["finding_id"]});
        m.handle(fix.clone());
        let question = wait_for(&events, "question");
        for (key, value) in [
            ("kind", json!("restart")),
            ("yes", label),
            ("router", json!("TP-Link TL-WR840N")),
            ("saved", json!(false)),
            ("asks_name", json!(true)),
            ("name", json!("admin")),
        ] {
            assert_eq!(question[key], value, "{key}");
        }
        // A yes without a password leaves the question open.
        m.handle(json!({"do": "answer", "yes": true, "password": "", "name": "admin", "remember": true}));
        assert!(events.recv_timeout(Duration::from_millis(300)).is_err());
        assert_eq!(m.state().unwrap()["now"], question);
        m.handle(json!({"do": "answer", "yes": true, "password": SECRET, "name": " ", "remember": true}));
        let said = until_over(&events);
        assert_eq!(visited(&said), ("fixed", "The router was restarted, and the internet works again."));
        let steps: Vec<&str> = said.iter().filter_map(|e| e["step"].as_str()).collect();
        assert_eq!(steps, ["signing_in", "restarting", "back"]);
        let event = said.iter().find(|e| e["step"] == "restarting").unwrap();
        assert_eq!((&event["type"], &event["since"], &event["join"]), (&json!("repair"), &json!(0), &json!(false)));
        assert_eq!(event["finding_id"], fix["finding_id"]);
        // First the news, then the end, then the new check.
        let order: Vec<&str> = said.iter().filter_map(|e| e["type"].as_str()).filter(|t| *t != "repair").collect();
        assert_eq!(order[..4], ["question", "state", "visited", "check"]);
        let state = said.last().unwrap();
        assert_eq!((&state["busy"], &state["checks"].as_array().unwrap().len()), (&json!(false), &2));
        assert_eq!((&state["report"]["problems"], &state["report"]["status"]), (&json!([]), &json!("good")));
        assert_eq!(state["router_check"]["saved"], true);
        let entry = &state["history"][0];
        assert_eq!((&entry["what"]["en"], &entry["can_undo"]), (&json!("Restarted the router"), &json!(false)));
        all.extend(said);

        // The next day it needs no typing.
        home.internet.store(false, Ordering::SeqCst);
        m.check(true, false).ok().unwrap();
        let (question, said) = press(&m, &events, json!({}));
        assert_eq!((question["saved"].clone(), visited(&said).0), (json!(true), "fixed"));
        // In between, the check itself looked inside.
        assert_eq!(*home.logins.lock().unwrap(), vec![format!("admin:{SECRET}"); 3]);
        all.extend(said);

        // A third time today is too much. The page can't insist either.
        home.internet.store(false, Ordering::SeqCst);
        m.check(true, false).ok().unwrap();
        let state = m.state().unwrap();
        let problem = first(&state);
        assert_eq!((&problem["button"], &problem["restart"]["blocked"]["id"]), (&Value::Null, &json!("twice")));
        assert!(problem["restart"]["blocked"]["text"]["en"].as_str().unwrap().contains("twice today"));
        drain(&events);
        m.handle(json!({"do": "fix", "finding_id": problem["finding_id"], "again": true}));
        assert_eq!(wait_for(&events, "error")["technical"], "twice");
        assert_eq!(home.restarts.load(Ordering::SeqCst), 2);
        until_over(&events);

        // ---- The search ----
        let shapes = credential_manager::search::shapes("admin", SECRET);
        let clean = |what: &str, text: String| credential_manager::search::is_clean(what, text.as_bytes(), &shapes);
        all.push(m.state().unwrap());
        all.iter().for_each(|event| clean("an event", event.to_string()));
        credential_manager::search::folder_is_clean(&folder, &shapes);
        let cache = m.cache().unwrap();
        for fix in cache.fixes(None, 100).unwrap() {
            clean("a repair", format!("{} {} {}", fix.details, fix.action, fix.status));
        }
        for scan in cache.scans(100).unwrap() {
            clean("a check", scan.discovery.to_string());
            let kept = (cache.answers(scan.id), cache.verdict(scan.id), cache.report(scan.id));
            clean("what belongs to a check", format!("{kept:?}"));
        }
        for lang in [Lang::En, Lang::Ar] {
            clean("a report", m.export(lang, true).unwrap() + &m.export(lang, false).unwrap());
        }
        clean("the router check", m.router_check().unwrap().unwrap());
        let answer = Manager::read_answer(&json!({"yes": true, "password": SECRET, "name": "admin"}));
        clean("Debug", format!("{answer:?} {:?}", m.router_login(&cache.scans(1).unwrap()[0].discovery)));
        // Only here, and sealed.
        assert!(folder.join("credentials.vault").exists() && folder.join("credentials.key.vault").exists());
        assert_eq!(m.vault().unwrap().of_router(|_| true).unwrap().password, SECRET);

        // "Forget the password".
        m.run(&json!({"do": "forget_router"})).ok().unwrap();
        assert!(!Vault::exists(&folder.join("credentials.vault")));
        assert_eq!(m.state().unwrap()["router_check"]["saved"], false);
        m.run(&json!({"do": "forget_router"})).ok().unwrap();
        drop((m, cache));
        remove(&folder);
    }

    #[test]
    fn a_wrong_password_a_forgotten_one_and_another_router() {
        let folder = folder("restart-wrong");
        let home = Home::new(false);
        let (m, events) = open(&folder, HomePhone(home.clone()));
        let vault = folder.join("credentials.vault");
        m.check(true, false).ok().unwrap();
        // No is an answer without a password, and what's typed with it is dropped.
        m.handle(json!({"do": "fix", "finding_id": first(&m.state().unwrap())["finding_id"]}));
        wait_for(&events, "question");
        m.handle(json!({"do": "answer", "yes": false, "password": SECRET}));
        until_over(&events);
        assert!(home.logins.lock().unwrap().is_empty() && !Vault::exists(&vault));

        let (_, said) = press(&m, &events, json!({"password": "wrong", "name": "admin", "remember": true}));
        assert_eq!(visited(&said), ("failed", "The router didn't accept the password. Nothing was changed."));
        let state = said.last().unwrap();
        assert_eq!(
            (&first(state)["button"]["kind"], &first(state)["restart"]["saved"]),
            (&json!("restart"), &json!(false))
        );
        assert_eq!(state["checks"].as_array().unwrap().len(), 1, "nothing happened, so nothing to check");
        assert!(!Vault::exists(&vault), "a wrong one isn't kept");

        // Right, but not to be remembered.
        let (_, said) = press(&m, &events, json!({"password": SECRET, "name": "admin", "remember": false}));
        assert_eq!(visited(&said), ("no-help", "The router was restarted, but there's still no internet."));
        assert!(!Vault::exists(&vault));
        // The same card again, which knows that this was tried.
        let state = said.last().unwrap();
        let verdict = &first(state)["verdict"];
        assert_eq!((&verdict["card"], &verdict["restart"]), (&json!("ask_light"), &json!(false)));
        assert_eq!((&first(state)["button"], first(state).get("restart")), (&Value::Null, None));
        assert_eq!(verdict["question"]["id"], "light");
        assert_eq!(verdict["answered"], Value::Null, "nothing that a person could take back");
        assert!(verdict["signs"].to_string().contains("was restarted, and it didn't help"));
        assert!(first(state)["steps"].as_array().unwrap().iter().all(|s| s["picture"] != "plug_out"));
        // Only the app says so.
        let id = state["report"]["scan_id"].clone();
        for answer in [json!("yes"), json!(null)] {
            let tell = json!({"do": "tell", "scan_id": id, "question": "restarted", "answer": answer});
            assert!(m.run(&tell).is_err(), "{answer}");
        }
        m.run(&json!({"do": "tell", "scan_id": id, "question": "light", "answer": "fine"})).ok().unwrap();
        let state = m.state().unwrap();
        assert_eq!(
            (&first(&state)["verdict"]["card"], &first(&state)["button"]),
            (&json!("company_light"), &Value::Null)
        );

        // Remembered, for this router only.
        m.check(true, false).ok().unwrap();
        press(&m, &events, json!({"password": SECRET, "name": "admin", "remember": true}));
        assert_eq!(m.state().unwrap()["router_check"]["saved"], true);
        *home.model.lock().unwrap() = "TL-WR841N";
        m.check(true, false).ok().unwrap();
        assert_eq!(first(&m.state().unwrap())["restart"]["saved"], false, "another router at the same address");
        *home.model.lock().unwrap() = "TL-WR840N";
        m.check(true, false).ok().unwrap();
        assert_eq!(first(&m.state().unwrap())["restart"]["saved"], true);
        // Android can't open it for a moment. Looking at the page deletes nothing.
        home.lock.store(8, Ordering::SeqCst);
        let state = m.state().unwrap();
        assert_eq!(
            (&first(&state)["restart"]["saved"], &state["router_check"]["saved"]),
            (&json!(false), &json!(false))
        );
        assert!(Vault::exists(&vault));
        home.lock.store(7, Ordering::SeqCst);
        assert_eq!(first(&m.state().unwrap())["restart"]["saved"], true);
        drop(m);
        remove(&folder);
    }

    /// Passwords that Android's key can't open now are asked for again. Only the person deletes them: there can be
    /// many, and Android may only be busy.
    #[test]
    fn saved_passwords_that_cannot_be_opened_stay_until_the_person_deletes_them() {
        for remember in [true, false] {
            let folder = folder(&format!("restart-lost-{remember}"));
            let home = Home::new(true);
            let (m, events) = open(&folder, HomePhone(home.clone()));
            m.check(true, false).ok().unwrap();
            let scan = m.cache().unwrap().scans(1).unwrap().remove(0).discovery;
            let old = router::Login { username: "admin".into(), password: "an old one".into(), saved_for: None };
            m.save_router_login(&scan, Some(&old)).unwrap();
            home.lock.store(8, Ordering::SeqCst);
            let (question, said) = press(&m, &events, json!({"password": SECRET, "remember": remember}));
            assert_eq!((question["saved"].clone(), visited(&said).0), (json!(false), "fixed"));
            let password = || m.router_login(&scan).map(|login| login.password);
            assert_eq!(password(), None);
            assert_eq!(m.state().unwrap()["logins"]["error"].is_string(), true);
            let told = said.iter().any(|e| e["notice"].to_string().contains("couldn't be saved"));
            assert_eq!(told, remember);
            home.lock.store(7, Ordering::SeqCst);
            assert_eq!(password().as_deref(), Some("an old one"), "nothing is lost");
            home.lock.store(8, Ordering::SeqCst);
            m.run(&json!({"do": "forget_logins"})).ok().unwrap();
            assert!(!Vault::exists(&folder.join("credentials.vault")));
            m.save_router_login(&scan, Some(&old)).unwrap();
            assert_eq!(password().as_deref(), Some("an old one"));
            drop(m);
            remove(&folder);
        }
    }

    /// Two routers of the same model at the same address, and one that says nothing.
    #[test]
    fn a_router_that_does_not_say_which_one_it_is_gets_no_saved_password() {
        let folder = folder("restart-nameless");
        let home = Home::new(true);
        let (m, events) = open(&folder, HomePhone(home.clone()));
        let vault = folder.join("credentials.vault");
        let look = |id: Option<&'static str>| {
            *home.id.lock().unwrap() = id;
            home.internet.store(false, Ordering::SeqCst);
            m.check(true, false).ok().unwrap();
            let state = m.state().unwrap();
            [&first(&state)["restart"], &state["router_check"]].map(|its| its["saved"] == true)
        };
        // Nothing is kept for it, also if the page says that it was asked to.
        assert_eq!(look(None), [false, false]);
        let (question, said) = press(&m, &events, json!({"password": SECRET, "name": "admin", "remember": true}));
        assert_eq!((&question["can_remember"], visited(&said).0), (&json!(false), "fixed"));
        assert!(!Vault::exists(&vault));

        assert_eq!(look(Some("aaaaaaaaaaaaaaaa")), [false, false]);
        let (question, _) = press(&m, &events, json!({"password": SECRET, "name": "admin", "remember": true}));
        assert_eq!((&question["can_remember"], &question["wifi_unknown"]), (&json!(true), &json!(false)));
        assert_eq!(look(Some("aaaaaaaaaaaaaaaa")), [true, true]);
        assert_eq!(look(Some("bbbbbbbbbbbbbbbb")), [false, false]);
        // It's asked for again, but the saved one is still there, and can be deleted.
        assert_eq!(look(None), [false, true]);
        assert!(Vault::exists(&vault));
        m.run(&json!({"do": "forget_router"})).ok().unwrap();
        assert!(!Vault::exists(&vault));
        drop(m);
        remove(&folder);
    }

    /// Before version 12 Android tells nobody whether the Wi-Fi has a password.
    #[test]
    fn an_old_phone_says_to_look_at_the_wifi() {
        let folder = folder("restart-old-phone");
        let home = Arc::new(Home { api: 30, ..Arc::into_inner(Home::new(true)).unwrap() });
        let (m, events) = open(&folder, HomePhone(home));
        m.check(true, false).ok().unwrap();
        let (question, _) = press(&m, &events, json!({"password": SECRET, "name": "admin", "remember": false}));
        assert_eq!(question["wifi_unknown"], true);
        drop(m);
        remove(&folder);
    }

    /// The router's password was changed after it was saved.
    #[test]
    fn a_saved_password_that_is_refused_goes_at_once() {
        let folder = folder("restart-refused");
        let home = Home::new(true);
        let (m, events) = open(&folder, HomePhone(home.clone()));
        m.check(true, false).ok().unwrap();
        let scan = m.cache().unwrap().scans(1).unwrap().remove(0).discovery;
        let old = router::Login { username: "admin".into(), password: "an old one".into(), saved_for: None };
        m.save_router_login(&scan, Some(&old)).unwrap();
        let (question, said) = press(&m, &events, json!({}));
        assert_eq!((question["saved"].clone(), visited(&said).0), (json!(true), "failed"));
        assert_eq!(first(said.last().unwrap())["restart"]["saved"], false);
        assert!(!Vault::exists(&folder.join("credentials.vault")));
        assert_eq!(*home.logins.lock().unwrap(), ["admin:an old one"]);
        drop(m);
        remove(&folder);
    }

    /// Android ended the app while the router restarted, or before.
    #[test]
    fn a_restart_goes_on_after_the_app_was_closed() {
        for (phase, sent, dies, notice) in [
            ("waiting", Some(20), false, None),
            ("sending", Some(20), true, None),
            ("waiting", Some(3600), false, Some("It was interrupted. Check again")),
            ("signing_in", None, false, Some("It was interrupted before the router was restarted.")),
        ] {
            let folder = folder(&format!("restart-again-{phase}-{}", sent.unwrap_or(0)));
            let home = Arc::new(Home { dies, ..Arc::into_inner(Home::new(true)).unwrap() });
            let (m, _) = open(&folder, HomePhone(home.clone()));
            m.check(true, false).ok().unwrap();
            let finding = first(&m.state().unwrap()).clone();
            let mut details = json!({"phase": phase, "scan_id": 1, "changes": [], "gateway": "192.168.1.1",
                                     "router": {"key": "192.168.1.1|tplink_gdpr|TL-WR840N|-"}, "target": "internet"});
            if let Some(ago) = sent {
                let at = chrono::Utc::now() - chrono::Duration::seconds(ago);
                details["sent_at"] = json!(at.to_rfc3339());
            }
            let id = finding["finding_id"].as_str().unwrap();
            m.cache().unwrap().start_fix(id, "internet_unreachable", "restart_router", "started", &details).unwrap();
            drop(m);

            *home.restarted.lock().unwrap() = Some(home.time());
            let (m, events) = open(&folder, HomePhone(home.clone()));
            m.resume();
            let state = m.state().unwrap();
            if let Some(notice) = notice {
                assert!(state["notice"]["en"].as_str().unwrap().starts_with(notice), "{}", state["notice"]);
                assert_eq!((&state["busy"], &state["now"]), (&json!(false), &Value::Null));
                assert_ne!(state["history"][0]["status"], "started");
            } else {
                // A page that opens now shows it, and nothing else can be started.
                assert_eq!((&state["busy"], &state["now"]["type"]), (&json!(true), &json!("repair")), "{phase}");
                assert!(state["now"]["since"].as_u64().unwrap() >= 20 && state["now"]["step"] == "restarting");
                assert!(m.check(true, false).is_err());
                let said = until_over(&events);
                let end = if dies { "unconfirmed" } else { "fixed" };
                assert_eq!(visited(&said).0, end, "{phase}");
                let state = said.last().unwrap();
                assert_eq!((&state["history"][0]["status"], &state["notice"]), (&json!(end), &Value::Null));
                assert_eq!(state["checks"].as_array().unwrap().len(), 2, "{phase}: and then a check");
            }
            m.resume();
            assert!(home.logins.lock().unwrap().is_empty() && home.restarts.load(Ordering::SeqCst) == 0, "{phase}");
            drop(m);
            remove(&folder);
        }
    }

    /// Every button is tapped twice, and the page asks for the state in between.
    #[test]
    fn two_taps_are_one_login_and_one_restart() {
        let folder = folder("restart-twice");
        let home = Home::new(true);
        let (m, events) = open(&folder, HomePhone(home.clone()));
        m.check(true, false).ok().unwrap();
        let fix = json!({"do": "fix", "finding_id": first(&m.state().unwrap())["finding_id"]});
        drain(&events);
        [&fix, &fix].into_iter().for_each(|command| m.handle(command.clone()));
        wait_for(&events, "question");
        let yes = json!({"do": "answer", "yes": true, "password": SECRET, "name": "admin", "remember": true});
        [&yes, &yes, &fix, &yes].into_iter().for_each(|command| m.handle(command.clone()));
        while m.busy.load(Ordering::SeqCst) {
            std::thread::sleep(Duration::from_millis(20));
        }
        assert_eq!((home.logins.lock().unwrap().len(), home.restarts.load(Ordering::SeqCst)), (1, 1));
        let fixes = m.cache().unwrap().fixes(None, 9).unwrap();
        assert_eq!((fixes.len(), fixes[0].status.as_str()), (1, "fixed"));
        drop(m);
        remove(&folder);
    }

    /// The phone's storage gets full while the router restarts. The person still hears how it
    /// ended, the app can be used again, and the next start doesn't restart anything.
    #[test]
    fn a_full_disk_in_the_middle_of_a_restart() {
        for helps in [true, false] {
            let folder = folder(&format!("restart-full-{helps}"));
            let home = Home::new(helps);
            let (m, events) = open(&folder, HomePhone(home.clone()));
            m.check(false, false).ok().unwrap();
            drain(&events);
            m.handle(json!({"do": "fix", "finding_id": first(&m.state().unwrap())["finding_id"]}));
            wait_for(&events, "question");
            m.handle(json!({"do": "answer", "yes": true, "password": SECRET, "name": "admin", "remember": true}));
            while wait_for(&events, "repair")["step"] != "restarting" {}
            let full = a3_fix::a4_rollback::a1_discovery::a6_cache::connect(&m.db()).unwrap();
            for (table, what) in ["scans", "findings", "fixes", "reports", "verdicts", "answers"]
                .iter()
                .flat_map(|table| ["INSERT", "UPDATE"].map(|what| (table, what)))
            {
                let sql = format!(
                    "CREATE TRIGGER full_{table}_{what} BEFORE {what} ON {table} \
                     BEGIN SELECT RAISE(ABORT, 'database or disk is full'); END"
                );
                full.execute(&sql, []).unwrap();
            }
            let said = until_over(&events);
            let error = said.iter().find(|e| e["type"] == "error").unwrap();
            assert!(error["text"]["en"].as_str().unwrap().starts_with("The phone's storage is full"), "{error}");
            let end = if helps { "fixed" } else { "no-help" };
            assert_eq!(visited(&said).0, end, "how the restart ended is told all the same");
            assert_eq!(first(said.last().unwrap())["result"]["status"], end);
            drop(m);
            let (m, _) = open(&folder, HomePhone(home.clone()));
            m.resume();
            while m.busy.load(Ordering::SeqCst) {
                std::thread::sleep(Duration::from_millis(20));
            }
            assert_eq!((home.logins.lock().unwrap().len(), home.restarts.load(Ordering::SeqCst)), (1, 1));
            // Windows removes nothing that is still open, and the thread of the restart draws the page after it's free.
            while Arc::strong_count(&m) > 1 {
                std::thread::sleep(Duration::from_millis(20));
            }
            drop((m, full));
            remove(&folder);
        }
    }

    /// The app gave up waiting for a router that is only slow. The first check that sees it
    /// again knows that it was just restarted, and doesn't ask for the same once more.
    #[test]
    fn a_router_that_came_back_late_was_restarted_too() {
        for (name, minutes, reason, gone, just) in [
            ("late", 6, "not_back", true, true),
            ("late-on-another-network", 6, "other_network", true, true),
            ("never-seen-to-go", 6, "other_network", false, false),
            ("yesterday", 24 * 60, "not_back", true, false),
            ("from-the-future", -60, "not_back", true, false),
            ("solved", 6, "solved", true, false),
        ] {
            let folder = folder(name);
            let (m, _events) = open(&folder, HomePhone(Home::new(false)));
            m.check(false, false).ok().unwrap();
            let id = first(&m.state().unwrap())["finding_id"].clone();
            let cache = m.cache().unwrap();
            let at = (chrono::Utc::now() - chrono::Duration::minutes(minutes)).to_rfc3339();
            let details = json!({"phase": "waiting", "sent_at": at, "scan_id": 1, "changes": [], "reason": reason,
                                 "gone": gone, "router": {"key": "192.168.1.1|tplink_gdpr|TL-WR840N|-"}});
            let id =
                cache.start_fix(id.as_str().unwrap(), "internet_unreachable", "restart_router", "started", &details);
            cache.finish_fix(id.unwrap(), "unconfirmed", &details).unwrap();
            for look in [just, false] {
                m.check(false, false).ok().unwrap();
                let state = m.state().unwrap();
                let problem = first(&state);
                assert_eq!(problem["button"].is_null(), look, "{name}: only the first one: {problem}");
                let unplug = problem["steps"].as_array().unwrap().iter().any(|s| s["picture"] == "plug_out");
                assert_eq!(unplug, !look, "{name}");
            }
            drop((m, cache));
            remove(&folder);
        }
    }

    /// The seconds go on for a page that is opened in the middle.
    #[test]
    fn the_seconds_of_a_restart_go_on() {
        let folder = folder("since");
        let (m, _) = open(&folder, HomePhone(Home::new(true)));
        let later = |step: &str| {
            let event = json!({"type": "repair", "step": step, "since": 5, "join": false});
            *locked(&m.now) = (event, Instant::now() - Duration::from_secs(40));
            m.now()["since"].as_u64().unwrap()
        };
        assert_eq!([later("signing_in"), later("restarting"), later("back")], [5, 45, 45]);
        drop(m);
        remove(&folder);
    }

    #[test]
    fn a_phone_is_checked_for_what_the_person_wants() {
        let off = |checked: &str, more: Value| {
            let mut scan = json!({"internet": {"reachable": null}, "phone": {"checked": checked, "wifi_on": true,
                                  "mobile": {"sim": "ready"}, "look": "no_permission"}});
            scan["phone"].as_object_mut().unwrap().extend(more.as_object().unwrap().clone());
            scan
        };
        let home = json!({"gateway": "192.168.1.1", "gateway_latency": {"received": 4}, "internet": {"reachable": false},
                          "phone": {"checked": "wifi", "wifi_on": true}, "wifi_connection": {"ssid": "MyHome"}});
        let run = |name: &str, scans: Vec<Value>, work: &dyn Fn(&Manager)| {
            let folder = folder(name);
            let skips = Arc::new(Mutex::new(vec![]));
            let (m, _events) = open(&folder, PhoneLike(Mutex::new(scans), skips.clone()));
            work(&m);
            let report = m.state().unwrap()["report"].clone();
            drop(m);
            remove(&folder);
            let skips: Vec<(bool, bool, bool)> =
                skips.lock().unwrap().iter().map(|s| (s.internet, s.wait, s.traceroute)).collect();
            let card = report["problems"][0]["verdict"]["card"].as_str().map(str::to_string);
            (skips, card, report["facts"]["goal"].clone())
        };
        let (look, full, quick) = ((true, true, false), (false, false, false), (false, true, true));
        let card = |name: &str| Some(name.to_string());

        let r = run("goal-none", vec![off("mobile", json!({}))], &|m| m.check(false, false).ok().unwrap());
        assert_eq!(r, (vec![full], card("choose_goal"), Value::Null));
        let r = run("goal-home", vec![off("mobile", json!({}))], &|m| m.check_for(false, Some("home")).ok().unwrap());
        assert_eq!(r, (vec![look], card("ask_home_seen"), json!("home")));
        let r =
            run("goal-mobile", vec![off("mobile", json!({}))], &|m| m.check_for(true, Some("mobile")).ok().unwrap());
        assert_eq!(r, (vec![quick], None, json!("mobile")));
        // It joined the Wi-Fi meanwhile, so everything can be checked, and no goal is needed.
        let r = run("goal-joined", vec![home.clone()], &|m| m.check_for(false, Some("home")).ok().unwrap());
        assert_eq!(r, (vec![look, full], card("ask_light"), Value::Null));

        // After a visit the check goes on with the same goal...
        let visit = |m: &Manager, rule: &str| {
            let id = problem(&m.state().unwrap(), rule)["finding_id"].as_str().unwrap().to_string();
            assert!(m.fix(&id, false).is_ok_and(|s| s == Status::AlreadyGone));
        };
        let data_off = json!({"mobile": {"sim": "ready", "data_on": false}});
        let scans = vec![off("none", data_off), off("mobile", json!({}))];
        let r = run("goal-visit", scans, &|m| {
            m.check_for(true, Some("mobile")).ok().unwrap();
            visit(m, "phone_mobile_data_off");
        });
        assert_eq!(r, (vec![quick, quick], None, json!("mobile")));
        // ...and is a whole one if the phone may be at home now.
        let r = run("goal-join", vec![off("none", json!({})), home], &|m| {
            m.check_for(true, Some("home")).ok().unwrap();
            visit(m, "phone_not_connected");
        });
        assert_eq!(r, (vec![(true, true, true), look, full], card("ask_light"), Value::Null));
    }

    /// The Wi-Fi of earlier checks is missed only by a phone that can look around.
    #[test]
    fn the_wifi_of_earlier_checks_is_remembered() {
        let home = json!({"gateway": "192.168.1.1", "internet": {"reachable": true}, "phone": {"checked": "wifi"},
                          "wifi_connection": {"ssid": "MyHome"}});
        let away = json!({"wifi_networks": [{"ssid": "Shop"}], "internet": {"reachable": true},
                          "phone": {"checked": "mobile", "wifi_on": true, "look": "fresh", "mobile": {"sim": "ready"}}});
        let folder = folder("usual");
        let (m, _events) = open(&folder, PhoneLike(Mutex::new(vec![home, away]), Default::default()));
        m.check(true, false).ok().unwrap();
        m.check_for(true, Some("home")).ok().unwrap();
        let question = &m.state().unwrap()["report"]["problems"][0]["verdict"]["question"];
        assert_eq!((&question["id"], question["answers"].as_array().unwrap().len()), (&json!("at_home"), 3));
        assert!(question["about"]["ar"].as_str().unwrap().contains("MyHome"));
        assert!(!m.export(Lang::En, false).unwrap().contains("MyHome"));
        let id = m.state().unwrap()["report"]["scan_id"].clone();
        assert!(m.message(Lang::En, &id).err().unwrap().technical.contains("no message"));
        drop(m);
        let raw = std::fs::read(folder.join("network_cache.db")).unwrap();
        assert!(!raw.windows(6).any(|w| w == b"MyHome"), "the name is never readable in the file");
        remove(&folder);
    }

    #[test]
    fn a_computer_has_no_verdict_and_no_questions() {
        let folder = folder("no-verdict");
        let (m, events) = open(&folder, Odd(adapter_off, || panic!("not needed")));
        let _ = m.check_for(true, Some("home"));
        let cache = m.cache().unwrap();
        let id = cache.scan_times(1).unwrap()[0].0;
        assert_eq!((cache.verdict(id).unwrap(), cache.answers(id).unwrap()), (None, json!({})));
        let report = cache.report(id).unwrap().unwrap();
        assert!(!report.to_string().contains("verdict") && report["facts"].get("goal").is_none());
        m.handle(json!({"do": "tell", "scan_id": id, "question": "light", "answer": "red"}));
        assert!(wait_for(&events, "error")["technical"].as_str().unwrap().contains("unknown command"));
        drop(cache);
        std::thread::sleep(Duration::from_millis(300)); // The job of that command ends.
        drop(m);
        let _ = std::fs::remove_dir_all(folder);
    }

    /// A2 has its own list, because it doesn't load router.rs.
    #[test]
    fn the_families_of_a_card_are_those_of_the_router() {
        assert_eq!(router::FAMILIES.map(|family| family.name), a2_rules::FAMILIES);
    }

    /// Without a server, and without a model, nobody sees them, and what a page could ask of
    /// them does nothing. A repair that A3 doesn't offer now neither.
    #[test]
    fn what_is_not_there_does_nothing() {
        let folder = folder("aside");
        let home = Home::new(true);
        let (m, events) = open(&folder, HomePhone(home.clone()));
        m.start_helpers();
        m.check(true, false).ok().unwrap();
        m.leaving();
        let state = m.state().unwrap();
        assert!(state["help"].is_null() && state["ai"].is_null());
        assert!(first(&state)["restart"].is_object());
        for command in [
            json!({"do": "share", "yes": true}),
            json!({"do": "case_answer", "case": 1, "answer": "paid"}),
            json!({"do": "case_drop", "case": 1}),
            json!({"do": "ai", "what": "get"}),
            json!({"do": "fix", "finding_id": first(&state)["finding_id"], "action": "visit_wifi"}),
            json!({"do": "fix", "finding_id": first(&state)["finding_id"], "action": "Restart_router"}),
            json!({"do": "fix", "finding_id": first(&state)["finding_id"], "action": 5}),
            json!({"do": "fix", "finding_id": "another", "action": "restart_router"}),
            json!({"do": "fix", "action": "restart_router"}),
        ] {
            drain(&events);
            m.handle(command.clone());
            let said = until_over(&events);
            assert!(said.iter().any(|e| e["type"] == "error"), "{command}");
            assert!(!said.iter().any(|e| e["type"] == "question"), "{command}");
        }
        let cache = m.cache().unwrap();
        assert!(cache.fixes(None, 9).unwrap().is_empty() && cache.cases(None, 9).unwrap().is_empty());
        assert!(["share", "sync", "model"].iter().all(|name| cache.kept(name).unwrap().is_none()));

        // A failure or a crash in there stays there.
        assert_eq!(m.aside(|| Ok(json!(1))), json!(1));
        assert_eq!(m.aside(|| Err::<Value, _>("a pretend failure".into())), Value::Null);
        assert_eq!(m.aside(|| -> Result<Value, String> { panic!("a pretend crash") }), Value::Null);
        drop((cache, m));
        let _ = std::fs::remove_dir_all(&folder);

        let (computer, _events) = manager("aside-computer", Pretend::default());
        computer.start_helpers();
        computer.aside(|| -> Result<(), String> { panic!("a computer has none of it") });
        let state = computer.state().unwrap();
        assert!(state["help"].is_null() && state["ai"].is_null());
        let folder = computer.folder.clone();
        drop(computer);
        let _ = std::fs::remove_dir_all(folder);
    }

    // ---- What to try next (AI1) ----

    /// What the report suggests: {"pick","own"} and whom to call.
    fn suggested(state: &Value) -> (&str, bool, &str) {
        let advice = &first(state)["advice"];
        let message = advice["message"]["en"].as_str().unwrap_or_default();
        let whom = if message.contains("home internet") { "company" } else { message };
        (advice["pick"].as_str().unwrap_or("nothing"), advice["own"] == true, whom)
    }

    /// The check that a person starts.
    fn whole(h: &Helper, internet: bool) -> Value {
        h.home.internet.store(internet, Ordering::SeqCst);
        h.m.check(false, false).ok().unwrap();
        h.m.state().unwrap()
    }

    /// Without a light that could tell: the question, the restart, the wire, the company, and
    /// then the end. Never the same again, and the case knows it too.
    #[test]
    fn each_check_suggests_the_next_step_until_nothing_is_left() {
        let web = Web::new(|_| reply("204 N", b""));
        let h = Helper::new("next", Some(web.server(&[&key(1)])));
        let state = whole(&h, false);
        assert_eq!(suggested(&state), ("ask:light", true, "company"));
        let id = state["report"]["scan_id"].as_i64().unwrap();
        h.m.tell(id, "light", Some("none")).ok().unwrap();
        let state = h.m.state().unwrap();
        // The card asks whether others have internet. The restart is still first, as it solves the most.
        assert_eq!(suggested(&state), ("do:restart_router", false, "company"));

        // The button of the suggestion: A3 asks as always.
        let fix = json!({"do": "fix", "finding_id": first(&state)["finding_id"],
                         "action": first(&state)["advice"]["action"]});
        drain(&h.events);
        h.m.handle(fix.clone());
        let question = wait_for(&h.events, "question");
        assert_eq!(question["kind"], "restart");
        h.m.handle(json!({"do": "answer", "yes": true, "password": SECRET}));
        assert_eq!(visited(&until_over(&h.events)).0, "no-help");

        let state = h.m.state().unwrap();
        let verdict = &first(&state)["verdict"];
        assert_eq!((&verdict["card"], &verdict["answered"]), (&json!("line_or_company"), &json!("light")));
        assert_eq!(suggested(&state), ("ask:others", true, "company"));
        let refused = h.says(fix);
        assert!(refused.iter().any(|e| e["type"] == "error") && !refused.iter().any(|e| e["type"] == "question"));
        let state = whole(&h, false);
        assert_eq!(suggested(&state), ("card:wire_loose", false, "company"));
        let steps = first(&state)["advice"]["steps"].to_string();
        assert!(steps.contains("Push both ends") && !steps.contains("Unplug"), "that was just done: {steps}");

        assert_eq!(suggested(&whole(&h, false)), ("card:company_up", false, "company"));
        for _ in 0..2 {
            let state = whole(&h, false);
            assert_eq!(suggested(&state), ("none", false, "company"));
            assert_eq!(first(&state)["advice"]["kind"], "end");
        }
        assert_eq!(h.home.restarts.load(Ordering::SeqCst), 1);

        let cache = h.m.cache().unwrap();
        let latest = cache.scan_times(9).unwrap();
        let advice = cache.advice(latest[2].0).unwrap().unwrap();
        assert_eq!(
            (&advice["model"], &advice["pick"], &advice["sure"]),
            (&json!(ai1_advisor::PICKER), &json!("card:company_up"), &json!("medium"))
        );
        let case = cache.cases(None, 9).unwrap().remove(0).payload["case"].clone();
        assert_eq!(case["ai"], json!({"model": ai1_advisor::PICKER, "pick": "card:company_up", "sure": "medium"}));

        // It worked in between, so the next fault is a new one.
        assert_eq!(first(&whole(&h, true)), &Value::Null);
        assert_eq!(suggested(&whole(&h, false)), ("ask:light", true, "company"));
        h.end();
    }

    /// Whoever doesn't press the button, or can't, gets the next step at the next check.
    #[test]
    fn a_step_that_nobody_takes_is_not_suggested_for_ever() {
        let h = Helper::new("not-taken", None);
        let state = whole(&h, false);
        h.m.tell(state["report"]["scan_id"].as_i64().unwrap(), "light", Some("none")).ok().unwrap();
        assert_eq!(suggested(&h.m.state().unwrap()).0, "do:restart_router");
        let picks: Vec<String> = (0..4).map(|_| suggested(&whole(&h, false)).0.to_string()).collect();
        assert_eq!(picks, ["ask:others", "card:wire_loose", "card:company_up", "none"]);
        assert!(first(&h.m.state().unwrap())["can_fix"] == true, "the button of the verdict stays");
        h.end();
    }

    /// Whoever checks all day long doesn't hear the same again from the beginning.
    #[test]
    fn many_checks_of_one_fault_never_start_over() {
        let h = Helper::new("many", None);
        let state = whole(&h, false);
        h.m.tell(state["report"]["scan_id"].as_i64().unwrap(), "light", Some("none")).ok().unwrap();
        let mut picks = vec![suggested(&h.m.state().unwrap()).0.to_string()];
        for _ in 0..27 {
            picks.push(suggested(&whole(&h, false)).0.to_string());
        }
        picks.retain(|pick| pick != "none");
        assert_eq!(picks, ["do:restart_router", "ask:others", "card:wire_loose", "card:company_up"]);
        h.end();
    }

    /// The phone ended the app after an answer was saved, and before AI1 was asked again.
    #[test]
    fn a_suggestion_from_before_an_answer_is_never_shown() {
        let h = Helper::new("cut-off", None);
        let state = whole(&h, false);
        assert_eq!(suggested(&state).0, "ask:light");
        let id = state["report"]["scan_id"].as_i64().unwrap();
        h.m.cache().unwrap().write_answer(id, "light", Some("red")).unwrap();
        h.m.report(id).unwrap();
        let h = h.again(None);
        let state = h.m.state().unwrap();
        assert_eq!(first(&state)["verdict"]["card"], "fibre_cut");
        assert_eq!(suggested(&state).0, "nothing", "the light was looked at");
        let sent = h.m.message(Lang::En, &json!(id)).ok().unwrap();
        assert!(sent.contains("my home internet isn't working"));
        // The next check goes on as usual.
        assert_eq!(suggested(&whole(&h, false)).0, "none");
        h.end();
    }

    /// Only the app itself makes a quick check. It says so before it guesses.
    #[test]
    fn a_quick_check_is_followed_by_a_whole_one() {
        let h = Helper::new("quick", None);
        let state = h.check(false);
        h.m.tell(state["report"]["scan_id"].as_i64().unwrap(), "light", Some("none")).ok().unwrap();
        assert_eq!(suggested(&h.m.state().unwrap()).0, "do:restart_router");
        assert_eq!(suggested(&h.check(false)).0, "ask:others");
        assert_eq!(suggested(&h.check(false)).0, "check:full");
        assert_eq!(suggested(&whole(&h, false)).0, "card:wire_loose");
        h.end();
    }

    /// The router never restarted, so nobody is told to press the same button again.
    #[test]
    fn a_router_that_can_only_be_restarted_by_hand() {
        let h = Helper::new("by-hand", None);
        let state = whole(&h, false);
        let id = state["report"]["scan_id"].as_i64().unwrap();
        h.m.tell(id, "light", Some("none")).ok().unwrap();
        for (reason, next) in [("still_on", "ask:others"), ("busy", "do:restart_router")] {
            let cache = h.m.cache().unwrap();
            let fix = cache.start_fix(
                first(&state)["finding_id"].as_str().unwrap(),
                "internet_unreachable",
                a3_fix::RESTART_ROUTER,
                "started",
                &json!({"scan_id": id}),
            );
            let details = json!({"scan_id": id, "reason": reason});
            cache.finish_fix(fix.unwrap(), "failed", &details).unwrap();
            h.m.advise(id).unwrap();
            assert_eq!(suggested(&h.m.state().unwrap()).0, next, "{reason}");
        }
        h.end();
    }

    #[test]
    fn an_answer_of_a_moment_ago_counts_for_the_next_check() {
        let h = Helper::new("kept-answer", None);
        let answers = |h: &Helper| {
            let cache = h.m.cache().unwrap();
            cache.answers(cache.scan_times(1).unwrap()[0].0).unwrap()
        };
        let state = whole(&h, false);
        h.m.tell(state["report"]["scan_id"].as_i64().unwrap(), "light", Some("fine")).ok().unwrap();
        let state = whole(&h, false);
        assert_eq!(answers(&h), json!({"light": "fine"}));
        let verdict = &first(&state)["verdict"];
        assert_eq!(
            (&verdict["card"], &verdict["answered"]),
            (&json!("company_light"), &json!("light")),
            "and can be changed"
        );
        // Another router, another home.
        *h.home.id.lock().unwrap() = Some("fedcba9876543210");
        *h.home.wifi.lock().unwrap() = "Somewhere".into();
        whole(&h, false);
        assert_eq!(answers(&h), json!({}));
        // It worked in between.
        let id = h.m.cache().unwrap().scan_times(1).unwrap()[0].0;
        h.m.tell(id, "light", Some("red")).ok().unwrap();
        whole(&h, true);
        whole(&h, false);
        assert_eq!(answers(&h), json!({}));

        for (then, now, still) in [
            ("2026-12-31T10:00:00+00:00", "2026-12-31T10:59:00+00:00", true),
            ("2026-12-31T10:00:00+00:00", "2026-12-31T11:01:00+00:00", false),
            ("2026-12-31T10:00:00+00:00", "2026-12-31T09:59:00+00:00", false), // The clock was set back.
            ("", "2026-12-31T09:59:00+00:00", false),
        ] {
            assert_eq!(within(then, now, STILL_TRUE), still, "{then} {now}");
        }
        h.end();
    }

    /// A7 opens no case for the cards that AI1 has nothing to say about.
    #[test]
    fn the_cards_without_a_fault_are_the_same_for_both() {
        assert_eq!(ai1_advisor::NO_FAULT, a7_sync::cases::NO_CASE);
        assert_eq!(ai1_advisor::PICKER, a7_sync::cases::RULE);
        assert!(a7_sync::cases::PICKS.contains(&ai1_advisor::NONE));
        let done: Vec<&str> = ai1_advisor::ALONE.iter().filter_map(|step| step.strip_prefix("do:")).collect();
        assert!(done.iter().all(|did| a7_sync::cases::TRIED.contains(did)));
    }

    // ---- Helping others (A7) ----

    /// The words of a case are written down in A7 once more, because it doesn't load the others.
    #[test]
    fn the_words_of_a_case_are_those_of_the_others() {
        use a7_sync::cases;
        assert_eq!((cases::SIGNS, cases::PROBLEMS), (a2_rules::SIGNS, a2_rules::PROBLEMS));
        assert_eq!(cases::FAMILIES, a2_rules::FAMILIES);
        let words = a2_rules::words();
        assert_eq!((&words["who"], &words["sure"]), (&json!(cases::WHO), &json!(cases::SURE)));
        assert_eq!(cases::MODELS, router::MODELS);
        assert!(router::catalogue().iter().all(|its| ai1_advisor::KINDS.contains(&its.kind.as_str())));
        for maker in router::makers().into_iter().chain(a2_rules::BRANDS) {
            assert!(cases::BRANDS.iter().any(|brand| brand.eq_ignore_ascii_case(maker)), "{maker}");
        }
        // Every end of a repair is a word of a case, or one that says that nothing was tried.
        let not_tried = [Status::NeedsYes, Status::NeedsAdmin, Status::NotFixable, Status::Manual, Status::Stopped];
        let ends = [Status::Fixed, Status::AlreadyGone, Status::NotYet, Status::NoHelp, Status::Unconfirmed];
        assert!(ends.iter().all(|end| cases::ENDS.contains(&end.name())));
        assert!(not_tried.iter().all(|end| !cases::ENDS.contains(&end.name())));

        let mut described = a5_report::described_fields();
        let mut fields = cases::FIELDS.to_vec();
        described.sort();
        fields.sort();
        assert_eq!(described, fields, "every field that is sent is shown");
        // And with words of its own, not as a code.
        let problems = cases::PROBLEMS.iter().flat_map(|p| [format!("problem:{p}"), format!("note:{p}")]);
        for sign in cases::SIGNS.map(String::from).into_iter().chain(problems) {
            let text = |sign: &str| a5_report::describe_case(&json!({"signs": [sign]}))[2]["value"].clone();
            let no_word = sign.split_once(':').map_or("no_word".into(), |(kind, _)| format!("{kind}:no_word"));
            for lang in ["en", "ar"] {
                let its = text(&sign)[lang].clone();
                assert!(its != sign && its != text(&no_word)[lang] && its != text("")[lang], "{sign}: {its}");
            }
        }
        for kind in ["what_helped", "is_it_back"] {
            let asked = a5_report::describe_case_question(kind, &cases::answers(kind));
            for answer in asked["answers"].as_array().unwrap() {
                assert_ne!(answer["text"]["en"], answer["id"], "{kind}");
            }
        }
    }

    /// Only A1 (its tests of the connection), the part that talks to the router, and A7 may use
    /// the network. The words are cut in two so that this file doesn't hold them.
    #[test]
    fn no_other_file_uses_the_network() {
        let words = [concat!("ur", "eq"), concat!("Tcp", "Stream"), concat!("Udp", "Socket"), concat!("sock", "et2")];
        let mut with = vec![];
        for file in std::fs::read_dir(env!("CARGO_MANIFEST_DIR")).unwrap() {
            let path = file.unwrap().path();
            if path.extension().is_some_and(|end| end == "rs") {
                let source = std::fs::read_to_string(&path).unwrap();
                if words.iter().any(|word| source.contains(word)) {
                    with.push(path.file_name().unwrap().to_str().unwrap().to_string());
                }
            }
        }
        with.sort();
        assert_eq!(with, ["a1_discovery.rs", "a7_sync.rs", "router.rs"]);
    }

    /// The home of the tests above, with a clock, and with everything in its scan that must
    /// never leave the phone.
    struct Helped {
        home: Arc<Home>,
        clock: Arc<Mutex<DateTime<Utc>>>,
    }

    const PRIVATE: [&str; 9] = [
        "MarkerWifi",
        "MarkerDevice",
        "MarkerSerial",
        "MarkerCarrier",
        "aa:bb:cc:dd:ee:ff",
        "aabbccddeeff",
        "192.168.1.",
        "0123456789abcdef",
        SECRET,
    ];

    impl Machine for Helped {
        fn scan(&self, skip: Skip, stage: &dyn Fn(&'static str)) -> Value {
            let mut scan = HomePhone(self.home.clone()).scan(skip, stage);
            scan["wifi_connection"] =
                json!({"ssid": self.home.wifi.lock().unwrap().clone(), "bssid": "aa:bb:cc:dd:ee:ff"});
            scan["devices"] = json!([{"ip": "192.168.1.7", "mac": "aa:bb:cc:dd:ee:ff", "hostname": "MarkerDevice"}]);
            scan["router"]["firmware"] = json!("MarkerSerial");
            scan["phone"]["mobile"] = json!({"sim": "ready", "carrier": "MarkerCarrier"});
            scan
        }
        fn computer(&self) -> Box<dyn Computer> {
            Box::new(HomePhone(self.home.clone()))
        }
        fn os(&self) -> Os {
            Os::Android
        }
        fn key_lock(&self) -> Box<dyn KeyLock> {
            HomePhone(self.home.clone()).key_lock()
        }
        fn now(&self) -> DateTime<Utc> {
            *self.clock.lock().unwrap()
        }
    }

    use a7_sync::tests::{Web, key, reply, signed};

    /// A phone in that home, whose app was built for this server.
    struct Helper {
        folder: PathBuf,
        home: Arc<Home>,
        clock: Arc<Mutex<DateTime<Utc>>>,
        m: Arc<Manager>,
        events: Receiver<Value>,
    }

    impl Helper {
        fn new(name: &str, server: Option<a7_sync::Server>) -> Helper {
            let start = DateTime::parse_from_rfc3339("2027-01-10T10:00:00Z").unwrap().to_utc();
            let (folder, home) = (folder(name), Home::new(false));
            let clock = Arc::new(Mutex::new(start));
            let (m, events) = Helper::open(&folder, &home, &clock, server);
            Helper { folder, home, clock, m, events }
        }

        fn open(
            folder: &Path,
            home: &Arc<Home>,
            clock: &Arc<Mutex<DateTime<Utc>>>,
            server: Option<a7_sync::Server>,
        ) -> (Arc<Manager>, Receiver<Value>) {
            let (m, events) = open(folder, Helped { home: home.clone(), clock: clock.clone() });
            let mut m = Arc::into_inner(m).unwrap();
            m.helping.server = server;
            (Arc::new(m), events)
        }

        /// The app is closed and opened again.
        fn again(self, server: Option<a7_sync::Server>) -> Helper {
            let Helper { folder, home, clock, m, .. } = self;
            drop(m);
            let (m, events) = Helper::open(&folder, &home, &clock, server);
            Helper { folder, home, clock, m, events }
        }

        fn later(&self, hours: i64) {
            *self.clock.lock().unwrap() += chrono::TimeDelta::hours(hours);
        }

        fn check(&self, internet: bool) -> Value {
            self.home.internet.store(internet, Ordering::SeqCst);
            self.m.check(true, false).ok().unwrap();
            self.m.state().unwrap()
        }

        fn help(&self) -> Value {
            self.m.state().unwrap()["help"].clone()
        }

        fn says(&self, command: Value) -> Vec<Value> {
            drain(&self.events);
            self.m.handle(command);
            until_over(&self.events)
        }

        fn end(self) {
            let folder = self.folder.clone();
            drop(self);
            let _ = std::fs::remove_dir_all(folder);
        }
    }

    /// A phone in that home, with more in its scan: `merge` of serde's objects, one level deep.
    struct Seen(Arc<Home>, Arc<Mutex<Value>>);

    impl Machine for Seen {
        fn scan(&self, skip: Skip, stage: &dyn Fn(&'static str)) -> Value {
            let mut scan = HomePhone(self.0.clone()).scan(skip, stage);
            for (part, fields) in self.1.lock().unwrap().as_object().unwrap() {
                let Some(fields) = fields.as_object() else {
                    scan[part] = fields.clone();
                    continue;
                };
                for (name, value) in fields {
                    scan[part][name] = value.clone();
                }
            }
            scan
        }
        fn computer(&self) -> Box<dyn Computer> {
            Box::new(HomePhone(self.0.clone()))
        }
        fn os(&self) -> Os {
            Os::Android
        }
        fn key_lock(&self) -> Box<dyn KeyLock> {
            HomePhone(self.0.clone()).key_lock()
        }
    }

    const EARTHLINK: &str = "37.236.5.6";
    const ZAIN: &str = "45.153.116.9";

    struct Street {
        folder: PathBuf,
        seen: Arc<Mutex<Value>>,
        m: Arc<Manager>,
        events: Receiver<Value>,
    }

    impl Street {
        fn new(name: &str) -> Street {
            let (folder, seen) = (folder(name), Arc::new(Mutex::new(json!({}))));
            let (m, events) = open(&folder, Seen(Home::new(false), seen.clone()));
            Street { folder, seen, m, events }
        }

        /// A check at home, with a VPN off and a Wi-Fi that isn't a hotspot, and `more` seen.
        fn check(&self, address: &str, more: Value) -> Value {
            let mut seen = json!({"phone": {"vpn": false, "metered": false}, "internet": {"reachable": true},
                                  "nat_type": {"public_ip": address}});
            for (part, fields) in more.as_object().unwrap() {
                match fields.as_object() {
                    Some(all) => all.iter().for_each(|(name, value)| seen[part][name] = value.clone()),
                    None => seen[part] = fields.clone(),
                }
            }
            *self.seen.lock().unwrap() = seen;
            self.m.check(true, false).ok().unwrap();
            self.isp()
        }

        fn isp(&self) -> Value {
            self.m.state().unwrap()["isp"].clone()
        }

        fn says(&self, command: Value) -> Vec<Value> {
            drain(&self.events);
            self.m.handle(command);
            until_over(&self.events)
        }

        fn kept(&self) -> Value {
            self.m.cache().unwrap().kept("isp").unwrap().unwrap_or_default()
        }

        /// The start of the ready message, once the internet is gone and the light is fine.
        fn message(&self) -> [String; 2] {
            self.check("", json!({"internet": {"reachable": false}}));
            let id = self.m.state().unwrap()["report"]["scan_id"].as_i64().unwrap();
            assert!(self.m.tell(id, "light", Some("fine")).is_ok());
            self.greeting()
        }

        fn greeting(&self) -> [String; 2] {
            let state = self.m.state().unwrap();
            ["en", "ar"].map(|lang| {
                let message = first(&state)["verdict"]["message"][lang].as_str().unwrap().to_string();
                // Without the signs that keep a name in its own direction.
                message.split([',', '\u{60c}']).next().unwrap().replace(['\u{2068}', '\u{2069}'], "")
            })
        }

        fn end(self) {
            let folder = self.folder.clone();
            drop(self);
            let _ = std::fs::remove_dir_all(folder);
        }
    }

    #[test]
    fn the_company_comes_from_the_address_and_stands_in_the_message() {
        let h = Street::new("company");
        assert_eq!(h.isp(), Value::Null, "nothing was checked yet");
        assert_eq!(h.message(), ["Hello", "مرحباً"]);
        assert_eq!((&h.isp()["name"], &h.isp()["from"]), (&Value::Null, &Value::Null));
        let isp = h.check(EARTHLINK, json!({}));
        assert_eq!((&isp["name"]["en"], &isp["from"]), (&json!("EarthLink"), &json!("address")));
        assert!(isp["choices"].as_array().unwrap().len() >= 10);
        // Without internet there's no address, and that's when the name is needed.
        let hello = h.message();
        assert_eq!(hello, ["Hello EarthLink", "مرحباً ايرثلنك"]);
        assert!(!h.kept().to_string().contains("37.23"), "the address isn't kept: {}", h.kept());
        // They changed the company.
        assert_eq!(h.check(ZAIN, json!({}))["name"]["en"], "Zain");
        // The router's own word, if nobody else says anything; and an address of nobody we know.
        let upnp = json!({"nat_type": null, "upnp_gateway": {"external_ip": EARTHLINK}});
        assert_eq!(h.check("", upnp)["name"]["en"], "EarthLink");
        assert_eq!(h.check("8.8.8.8", json!({}))["name"], Value::Null);
        h.end();
    }

    /// These say nothing about the company at home, so what was known stays.
    #[test]
    fn no_company_from_a_vpn_a_hotspot_or_a_private_address() {
        let odd = [
            ("VPN", EARTHLINK, json!({"phone": {"vpn": true}})),
            ("nobody said whether there's a VPN", EARTHLINK, json!({"phone": {"vpn": null}})),
            ("metered", EARTHLINK, json!({"phone": {"metered": true}})),
            ("an iPhone's hotspot", EARTHLINK, json!({"gateway": "172.20.10.1"})),
            ("mobile data", EARTHLINK, json!({"phone": {"checked": "mobile"}})),
            ("a cable", EARTHLINK, json!({"phone": {"checked": "cable"}})),
            ("a sign-in page", EARTHLINK, json!({"captive_portal": {"portal_detected": true}})),
            ("no internet", EARTHLINK, json!({"internet": {"reachable": false}})),
            ("shared", "100.70.1.2", json!({})),
            ("private", "192.168.0.3", json!({})),
            ("no address", "x", json!({})),
        ];
        for (i, (name, address, more)) in odd.into_iter().enumerate() {
            let h = Street::new(&format!("no-company-{i}"));
            assert_eq!(h.check(address, more.clone())["name"], Value::Null, "{name}");
            assert_eq!(h.kept(), Value::Null, "{name}");
            if !more.to_string().contains("gateway") {
                h.check(ZAIN, json!({}));
                h.check(address, more);
                assert_eq!(h.check("", json!({}))["name"]["en"], "Zain", "{name}");
            }
            h.end();
        }
    }

    #[test]
    fn the_persons_word_about_the_company_wins() {
        let h = Street::new("said");
        h.check(EARTHLINK, json!({}));
        h.says(json!({"do": "isp", "id": "korek"}));
        assert_eq!((&h.isp()["name"]["en"], &h.isp()["from"]), (&json!("Korek Telecom"), &json!("person")));
        assert_eq!(h.check(ZAIN, json!({}))["name"]["en"], "Korek Telecom", "also after a new check");
        assert!(h.message()[0].starts_with("Hello Korek"));
        // While a message stands there: it changes at once.
        h.says(json!({"do": "isp", "name": "  Shabakat\u{202e} Al-Hayy \n"}));
        assert_eq!(h.greeting(), ["Hello Shabakat Al-Hayy", "مرحباً Shabakat Al-Hayy"]);
        h.says(json!({"do": "isp", "id": "another"}));
        assert_eq!((h.isp()["name"].clone(), &h.isp()["from"]), (Value::Null, &json!("person")));
        assert_eq!(h.greeting(), ["Hello", "مرحباً"]);
        h.says(json!({"do": "isp", "id": null}));
        assert_eq!((&h.isp()["name"]["en"], &h.isp()["from"]), (&json!("Zain"), &json!("address")));
        // What the page never sends.
        let before = h.kept();
        for bad in [
            json!({"id": "nobody"}),
            json!({"id": 7}),
            json!({"name": " \u{200b} "}),
            json!({"name": ["x"]}),
            json!({"id": "zain", "name": "Zain"}),
        ] {
            let mut command = bad.clone();
            command["do"] = json!("isp");
            assert!(h.says(command).iter().any(|e| e["type"] == "error"), "{bad}");
        }
        assert_eq!(h.kept(), before);
        h.end();
    }

    #[test]
    fn ten_networks_keep_their_company() {
        let h = Street::new("places");
        let wifi = |name: &str| json!({"wifi_connection": {"ssid": name}, "router": {"id": format!("{name:0>16}")}});
        h.check(EARTHLINK, wifi("first"));
        for i in 0..COMPANIES_KEPT - 1 {
            h.check(&format!("45.153.116.{}", 20 + i), wifi(&format!("street {i}")));
        }
        assert_eq!(h.check("", wifi("first"))["name"]["en"], "EarthLink");
        h.check(ZAIN, wifi("one more"));
        assert_eq!(h.kept().as_object().unwrap().len(), COMPANIES_KEPT);
        assert_eq!(h.check("", wifi("first"))["name"], Value::Null, "the oldest one went");
        assert_eq!(h.check("", wifi("one more"))["name"]["en"], "Zain");
        h.end();
    }

    /// What a person typed could name their street.
    #[test]
    fn the_company_is_in_no_case() {
        let web = Web::new(|first| if first.starts_with("POST") { reply("202 A", b"") } else { reply("204 N", b"") });
        let h = Helper::new("company-case", Some(web.server(&[&key(1)])));
        h.check(false);
        h.says(json!({"do": "isp", "name": "MarkerCompany"}));
        let state = h.m.state().unwrap();
        assert!(h.m.tell(state["report"]["scan_id"].as_i64().unwrap(), "light", Some("fine")).is_ok());
        assert!(first(&h.m.state().unwrap())["verdict"]["message"]["en"].as_str().unwrap().contains("MarkerCompany"));
        h.later(21);
        let question = h.help()["question"].clone();
        h.says(json!({"do": "case_answer", "case": question["case"], "answer": "company"}));
        let help = h.help();
        assert!(help["newest_raw"].is_string() && !help.to_string().contains("Marker"), "{help}");
        h.says(json!({"do": "share", "yes": true}));
        h.check(true);
        h.later(2);
        h.m.sync().unwrap();
        let got = web.got();
        assert!(got.iter().any(|sent| sent.starts_with("POST")), "{got:?}");
        assert!(got.iter().all(|sent| !sent.contains("Marker")), "{got:?}");
        h.end();
    }

    /// Held by the tests that need A2's cards to stay, or change them.
    static CARDS: Mutex<()> = Mutex::new(());

    /// The app's own cards with another number, and `change` made in them.
    fn cards(version: u32, change: impl Fn(&mut Value)) -> Vec<u8> {
        let mut cards: Value = serde_json::from_str(a2_rules::BUILT_IN).unwrap();
        cards["version"] = json!(version);
        change(&mut cards);
        cards.to_string().into()
    }

    /// The fault, the restart that doesn't help, the yes, the answer on the next day, and what
    /// our server gets.
    #[test]
    fn a_fault_from_the_first_check_to_our_server() {
        let web = Web::new(|first| if first.starts_with("POST") { reply("202 A", b"") } else { reply("204 N", b"") });
        let h = Helper::new("help", Some(web.server(&[&key(1)])));
        assert_eq!(h.help()["newest"], Value::Null);
        let state = h.check(false);
        let id = state["report"]["scan_id"].clone();
        assert!(h.m.tell(id.as_i64().unwrap(), "light", Some("fine")).is_ok());
        let (_, said) = press(&h.m, &h.events, json!({"password": SECRET}));
        assert_eq!(visited(&said).0, "no-help");
        let help = h.help();
        assert_eq!((&help["ask"], &help["question"], &help["share"]), (&json!(false), &Value::Null, &Value::Null));
        h.later(21);
        let question = h.help()["question"].clone();
        assert_eq!((&question["kind"], question["answers"].as_array().unwrap().len()), (&json!("is_it_back"), 11));

        // Answered. Nothing goes anywhere before the yes, and the page shows what would go.
        h.says(json!({"do": "case_answer", "case": question["case"], "answer": "paid"}));
        h.later(2);
        h.check(true);
        h.m.sync().unwrap();
        let got = web.got();
        assert!(got.len() == 1 && got[0].starts_with("GET /v1/cards?have="), "{got:?}");
        let help = h.help();
        assert_eq!((&help["ask"], &help["question"]), (&json!(true), &Value::Null));
        assert!(
            help["newest"]
                .as_array()
                .unwrap()
                .iter()
                .any(|row| row["value"]["en"] == "\u{2068}TP-Link TL-WR840N (tplink_gdpr)\u{2069}")
        );
        let raw = help["newest_raw"].as_str().unwrap().to_string();

        h.says(json!({"do": "share", "yes": true}));
        let help = h.help();
        assert_eq!(
            (&help["share"], &help["ask"], &help["waiting"][0]["raw"]),
            (&json!(true), &json!(false), &json!(raw))
        );
        h.m.sync().unwrap();
        assert!(web.got().is_empty(), "less than an hour ago");
        h.later(2);
        h.m.sync().unwrap();
        let got = web.got();
        assert!(got[0].starts_with("POST /v1/cases") && got.len() == 2);
        assert_eq!(got[0].split_once("\r\n\r\n").unwrap().1, raw, "what was shown is what is sent");
        for word in
            ["company_light", "told_no_red", r#"[{"what":"restart_router","end":"no-help"}]"#, r#""solved_by":"paid""#]
        {
            assert!(raw.contains(word), "{word}: {raw}");
        }
        for word in PRIVATE {
            assert!(!got.concat().to_lowercase().contains(&word.to_lowercase()), "{word}");
        }
        let help = h.help();
        assert_eq!((&help["sent_count"], help["waiting"].as_array().unwrap().len()), (&json!(1), 0));
        assert_eq!(help["sent"].as_array().unwrap().len(), 1);

        // Solved by the app itself, and the case is taken out again before it's sent.
        let state = h.check(false);
        h.m.tell(state["report"]["scan_id"].as_i64().unwrap(), "light", Some("fine")).ok().unwrap();
        h.home.internet.store(true, Ordering::SeqCst);
        let state = h.check(true);
        let question = &state["help"]["question"];
        assert_eq!(question["kind"], "what_helped");
        h.says(json!({"do": "case_answer", "case": question["case"], "answer": null}));
        let waiting = h.help()["waiting"].clone();
        assert_eq!(waiting.as_array().unwrap().len(), 1);
        h.says(json!({"do": "case_drop", "case": waiting[0]["id"]}));
        assert_eq!(h.help()["waiting"], json!([]));
        h.end();
    }

    /// The question about yesterday stands behind a fault of just now in another place.
    #[test]
    fn a_new_fault_is_more_important_than_the_question() {
        let h = Helper::new("help-under", Some(Web::new(|_| None).server(&[&key(1)])));
        let question = |state: &Value| {
            let its = &state["help"]["question"];
            (its["kind"].as_str().unwrap_or_default().to_string(), its["under"].clone())
        };
        // Another network has another router, too.
        let go_to = |name: &str, id: &'static str| {
            *h.home.wifi.lock().unwrap() = name.into();
            *h.home.id.lock().unwrap() = Some(id);
        };
        h.check(false);
        h.later(21);
        assert_eq!(question(&h.m.state().unwrap()), ("is_it_back".into(), json!(false)), "it's about this fault");
        go_to("Office", "fedcba9876543210");
        assert_eq!(question(&h.check(true)), ("is_it_back".into(), json!(false)), "no fault here");
        assert_eq!(question(&h.check(false)), ("is_it_back".into(), json!(true)));
        go_to("MarkerWifi", "0123456789abcdef");
        h.check(true);
        go_to("Office", "fedcba9876543210");
        assert_eq!(question(&h.check(false)), ("what_helped".into(), json!(true)));
        assert!(!h.m.state().unwrap()["help"].to_string().contains("MarkerWifi"), "the place stays in the engine");
        h.end();
    }

    /// The home had a fault yesterday, and today only the phone's Wi-Fi is off. Switching it on
    /// isn't what solved the fault of yesterday.
    #[test]
    fn a_repair_of_something_else_solves_no_fault() {
        let h = Helper::new("help-else", Some(Web::new(|_| None).server(&[&key(1)])));
        h.check(false);
        h.later(10);
        let cache = h.m.cache().unwrap();
        let scan = json!({"internet": {"reachable": false}, "wifi_radio_state": {"software": "off"},
                          "phone": {"api": 36, "checked": "none", "wifi_on": false, "mobile": {"sim": "absent"}}});
        let id = cache.write_scan(&scan, None).unwrap();
        h.m.report(id).unwrap();
        assert_eq!(cache.verdict(id).unwrap().unwrap()["card"], "home_wifi_off");
        h.m.after_report(id);
        h.m.after_repair(id, "visit_wifi_panel", Status::Fixed);
        drop(cache);
        let help = h.check(true)["help"].clone();
        assert_eq!((&help["question"]["kind"], &help["newest"]), (&json!("what_helped"), &Value::Null));
        h.end();
    }

    /// Nothing can be written any more. The report says the same as ever, the page of help is still
    /// there, and nobody is told that something was saved.
    #[test]
    fn no_room_for_the_cases() {
        let _alone = locked(&CARDS);
        let h = Helper::new("help-full", Some(Web::new(|_| None).server(&[&key(1)])));
        h.check(false);
        h.later(21);
        let before = h.help();
        let db = rusqlite::Connection::open(h.m.db()).unwrap();
        for table in ["cases", "kept"] {
            for what in ["INSERT", "UPDATE"] {
                let name = format!("full_{table}_{what}");
                db.execute_batch(&format!(
                    "CREATE TRIGGER {name} BEFORE {what} ON {table} BEGIN SELECT RAISE(ABORT, 'disk full'); END"
                ))
                .unwrap();
            }
        }
        for command in [
            json!({"do": "case_answer", "case": before["question"]["case"], "answer": "paid"}),
            json!({"do": "share", "yes": true}),
        ] {
            assert!(h.says(command.clone()).iter().any(|e| e["type"] == "error"), "{command}");
            assert_eq!(h.help(), before, "{command}");
        }
        assert!(h.check(false)["report"]["problems"][0]["verdict"]["card"] == "ask_light");
        // A week later it would be finished, but it can't be.
        h.later(200);
        assert!(h.help().is_object());
        assert!(h.m.sync().is_ok());
        h.end();
    }

    /// Our server takes its time. No check waits for it, and the report is the same.
    #[test]
    fn a_check_does_not_wait_for_a_slow_server() {
        let _alone = locked(&CARDS);
        let web = Web::new(|_| {
            std::thread::sleep(Duration::from_secs(2));
            None
        });
        let h = Helper::new("help-slow", Some(web.server(&[&key(1)])));
        let report = |state: Value| {
            let mut report = state["report"].clone();
            for key in ["scan_id", "scanned_at", "created_at"] {
                report.as_object_mut().unwrap().shift_remove(key);
            }
            // The time of the check is in it.
            for part in ["verdict", "advice"] {
                assert!(report["problems"][0][part]["message"].take().is_object(), "{part}");
            }
            report.to_string()
        };
        let normal = report(h.check(false));
        h.check(true);
        let m = h.m.clone();
        let round = std::thread::spawn(move || m.sync());
        let end = Instant::now() + Duration::from_secs(5);
        while web.got().is_empty() && Instant::now() < end {
            std::thread::sleep(Duration::from_millis(10));
        }
        let began = Instant::now();
        assert_eq!(report(h.check(false)), normal);
        assert!(began.elapsed() < Duration::from_millis(1500), "{:?}", began.elapsed());
        assert!(!round.is_finished());
        round.join().unwrap().unwrap();
        h.end();
    }

    /// What a page could say wrongly changes nothing, and is an error.
    #[test]
    fn odd_commands_about_helping() {
        let _alone = locked(&CARDS);
        let web = Web::new(|_| None);
        let h = Helper::new("help-odd", Some(web.server(&[&key(1)])));
        h.check(false);
        h.later(21);
        let before = h.help();
        let case = before["question"]["case"].clone();
        for command in [
            json!({"do": "share"}),
            json!({"do": "share", "yes": "true"}),
            json!({"do": "share", "yes": 1}),
            json!({"do": "case_answer", "case": case}),
            json!({"do": "case_answer", "answer": "paid"}),
            json!({"do": "case_answer", "case": "1", "answer": "paid"}),
            json!({"do": "case_answer", "case": 99, "answer": "paid"}),
            json!({"do": "case_answer", "case": case, "answer": "app"}),
            json!({"do": "case_answer", "case": case, "answer": "My name is Ali"}),
            json!({"do": "case_answer", "case": case, "answer": ["paid"]}),
            json!({"do": "case_answer", "case": case, "answer": false}),
            json!({"do": "case_drop"}),
            json!({"do": "case_drop", "case": case}),
            json!({"do": "case_drop", "case": -1}),
        ] {
            let said = h.says(command.clone());
            assert!(said.iter().any(|e| e["type"] == "error"), "{command}");
            assert_eq!(h.help(), before, "{command}");
        }
        assert!(web.got().is_empty());
        h.end();
    }

    /// Whatever our server does, or if there's none: the same report.
    #[test]
    fn a_server_in_trouble_changes_no_report() {
        let _alone = locked(&CARDS);
        let story = |name: &str, server: Option<a7_sync::Server>| {
            let h = Helper::new(&format!("help-{name}"), server);
            let mut said = vec![];
            for internet in [true, false] {
                let state = h.check(internet);
                h.m.sync().unwrap();
                h.later(2);
                if !internet {
                    let id = state["report"]["scan_id"].as_i64().unwrap();
                    h.m.tell(id, "light", Some("fine")).ok().unwrap();
                }
                let mut state = h.m.state().unwrap();
                assert_eq!(state["help"].is_null(), name == "none", "{name}");
                for key in ["help", "checks", "history"] {
                    state.as_object_mut().unwrap().shift_remove(key); // Times.
                }
                let report = state["report"].as_object_mut().unwrap();
                for key in ["scanned_at", "created_at"] {
                    report.shift_remove(key);
                }
                state["report_text"] = Value::Null; // With the time of the check.
                if !internet {
                    state["report"]["problems"][0]["verdict"]["message"] = Value::Null; // So has this.
                }
                said.push(state.to_string());
            }
            h.end();
            said
        };
        let normal = story("none", None);
        assert!(normal[1].contains("company_light"));
        let junk = signed(&key(1), b"{\"version\": 900}");
        let strange = signed(&key(9), &cards(900, |_| ()));
        let answers: [(&str, Box<a7_sync::tests::Answer>); 6] = [
            ("silent", Box::new(|_| None)),
            ("error", Box::new(|_| reply("500 X", b"<html>"))),
            ("busy", Box::new(|_| reply("429 X", b""))),
            ("junk", Box::new(|_| reply("200 OK", b"\0\0junk"))),
            ("not cards", Box::new(move |_| reply("200 OK", &junk))),
            ("not ours", Box::new(move |_| reply("200 OK", &strange))),
        ];
        for (name, answer) in answers {
            let web = Web::new(answer);
            assert_eq!(story(name, Some(web.server(&[&key(1)]))), normal, "{name}");
            assert!(!web.got().is_empty(), "{name}");
        }
        let mut dead = Web::new(|_| None);
        dead.port = 9;
        assert_eq!(story("dead", Some(dead.server(&[&key(1)]))), normal);
    }

    /// A2 looks through every library before it's saved. What comes after a good signature can
    /// still be a mistake of ours.
    #[test]
    fn only_cards_that_a2_understands() {
        type Change = fn(&mut Value);
        let bad: [(&str, Change); 6] = [
            ("format 5", |c| c["format"] = json!(5)),
            ("an unknown sign", |c| c["cards"][0]["all"] = json!(["on_the_moon"])),
            ("an unknown field", |c| c["cards"][0]["run"] = json!("rm")),
            ("a link", |c| c["cards"][0]["text"]["title"]["en"] = json!("See www.example.org")),
            ("nearly empty", |c| c["cards"].as_array_mut().unwrap().truncate(1)),
            ("257 KB", |c| c["cards"][0]["text"]["meaning"]["en"] = json!("a ".repeat(257 * 512))),
        ];
        let _alone = locked(&CARDS);
        let version = a2_rules::library_version();
        let all = bad.map(|(name, change)| (name, cards(version + 1, change)));
        let old = ("not newer", cards(1, |_| ()));
        // With it nothing newer could ever follow.
        let huge = ("a huge number", cards(99_999, |_| ()));
        for (name, library) in all.into_iter().chain([old, huge]) {
            let file = signed(&key(1), &library);
            let web = Web::new(move |_| reply("200 OK", &file));
            let h = Helper::new("help-bad", Some(web.server(&[&key(1)])));
            h.check(true);
            h.m.sync().unwrap();
            assert_eq!(web.got().len(), 1, "{name}");
            assert!(h.m.cache().unwrap().libraries().unwrap().is_empty(), "{name}");
            h.end();
        }
        assert_eq!(a2_rules::library_version(), version);
    }

    /// New cards are saved first and used then. If the app is closed in between, they're used
    /// at its next start. A stored one that isn't right any more, or is older than the app's
    /// own, isn't. All tests of this program share A2's cards, so only the number is new here; that a
    /// new card is really used is tried in A2, and with everything around it in server/tests/circle.py.
    #[test]
    fn newer_cards_come_and_stay() {
        let _alone = locked(&CARDS);
        let with_new = |version: u32| cards(version, |_| ());
        let file = signed(&key(1), &with_new(200));
        let web = Web::new(move |first| {
            let have: u32 = first.split_once("have=").unwrap().1.split(' ').next().unwrap().parse().unwrap();
            if have < 200 { reply("200 OK", &file) } else { reply("204 N", b"") }
        });
        let server = Some(web.server(&[&key(1), &key(2)]));
        let h = Helper::new("help-cards", server.clone());
        assert_eq!(h.help()["library"]["new"], false);
        h.check(false);
        h.m.sync().unwrap();
        assert!(web.got().is_empty(), "the last check found no internet");
        let before = h.check(true)["report"].clone();
        h.m.sync().unwrap();
        assert_eq!(h.help()["library"], json!({"version": 200, "new": true}));
        assert_eq!(h.m.state().unwrap()["report"], before, "the report on the screen stays");
        let state = h.check(false);
        assert!(first(&state)["technical"].as_str().unwrap().contains("card ask_light, library 200"));
        h.check(true);
        h.later(2);
        h.m.sync().unwrap();
        assert!(web.got().last().unwrap().starts_with("GET /v1/cards?have=200 "));

        // Closed between saving and using: only A6 knows of number 201. Number 202 is damaged.
        let cache = h.m.cache().unwrap();
        cache.write_library(201, &signed(&key(1), &with_new(201)), Some(200)).unwrap();
        let mut damaged = signed(&key(1), &with_new(202));
        let middle = damaged.len() / 2;
        damaged[middle] ^= 1;
        cache.write_library(202, &damaged, Some(201)).unwrap();
        drop(cache);
        let h = h.again(server);
        h.m.start_helpers();
        assert_eq!(a2_rules::library_version(), 201);

        // One that isn't from us, and one that is older than the app's own.
        let cache = h.m.cache().unwrap();
        for file in [signed(&key(3), &with_new(203)), signed(&key(1), &cards(2, |_| ()))] {
            cache.write_library(203, &file, Some(201)).unwrap();
            h.m.start_helping().unwrap();
            assert_eq!(a2_rules::library_version(), 201);
        }
        drop(cache);
        h.end();
    }

    /// The first key is stolen, and somebody else's cards have the highest number. As soon as our server has cards
    /// signed with the spare key, they're used, now and after the next start.
    #[test]
    fn the_spare_key_brings_our_cards_back() {
        let _alone = locked(&CARDS);
        // The app's own cards, whatever another test left.
        let own = a2_rules::install(a2_rules::BUILT_IN.as_bytes(), true).unwrap();
        let answer: Arc<Mutex<Vec<u8>>> = Default::default();
        let given = answer.clone();
        let web = Web::new(move |_| reply("200 OK", &given.lock().unwrap()));
        let server = Some(web.server(&[&key(1), &key(2)]));
        let h = Helper::new("help-spare", server.clone());
        h.check(true);
        let round = |by: u8, version: u32| {
            *answer.lock().unwrap() = signed(&key(by), &cards(version, |_| ()));
            h.later(2);
            h.m.sync().unwrap();
            a2_rules::library_version()
        };
        assert_eq!(round(1, 99_999), own, "no such jump");
        assert_eq!((round(1, own + 1000), round(1, own + 2000)), (own + 1000, own + 2000));
        assert_eq!(round(2, own + 1), own + 1, "ours");
        assert_eq!(round(1, own + 1001), own + 1, "never again from that key");
        // At the next start A2 begins with the app's own.
        a2_rules::install(a2_rules::BUILT_IN.as_bytes(), true).unwrap();
        let h = h.again(server);
        h.m.start_helping().unwrap();
        assert_eq!(a2_rules::library_version(), own + 1);
        a2_rules::install(a2_rules::BUILT_IN.as_bytes(), true).unwrap();
        h.end();
    }

    /// The thread waits for the end of a check, and ends together with the app.
    #[test]
    fn the_server_is_asked_after_a_check() {
        let slow = Arc::new(AtomicBool::new(false));
        let answers_slowly = slow.clone();
        let web = Web::new(move |_| {
            if answers_slowly.load(Ordering::SeqCst) {
                std::thread::sleep(Duration::from_millis(700));
            }
            reply("204 N", b"")
        });
        let h = Helper::new("help-thread", Some(web.server(&[&key(1)])));
        h.m.start_helpers();
        let wait = |n: usize| {
            let end = Instant::now() + Duration::from_secs(8); // Sooner than the first round by itself.
            let mut got = vec![];
            while got.len() < n && Instant::now() < end {
                std::thread::sleep(Duration::from_millis(50));
                got.extend(web.got());
            }
            got
        };
        h.check(true);
        assert_eq!(wait(1).len(), 1);
        // Not again within the hour, and not while something else is going on.
        h.check(true);
        std::thread::sleep(Duration::from_millis(500));
        assert!(web.got().is_empty());
        h.later(2);
        let busy = h.m.start().ok().unwrap();
        h.m.ring();
        std::thread::sleep(Duration::from_millis(700));
        assert!(web.got().is_empty());
        // The app ends in the middle of this round: the server was asked and hasn't answered yet. So the thread
        // still holds the manager, for as long as the round takes and no longer.
        slow.store(true, Ordering::SeqCst);
        drop(busy);
        assert_eq!(wait(1).len(), 1);
        let gone = Arc::downgrade(&h.m);
        let Helper { folder, m, .. } = h;
        drop(m);
        let end = Instant::now() + Duration::from_secs(30);
        while gone.strong_count() > 0 && Instant::now() < end {
            std::thread::sleep(Duration::from_millis(20));
        }
        assert_eq!(gone.strong_count(), 0);
        let _ = std::fs::remove_dir_all(folder);
    }

    // ---- The auto fix run ----

    /// A home where waiting takes no real time.
    fn quick_home(helps: bool) -> Home {
        Home { hurry: true, ..Arc::into_inner(Home::new(helps)).unwrap() }
    }

    /// A phone in that home after a check that found no internet, and after this answer about the light.
    fn faulty(
        name: &str,
        home: Home,
        whole: bool,
        light: Option<&str>,
    ) -> (PathBuf, Arc<Home>, Arc<Manager>, Receiver<Value>) {
        let (folder, home) = (folder(&format!("run-{name}")), Arc::new(home));
        let (m, events) = open(&folder, HomePhone(home.clone()));
        m.check(!whole, false).ok().unwrap();
        if light.is_some() {
            m.tell(1, "light", light).ok().unwrap();
        }
        (folder, home, m, events)
    }

    fn auto(m: &Manager) -> Value {
        json!({"do": "auto", "finding_id": first(&m.state().unwrap())["finding_id"]})
    }

    /// Starts a run with this answer, and returns the question and everything that came then.
    fn run_it(m: &Arc<Manager>, events: &Receiver<Value>, answer: Value) -> (Value, Vec<Value>) {
        drain(events);
        m.handle(auto(m));
        let question = wait_for(events, "question");
        let mut command = json!({"do": "answer", "yes": true});
        command.as_object_mut().unwrap().extend(answer.as_object().unwrap().clone());
        m.handle(command);
        (question, until_over(events))
    }

    fn typed() -> Value {
        json!({"password": SECRET, "name": "admin", "remember": true})
    }

    /// "restart_router=no", "check:full=yes" and so on, without the row that holds the picked ones.
    fn rows(run: &Value) -> Vec<String> {
        let (ai, ready) = run["steps"].as_array().unwrap().split_last().unwrap();
        assert_eq!((&ai["id"], &ai["kind"]), (&json!("ai"), &json!("ai")));
        let all = ready.iter().chain(ai["picked"].as_array().unwrap());
        all.map(|step| format!("{}={}", step["id"].as_str().unwrap(), step["state"].as_str().unwrap())).collect()
    }

    /// What has to be true of every run at every moment.
    fn holds_together(run: &Value) {
        let all = run["steps"].as_array().unwrap();
        assert_eq!(all.iter().filter(|step| step["kind"] == "ai").count(), 1, "{run}");
        let picked = all.last().unwrap()["picked"].as_array().unwrap();
        for step in all.iter().chain(picked) {
            let state = step["state"].as_str().unwrap();
            assert!(["waiting", "now", "no", "yes", "skipped"].contains(&state), "{step}");
            assert!(["text", "about", "now"].iter().all(|part| step[*part]["ar"].is_string()), "{step}");
            assert_eq!(step["said"].is_object(), !["waiting", "now"].contains(&state), "{step}");
            assert!(step.get("reason").is_none() && run.get("home").is_none() && run.get("place").is_none());
        }
        let ids: Vec<String> = rows(run).iter().map(|row| row.split('=').next().unwrap().into()).collect();
        assert!(ids.len() <= RUN_STEPS && ids.iter().enumerate().all(|(i, id)| !ids[..i].contains(id)), "{ids:?}");
        let end = &run["end"];
        assert_eq!(end.is_null(), run["running"] == true || run["id"].is_null(), "{run}");
        if end.is_object() {
            let states = rows(run);
            assert!(!states.iter().any(|row| row.ends_with("=now") || row.ends_with("=waiting")), "{states:?}");
            let yes = states.iter().filter(|row| row.ends_with("=yes") && !row.starts_with(LOOK_ROUTER)).count();
            assert!(yes <= usize::from(end["kind"] == "solved"), "{run}");
            assert_eq!(end["open"].is_object(), ["only_you", "company"].iter().any(|kind| end["kind"] == *kind));
        }
    }

    fn end_of(said: &[Value]) -> Value {
        for event in said.iter().filter(|event| event["type"] == "run") {
            holds_together(&event["run"]);
        }
        let run = said.iter().rfind(|event| event["type"] == "run").unwrap()["run"].clone();
        assert!(run["running"] == false && run["end"].is_object(), "{run}");
        let state = said.last().unwrap();
        assert_eq!((&state["run"]["id"], &state["run"]["end"]), (&run["id"], &run["end"]), "the state says the same");
        run
    }

    fn close(folder: &Path, m: Arc<Manager>) {
        while Arc::strong_count(&m) > 1 {
            std::thread::sleep(Duration::from_millis(10));
        }
        drop(m);
        remove(folder);
    }

    #[test]
    fn a_run_is_offered_asked_for_and_solved_by_the_restart() {
        let (folder, home, m, events) = faulty("restart", quick_home(true), false, None);
        let state = m.state().unwrap();
        let offer = &state["run"];
        holds_together(offer);
        assert_eq!((&offer["can"], &offer["running"], &offer["id"]), (&json!(true), &json!(false), &Value::Null));
        assert_eq!((rows(offer), &offer["by"]), (vec!["look:router=waiting".to_string()], &json!(ai1_advisor::PICKER)));
        assert_eq!(offer["finding_id"], first(&state)["finding_id"]);

        // No: nothing happens, and it's still offered.
        drain(&events);
        m.handle(auto(&m));
        wait_for(&events, "question");
        m.handle(json!({"do": "answer", "yes": false}));
        assert_eq!(until_over(&events).last().unwrap()["run"], *offer);
        assert!(m.cache().unwrap().kept(RUN).unwrap().is_none());

        drain(&events);
        m.handle(auto(&m));
        let question = wait_for(&events, "question");
        assert_eq!((&question["kind"], &question["finding_id"]), (&json!("auto"), &offer["finding_id"]));
        assert_eq!(
            question["restart"],
            json!({"router": "TP-Link TL-WR840N", "saved": false, "asks_name": true, "name": "admin",
                   "can_remember": true, "wifi_unknown": false})
        );
        assert!(
            question["without"]["ar"].is_string() && question["about"]["en"].as_str().unwrap().contains("3 minutes")
        );
        // A yes without a password leaves the question open.
        m.handle(json!({"do": "answer", "yes": true, "password": ""}));
        assert!(events.recv_timeout(Duration::from_millis(200)).is_err());
        m.handle(json!({"do": "answer", "yes": true, "password": SECRET, "name": "admin", "remember": true}));
        let said = until_over(&events);
        let run = end_of(&said);
        assert_eq!(rows(&run), ["look:router=yes", "do:reconnect_line=no", "do:restart_router=yes"]);
        assert_eq!((&run["end"]["kind"], &run["end"]["by_step"]), (&json!("solved"), &json!("do:restart_router")));
        assert_eq!(run["end"]["text"]["en"], "The router was restarted, and the internet works again.");
        assert_eq!(run["steps"][1]["state"], "yes");
        assert_eq!(*home.jobs.lock().unwrap(), ["look", "line", "restart"]);
        assert_eq!((home.logins.lock().unwrap().len(), home.restarts.load(Ordering::SeqCst)), (3, 1));
        assert!(!said.iter().any(|e| e["type"] == "visited"), "the run tells it");
        let state = said.last().unwrap();
        assert_eq!((&state["report"]["status"], &state["checks"].as_array().unwrap().len()), (&json!("good"), &2));
        assert_eq!(state["history"][0]["status"], "fixed");
        assert!(!locked(&m.running.run)["running"].as_bool().unwrap() && !m.run_stopped());

        // The password is only in the vault.
        let shapes = credential_manager::search::shapes("admin", SECRET);
        let clean = |what: &str, text: String| credential_manager::search::is_clean(what, text.as_bytes(), &shapes);
        said.iter().for_each(|event| clean("an event", event.to_string()));
        clean("the kept run", m.cache().unwrap().kept(RUN).unwrap().unwrap().to_string());
        clean("the run", locked(&m.running.run).to_string());
        credential_manager::search::folder_is_clean(&folder, &shapes);
        assert_eq!(m.vault().unwrap().of_router(|_| true).unwrap().password, SECRET);

        // The next time nobody has to type, and the restart can still be left out.
        home.internet.store(false, Ordering::SeqCst);
        *home.restarted.lock().unwrap() = None;
        m.check(true, false).ok().unwrap();
        let (question, said) = run_it(&m, &events, json!({"without": true}));
        assert_eq!(question["restart"]["saved"], true);
        assert_eq!(rows(&end_of(&said))[0], "look:router=skipped");
        assert_eq!(home.restarts.load(Ordering::SeqCst), 1);
        close(&folder, m);
    }

    /// What came back by itself was repaired by nobody, and the run says so.
    #[test]
    fn a_line_that_comes_back_by_itself() {
        let (folder, home, m, events) = faulty("line", quick_home(false), true, None);
        *home.line_back.lock().unwrap() = Some(home.time() + Duration::from_secs(1));
        // Without a yes of its own: "start without" is one.
        drain(&events);
        m.handle(auto(&m));
        wait_for(&events, "question");
        m.handle(json!({"do": "answer", "without": true, "password": SECRET, "name": "admin"}));
        let said = until_over(&events);
        let run = end_of(&said);
        assert_eq!(rows(&run), ["look:router=skipped", "wait:line=yes"]);
        assert_eq!((&run["end"]["kind"], &run["end"]["by_step"]), (&json!("solved"), &json!("wait:line")));
        assert!(run["end"]["text"]["en"].as_str().unwrap().contains("by itself"));
        assert!(home.logins.lock().unwrap().is_empty());
        assert!(said.last().unwrap()["history"].as_array().unwrap().is_empty(), "nothing was done");
        close(&folder, m);

        // It was over before the restart was sent.
        let (folder, home, m, events) = faulty("gone", quick_home(false), false, None);
        home.internet.store(true, Ordering::SeqCst);
        let run = end_of(&run_it(&m, &events, typed()).1);
        let nothing = vec!["look:router=yes".to_string(), "do:reconnect_line=skipped".into()];
        assert_eq!((rows(&run), &run["end"]["by_step"]), (nothing, &Value::Null));
        assert_eq!(
            (&run["end"]["kind"], run["end"]["text"]["en"].as_str()),
            (&json!("solved"), Some("The internet works again."))
        );
        assert_eq!(*home.jobs.lock().unwrap(), ["look"]);
        close(&folder, m);
    }

    /// Nothing helps: every step once, and then the one thing that's left for the person.
    #[test]
    fn a_run_that_does_not_help_says_what_is_left() {
        for (light, kind, view, pick, tell) in [
            (None, "only_you", "question", json!("ask:light"), Value::Null),
            (Some("none"), "only_you", "question", json!("ask:others"), Value::Null),
            (Some("fine"), "only_you", "question", json!("ask:others"), Value::Null),
        ] {
            let (folder, home, m, events) =
                faulty(&format!("no-{}", light.unwrap_or("unasked")), quick_home(false), false, light);
            let said = run_it(&m, &events, typed()).1;
            let run = end_of(&said);
            let all =
                ["look:router=yes", "do:reconnect_line=no", "do:restart_router=no", "check:full=no", "wait:line=no"];
            assert_eq!(rows(&run), all, "{light:?}");
            let restart = &run["steps"][1]["picked"][1]["said"]["en"];
            assert_eq!(restart, "The router was restarted, but there's still no internet.");
            let state = said.last().unwrap();
            let id = &first(state)["finding_id"];
            let open = json!({"view": view, "finding_id": id, "pick": pick, "tell": tell});
            assert_eq!((&run["end"]["kind"], &run["end"]["open"]), (&json!(kind), &open), "{light:?}");
            // The page's suggestion is the same one, and it counts as new: nobody has seen one yet.
            let advice = &first(state)["advice"];
            assert_eq!(advice["pick"], pick, "{light:?}");
            assert_eq!(*home.jobs.lock().unwrap(), ["look", "line", "restart", "look"], "once more at the end");

            // A second run would only repeat it.
            assert_eq!(state["run"]["can"], false);
            assert!(state["run"]["why"]["en"].as_str().unwrap().contains("nothing left"));
            drain(&events);
            m.handle(auto(&m));
            assert!(wait_for(&events, "error")["text"]["en"].as_str().unwrap().contains("nothing left"));
            until_over(&events);

            // After the person's own check the last run is over, and what was suggested isn't again.
            m.check(true, false).ok().unwrap();
            let state = m.state().unwrap();
            assert_eq!(state["run"]["end"], Value::Null);
            assert!(light.is_none() || first(&state)["advice"]["pick"] != pick, "{light:?}");
            close(&folder, m);
        }
        // Only the company is left.
        let (folder, _, m, events) = faulty("company", quick_home(false), false, Some("none"));
        run_it(&m, &events, typed());
        for _ in 0..3 {
            m.check(true, false).ok().unwrap();
        }
        let run = end_of(&run_it(&m, &events, json!({})).1);
        let (end, state) = (&run["end"], m.state().unwrap());
        assert_eq!(
            (&end["kind"], &end["open"]["view"], &end["open"]["tell"]),
            (&json!("company"), &json!("message"), &json!("company"))
        );
        assert!(first(&state)["advice"]["message"].is_object() || first(&state)["verdict"]["message"].is_object());
        close(&folder, m);
    }

    /// What stands inside the router decides what comes next, and whether the fault is in it or above.
    #[test]
    fn the_look_decides() {
        let line = |why: &str| json!({"line": "down", "kind": "pppoe", "why": why, "dns": [], "lan_dhcp": true});
        for (why, card, who, said, end, view) in [
            ("cable_out", "line_cable_out", json!("line"), "nothing is plugged", "only_you", "guide"),
            ("login_refused", "line_refused", json!("company"), "the company refused", "only_you", "question"),
        ] {
            let (folder, home, m, events) = faulty(&format!("look-{why}"), quick_home(true), false, None);
            *home.told.lock().unwrap() = line(why);
            let said_all = run_it(&m, &events, typed()).1;
            let run = end_of(&said_all);
            assert_eq!(rows(&run), ["look:router=yes"], "{why}: nothing in the router can help");
            assert!(run["steps"][0]["said"]["en"].as_str().unwrap().contains(said), "{run}");
            assert_eq!((&run["end"]["kind"], &run["end"]["open"]["view"]), (&json!(end), &json!(view)), "{why}");
            let state = said_all.last().unwrap();
            let verdict = &first(state)["verdict"];
            assert_eq!((&verdict["card"], &verdict["who"]), (&json!(card), &who));
            assert!(verdict["message"]["en"].as_str().unwrap().contains(said), "the company hears it too");
            assert_eq!((&state["run"]["can"], *home.jobs.lock().unwrap() == ["look"]), (&json!(false), true));
            // At the next check it looks again by itself, as the password is saved.
            m.check(true, false).ok().unwrap();
            assert_eq!(
                (home.jobs.lock().unwrap().len(), &first(&m.state().unwrap())["verdict"]["card"]),
                (2, &json!(card))
            );
            // Without the password it can't, and what was seen then proves nothing now.
            m.vault().unwrap().edit(|all| all.clear()).unwrap();
            m.check(true, false).ok().unwrap();
            let state = m.state().unwrap();
            assert_eq!((&first(&state)["verdict"]["card"], &state["run"]["can"]), (&json!("ask_light"), &json!(true)));
            close(&folder, m);
        }
        // Only the router's word, never an answer of a person.
        let (folder, home, m, events) = faulty("look-line", quick_home(false), false, None);
        *home.told.lock().unwrap() = line("no_answer");
        let run = end_of(&run_it(&m, &events, typed()).1);
        assert_eq!(rows(&run)[..2], ["look:router=yes", "do:reconnect_line=no"]);
        let state = m.state().unwrap();
        assert_eq!(
            (&first(&state)["verdict"]["card"], &first(&state)["verdict"]["who"]),
            (&json!("line_no_answer"), &Value::Null)
        );
        let id = state["report"]["scan_id"].as_i64().unwrap();
        for question in ["router_line", "router_names", "router_dhcp", "restarted"] {
            assert!(m.tell(id, question, None).is_err(), "{question}");
        }
        close(&folder, m);

        // What else it shows, as one word. The next look takes it away again.
        let (folder, home, m, events) = faulty("look-more", quick_home(true), false, None);
        let (mut told, cache) = (line("login_refused"), m.cache().unwrap());
        told["wifi_timer"] = json!(true);
        for (timer, word) in [(true, json!("timer")), (false, Value::Null)] {
            told["wifi_timer"] = json!(timer);
            *home.told.lock().unwrap() = told.clone();
            m.check(true, false).ok().unwrap();
            if timer {
                end_of(&run_it(&m, &events, typed()).1);
            } // After that the password is saved, and the check looks by itself.
            let (latest, _) = cache.scan_times(1).unwrap().remove(0);
            assert_eq!(cache.answers(latest).unwrap()[ROUTER_MORE], word);
        }
        drop(cache);
        close(&folder, m);

        let home = Home { line_helps: true, ..quick_home(false) };
        let (folder, home, m, events) = faulty("look-again", home, false, None);
        let run = end_of(&run_it(&m, &events, typed()).1);
        assert_eq!(rows(&run), ["look:router=yes", "do:reconnect_line=yes"]);
        assert_eq!(run["end"]["text"]["en"], "The router connected again, and the internet works.");
        assert_eq!((home.jobs.lock().unwrap().len(), home.restarts.load(Ordering::SeqCst)), (2, 0));
        close(&folder, m);
    }

    fn no_names(helps: bool) -> Home {
        let told =
            json!({"line": "up", "kind": "pppoe", "address": "private", "dns": ["10.9.9.9"], "dns_by_hand": false});
        Home { names: true, dns_helps: helps, told: Mutex::new(told), ..quick_home(false) }
    }

    /// Only names fail: another DNS in the router, which goes back by itself if it doesn't help, and
    /// with a tap in the history if it does.
    #[test]
    fn another_dns_in_a_run_and_back() {
        let (folder, home, m, events) = faulty("dns", no_names(true), false, None);
        let run = end_of(&run_it(&m, &events, typed()).1);
        assert_eq!(rows(&run), ["look:router=yes", "do:router_dns=yes"]);
        assert!(run["steps"][0]["said"]["en"].as_str().unwrap().contains("the company's DNS doesn't answer"), "{run}");
        assert!(run["end"]["text"]["en"].as_str().unwrap().contains("another DNS now"));
        let state = m.state().unwrap();
        let entry = &state["history"][0];
        assert_eq!((&entry["what"]["en"], &entry["can_undo"]), (&json!("Gave the router another DNS"), &json!(true)));

        // Put back: a question, no password because it's saved, and a check after it.
        let undo = json!({"do": "undo", "fix_id": entry["id"]});
        for yes in [false, true] {
            drain(&events);
            m.handle(undo.clone());
            let question = wait_for(&events, "question");
            assert_eq!((&question["kind"], &question["saved"]), (&json!("restart"), &json!(true)));
            assert!(question["text"]["en"].as_str().unwrap().contains("earlier DNS back"));
            m.handle(json!({"do": "answer", "yes": yes}));
            until_over(&events);
        }
        assert_eq!(*home.jobs.lock().unwrap(), ["look", "dns", "dns_back"]);
        let state = m.state().unwrap();
        assert!(state["history"].as_array().unwrap().iter().all(|entry| entry["can_undo"] == false));
        assert_eq!(state["history"][0]["result"]["en"], "The router has its earlier DNS again.");
        // There's nothing left to put back, and nothing else can be undone on a phone.
        for id in [json!(1), entry["id"].clone(), json!(99)] {
            m.handle(json!({"do": "undo", "fix_id": id}));
            wait_for(&events, "error");
        }
        close(&folder, m);

        // It doesn't help.
        let (folder, home, m, events) = faulty("dns-no", no_names(false), false, None);
        let run = end_of(&run_it(&m, &events, typed()).1);
        assert_eq!(rows(&run)[..2], ["look:router=yes", "do:router_dns=no"]);
        assert!(home.jobs.lock().unwrap().starts_with(&["look", "dns", "dns_back"]), "{:?}", home.jobs);
        assert!(run["steps"][1]["picked"][0]["said"]["en"].as_str().unwrap().contains("put the earlier one back"));
        assert!(home.restarts.load(Ordering::SeqCst) <= 2);
        close(&folder, m);

        // And it can't be put back at once.
        let (folder, home, m, events) = faulty("dns-left", no_names(false), false, None);
        home.goes_back.store(false, Ordering::SeqCst);
        end_of(&run_it(&m, &events, json!({"password": SECRET, "name": "admin"})).1);
        let state = m.state().unwrap();
        let left = state["history"].as_array().unwrap().iter().find(|entry| entry["can_undo"] == true).unwrap();
        assert!(left["result"]["en"].as_str().unwrap().contains("You can do that in History"), "{left}");
        // At another router nothing is sent.
        home.elsewhere.store(true, Ordering::SeqCst);
        m.check(true, false).ok().unwrap();
        drain(&events);
        m.handle(json!({"do": "undo", "fix_id": left["id"]}));
        assert!(wait_for(&events, "error")["text"]["en"].as_str().unwrap().contains("Wi-Fi of that router"));
        home.elsewhere.store(false, Ordering::SeqCst);
        home.goes_back.store(true, Ordering::SeqCst);
        m.check(true, false).ok().unwrap();
        drain(&events);
        m.handle(json!({"do": "undo", "fix_id": left["id"]}));
        assert_eq!(wait_for(&events, "question")["saved"], false, "it wasn't to be remembered");
        m.handle(json!({"do": "answer", "yes": true, "password": SECRET, "name": "admin"}));
        until_over(&events);
        assert_eq!(home.jobs.lock().unwrap().last(), Some(&"dns_back"));
        let state = m.state().unwrap();
        assert!(state["history"].as_array().unwrap().iter().all(|entry| entry["can_undo"] == false));
        close(&folder, m);
    }

    /// What a phone sees from each of the routers of one house.
    fn from_router(ssid: &str, ip: &str, id: Option<&str>, more: Value) -> Value {
        let mut scan = json!({
            "gateway": ip, "wifi_connection": {"ssid": ssid}, "internet": {"reachable": true},
            "phone": {"checked": "wifi", "vpn": false, "metered": false},
            "router": {"brand": "Tenda", "maker": "Tenda", "model": "AC10", "family": "tenda_ac", "id": id, "certain": true},
        });
        scan.as_object_mut().unwrap().extend(more.as_object().unwrap().clone());
        scan
    }

    #[test]
    fn every_router_of_a_house_is_the_same_home() {
        let box_in_front =
            json!({"front_box": {"ip": "192.168.100.1", "router": {"maker": "Huawei", "model": "HG8245"}}});
        let upstairs = |more| from_router("Upstairs", "192.168.5.1", Some("bbbbbbbbbbbbbbbb"), more);
        let first = || from_router("Home", "192.168.0.1", Some("aaaaaaaaaaaaaaaa"), box_in_front.clone());
        let after = |second: Value, minutes: i64| {
            let (mut store, start) = (Value::Null, Utc::now());
            let at = |m: i64| (start + chrono::Duration::minutes(m)).to_rfc3339();
            assert!(homes::learn(&mut store, &homes::seen(&first(), &at(0)).unwrap()).is_none());
            let joined = homes::learn(&mut store, &homes::seen(&second, &at(minutes)).unwrap());
            (joined.is_some(), !store["ask"].is_null(), store)
        };
        let tv = |ids: &[&str]| json!({"upnp_devices": ids.iter().map(|id| json!({"udn_hash": id, "device_type": "TV"})).collect::<Vec<_>>()});
        let access_point =
            json!({"upnp_devices": [{"udn_hash": "aaaaaaaaaaaaaaaa", "device_type": "urn:x:InternetGatewayDevice:1"}]});
        let behind = json!({"front_box": {"ip": "192.168.0.1", "router": {"brand": "Tenda", "maker": "Tenda", "model": "AC10"}}});
        for (name, second, minutes, joined, asked) in [
            ("the same box in front, a moment later", upstairs(box_in_front.clone()), 3, true, false),
            ("the same box in front, a day later", upstairs(box_in_front.clone()), 1500, false, true),
            ("it sees the first router too", upstairs(access_point), 1500, true, false),
            ("it's connected to the first router", upstairs(behind), 2, true, false),
            ("only a moment later", upstairs(json!({})), 3, false, true),
            ("nothing tells", upstairs(json!({})), 600, false, false),
            ("the same name", from_router("home-5G", "192.168.5.1", None, json!({})), 600, false, false),
        ] {
            let is = after(second, minutes);
            assert_eq!((is.0, is.1), (joined, asked), "{name}: {}", is.2);
            let one = homes::name(&is.2, "upstairs") == "home" || name == "the same name";
            assert_eq!(one, joined || name == "the same name", "{name}");
        }
        // Two TVs that were also seen there.
        let (mut store, now) = (Value::Null, Utc::now().to_rfc3339());
        let old = "2026-01-01T10:00:00Z";
        homes::learn(
            &mut store,
            &homes::seen(&from_router("Home", "192.168.0.1", None, tv(&["1", "2"])), old).unwrap(),
        );
        assert!(homes::learn(&mut store, &homes::seen(&upstairs(tv(&["2", "1"])), &now).unwrap()).is_some());

        // The person's word. A no is never asked about again, and a place can leave its home.
        let (_, _, mut store) = after(upstairs(json!({})), 3);
        assert_eq!(homes::answer(&mut store, true), Some(("upstairs".into(), "home".into())));
        let page = homes::for_page(&store, &upstairs(json!({})));
        assert_eq!((&page["ask"], page["routers"].as_array().unwrap().len()), (&Value::Null, 2), "{page}");
        assert!(homes::leave(&mut store, "upstairs") && homes::name(&store, "upstairs") == "upstairs");
        let seen = homes::seen(&upstairs(box_in_front.clone()), &now).unwrap();
        assert!(homes::learn(&mut store, &seen).is_none() && store["ask"].is_null(), "{store}");
        let (_, _, mut store) = after(upstairs(json!({})), 3);
        assert!(homes::answer(&mut store, false).is_none() && homes::answer(&mut store, true).is_none());
        assert!(homes::learn(&mut store, &seen).is_none() && store["ask"].is_null(), "{store}");

        // Nothing is learned where a place has no name of its own, or on another phone's hotspot.
        let nameless = json!({"gateway": "192.168.1.1", "phone": {"checked": "wifi", "vpn": false}, "router": {}});
        assert!(homes::seen(&nameless, &now).is_none());
        let hotspot = json!({"phone": {"checked": "wifi", "vpn": false, "metered": true}});
        assert!(homes::seen(&upstairs(hotspot), &now).is_none());
    }

    /// While the app is on the screen: new devices appear, the router's settings are kept, and another router of the
    /// home is looked at by itself.
    #[test]
    fn the_open_app_synchronizes() {
        let (folder, home, m, events) = faulty("sync", quick_home(true), false, None);
        home.internet.store(true, Ordering::SeqCst);
        m.check(true, false).ok().unwrap();
        let glance = |gateway: &str, ips: &[&str]| {
            let devices: Vec<Value> =
                ips.iter().map(|ip| json!({"ip": ip, "hostname": null, "open_ports": []})).collect();
            *home.glance.lock().unwrap() = json!({"gateway": gateway, "devices": devices, "mdns_devices": []});
        };
        let count = || m.state().unwrap()["map"]["devices"].as_array().unwrap().len();
        let jobs = || home.jobs.lock().unwrap().clone();
        let before = count();
        glance("192.168.1.1", &["192.168.1.50"]);
        drain(&events);
        m.synchronize();
        m.synchronize();
        assert_eq!((count(), jobs().len()), (before + 1, 0), "no password is saved, so nobody signs in");
        let seen: Vec<Value> = events.try_iter().collect();
        assert_eq!(seen.iter().filter(|e| e["type"] == "state").count(), 1, "only when somebody new came");
        glance("192.168.1.1", &["192.168.1.50", "192.168.1.51"]);
        m.synchronize();
        assert_eq!(count(), before + 2);

        // The backup: once the password is there, and not at every opening.
        *home.told.lock().unwrap() =
            json!({"kind": "pppoe", "dns": ["8.8.8.8"], "lan_dhcp": true, "channel": 6, "line": "up"});
        m.run(&json!({"do": "save_login", "device": "192.168.1.1", "username": "admin", "password": SECRET}))
            .ok()
            .unwrap();
        assert_eq!(m.state().unwrap()["sync"]["can"], "yes");
        drain(&events);
        m.synchronize();
        assert_eq!(jobs(), ["snapshot"]);
        let seen: Vec<Value> = events.try_iter().collect();
        assert_eq!((&seen[0]["type"], &seen[0]["running"]), (&json!("sync"), &json!(true)));
        let sync = m.state().unwrap()["sync"].clone();
        assert!(
            sync["settings"].as_array().unwrap().len() == 4 && sync["at"].is_string() && sync["running"] == false,
            "{sync}"
        );
        assert!(!sync.to_string().contains(SECRET) && m.cache().unwrap().fixes(None, 5).unwrap().is_empty());
        m.wants_backup();
        m.synchronize();
        assert_eq!(jobs().len(), 1);
        // Later somebody has changed the DNS. What isn't told this time is no change.
        let mut old = m.cache().unwrap().kept(BACKUPS).unwrap().unwrap();
        old[0]["at"] = json!("2026-01-01T10:00:00Z");
        m.cache().unwrap().keep(BACKUPS, &old).unwrap();
        *home.told.lock().unwrap() = json!({"kind": "pppoe", "dns": ["6.6.6.6"], "lan_dhcp": null, "channel": 6});
        m.wants_backup();
        m.synchronize();
        let changes = m.state().unwrap()["sync"]["changes"].clone();
        let (en, ar) = ("DNS: 6.6.6.6 (before: DNS: 8.8.8.8)", "DNS: 6.6.6.6 (قبل ذلك: DNS: 8.8.8.8)");
        assert_eq!(changes, json!([{"en": en, "ar": ar}]));

        // Nothing of it while something else goes on.
        {
            let _busy = m.start().ok().unwrap();
            glance("192.168.1.1", &["192.168.1.99"]);
            m.wants_backup();
            drain(&events);
            m.synchronize();
            assert!(events.try_iter().next().is_none() && count() == before + 2);
        }
        // The phone went to another router: the app looks at it by itself.
        glance("10.0.0.1", &[]);
        home.elsewhere.store(true, Ordering::SeqCst);
        m.synchronize();
        assert_eq!(m.state().unwrap()["map"]["router"], "10.0.0.1");

        // A friend's router has the same address. The password of the home stays the home's, whatever is changed.
        *home.glance.lock().unwrap() = Value::Null;
        home.elsewhere.store(false, Ordering::SeqCst);
        *home.id.lock().unwrap() = Some("cccccccccccccccc");
        m.check(true, false).ok().unwrap();
        let tries = || home.logins.lock().unwrap().len();
        let (before_it, login) = (tries(), m.state().unwrap()["logins"][0].clone());
        let change = json!({"do": "save_login", "id": login["id"], "device": "192.168.1.1", "name": "Mine", "username": "admin", "password": ""});
        m.run(&change).ok().unwrap();
        m.synchronize();
        assert_eq!((m.state().unwrap()["sync"]["can"].clone(), tries()), (json!("password"), before_it));
        *home.id.lock().unwrap() = Some("0123456789abcdef");
        m.check(true, false).ok().unwrap();
        assert_eq!(m.state().unwrap()["sync"]["can"], "yes", "and at home it's still there");
        // Whoever wasn't told about it has no app that goes in by itself.
        m.vault().unwrap().edit(|all| all[0].by_itself = false).unwrap();
        assert_eq!(m.state().unwrap()["sync"]["can"], "password");

        // A password that is wrong is tried once.
        home.elsewhere.store(false, Ordering::SeqCst);
        m.check(true, false).ok().unwrap();
        glance("192.168.1.1", &[]);
        m.cache().unwrap().keep(BACKUPS, &json!([])).unwrap();
        m.run(&json!({"do": "save_login", "device": "192.168.1.1", "password": "wrong"})).ok().unwrap();
        m.synchronize();
        let (state, tries) = (m.state().unwrap(), home.logins.lock().unwrap().len());
        assert!(state["notice"]["en"].as_str().unwrap().contains("didn't take the saved password"));
        assert_eq!((&state["logins"], &state["sync"]["can"]), (&json!([]), &json!("password")));
        m.wants_backup();
        m.synchronize();
        assert_eq!(home.logins.lock().unwrap().len(), tries);
        // Three wrong ones are enough for a day, also if each was typed anew. A try that fails isn't made again at once.
        for n in 1..5 {
            m.run(&json!({"do": "save_login", "device": "192.168.1.1", "password": "wrong"})).ok().unwrap();
            m.synchronize();
            assert_eq!(home.logins.lock().unwrap().len(), tries, "{n}: not within the hour");
            let mut old = m.cache().unwrap().kept(BACKUPS).unwrap().unwrap();
            old[0]["tried"] = Value::Null;
            old[0]["misses"] = json!(vec![json!({"at": Utc::now().to_rfc3339(), "reason": "wrong_password"}); 3]);
            m.cache().unwrap().keep(BACKUPS, &old).unwrap();
        }
        close(&folder, m);
    }

    /// What the person pays for is theirs to say, once for each home. A check then compares, and keeps what it measured.
    #[test]
    fn the_speed_is_compared_with_the_subscription() {
        let (folder, home, m, _events) = faulty("plan", quick_home(true), false, None);
        home.internet.store(true, Ordering::SeqCst);
        let speed = || m.state().unwrap()["speed"].clone();
        let measured = |mbps: f64, full: bool| {
            *home.more.lock().unwrap() = json!({"throughput": {"mbps": mbps, "full": full}});
            m.check(false, false).ok().unwrap();
            m.state().unwrap()["report"]["problems"]
                .as_array()
                .unwrap()
                .iter()
                .any(|p| p["rule_id"] == "throughput_critically_low")
        };
        assert!(!measured(20.0, false));
        assert_eq!(speed(), json!({"plan": null, "past": []}), "the short test isn't kept");
        for wrong in [json!(0), json!(-5), json!("50"), json!(1.5), json!(1e9)] {
            assert!(m.run(&json!({"do": "plan", "mbps": wrong})).is_err(), "{wrong}");
        }
        m.run(&json!({"do": "plan", "mbps": 100})).ok().unwrap();
        assert!(measured(20.0, true), "{}", m.state().unwrap()["report"]);
        let state = m.state().unwrap();
        let problem = first(&state);
        assert!(problem["verdict"]["signs"].to_string().contains("slower than what you pay"), "{problem}");
        assert!(!problem["verdict"].to_string().contains("You say"), "nobody said it");
        assert!(!measured(20.0, false), "a short test can't be compared");
        assert!(!measured(81.0, true));
        let past: Vec<Value> = speed()["past"].as_array().unwrap().iter().map(|one| one["mbps"].clone()).collect();
        assert_eq!((&speed()["plan"], past), (&json!(100), vec![json!(81.0), json!(20.0)]));
        m.run(&json!({"do": "plan", "mbps": null})).ok().unwrap();
        assert!(speed()["plan"].is_null() && !measured(20.0, true));
        close(&folder, m);
    }

    /// Ammar's own test (2027-01-02): the cable is out of the router, whose password is saved.
    #[test]
    fn without_internet_the_app_looks_inside_by_itself() {
        let (folder, home, m, events) = faulty("by-itself", quick_home(true), false, None);
        *home.told.lock().unwrap() = json!({"line": "down", "why": "cable_out"});
        let jobs = || home.jobs.lock().unwrap().clone();
        let card = || first(&m.state().unwrap())["verdict"]["card"].clone();
        assert!(jobs().is_empty(), "no password is saved");
        m.run(&json!({"do": "save_login", "device": "192.168.1.1", "username": "admin", "password": SECRET}))
            .ok()
            .unwrap();
        drain(&events);
        m.check(true, false).ok().unwrap();
        assert_eq!((jobs(), card()), (vec!["look"], json!("line_cable_out")));
        let stages: Vec<Value> =
            events.try_iter().filter(|e| e["type"] == "check").map(|e| e["stage"].clone()).collect();
        assert_eq!(stages.last(), Some(&json!("inside")));
        // Also where a page answers in the place of the websites, whoever shows it.
        *home.more.lock().unwrap() = json!({"captive_portal": {"portal_detected": true}});
        m.check(true, false).ok().unwrap();
        assert_eq!((jobs().len(), card()), (2, json!("line_cable_out")));
        // With internet there's nothing to look for, and a wrong password is tried once.
        *home.more.lock().unwrap() = json!({});
        home.internet.store(true, Ordering::SeqCst);
        m.check(true, false).ok().unwrap();
        assert_eq!(jobs().len(), 2);
        home.internet.store(false, Ordering::SeqCst);
        m.run(&json!({"do": "save_login", "device": "192.168.1.1", "password": "wrong"})).ok().unwrap();
        let tries = home.logins.lock().unwrap().len();
        m.check(true, false).ok().unwrap();
        m.check(true, false).ok().unwrap();
        assert_eq!((home.logins.lock().unwrap().len(), m.state().unwrap()["logins"].clone()), (tries + 1, json!([])));
        // Whoever wasn't told that the app goes in by itself is asked first.
        m.run(&json!({"do": "save_login", "device": "192.168.1.1", "password": SECRET})).ok().unwrap();
        m.vault().unwrap().edit(|all| all[0].by_itself = false).unwrap();
        m.check(true, false).ok().unwrap();
        assert_eq!(home.logins.lock().unwrap().len(), tries + 1);
        close(&folder, m);
    }

    #[test]
    fn logins_follow_their_devices() {
        let (folder, home, m, events) = faulty("logins", quick_home(true), false, None);
        home.internet.store(true, Ordering::SeqCst);
        let (router, id) = ("aaaaaaaaaaaaaaaa", "cccccccccccccccc");
        let see = |more: Value| {
            *home.more.lock().unwrap() = more;
            m.check(true, false).ok().unwrap();
            m.state().unwrap()
        };
        let camera = |ip: &str| {
            json!({"upnp_devices": [{"ip": ip, "udn_hash": id, "device_type": "Camera"}],
                                       "devices": [{"ip": "192.168.0.30", "hostname": "printer"}]})
        };
        see(from_router("Home", "192.168.0.1", Some(router), camera("192.168.0.20")));
        for (ip, name) in [
            ("192.168.0.1", "Router"),
            ("192.168.0.20", "Camera"),
            ("192.168.0.30", "Printer"),
            ("192.168.0.40", "Box"),
        ] {
            m.run(&json!({"do": "save_login", "device": ip, "name": name, "username": "admin", "password": SECRET}))
                .ok()
                .unwrap();
        }
        let state = see(from_router(
            "Home",
            "192.168.7.1",
            Some(router),
            json!({
            "upnp_devices": [{"ip": "192.168.7.21", "udn_hash": id}], "devices": [{"ip": "192.168.7.31", "hostname": "printer"}]}),
        ));
        let at = |state: &Value| -> Vec<String> {
            state["logins"].as_array().unwrap().iter().map(|l| l["device"].as_str().unwrap().into()).collect()
        };
        assert_eq!(at(&state), ["192.168.7.1", "192.168.7.21", "192.168.7.31", "192.168.0.40"], "{state}");
        let its = |i: usize| state["logins"][i].clone();
        assert_eq!(
            (&its(0)["here"], &its(0)["follows"], &its(3)["follows"]),
            (&json!(true), &json!(true), &json!(false))
        );
        assert!(!state.to_string().contains(SECRET), "a password is never in the state");

        // In another home a device with the same name is another one.
        let away = from_router(
            "Friend",
            "192.168.9.1",
            None,
            json!({"devices": [{"ip": "192.168.9.9", "hostname": "printer"}]}),
        );
        assert_eq!(at(&see(away))[2], "192.168.7.31");

        drain(&events);
        m.run(&json!({"do": "show_login", "id": its(1)["id"]})).ok().unwrap();
        assert_eq!(wait_for(&events, "password")["password"], SECRET);
        // Without a password the earlier one stays.
        m.run(&json!({"do": "save_login", "id": its(1)["id"], "device": "192.168.7.21", "name": "Door", "username": "me"})).ok().unwrap();
        let state = m.state().unwrap();
        let door = state["logins"].as_array().unwrap().iter().find(|l| l["name"] == "Door").unwrap().clone();
        assert_eq!((&door["username"], &door["follows"]), (&json!("me"), &json!(true)));
        m.run(&json!({"do": "show_login", "id": door["id"]})).ok().unwrap();
        assert_eq!(wait_for(&events, "password")["password"], SECRET);
        for wrong in [
            json!({"do": "save_login", "device": "8.8.8.8", "password": "x"}),
            json!({"do": "save_login", "device": "192.168.0.50", "password": ""}),
            json!({"do": "save_login", "device": "192.168.0.50", "password": "x", "id": "gone"}),
            json!({"do": "show_login", "id": "gone"}),
        ] {
            assert!(m.run(&wrong).is_err(), "{wrong}");
        }
        for login in state["logins"].as_array().unwrap() {
            m.run(&json!({"do": "remove_login", "id": login["id"]})).ok().unwrap();
        }
        assert!(m.state().unwrap()["logins"].as_array().unwrap().is_empty() && !Vault::exists(&m.vault_file()));
        close(&folder, m);
    }

    /// A problem that only the person has seen, such as another device that can't join: the app looks
    /// inside the router, and a check after it doesn't forget what the person said.
    #[test]
    fn a_look_for_what_only_the_person_sees() {
        let (folder, home, m, events) = faulty("told", quick_home(true), false, None);
        home.internet.store(true, Ordering::SeqCst);
        m.check(true, false).ok().unwrap();
        let cache = m.cache().unwrap();
        let scan = cache.scans(1).unwrap().remove(0);
        assert!(first_finding(&cache, &scan).unwrap().is_none(), "nothing is wrong");
        // As A2 and A5 write it for one of its cards.
        let verdict = json!({"card": "device_cant_join", "restart": false});
        let problem = json!({"finding_id": "verdict", "rule_id": "verdict", "title": {"en": "It can't join"},
                             "verdict": verdict});
        cache.write_report(scan.id, "test", &json!({"problems": [problem.clone()]})).unwrap();
        assert!(m.can_look(&cache, &scan, &problem).unwrap());
        assert!(m.offers_for(&cache, &scan, &problem).unwrap().is_empty(), "a look is all there is");
        let (id, finding) = first_finding(&cache, &scan).unwrap().unwrap();
        assert_eq!((id, &finding["summary"]), (json!("verdict"), &json!("It can't join")));
        let login = router::Login { username: "admin".into(), password: SECRET.into(), saved_for: None };
        let key = RouterKey { login, typed: true, remember: false };
        *home.told.lock().unwrap() = json!({"line": "up", "kind": "pppoe", "filter_on": true, "dns": []});
        let mut run = json!({"home": home_of(&scan.discovery)});
        m.look_inside(&cache, &mut run, &scan, &mut Some(key)).ok().unwrap();
        assert_eq!((&run["looked"][ROUTER_MORE], home.jobs.lock().unwrap().len()), (&json!("filter"), 1));
        drain(&events);
        drop(cache);
        close(&folder, m);
    }

    /// Another router of the same model can have the same address: it never gets the password.
    #[test]
    fn a_password_is_only_for_its_router() {
        let at = |id: Value, ssid: Value, network: Value| {
            json!({"gateway": "192.168.1.1", "wifi_connection": {"ssid": ssid}, "phone": {"network": network},
                   "router": {"brand": "Tenda", "family": "tenda_ac", "model": "AC10", "id": id}})
        };
        let none = Value::Null;
        for (then, now, its) in [
            (at(json!("a"), none.clone(), json!("1")), at(json!("a"), none.clone(), json!("2")), true),
            (at(json!("a"), json!("Home"), json!("1")), at(json!("b"), json!("Home"), json!("1")), false),
            (at(json!("a"), json!("Home"), json!("1")), at(none.clone(), json!("Home"), json!("1")), false),
            (at(none.clone(), none.clone(), json!("1")), at(none.clone(), none.clone(), json!("1")), true),
            (at(none.clone(), none.clone(), json!("1")), at(none.clone(), none.clone(), json!("2")), false),
            (at(none.clone(), json!("Home"), json!("1")), at(json!("a"), json!("Home"), json!("2")), true),
            (at(none.clone(), none.clone(), none.clone()), at(none.clone(), none.clone(), none.clone()), false),
        ] {
            assert_eq!(is_its_router(&home_of(&then), &now), its, "{then} {now}");
        }
        assert!(!is_its_router(&json!({}), &at(none.clone(), none.clone(), none)));
    }

    /// WPS is on and the channel is crowded, but nothing is broken: a button for each, and with the
    /// router's password saved the app does it by itself, once.
    #[test]
    fn small_things_in_the_router_are_repaired_without_a_question() {
        let (folder, home, m, events) = faulty("small", quick_home(true), false, None);
        home.internet.store(true, Ordering::SeqCst);
        *home.more.lock().unwrap() = json!({
            "router": {"brand": "Tenda", "model": "AC10", "family": "tenda_ac", "kind": null, "certain": true,
                       "evidence": [], "supported": true, "id": "0123456789abcdef"},
            "wifi_connection": {"ssid": "MarkerWifi", "band": "2.4 GHz", "channel": 4},
            "wifi_networks": [{"ssid": "MarkerWifi", "wps_enabled": true}],
            "channel_recommendation": {"2.4ghz": {"recommended_channel": 11,
                                                  "congestion_by_channel": {"4": 9.0, "11": 0.0}}},
        });
        let buttons = |state: &Value| -> Vec<(String, Value, Value)> {
            let all = state["report"]["problems"].as_array().unwrap().iter();
            all.map(|p| (p["rule_id"].as_str().unwrap().into(), p["button"]["kind"].clone(), p["can_fix"].clone()))
                .collect()
        };
        m.check(false, false).ok().unwrap();
        let state = m.state().unwrap();
        let (kind, yes) = (json!("router"), json!(true));
        let both =
            ["wifi_channel_recommendation", "wps_enabled"].map(|rule| (rule.to_string(), kind.clone(), yes.clone()));
        let mut seen = buttons(&state);
        seen.sort_by(|a, b| a.0.cmp(&b.0));
        assert_eq!(seen, both, "{}", state["report"]["problems"]);
        assert!(home.jobs.lock().unwrap().is_empty(), "not without the password");

        // The button asks for it once.
        let wps = state["report"]["problems"].as_array().unwrap().iter().find(|p| p["rule_id"] == "wps_enabled");
        let wps = wps.unwrap()["finding_id"].clone();
        drain(&events);
        m.handle(json!({"do": "fix", "finding_id": wps}));
        let question = wait_for(&events, "question");
        assert_eq!((&question["kind"], &question["saved"]), (&json!("restart"), &json!(false)));
        assert_eq!(question["yes"]["en"], "Switch WPS off");
        m.handle(json!({"do": "answer", "yes": true, "password": SECRET, "name": "admin", "remember": true}));
        let said = until_over(&events);
        let (status, text) = visited(&said);
        assert!(status == "fixed" && text.starts_with("WPS is off"), "{status} {text}");
        // The check after that is a whole one, and it found the password: so the channel came too.
        assert_eq!(*home.jobs.lock().unwrap(), ["switch", "channel"]);
        let state = m.state().unwrap();
        assert!(
            state["notice"]["en"].as_str().unwrap().contains("Moved the Wi-Fi to another channel"),
            "{}",
            state["notice"]
        );
        assert_eq!(state["history"].as_array().unwrap().iter().filter(|entry| entry["can_undo"] == true).count(), 2);

        // Not again at the next check, and not at all while something is broken.
        m.check(false, false).ok().unwrap();
        assert_eq!(home.jobs.lock().unwrap().len(), 2);
        assert_eq!(m.state().unwrap()["notice"], Value::Null);
        home.internet.store(false, Ordering::SeqCst);
        *home.id.lock().unwrap() = None;
        m.check(false, false).ok().unwrap();
        assert_eq!(home.jobs.lock().unwrap()[2..], ["look"], "that changes nothing");
        assert!(!said.iter().any(|event| event.to_string().contains(SECRET)));
        close(&folder, m);
    }

    /// The internet comes and goes while the router answers: the last check knows it.
    #[test]
    fn a_line_that_drops_is_noted_with_the_check() {
        let (folder, home, m, _events) = faulty("drops", quick_home(true), false, None);
        let cache = m.cache().unwrap();
        let noted = || cache.answers(cache.scan_times(1).unwrap()[0].0).unwrap()[LINE_HISTORY].clone();
        for (up, word) in [(true, Value::Null), (false, Value::Null), (true, json!("drops"))] {
            home.internet.store(up, Ordering::SeqCst);
            m.check(true, false).ok().unwrap();
            assert_eq!(noted(), word, "{up}");
        }
        drop(cache);
        close(&folder, m);
    }

    /// The phone's channel is crowded: another one, which goes back by itself if it doesn't help, and
    /// with a tap in the history if it does.
    #[test]
    fn another_channel_and_back() {
        for helps in [true, false] {
            let (folder, home, m, events) = faulty(&format!("channel-{helps}"), no_names(helps), false, None);
            let (cache, key) = (m.cache().unwrap(), |password: &str| RouterKey {
                login: router::Login { username: "admin".into(), password: password.into(), saved_for: None },
                typed: true,
                remember: true,
            });
            let mut scan = cache.scans(1).unwrap().remove(0);
            scan.discovery["wifi_connection"] = json!({"band": "2.4 GHz", "channel": 4});
            scan.discovery["channel_recommendation"] = json!({"2.4ghz": {"recommended_channel": 11}});
            let first = json!({"rule_id": "wifi_crowded", "finding_id": "crowded", "verdict": {"restart": true}});
            let offered = || -> Vec<&str> {
                m.offers_for(&cache, &scan, &first).unwrap().iter().map(|offer| offer.action).collect()
            };
            assert!(offered().contains(&a3_fix::WIFI_CHANNEL), "{:?}", offered());
            let job = || m.do_in_router(&cache, &first, &scan, a3_fix::WIFI_CHANNEL, &key(SECRET), &|| false).unwrap();
            let end =
                if helps { (Status::Fixed, a3_fix::CHANNEL_BETTER) } else { (Status::NoHelp, a3_fix::CHANNEL_BACK) };
            assert_eq!(job(), end);
            let text = m.note_router(&cache, &first["finding_id"], a3_fix::WIFI_CHANNEL, end.0, end.1).0;
            assert!(text.en.contains(if helps { "it's better" } else { "put the earlier one back" }), "{}", text.en);
            let mut jobs = vec!["channel"];
            if !helps {
                jobs.push("channel_back");
            }
            assert_eq!(*home.jobs.lock().unwrap(), jobs);
            // Not again within 7 days.
            assert!(!offered().contains(&a3_fix::WIFI_CHANNEL), "{:?}", offered());
            let state = m.state().unwrap();
            let entry = state["history"].as_array().unwrap().iter().find(|entry| entry["can_undo"] == true);
            assert_eq!(entry.is_some(), helps, "{}", state["history"]);
            if let Some(entry) = entry {
                assert_eq!(entry["what"]["en"], "Moved the Wi-Fi to another channel");
                drain(&events);
                m.handle(json!({"do": "undo", "fix_id": entry["id"]}));
                let question = wait_for(&events, "question");
                assert!(question["text"]["en"].as_str().unwrap().contains("earlier Wi-Fi channel back"), "{question}");
                m.handle(json!({"do": "answer", "yes": true}));
                until_over(&events);
                // There's no internet in this home, so the check after it looked inside.
                assert_eq!(*home.jobs.lock().unwrap(), ["channel", "channel_back", "look"]);
                let state = m.state().unwrap();
                assert!(state["history"].as_array().unwrap().iter().all(|entry| entry["can_undo"] == false));
                let told = |entry: &Value| entry["result"]["en"] == "The Wi-Fi is on its earlier channel again.";
                assert!(state["history"].as_array().unwrap().iter().any(told), "{}", state["history"]);
            }
            drop(cache);
            close(&folder, m);
        }
    }

    /// A button of its own for each job in the router, with the same sheet.
    #[test]
    fn one_job_in_the_router_by_a_button() {
        let (folder, home, m, events) =
            faulty("line-button", Home { line_helps: true, ..quick_home(false) }, false, None);
        let id = first(&m.state().unwrap())["finding_id"].clone();
        drain(&events);
        m.handle(json!({"do": "fix", "finding_id": id, "action": "router_dns"}));
        assert!(wait_for(&events, "error")["technical"].as_str().unwrap().contains("isn't offered"));
        m.handle(json!({"do": "fix", "finding_id": id, "action": "reconnect_line"}));
        let question = wait_for(&events, "question");
        assert!(question["text"]["en"].as_str().unwrap().contains("connect to the internet again"), "{question}");
        m.handle(json!({"do": "answer", "yes": true, "password": SECRET, "name": "admin"}));
        let said = until_over(&events);
        assert!(said.iter().any(|event| event["type"] == "visited" && event["status"] == "fixed"));
        assert_eq!(*home.jobs.lock().unwrap(), ["line"]);
        close(&folder, m);
    }

    /// Whatever stands in a router's pages: only fixed words of it go on. Here a look gives back far
    /// more than `router::look_inside` ever does.
    #[test]
    fn nothing_secret_from_inside_the_router_goes_anywhere() {
        const SECRETS: [&str; 4] = ["hussein@isp-marker", "ppp-pass-marker", "wifi-pass-marker", "SN-MARKER-77"];
        let [user, pass, wifi, serial] = SECRETS;
        for names in [false, true] {
            let (folder, home, m, events) =
                faulty(&format!("secret-{names}"), if names { no_names(true) } else { quick_home(false) }, false, None);
            *home.told.lock().unwrap() = json!({
                "line": if names { "up" } else { "down" }, "kind": "pppoe", "why": "login_refused", "dns": ["10.9.9.9", user],
                "username": user, "password": pass, "wifi": {"key": wifi}, "serial": serial, "address": serial});
            let said = run_it(&m, &events, typed()).1;
            end_of(&said);
            let clean = |what: &str, text: String| {
                for secret in SECRETS {
                    assert!(!text.contains(secret), "{what}: {secret}");
                }
            };
            said.iter().for_each(|event| clean("an event", event.to_string()));
            clean("the page", m.state().unwrap().to_string());
            let cache = m.cache().unwrap();
            clean("the run", cache.kept(RUN).unwrap().unwrap().to_string());
            for fix in cache.fixes(None, 99).unwrap() {
                clean("A6", fix.details.to_string());
            }
            for scan in cache.scans(9).unwrap() {
                clean("A6", format!("{} {}", scan.discovery, cache.answers(scan.id).unwrap()));
                // What a case and a model get are only signs, the card and what was tried.
                let facts = m.facts_of(&cache, &scan).unwrap();
                clean(
                    "the signs",
                    facts
                        .map(|facts| format!("{:?} {:?} {}", facts.signs, facts.tried, facts.answers))
                        .unwrap_or_default(),
                );
            }
            m.handle(json!({"do": "export"}));
            for lang in [Lang::En, Lang::Ar] {
                clean("the report", m.export(lang, false).unwrap());
            }
            drop(cache);
            close(&folder, m);
        }
    }

    /// A wrong password is no reason to give up the rest, and there's no second try.
    #[test]
    fn a_wrong_password_goes_on_without_the_restart() {
        let (folder, home, m, events) = faulty("wrong", quick_home(true), false, None);
        let wrong = json!({"password": "nonsense", "name": "admin", "remember": true});
        let run = end_of(&run_it(&m, &events, wrong.clone()).1);
        assert_eq!(rows(&run), ["look:router=no", "check:full=no", "wait:line=no"]);
        assert!(run["steps"][0]["said"]["en"].as_str().unwrap().contains("didn't accept the password"));
        assert_eq!(run["end"]["open"]["pick"], "ask:light");
        assert_eq!((home.logins.lock().unwrap().len(), home.restarts.load(Ordering::SeqCst)), (1, 0));
        assert!(!Vault::exists(&folder.join("credentials.vault")));
        // It can be tried again, until A3's own limit: no more than 3 sign-ins a day.
        for left in [true, false] {
            let state = m.state().unwrap();
            assert!(rows(&json!({"steps": state["run"]["steps"]}))[0].starts_with("look:router"));
            let run = end_of(&run_it(&m, &events, wrong.clone()).1);
            assert_eq!(rows(&run), ["look:router=no"], "{left}: only the router is left");
        }
        assert_eq!(home.logins.lock().unwrap().len(), 3);
        m.check(true, false).ok().unwrap();
        let state = m.state().unwrap();
        assert!(rows(&state["run"]).is_empty(), "the router is left alone now: {}", state["run"]);
        close(&folder, m);
    }

    /// A router that is starting gets its time, and then a look at everything.
    #[test]
    fn waits_for_a_router_that_starts() {
        let home = quick_home(false);
        *home.starts_until.lock().unwrap() = Some(home.time() + Duration::from_secs(2));
        *home.line_back.lock().unwrap() = Some(home.time() + Duration::from_secs(2));
        let (folder, _, m, events) = faulty("starts", home, true, None);
        let state = m.state().unwrap();
        assert!(["router_starting", "router_frozen"].iter().any(|card| first(&state)["verdict"]["card"] == *card));
        let run = end_of(&run_it(&m, &events, json!({})).1);
        assert_eq!(
            (rows(&run), &run["end"]["by_step"]),
            (vec!["wait:router=no".into(), "check:full=yes".into()], &json!("check:full"))
        );
        close(&folder, m);
    }

    /// The phone joins another Wi-Fi, where the internet works. That solved nothing at home.
    #[test]
    fn another_network_solves_nothing() {
        for (name, at) in [("wait", "wait:line"), ("check", "check:full")] {
            let (folder, home, m, events) = faulty(&format!("away-{name}"), quick_home(false), false, None);
            drain(&events);
            m.handle(auto(&m));
            wait_for(&events, "question");
            m.handle(json!({"do": "answer", "yes": true, "without": true}));
            let mut said = vec![];
            loop {
                let event = events.recv_timeout(Duration::from_secs(20)).unwrap();
                let row = format!("{at}=now");
                if event["type"] == "run" && event["run"]["running"] == true && rows(&event["run"]).contains(&row) {
                    home.elsewhere.store(true, Ordering::SeqCst);
                    home.internet.store(true, Ordering::SeqCst);
                }
                let over = event["type"] == "state" && event["busy"] == false;
                said.push(event);
                if over {
                    break;
                }
            }
            let run = said.iter().rfind(|event| event["type"] == "run").unwrap()["run"].clone();
            holds_together(&run);
            assert_eq!(run["end"]["kind"], "cut_off", "{at}: {run}");
            assert!(run["end"]["text"]["en"].as_str().unwrap().contains("isn't on that router's Wi-Fi"));
            close(&folder, m);
        }
    }

    /// Stopped at each moment: the run ends within a second, and nothing is sent any more.
    #[test]
    fn a_run_can_be_stopped_at_any_moment() {
        let mut at = 0;
        let mut ends = std::collections::BTreeSet::new();
        loop {
            let (folder, home, m, events) = faulty(&format!("stop-{at}"), quick_home(false), false, None);
            drain(&events);
            m.handle(auto(&m));
            wait_for(&events, "question");
            m.handle(json!({"do": "answer", "yes": true, "password": SECRET, "name": "admin"}));
            let (mut seen, mut stopped) = (0, None);
            let said = loop {
                // In the middle of a slow look, not after the dozen of them that can come before the next word.
                let slow = seen == at && at % 3 == 2 && stopped.is_none();
                match events.recv_timeout(if slow { Duration::from_millis(300) } else { Duration::from_secs(20) }) {
                    Ok(event) if event["type"] == "state" && event["busy"] == false => break event,
                    Ok(event) => {
                        seen += usize::from(["run", "repair", "check"].iter().any(|kind| event["type"] == *kind));
                    }
                    Err(RecvTimeoutError::Timeout) if slow => seen += 1,
                    Err(e) => panic!("{at}: {e}"),
                }
                if seen == at && stopped.is_none() {
                    // A look at the network takes long now, and nobody waits for it.
                    *home.slow.lock().unwrap() = Duration::from_millis(if at % 3 == 2 { 1500 } else { 0 });
                }
                if seen > at && stopped.is_none() {
                    // The page's old button does the same during a run.
                    m.handle(json!({"do": if at % 2 == 0 { "auto_stop" } else { "stop" }}));
                    stopped =
                        Some((Instant::now(), home.logins.lock().unwrap().len(), home.restarts.load(Ordering::SeqCst)));
                }
            };
            let run = &said["run"];
            holds_together(run);
            let Some((when, logins, restarts)) = stopped else {
                assert_eq!(run["end"]["kind"], "only_you");
                close(&folder, m);
                break;
            };
            assert!(when.elapsed() < Duration::from_millis(1000), "{at}: {:?}", when.elapsed());
            // One that was on its way at that very moment may still arrive.
            let now = (home.logins.lock().unwrap().len(), home.restarts.load(Ordering::SeqCst));
            assert!(now.0 <= logins + 1 && now.1 <= 1 && now.0 >= logins && now.1 >= restarts, "{at}");
            ends.insert(format!(
                "{} {}",
                run["end"]["kind"],
                run["end"]["text"]["en"].as_str().unwrap().contains("may still be")
            ));
            assert!(!m.run_stopped() && !m.is_running() && !m.busy.load(Ordering::SeqCst));
            // The app is free again.
            *home.slow.lock().unwrap() = Duration::ZERO;
            m.check(true, false).ok().unwrap();
            close(&folder, m);
            at += 1;
        }
        assert!(at >= 10, "{at}");
        assert!(ends.contains("\"stopped\" true") && ends.contains("\"stopped\" false"), "{ends:?}");
    }

    /// Android ends the app at each moment that the run was noted. The next start goes on, sends
    /// nothing to the router, and comes to an end.
    #[test]
    fn a_run_goes_on_after_the_app_was_closed() {
        closed_at_each_moment("line", "do:restart_router", &|| quick_home(false));
    }

    /// The same while the router gets another DNS: that one can still be put back later.
    #[test]
    fn a_run_goes_on_after_the_app_was_closed_during_the_dns() {
        closed_at_each_moment("dns", "do:router_dns", &|| no_names(false));
    }

    fn closed_at_each_moment(name: &str, step: &str, new_home: &dyn Fn() -> Home) {
        type Copy = (PathBuf, Value, Vec<&'static str>);
        let copies: Arc<Mutex<Vec<Copy>>> = Default::default();
        let (from, home) = (folder(&format!("run-killed-{name}")), Arc::new(new_home()));
        let its_name = name.to_string();
        let (send, events) = channel();
        let (send, kept, its_home, its_folder) = (Mutex::new(send), copies.clone(), home.clone(), from.clone());
        let emit: Emit = Box::new(move |event| {
            if event["type"] == "run" || event["type"] == "repair" && event["step"].is_string() {
                let mut all = kept.lock().unwrap();
                let to = folder(&format!("run-killed-{its_name}-{}", all.len()));
                std::fs::create_dir_all(&to).unwrap();
                for file in std::fs::read_dir(&its_folder).unwrap().flatten() {
                    std::fs::copy(file.path(), to.join(file.file_name())).unwrap();
                }
                all.push((to, event.clone(), its_home.jobs.lock().unwrap().clone()));
            }
            drop(send.lock().unwrap().send(event));
        });
        let m = Arc::new(Manager::new(&from, Arc::new(HomePhone(home.clone())), emit).unwrap());
        m.check(true, false).ok().unwrap();
        end_of(&run_it(&m, &events, typed()).1);
        close(&from, m);

        let copies = std::mem::take(&mut *copies.lock().unwrap());
        assert!(copies.len() >= 7, "{}", copies.len());
        let mut kinds = std::collections::BTreeSet::new();
        for (n, (folder, event, jobs)) in copies.into_iter().enumerate() {
            let home = Arc::new(new_home());
            let job = if name == "dns" { "dns" } else { "restart" };
            let sent = jobs.contains(&job);
            if sent {
                *home.restarted.lock().unwrap() = Some(home.time());
            }
            let (m, events) = open(&folder, HomePhone(home.clone()));
            let over = event["type"] == "run" && event["run"]["running"] == false;
            m.resume();
            assert_eq!(m.busy.load(Ordering::SeqCst), !over, "{n}");
            let run = if over {
                m.state().unwrap()["run"].clone()
            } else {
                // A page that opens now sees the same run.
                assert!(m.state().unwrap()["run"]["id"].is_string(), "{n}");
                end_of(&until_over(&events))
            };
            holds_together(&run);
            assert!(home.logins.lock().unwrap().is_empty() && home.restarts.load(Ordering::SeqCst) == 0, "{n}");
            assert!(["only_you", "company"].iter().any(|kind| run["end"]["kind"] == *kind), "{n}: {run}");
            // It knows whether the restart was sent, and never picks it again.
            let restart = rows(&run).into_iter().find(|row| row.starts_with(step));
            assert_eq!(restart.is_some(), sent, "{n}: {event}");
            assert!(restart.iter().all(|row| row.ends_with("=no")), "{n}: {restart:?}");
            kinds.insert(restart);
            let fixes = m.cache().unwrap().fixes(None, 9).unwrap();
            assert!(fixes.iter().all(|fix| fix.status != "started"), "{n}");
            let left = sent && name == "dns" && !jobs.contains(&"dns_back");
            assert_eq!(fixes.iter().filter(|fix| a3_fix::can_undo(fix)).count(), usize::from(left), "{n}: {event}");
            assert_eq!(m.state().unwrap()["notice"], Value::Null, "{n}");
            close(&folder, m);
        }
        assert_eq!(kinds.len(), 2);
    }

    #[test]
    fn an_old_run_does_not_go_on() {
        let (folder, home, m, events) = faulty("old", quick_home(false), false, None);
        end_of(&run_it(&m, &events, typed()).1);
        let cache = m.cache().unwrap();
        let mut run = cache.kept(RUN).unwrap().unwrap();
        (run["running"], run["end"]) = (json!(true), Value::Null);
        run["at"] = json!((Utc::now() - chrono::TimeDelta::minutes(11)).to_rfc3339());
        cache.keep(RUN, &run).unwrap();
        drop(cache);
        close_only(m);
        let (m, _events) = open(&folder, HomePhone(home.clone()));
        m.resume();
        let state = m.state().unwrap();
        assert_eq!((&state["busy"], &state["run"]["end"]["kind"]), (&json!(false), &json!("cut_off")));
        holds_together(&state["run"]);
        assert_eq!(home.logins.lock().unwrap().len(), 4);
        close(&folder, m);
    }

    fn close_only(m: Arc<Manager>) {
        while Arc::strong_count(&m) > 1 {
            std::thread::sleep(Duration::from_millis(10));
        }
    }

    /// The phone's storage gets full at each step. The person hears how it ended, nothing is sent
    /// that isn't noted, and the app is free again.
    #[test]
    fn a_full_disk_in_the_middle_of_a_run() {
        for (at, helps) in (0..14).flat_map(|at| [(at, true), (at, false)]) {
            let (folder, home, m, events) = faulty(&format!("full-{at}-{helps}"), quick_home(helps), false, None);
            drain(&events);
            m.handle(auto(&m));
            wait_for(&events, "question");
            let full = a3_fix::a4_rollback::a1_discovery::a6_cache::connect(&m.db()).unwrap();
            let fill = || {
                for table in ["scans", "findings", "fixes", "reports", "verdicts", "answers", "kept", "advice"] {
                    for what in ["INSERT", "UPDATE"] {
                        let sql = format!(
                            "CREATE TRIGGER full_{table}_{what} BEFORE {what} ON {table} \
                             BEGIN SELECT RAISE(ABORT, 'database or disk is full'); END"
                        );
                        full.execute(&sql, []).unwrap();
                    }
                }
            };
            if at == 0 {
                fill();
            }
            m.handle(json!({"do": "answer", "yes": true, "password": SECRET, "name": "admin"}));
            let (mut seen, mut said) = (0, vec![]);
            loop {
                let event = events.recv_timeout(Duration::from_secs(20)).unwrap();
                seen += usize::from(event["type"] == "run" || event["type"] == "repair" && event["step"].is_string());
                if seen == at && at > 0 {
                    fill();
                    seen += 1;
                }
                let over = event["type"] == "state" && event["busy"] == false;
                said.push(event);
                if over {
                    break;
                }
            }
            let state = said.last().unwrap();
            holds_together(&state["run"]);
            assert!(!m.is_running() && home.logins.lock().unwrap().len() <= 4);
            let restarts = home.restarts.load(Ordering::SeqCst);
            assert!(restarts <= 1);
            if let Some(error) = said.iter().find(|event| event["type"] == "error") {
                assert!(
                    error["text"]["en"].as_str().unwrap().starts_with("The phone's storage is full"),
                    "{at}: {error}"
                );
                let end = &said.iter().rfind(|event| event["type"] == "run").unwrap()["run"]["end"];
                assert!(["cut_off", "solved"].iter().any(|kind| end["kind"] == *kind), "{at} {helps}: {end}");
                assert!(end["kind"] != "solved" || helps && restarts == 1, "{at} {helps}: {end}");
            }
            assert!(at > 0 || restarts == 0 && home.logins.lock().unwrap().is_empty(), "nothing is sent unnoted");
            drop(full);
            close(&folder, m);
        }
    }

    /// The limits of the button are those of the run: two restarts a day, and the run's own time.
    #[test]
    fn the_limits_of_a_run() {
        let (folder, home, m, events) = faulty("limits", quick_home(true), false, None);
        for _ in 0..2 {
            assert_eq!(end_of(&run_it(&m, &events, typed()).1)["end"]["kind"], "solved");
            home.internet.store(false, Ordering::SeqCst);
            *home.restarted.lock().unwrap() = None;
            m.check(true, false).ok().unwrap();
        }
        let state = m.state().unwrap();
        assert_eq!(first(&state)["restart"]["blocked"]["id"], "twice");
        // A look restarts nothing, so it's still possible.
        assert_eq!((rows(&state["run"]), &state["run"]["can"]), (vec!["look:router=waiting".into()], &json!(true)));
        let said = run_it(&m, &events, json!({"without": true})).1;
        assert_eq!(rows(&end_of(&said)), ["look:router=skipped", "check:full=no", "wait:line=no"]);
        assert_eq!(home.restarts.load(Ordering::SeqCst), 2);
        close(&folder, m);

        // After 15 minutes no new step begins, and after 6 neither.
        let h = Helper::new("run-time", None);
        h.check(false);
        let cache = h.m.cache().unwrap();
        let scan = cache.scans(1).unwrap().pop().unwrap();
        let report = cache.report(scan.id).unwrap().unwrap();
        let mut run = h.m.plan_run(&cache, &scan, &report["problems"][0]).unwrap();
        run["started_at"] = json!(h.m.machine.now().to_rfc3339());
        assert!(h.m.next_in_run(&cache, &mut run.clone(), &scan, false).unwrap().is_some());
        *h.clock.lock().unwrap() += chrono::TimeDelta::minutes(15);
        assert_eq!(h.m.next_in_run(&cache, &mut run.clone(), &scan, false).unwrap(), None);
        *h.clock.lock().unwrap() -= chrono::TimeDelta::hours(5); // A clock that was set back.
        assert!(h.m.next_in_run(&cache, &mut run.clone(), &scan, false).unwrap().is_some());
        let done = json!({"id": "x", "state": "no", "reason": ""});
        picked_row(&mut run).unwrap()["picked"] = json!(vec![done; RUN_STEPS]);
        assert_eq!(h.m.next_in_run(&cache, &mut run, &scan, false).unwrap(), None);
        drop(cache);
        h.end();
    }

    /// Where only the person or a company can do anything, no run is offered.
    #[test]
    fn no_run_where_the_app_can_do_nothing() {
        let library: Value = serde_json::from_str(a2_rules::BUILT_IN).unwrap();
        let cards = library["cards"].as_array().unwrap();
        let has = |card: &Value, sign: &str| card["all"].as_array().unwrap().iter().any(|s| s == sign);
        for card in cards {
            let id = card["id"].as_str().unwrap();
            assert!(!has(card, "goal_mobile") || NOT_ALONE.contains(&id), "{id}");
        }
        assert!(NOT_ALONE.iter().all(|id| cards.iter().any(|card| card["id"] == *id)));

        for (answer, why) in [("red", "Only the internet company"), ("none", "")] {
            let (folder, _, m, events) = faulty(&format!("not-{answer}"), quick_home(false), false, Some(answer));
            let run = m.state().unwrap()["run"].clone();
            assert_eq!(run["can"], why.is_empty(), "{answer}");
            if !why.is_empty() {
                assert!(run["why"]["en"].as_str().unwrap().starts_with(why));
                m.handle(auto(&m));
                assert!(wait_for(&events, "error")["text"]["en"].as_str().unwrap().starts_with(why));
            }
            close(&folder, m);
        }
        let facts = |checked: &str, more: Value| {
            let mut scan = json!({"gateway": null, "internet": {"reachable": false}, "gateway_latency": {"received": 0},
                "phone": {"api": 36, "checked": checked, "wifi_on": true, "network": "1", "mobile": {"sim": "absent"}}});
            scan["phone"].as_object_mut().unwrap().extend(more.as_object().unwrap().clone());
            scan
        };
        for (name, scan) in [
            ("none", facts("none", json!({}))),
            ("airplane", facts("none", json!({"airplane": true, "wifi_on": false}))),
            ("mobile", facts("mobile", json!({"mobile": {"sim": "ready", "data_on": true}}))),
            ("vpn", facts("wifi", json!({"vpn": true}))),
        ] {
            let folder = folder(&format!("run-not-{name}"));
            let (m, _) = open(&folder, PhoneLike(Mutex::new(vec![scan]), Default::default()));
            m.check(true, false).ok().unwrap();
            let run = m.state().unwrap()["run"].clone();
            assert!(run.is_null() || run["can"] == false && run["why"]["ar"].is_string(), "{name}: {run}");
            close(&folder, m);
        }
        // A computer has no run, and a healthy home doesn't need one.
        let (m, events) = manager("run-computer", Pretend::default());
        m.check(true, false).ok().unwrap();
        assert_eq!(m.state().unwrap()["run"], Value::Null);
        m.handle(json!({"do": "auto", "finding_id": "x"}));
        assert!(wait_for(&events, "error")["technical"].as_str().unwrap().contains("unknown command"));
        let (folder, home, m, events) = faulty("well", quick_home(false), false, None);
        home.internet.store(true, Ordering::SeqCst);
        m.check(true, false).ok().unwrap();
        assert_eq!(m.state().unwrap()["run"], Value::Null);
        m.handle(json!({"do": "auto", "finding_id": "x"}));
        assert!(wait_for(&events, "error")["text"]["en"].is_string());
        m.handle(json!({"do": "auto_stop"}));
        assert!(!m.run_stopped(), "there is nothing to stop");
        close(&folder, m);
    }

    #[test]
    fn two_taps_are_one_run() {
        let (folder, home, m, events) = faulty("taps", quick_home(false), false, None);
        let command = auto(&m);
        drain(&events);
        [&command, &command].into_iter().for_each(|command| m.handle(command.clone()));
        wait_for(&events, "question");
        let yes = json!({"do": "answer", "yes": true, "password": SECRET, "name": "admin"});
        let fix = json!({"do": "fix", "finding_id": command["finding_id"]});
        [&yes, &yes, &command, &fix, &yes].into_iter().for_each(|command| m.handle(command.clone()));
        while m.busy.load(Ordering::SeqCst) {
            std::thread::sleep(Duration::from_millis(20));
        }
        assert_eq!(*home.jobs.lock().unwrap(), ["look", "line", "restart", "look"]);
        close(&folder, m);
    }

    fn adapter_off() -> Value {
        json!({"gateway": "192.168.1.1", "internet": {"reachable": false}, "dns_servers": ["192.168.1.1"],
               "gateway_latency": {"received": 4},
               "interfaces": [{"name": "Wi-Fi", "admin_enabled": false, "connected": null}]})
    }

    fn open(folder: &Path, machine: impl Machine + 'static) -> (Arc<Manager>, Receiver<Value>) {
        let (send, receive) = channel();
        let send = Mutex::new(send);
        let emit: Emit = Box::new(move |e| drop(send.lock().unwrap().send(e)));
        (Arc::new(Manager::new(folder, Arc::new(machine), emit).unwrap()), receive)
    }

    fn id_of(state: &Value, rule: &str) -> String {
        problem(state, rule)["finding_id"].as_str().unwrap().into()
    }

    // ---- A model on the phone ----

    use a7_sync::tests::{FileWeb, Trick, model_of, some_file};

    /// What the other process says to a job. None: it ended.
    type Answers = Box<dyn Fn(&Value) -> Option<String> + Send + Sync>;

    /// The part of a phone that a model needs.
    struct Brain {
        strength: Mutex<Value>,
        /// "free", "costs" or "none".
        network: Mutex<&'static str>,
        says: Mutex<Arc<Answers>>,
        /// The texts that it was asked.
        asked: Mutex<Vec<String>>,
        ended: std::sync::atomic::AtomicU32,
        /// Whether Android lets the app go on when it's left, and the notices it showed for that.
        lets: AtomicBool,
        notices: Mutex<Vec<Value>>,
    }

    impl Brain {
        fn says(&self, answer: impl Fn(&Value) -> Option<String> + Send + Sync + 'static) {
            *locked(&self.says) = Arc::new(Box::new(answer));
        }
        fn word(&self, word: &'static str) {
            self.says(move |_| Some(json!({"answer": word, "load_ms": 5, "answer_ms": 3}).to_string()));
        }
        fn asked(&self) -> Vec<String> {
            std::mem::take(&mut locked(&self.asked))
        }
    }

    struct Smart(Arc<Home>, Arc<Brain>);

    impl Machine for Smart {
        fn scan(&self, skip: Skip, stage: &dyn Fn(&'static str)) -> Value {
            HomePhone(self.0.clone()).scan(skip, stage)
        }
        fn computer(&self) -> Box<dyn Computer> {
            HomePhone(self.0.clone()).computer()
        }
        fn os(&self) -> Os {
            Os::Android
        }
        fn key_lock(&self) -> Box<dyn KeyLock> {
            HomePhone(self.0.clone()).key_lock()
        }
        fn strength(&self) -> Option<Value> {
            Some(locked(&self.1.strength).clone())
        }
        fn think(&self, job: &Value) -> Option<String> {
            locked(&self.1.asked).push(job["text"].as_str().unwrap().into());
            let says = locked(&self.1.says).clone();
            says(job)
        }
        fn stop_thinking(&self) {
            self.1.ended.fetch_add(1, Ordering::SeqCst);
        }
        fn background(&self, notice: Option<&Value>) -> bool {
            locked(&self.1.notices).push(notice.cloned().unwrap_or_default());
            self.1.lets.load(Ordering::SeqCst)
        }
        fn on_network(
            &self,
            any: bool,
            part: &mut dyn FnMut() -> Result<u64, a7_sync::Trouble>,
        ) -> Option<Result<u64, a7_sync::Trouble>> {
            let network = *locked(&self.1.network);
            (network == "free" || any && network == "costs").then(part)
        }
    }

    /// A phone in that home, and a server with the one model that its app knows.
    struct Clever {
        folder: PathBuf,
        home: Arc<Home>,
        brain: Arc<Brain>,
        web: FileWeb,
        m: Arc<Manager>,
        events: Receiver<Value>,
    }

    impl Clever {
        fn new(name: &str, size: usize) -> Clever {
            let (folder, home) = (folder(&format!("ai-{name}")), Arc::new(quick_home(false)));
            let strength = json!({"library": "/x/liblitert-lm.so", "ram_mb": 8000, "free_ram_mb": 4000, "low_ram": false,
                                  "api": 34, "free_mb": 9000});
            let brain = Arc::new(Brain {
                strength: Mutex::new(strength),
                network: Mutex::new("free"),
                says: Mutex::new(Arc::new(Box::new(|_| None))),
                asked: Default::default(),
                ended: Default::default(),
                lets: Default::default(),
                notices: Default::default(),
            });
            brain.word("B");
            let file = some_file(size);
            let web = FileWeb::new(file.clone());
            std::fs::create_dir_all(&folder).unwrap();
            let m = model_of(&file, &[web.web.port]);
            let model = json!({
                "id": m.id, "name": m.name, "file": m.file, "size": m.size, "sha256": m.sha256, "urls": m.urls,
                "runtime": m.runtime, "speaks": m.speaks, "ram_mb": m.ram_mb, "free_ram_mb": m.free_ram_mb, "api": m.api,
                "spare_mb": m.spare_mb, "load_s": m.load_s, "answer_s": m.answer_s, "licence": "apache-2.0",
                "shown": "everybody",
            });
            let list = json!({"format": 1, "models": [model]});
            std::fs::write(folder.join("test-models.json"), list.to_string()).unwrap();
            let (m, events) = open(&folder, Smart(home.clone(), brain.clone()));
            m.start_helpers();
            Clever { folder, home, brain, web, m, events }
        }

        /// The app is closed and opened again.
        fn again(self) -> Clever {
            let Clever { folder, home, brain, web, m, .. } = self;
            let gone = Arc::downgrade(&m);
            drop(m);
            let end = Instant::now() + Duration::from_secs(20);
            while gone.strong_count() > 0 && Instant::now() < end {
                std::thread::sleep(Duration::from_millis(5));
            }
            let (m, events) = open(&folder, Smart(home.clone(), brain.clone()));
            m.start_helpers();
            Clever { folder, home, brain, web, m, events }
        }

        fn ai(&self) -> Value {
            self.m.state().unwrap()["ai"].clone()
        }

        fn wait(&self, state: &str, why: Value) -> Value {
            let end = Instant::now() + Duration::from_secs(20);
            loop {
                let ai = self.ai();
                if (ai["state"].as_str(), &ai["why"]) == (Some(state), &why) {
                    return ai;
                }
                assert!(Instant::now() < end, "{state} {why}: {ai}");
                std::thread::sleep(Duration::from_millis(5));
            }
        }

        fn tap(&self, what: &str) -> Vec<Value> {
            drain(&self.events);
            self.m.handle(json!({"do": "ai", "what": what}));
            until_over(&self.events)
        }

        /// A phone that can have no model.
        fn without(name: &str) -> Clever {
            let c = Clever::new(name, 10);
            locked(&c.brain.strength)["library"] = Value::Null;
            c
        }

        /// Everything as it was before the first check.
        fn forget(&self) {
            self.tap("pause");
            model::remove(&self.folder).unwrap();
            self.m.note_model(|kept| *kept = json!({})).unwrap();
            self.web.web.got();
        }

        fn loaded(self) -> Clever {
            self.tap("get");
            self.wait("ready", Value::Null);
            self.brain.asked();
            self
        }

        fn fails(&self) -> Value {
            self.m.cache().unwrap().kept(AI).unwrap().unwrap()["failures"].clone()
        }

        fn end(self) {
            let Clever { folder, m, .. } = self;
            let gone = Arc::downgrade(&m);
            drop(m);
            let end = Instant::now() + Duration::from_secs(20);
            while gone.strong_count() > 0 && Instant::now() < end {
                std::thread::sleep(Duration::from_millis(5));
            }
            assert_eq!(gone.strong_count(), 0, "a thread holds the app");
            remove(&folder);
        }
    }

    const SMALL: usize = 300_000;

    #[test]
    fn a_model_comes_by_itself_after_the_first_check_and_is_tried() {
        let c = Clever::new("life", SMALL);
        let ai = c.ai();
        assert_eq!((&ai["state"], &ai["why"], &ai["name"]), (&json!("soon"), &Value::Null, &json!("Test")));
        std::thread::sleep(Duration::from_millis(300));
        assert!(c.web.web.got().is_empty() && c.brain.asked().is_empty(), "the greeting and the check come first");
        c.m.check(true, false).ok().unwrap();
        let ai = c.wait("ready", Value::Null);
        assert_eq!((&ai["have_mb"], &ai["size_mb"], &ai["licence"]), (&json!(0), &json!(1), &json!("apache")));
        assert!(ai["took_s"].is_number());
        let asked = c.brain.asked();
        assert_eq!(asked.len(), 2, "a trial with two questions");
        assert!(asked[0].ends_with("ANSWER\n") && asked[0] != asked[1]);
        assert!(c.brain.ended.load(Ordering::SeqCst) >= 1, "its memory is free again");
        assert_eq!(c.web.web.got().len(), 1);

        // It's there after a new start and a new check, and nothing is loaded again.
        let c = c.again();
        c.m.check(true, false).ok().unwrap();
        c.tap("get");
        c.tap("pause");
        c.wait("ready", Value::Null);
        let terms = c.tap("terms").into_iter().find(|event| event["type"] == "terms").unwrap();
        assert!(terms["texts"][0]["text"].as_str().unwrap().contains("TERMS AND CONDITIONS"));
        assert!(c.web.web.got().is_empty() && c.brain.asked().is_empty());
        for odd in ["x", "off", "remove"]
            .map(|what| json!({"do": "ai", "what": what}))
            .into_iter()
            .chain([json!({"do": "ai"}), json!({"do": "ai", "what": ["get"]})])
        {
            drain(&c.events);
            c.m.handle(odd);
            assert!(until_over(&c.events).iter().any(|event| event["type"] == "error"));
        }
        c.end();
    }

    /// Ammar, 2027-01-02: "The AI model download does not work in the background."
    #[test]
    fn a_model_goes_on_while_the_app_is_left_if_android_lets_it() {
        let c = Clever::new("background", SMALL);
        c.brain.lets.store(true, Ordering::SeqCst);
        c.web.tricks.lock().unwrap().push(Trick::Silent(1000));
        let slow = c.brain.clone();
        c.brain.says(move |_| {
            std::thread::sleep(Duration::from_millis(300));
            assert_eq!(slow.ended.load(Ordering::SeqCst), 0, "leaving doesn't end the trial");
            Some(json!({"answer": "B", "load_ms": 1, "answer_ms": 1200}).to_string())
        });
        c.tap("get");
        let end = Instant::now() + Duration::from_secs(20);
        while c.web.web.got().is_empty() {
            assert!(Instant::now() < end);
            std::thread::sleep(Duration::from_millis(5));
        }
        c.m.leaving();
        let ai = c.wait("ready", Value::Null);
        assert_eq!(ai["took_s"], 1.2);
        // The notice says how far it is, then that it works, and then it's over.
        let has = |c: &Clever, what: &dyn Fn(&Value) -> bool| locked(&c.brain.notices).iter().any(what);
        while !has(&c, &|notice| notice["over"] == true) {
            assert!(Instant::now() < end);
            std::thread::sleep(Duration::from_millis(5));
        }
        assert!(has(&c, &|notice| notice["percent"].is_u64()), "{:?}", locked(&c.brain.notices));
        assert!(!c.m.thinking.stays.load(Ordering::SeqCst));

        // Waiting is allowed too, and with the pause it ends.
        c.m.back();
        c.forget();
        *locked(&c.brain.network) = "costs";
        c.tap("get");
        c.wait("getting", json!("wifi"));
        locked(&c.brain.notices).clear();
        c.tap("pause");
        c.wait("paused", Value::Null);
        c.end();
    }

    /// Ammar, 2027-01-02: "too little memory, and the download bar stays there even after 2.6/2.6 GB is finished".
    #[test]
    fn a_whole_file_that_waits_for_memory_isnt_being_loaded_any_more() {
        let c = Clever::new("memory", SMALL);
        locked(&c.brain.strength)["free_ram_mb"] = json!(499);
        c.tap("get");
        c.wait("loaded", json!("memory"));
        assert!(c.brain.asked().is_empty());
        // Android takes the memory back twice during the trial. The third time it works.
        let left = Mutex::new(2);
        c.brain.says(move |_| {
            let mut left = locked(&left);
            *left -= 1;
            (*left < 0).then(|| json!({"answer": "B", "load_ms": 1, "answer_ms": 1}).to_string())
        });
        locked(&c.brain.strength)["free_ram_mb"] = json!(4000);
        c.wait("ready", Value::Null);
        // And if it always does, it says so, and tries again at the next start.
        c.forget();
        c.brain.says(|_| None);
        c.tap("get");
        c.wait("too_slow", json!("memory"));
        let c = c.again();
        c.brain.word("B");
        c.wait("ready", Value::Null);
        c.end();
    }

    #[test]
    fn a_model_waits_for_a_wifi_that_costs_nothing_or_a_second_yes() {
        let c = Clever::new("metered", SMALL);
        *locked(&c.brain.network) = "costs";
        c.tap("get");
        c.wait("getting", json!("wifi"));
        assert!(c.web.web.got().is_empty());
        // The second yes, which ends with a break.
        c.web.tricks.lock().unwrap().push(Trick::Silent(100_000));
        c.m.handle(json!({"do": "ai", "what": "get", "metered": true}));
        let end = Instant::now() + Duration::from_secs(20);
        while c.web.web.got().is_empty() {
            assert!(Instant::now() < end);
            std::thread::sleep(Duration::from_millis(5));
        }
        c.tap("pause");
        c.wait("paused", Value::Null);
        c.tap("get");
        c.wait("getting", json!("wifi"));
        // By itself as soon as the free Wi-Fi is there.
        *locked(&c.brain.network) = "free";
        c.wait("ready", Value::Null);
        c.end();
    }

    #[test]
    fn a_cut_download_goes_on_by_itself_also_after_a_new_start() {
        let c = Clever::new("cut", SMALL);
        *c.web.tricks.lock().unwrap() = vec![Trick::Cut(1000), Trick::Cut(1000), Trick::Cut(1000)];
        c.tap("get");
        c.wait("ready", Value::Null);
        let from: Vec<String> = c
            .web
            .web
            .got()
            .iter()
            .map(|asked| asked.to_lowercase().split_once("bytes=").unwrap().1.split('-').next().unwrap().into())
            .collect();
        assert_eq!(from, ["0", "1000", "2000", "3000"]);
        c.forget();
        *locked(&c.brain.network) = "none";
        c.tap("get");
        c.wait("getting", json!("wifi"));
        let c = c.again();
        *locked(&c.brain.network) = "free";
        c.wait("ready", Value::Null);
        c.end();
    }

    #[test]
    fn a_wrong_file_is_loaded_once_more_and_then_never() {
        let c = Clever::new("wrong", SMALL);
        let answer = |file: &[u8]| {
            let head = format!(
                "HTTP/1.1 206 OK\r\nContent-Length: {SMALL}\r\nContent-Range: bytes 0-{}/{SMALL}\r\n\r\n",
                SMALL - 1
            );
            Trick::Says([head.as_bytes(), file].concat())
        };
        let wrong = vec![7; SMALL];
        c.web.tricks.lock().unwrap().push(answer(&wrong));
        c.tap("get");
        c.wait("ready", Value::Null);
        c.forget();
        *c.web.tricks.lock().unwrap() = vec![answer(&wrong), answer(&wrong)];
        c.tap("get");
        c.wait("broken", Value::Null);
        assert_eq!((c.web.web.got().len(), model::have(&c.folder, &model::all(&c.folder)[0])), (2, 0));
        // The person may try again.
        c.tap("get");
        c.wait("ready", Value::Null);
        c.end();
    }

    /// The whole way, with the files that are really in the repository.
    #[test]
    fn what_is_known_about_a_router_comes_and_goes_by_itself() {
        let _alone = router::LOADING.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        let web = Web::new(|request| {
            let file = request.split(' ').nth(1)?.strip_prefix('/')?;
            let text = std::fs::read_to_string(Path::new(env!("CARGO_MANIFEST_DIR")).join("data/packs").join(file));
            reply("200 OK", text.ok()?.replace("\r\n", "\n").as_bytes())
        });
        let h = Helper::new("packs", None);
        std::fs::write(h.folder.join("test-packs.txt"), format!("http://127.0.0.1:{}", web.port)).unwrap();
        h.m.start_helpers();
        let has = || {
            let seen = h.m.state().unwrap()["routers"]["seen"].clone();
            let one = |its: &Value| (its["name"].as_str().unwrap().to_string(), its["has"].clone());
            seen.as_array().unwrap().iter().map(one).collect::<Vec<_>>()
        };
        let wait = |what: &[(&str, Value)]| {
            let end = Instant::now() + Duration::from_secs(20);
            let what: Vec<_> = what.iter().map(|(name, has)| (name.to_string(), has.clone())).collect();
            while has() != what {
                assert!(Instant::now() < end, "{:?}", has());
                std::thread::sleep(Duration::from_millis(10));
            }
        };
        let (own, maker) = (json!("model"), json!("maker"));

        // An outage: the router is noted, and nothing is asked for.
        *h.home.model.lock().unwrap() = "Archer C6";
        h.check(false);
        assert_eq!(has(), [("TP-Link Archer C6".into(), Value::Null)]);
        assert!(web.got().is_empty());
        // Internet is back: exactly this model, and nothing more.
        h.check(true);
        wait(&[("TP-Link Archer C6", own.clone())]);
        let asked = web.got();
        assert_eq!(asked.len(), 2, "{asked:?}");
        assert!(asked[1].starts_with("GET /tplink_archer_c6.json "));
        assert!(!asked.concat().contains("192.168."), "{asked:?}");
        let facts = h.m.state().unwrap()["routers"]["facts"].clone();
        assert!(facts["lights"].as_array().is_some_and(|lights| !lights.is_empty()), "{facts}");
        wait_for(&h.events, "routers"); // It comes a moment after the state.

        // Another one, which nobody has read about: everything of its maker.
        *h.home.model.lock().unwrap() = "Archer C9999";
        h.later(24 * 20);
        h.check(true);
        wait(&[("TP-Link Archer C6", own.clone()), ("TP-Link Archer C9999", maker.clone())]);
        // The first one is gone for a month.
        h.later(24 * 11);
        h.check(true);
        wait(&[("TP-Link Archer C9999", maker)]);
        // And back.
        *h.home.model.lock().unwrap() = "Archer C6";
        h.check(true);
        let end = Instant::now() + Duration::from_secs(20);
        while has()[0].1 != own {
            assert!(Instant::now() < end, "{:?}", has());
            std::thread::sleep(Duration::from_millis(10));
        }

        // Switched off: the files go, and nothing is asked for any more.
        h.says(json!({"do": "routers", "what": "off"}));
        let state = h.m.state().unwrap();
        assert_eq!(state["routers"]["on"], false);
        assert!(has().iter().all(|(_, has)| has.is_null()));
        assert!(state["routers"]["facts"].is_object(), "what the app knew from the start stays");
        web.got();
        h.check(true);
        std::thread::sleep(Duration::from_millis(300));
        assert!(web.got().is_empty());
        h.says(json!({"do": "routers", "what": "on"}));
        let end = Instant::now() + Duration::from_secs(20);
        while has()[0].1 != own {
            assert!(Instant::now() < end, "{:?}", has());
            std::thread::sleep(Duration::from_millis(10));
        }
        router::use_packs(&[]);
        h.end();
    }

    #[test]
    fn a_phone_that_cannot_carry_a_model() {
        let c = Clever::new("weak", SMALL);
        let set = |key: &str, value: Value| locked(&c.brain.strength)[key] = value;
        set("free_mb", json!(50));
        assert_eq!(
            (&c.ai()["state"], &c.ai()["why"], &c.ai()["needs_mb"]),
            (&json!("soon"), &json!("space"), &json!(101))
        );
        c.tap("get");
        c.wait("getting", json!("space"));
        assert!(c.web.web.got().is_empty());
        set("free_mb", json!(9000));
        // It's too slow here: it isn't used, and only tried again if the person says so.
        c.brain.says(|_| {
            std::thread::sleep(Duration::from_secs(8));
            None
        });
        c.wait("too_slow", json!("slow"));
        assert!(c.m.model_in_use().is_none());
        c.m.check(true, false).ok().unwrap();
        c.brain.says(|_| Some(json!({"error": "no such model"}).to_string()));
        assert_eq!(c.ai()["state"], "too_slow");
        c.tap("get");
        assert_eq!(c.wait("too_slow", json!("failed"))["said"], "no such model");
        c.brain.word("B");
        c.tap("get");
        c.wait("ready", Value::Null);
        for (key, value) in [("ram_mb", json!(1000)), ("library", Value::Null), ("low_ram", json!(true))] {
            let c = Clever::new(&format!("weak-{key}"), 10);
            locked(&c.brain.strength)[key] = value;
            assert!(c.ai().is_null());
            assert!(c.tap("get").iter().any(|event| event["type"] == "error"));
            c.end();
        }
        c.end();
    }

    #[test]
    fn a_trial_without_a_letter_of_the_list_fails() {
        for word in ["Z", "b", "", "B because", "AB", "1"] {
            let c = Clever::new("trial", 1000);
            c.brain.word(word);
            c.tap("get");
            c.wait("too_slow", json!("failed"));
            c.end();
        }
    }

    /// Nothing is loaded or tried while the app checks or repairs something.
    #[test]
    fn a_check_comes_before_a_model() {
        let c = Clever::new("gives-way", SMALL);
        let busy = c.m.start().ok().unwrap();
        c.m.note_model(|kept| *kept = json!({"id": "test-1", "want": true})).unwrap();
        c.m.ring_for_model();
        std::thread::sleep(Duration::from_millis(600));
        assert!(c.web.web.got().is_empty());
        c.web.tricks.lock().unwrap().push(Trick::Silent(1000));
        drop(busy);
        let end = Instant::now() + Duration::from_secs(20);
        while c.web.web.got().is_empty() {
            assert!(Instant::now() < end);
            std::thread::sleep(Duration::from_millis(5));
        }
        // In the middle of a part a check begins, and the trial waits for it too.
        let busy = c.m.start().ok().unwrap();
        std::thread::sleep(Duration::from_millis(600));
        assert!(c.web.web.got().is_empty() && c.brain.asked().is_empty());
        drop(busy);
        c.wait("ready", Value::Null);
        // When the person leaves the app, it stops, and goes on when they are back.
        c.forget();
        c.m.leaving();
        c.tap("get");
        std::thread::sleep(Duration::from_millis(300));
        assert!(c.web.web.got().is_empty());
        c.m.back();
        c.wait("ready", Value::Null);
        c.end();
    }

    /// Who picked, the rows, and the texts that the model got.
    fn run_with(c: &Clever) -> (Value, Vec<String>) {
        *locked(&c.home.restarted) = None;
        c.home.internet.store(false, Ordering::SeqCst);
        c.m.check(true, false).ok().unwrap();
        c.brain.asked();
        let run = end_of(&run_it(&c.m, &c.events, typed()).1);
        (run, c.brain.asked())
    }

    #[test]
    fn a_model_picks_the_steps_of_a_run() {
        let c = Clever::new("picks", SMALL).loaded();
        c.m.check(true, false).ok().unwrap();
        assert!(c.brain.asked().is_empty(), "only a run asks it");
        let (run, asked) = run_with(&c);
        // It always takes the second one. The rule lets the router connect again first.
        assert_eq!(rows(&run)[..3], ["look:router=yes", "do:restart_router=no", "check:full=no"], "{run}");
        let rule = Clever::without("picks-rule");
        assert_eq!(rows(&run_with(&rule).0)[1], "do:reconnect_line=no");
        rule.end();
        assert_eq!(run["by"], "test-1");
        assert!(!asked.is_empty() && asked.iter().all(|text| !text.contains("192.168") && !text.contains("Marker")));
        // What it picked for the person at the end is what the page suggests, under the model's name.
        let state = c.m.state().unwrap();
        assert_eq!(first(&state)["advice"]["pick"], run["end"]["open"]["pick"]);
        assert_eq!(c.fails(), 0);
        assert!(c.brain.ended.load(Ordering::SeqCst) >= 2, "its memory is free after the run");
        c.end();
    }

    #[test]
    fn whatever_a_model_does_the_run_goes_on_by_the_rule() {
        let by_rule = {
            let c = Clever::without("by-rule");
            let run = run_with(&c).0;
            c.end();
            run
        };
        assert_eq!(by_rule["by"], ai1_advisor::PICKER);
        let same = |run: &Value| {
            assert_eq!(
                (rows(run), &run["by"], &run["end"]),
                (rows(&by_rule), &json!(ai1_advisor::PICKER), &by_rule["end"])
            );
        };
        type Way = Box<dyn Fn(&Brain)>;
        let ways: [(&str, Way); 5] = [
            ("junk", Box::new(|b| b.word("The router, I think"))),
            ("outside", Box::new(|b| b.word("Z"))),
            ("error", Box::new(|b| b.says(|_| Some(json!({"error": "no memory"}).to_string())))),
            ("not-json", Box::new(|b| b.says(|_| Some("{".into())))),
            ("crash", Box::new(|b| b.says(|_| None))),
        ];
        for (name, way) in ways {
            let c = Clever::new(&format!("bad-{name}"), 1000).loaded();
            way(&c.brain);
            let (run, asked) = run_with(&c);
            same(&run);
            assert!(!asked.is_empty(), "{name}");
            let kept = c.m.cache().unwrap().kept(AI).unwrap().unwrap();
            assert!(kept["failures"].as_u64() >= Some(1) || kept["trials"] == 1, "{name}: {kept}");
            c.end();
        }

        // Three in a row, and it has to pass its trial again. The second time it isn't used any more.
        let c = Clever::new("three", 1000).loaded();
        for (state, why) in [("ready", Value::Null), ("too_slow", json!("failed"))] {
            c.brain.says(|job| {
                let trial = ai1_advisor::trial("letter-1").iter().any(|(text, ..)| job["text"] == **text);
                trial.then(|| json!({"answer": "B", "load_ms": 1, "answer_ms": 1}).to_string())
            });
            c.m.note_model(|kept| kept["failures"] = json!(MOST_FAILURES - 1)).unwrap();
            if state == "ready" {
                same(&run_with(&c).0);
            } else {
                let choices = words(&["check:full", "wait:line", "none"]);
                assert!(c.m.picked_by_model(&situation(), &choices, true, &Value::Null).is_none());
            }
            c.wait(state, why);
        }
        c.brain.word("B");
        c.tap("get");
        c.wait("ready", Value::Null);
        assert_eq!(c.fails(), Value::Null);
        // Too little memory now isn't a failure.
        locked(&c.brain.strength)["free_ram_mb"] = json!(100);
        c.brain.asked();
        assert!(
            c.m.picked_by_model(&situation(), &words(&["check:full", "wait:line", "none"]), true, &Value::Null)
                .is_none()
        );
        assert!(c.brain.asked().is_empty() && c.fails().is_null());
        c.end();
    }

    fn words(all: &[&str]) -> Vec<String> {
        all.iter().map(|word| word.to_string()).collect()
    }

    fn situation() -> ai1_advisor::Situation<'static> {
        static NULL: Value = Value::Null;
        ai1_advisor::Situation {
            signs: &[],
            verdict: &NULL,
            offers: &[],
            nearly: &[],
            tried: &[],
            quick: true,
            picked: &[],
            again: false,
        }
    }

    #[test]
    fn what_counts_as_a_pick_of_a_model() {
        let c = Clever::new("pick", 1000).loaded();
        let three = words(&["check:full", "wait:line", "none"]);
        let pick = |choices: &[String]| c.m.picked_by_model(&situation(), choices, true, &Value::Null);
        assert_eq!(pick(&three), Some(("test-1".into(), "wait:line".into())));
        // "None of these" is an answer, but then the rule picks.
        c.brain.word("C");
        assert_eq!((pick(&three), c.fails()), (None, json!(0)));
        // One choice is no choice.
        c.brain.asked();
        assert_eq!(pick(&words(&["check:full", "none"])), None);
        assert!(c.brain.asked().is_empty());
        // A late one.
        c.brain.says(|_| {
            std::thread::sleep(Duration::from_secs(5));
            Some(json!({"answer": "B", "load_ms": 1, "answer_ms": 1}).to_string())
        });
        let start = Instant::now();
        assert_eq!(pick(&three), None);
        assert!(start.elapsed() < Duration::from_secs(5), "{:?}", start.elapsed());
        assert_eq!(c.fails(), 1);
        // Android took the process away since the last question. Once more, and nobody notices.
        c.brain.word("B");
        assert!(pick(&three).is_some());
        let first = Mutex::new(true);
        c.brain.says(move |_| {
            let was_first = std::mem::replace(&mut *locked(&first), false);
            (!was_first).then(|| json!({"answer": "A", "load_ms": 1, "answer_ms": 1}).to_string())
        });
        assert_eq!(pick(&three).unwrap().1, "check:full");
        assert_eq!(c.fails(), 0);
        // A file that was changed is none.
        std::fs::write(model::path(&c.folder, &model::all(&c.folder)[0]), b"short").unwrap();
        assert_eq!(pick(&three), None);
        c.end();
        assert_eq!([ai1_advisor::SPEAKS, ai1_advisor::WORDS], model::SPEAKS);
    }

    /// The window waits for a "state" after every command. Without one it stays
    /// on "One moment" until the app is started again.
    #[test]
    fn a_crash_in_a_repair_is_reported_and_can_be_undone() {
        let folder = folder("repair-crash");
        let on: Arc<AtomicBool> = Default::default();
        let pc = on.clone();
        let computer = move || -> Box<dyn Computer> {
            let setting = pc.clone();
            let dies = move |d: &Difference| {
                setting.store(d.baseline == true, Ordering::SeqCst);
                panic!("a pretend crash, just after the change");
            };
            Box::new(Changed(Pc(pc.clone(), Default::default()), Box::new(dies)))
        };
        let (m, events) = open(&folder, Odd(adapter_off, computer));
        m.check(true, false).ok().unwrap();
        let id = id_of(&m.state().unwrap(), "interface_disabled");
        while events.try_recv().is_ok() {}
        m.handle(json!({"do": "fix", "finding_id": id}));
        wait_for(&events, "question");
        m.handle(json!({"do": "answer", "yes": true}));
        let mut after = vec![];
        while let Ok(event) = events.recv_timeout(Duration::from_secs(3)) {
            after.push(event["type"].as_str().unwrap().to_string());
        }
        assert!(!m.busy.load(Ordering::SeqCst) && !m.changing.load(Ordering::SeqCst));
        drop(m);

        // As after a power cut: opened again, the way back is offered and works.
        assert!(on.load(Ordering::SeqCst));
        let computer = on.clone();
        let (m, _) = open(&folder, Odd(adapter_off, move || Box::new(Pc(computer.clone(), Default::default())) as _));
        let state = m.state().unwrap();
        assert_eq!(
            (&state["history"][0]["status"], &state["history"][0]["can_undo"]),
            (&json!("started"), &json!(true))
        );
        m.undo(state["history"][0]["id"].as_i64().unwrap()).ok().unwrap();
        assert!(!on.load(Ordering::SeqCst));
        assert!(
            after.contains(&"error".to_string()) && after.contains(&"state".to_string()),
            "the window heard only {after:?} after the crash, so it waits for ever"
        );
    }

    #[test]
    fn a_crash_or_failure_in_each_step_leaves_the_app_usable() {
        let (m, events) = manager("steps", Pretend::default());
        for bad in [
            json!({"do": "fix", "finding_id": "nothing"}),
            json!({"do": "fix"}),
            json!({"do": "undo"}),
            json!({"do": "undo", "fix_id": 99}),
            json!({"do": "undo", "fix_id": "1"}),
            json!({"do": "undo", "fix_id": i64::MIN}),
            json!({"do": "restore", "scan_id": 99}),
            json!({"do": "restore", "scan_id": null}),
            json!({"do": "save_login"}),
            json!({"do": "save_login", "device": " ", "password": "x"}),
            json!({"do": "nonsense"}),
            json!({"do": 5}),
            json!([]),
            json!(null),
        ] {
            m.handle(bad.clone());
            let error = wait_for(&events, "error");
            assert!(!error["text"]["en"].as_str().unwrap().is_empty() && error["text"]["ar"].is_string(), "{bad}");
            assert_eq!(wait_for(&events, "state")["busy"], false, "{bad}");
        }
        m.handle(json!({"do": "remove_login", "device": "not there"}));
        m.handle(json!({"do": "answer", "yes": true})); // Nobody asked.
        wait_for(&events, "state");
        m.check(true, false).ok().unwrap();
        assert!(m.export(Lang::En, true).is_ok());
        // A check whose report isn't written yet.
        m.cache().unwrap().write_scan(&json!({"local_ip": "192.168.1.5"}), None).unwrap();
        assert!(m.export(Lang::En, true).is_ok());

        // The files go bad while the app is open.
        std::fs::write(m.db(), vec![9; 5000]).unwrap();
        m.handle(json!({"do": "check"}));
        wait_for(&events, "error");
        assert!(m.check(true, false).is_err() && m.fix("x", false).is_err() && m.undo(1).is_err());
        assert!(m.check_if_due().is_ok() || !m.busy.load(Ordering::SeqCst));
    }

    #[test]
    fn a_double_click_repairs_once_and_undoes_once() {
        let (m, events) = manager("double", Pretend::default());
        m.check(true, false).ok().unwrap();
        let id = id_of(&m.state().unwrap(), "interface_disabled");
        while events.try_recv().is_ok() {}
        for _ in 0..3 {
            m.handle(json!({"do": "fix", "finding_id": id}));
        }
        let errors = [wait_for(&events, "error"), wait_for(&events, "error")];
        assert!(errors.iter().all(|e| e["technical"] == "another job is running"));
        std::thread::sleep(Duration::from_millis(200));
        m.handle(json!({"do": "answer", "yes": true}));
        m.handle(json!({"do": "answer", "yes": true}));
        while m.busy.load(Ordering::SeqCst) {
            std::thread::sleep(Duration::from_millis(20));
        }
        let done = |status: &str| {
            let history = m.state().unwrap()["history"].clone();
            history.as_array().unwrap().iter().filter(|h| h["status"] == status && h["can_undo"] == true).count()
        };
        assert_eq!(done("fixed"), 1);
        let fix = m.state().unwrap()["history"][0]["id"].as_i64().unwrap();
        m.undo(fix).ok().unwrap();
        assert!(m.undo(fix).is_err_and(|p| p.technical.contains("nothing to undo")));
        assert_eq!(done("fixed"), 0);
    }

    /// Two copies of the app on the same files.
    #[test]
    fn two_copies_do_not_repair_at_the_same_time() {
        let folder = folder("two");
        let on: Arc<AtomicBool> = Default::default();
        let machine = || {
            let pc = on.clone();
            Odd(adapter_off, move || Box::new(Pc(pc.clone(), Default::default())) as Box<dyn Computer>)
        };
        let ((a, events), (b, _)) = (open(&folder, machine()), open(&folder, machine()));
        a.check(true, false).ok().unwrap();
        let id = id_of(&b.state().unwrap(), "interface_disabled");
        a.handle(json!({"do": "fix", "finding_id": id}));
        wait_for(&events, "question");
        assert!(b.fix(&id, false).is_err_and(|p| p.technical.contains("Another fix is running")));
        assert!(b.undo(1).is_err_and(|p| p.technical.contains("Another fix is running")));
        assert!(b.check(true, false).is_ok(), "looking is fine at any time");
        a.handle(json!({"do": "answer", "yes": true}));
        let state = wait_for(&events, "state");
        assert!(on.load(Ordering::SeqCst), "{state}");
        assert_eq!(b.state().unwrap()["history"][0]["status"], "fixed");
    }

    #[test]
    fn two_copies_started_at_the_same_time() {
        for round in 0..10 {
            let folder = folder(&format!("start{round}"));
            let start = std::sync::Barrier::new(4);
            let failed: Vec<String> = std::thread::scope(|s| {
                let open = || {
                    start.wait();
                    let m = Manager::new(&folder, Arc::new(Pretend::default()), Box::new(|_| {}))?;
                    if m.notice.lock().unwrap().is_some() { Err("says the history was damaged".into()) } else { Ok(()) }
                };
                let all: Vec<_> = (0..4).map(|_| s.spawn(open)).collect();
                all.into_iter().filter_map(|t| t.join().unwrap().err()).collect()
            });
            let why = std::fs::read_dir(&folder)
                .unwrap()
                .flatten()
                .find_map(|d| std::fs::read_to_string(d.path().join("why.txt")).ok());
            assert!(failed.is_empty(), "round {round}: {failed:?} {why:?}");
        }
    }

    #[test]
    fn damaged_settings_are_ignored() {
        let (m, _) = manager("settings", Pretend::default());
        let normal = json!({"lang": "en", "check_every_hours": 0});
        let file = m.folder.join("settings.json");
        for bad in [
            "",
            "{",
            "[]",
            "5",
            "null",
            "\u{0}\u{0}",
            r#"{"lang": 5, "check_every_hours": "1"}"#,
            r#"{"lang": "<b>", "check_every_hours": -1}"#,
            r#"{"check_every_hours": 1e99}"#,
        ] {
            std::fs::write(&file, bad).unwrap();
            assert_eq!(m.settings(), normal, "{bad:?}");
            assert_eq!(m.state().unwrap()["settings"], normal);
            assert!(!m.check_if_due().ok().unwrap());
        }
        std::fs::write(&file, [0xFF, 0xFE, 0, 1]).unwrap();
        m.run(&json!({"do": "settings", "lang": "ar"})).ok().unwrap();
        assert_eq!(m.settings()["lang"], "ar", "it can be saved again");
        std::fs::remove_file(&file).unwrap();
        std::fs::create_dir(&file).unwrap();
        assert!(m.run(&json!({"do": "settings", "lang": "ar"})).is_err() && m.settings() == normal);
    }

    /// The limit on saved checks mustn't touch the repairs.
    #[test]
    fn a_repair_can_be_undone_after_a_hundred_checks() {
        let folder = folder("hundred");
        let on: Arc<AtomicBool> = Default::default();
        let (scan, pc) = (on.clone(), on.clone());
        let scan = move || if scan.load(Ordering::SeqCst) { json!({"gateway": "x"}) } else { adapter_off() };
        let (m, events) = open(&folder, Odd(scan, move || Box::new(Pc(pc.clone(), Default::default())) as _));
        m.check(true, false).ok().unwrap();
        let id = id_of(&m.state().unwrap(), "interface_disabled");
        m.handle(json!({"do": "fix", "finding_id": id}));
        wait_for(&events, "question");
        m.handle(json!({"do": "answer", "yes": true}));
        wait_for(&events, "state");
        for _ in 0..KEEP_SCANS + 3 {
            m.check(true, true).ok().unwrap();
        }
        let cache = m.cache().unwrap();
        assert_eq!(cache.scan_times(999).unwrap().len(), KEEP_SCANS as usize);
        assert!(cache.scan(1).unwrap().is_none() && cache.report(1).unwrap().is_none());
        assert!(m.restore(1, false).is_err());
        let state = m.state().unwrap();
        assert_eq!((&state["history"][0]["can_undo"], state["checks"][0]["id"].as_i64()), (&json!(true), Some(104)));
        m.undo(state["history"][0]["id"].as_i64().unwrap()).ok().unwrap();
        assert!(!on.load(Ordering::SeqCst));
        m.check(true, false).ok().unwrap();
        assert_eq!(problem(&m.state().unwrap(), "interface_disabled")["solved"], false);
    }

    /// The card says "Solved", so the line above it can't say "1 problem is open".
    #[test]
    fn a_problem_that_went_away_counts_as_solved_everywhere() {
        let on: Arc<AtomicBool> = Default::default();
        let pc = on.clone();
        let mut scan = adapter_off();
        scan["internet"]["reachable"] = Value::Null;
        let (m, _) =
            open(&folder("gone"), Odd(move || scan.clone(), move || Box::new(Pc(pc.clone(), Default::default())) as _));
        m.check(true, false).ok().unwrap();
        let id = id_of(&m.state().unwrap(), "interface_disabled");
        on.store(true, Ordering::SeqCst); // Somebody turned it on by hand.
        assert_eq!(m.fix(&id, false).ok().unwrap(), Status::AlreadyGone);
        let state = m.state().unwrap();
        assert_eq!(problem(&state, "interface_disabled")["solved"], true);
        assert_eq!(state["report"]["status"], "good", "{}", state["report"]["summary"]["en"]);
    }

    /// One unreadable old row must not take the whole app with it.
    #[test]
    fn a_damaged_old_repair_does_not_block_the_window() {
        let (m, _) = manager("row", Pretend::default());
        m.check(true, false).ok().unwrap();
        let cache = m.cache().unwrap();
        cache.start_fix("x", "x", "x", "fixed", &json!({})).unwrap();
        let sql = "UPDATE fixes SET payload = zeroblob(9) WHERE id = 1";
        assert_eq!(a3_fix::a4_rollback::a1_discovery::a6_cache::connect(&m.db()).unwrap().execute(sql, []).unwrap(), 1);
        drop(cache); // Windows doesn't move a file that's open.
        let again = Manager::new(&m.folder, Arc::new(Pretend::default()), Box::new(|_| {})).unwrap();
        assert!(again.notice.lock().unwrap().is_some() || again.state().is_ok(), "{:?}", again.state().err());
    }

    /// Checks at home, newest first: how many hours ago, and what's different in each.
    fn checks(each: &[(i64, Value)]) -> Vec<Scan> {
        let now = DateTime::parse_from_rfc3339("2027-01-10T12:00:00Z").unwrap();
        let one = |(i, (hours, its)): (usize, &(i64, Value))| {
            let mut discovery = json!({
                "gateway": "192.168.0.1", "gateway_latency": {"received": 10}, "router": {"id": "aa11"},
                "internet": {"reachable": true}, "captive_portal": {"portal_detected": false},
                "wifi_connection": {"ssid": "Our home"}, "phone": {"checked": "wifi", "vpn": false},
            });
            for (path, value) in its.as_object().unwrap() {
                *discovery.pointer_mut(path).unwrap() = value.clone();
            }
            let at = (now - chrono::TimeDelta::minutes(hours * 60)).to_rfc3339_opts(chrono::SecondsFormat::Secs, true);
            Scan { id: 100 - i as i64, scanned_at: at, source_version: None, discovery }
        };
        each.iter().enumerate().map(one).collect()
    }

    #[test]
    fn what_earlier_checks_say_about_the_router() {
        let of = |each: &[(i64, Value)]| {
            let all = checks(each);
            history::of_router(&all[0], &all[1..])
        };
        const NET: &str = "/internet/reachable";
        const NAME: &str = "/wifi_connection/ssid";
        let (good, down) = (json!({}), json!({NET: false}));
        let moved = json!({NET: false, "/gateway": "192.168.1.1"});
        assert_eq!(of(&[(0, good.clone())]), None, "the first check ever");
        assert_eq!(of(&[(0, down.clone()), (1, good.clone()), (2, good.clone())]), None, "only one day");
        assert_eq!(of(&[(0, down.clone()), (1, good.clone()), (40, good.clone())]), Some("home"));
        let portal = json!({"/captive_portal/portal_detected": true});
        assert_eq!(of(&[(0, portal.clone()), (20, portal.clone()), (40, portal.clone())]), None, "a hotel");
        assert_eq!(of(&[(0, portal), (20, good.clone()), (40, good.clone())]), Some("home"), "a page at home");

        assert_eq!(of(&[(0, moved.clone()), (20, good.clone()), (40, good.clone())]), Some("moved"));
        assert_eq!(of(&[(0, moved.clone()), (20, good.clone())]), None, "one check is no habit");
        assert_eq!(of(&[(0, moved.clone()), (20, good.clone()), (21, json!({"/gateway": "10.0.0.1"}))]), None);
        let other = json!({NAME: "Next door"});
        assert_eq!(of(&[(0, moved.clone()), (20, other.clone()), (40, other)]), None, "two homes");
        for hidden in [json!({NAME: null}), json!({"/phone": {"checked": "wifi", "metered": true}})] {
            let mut now = moved.clone();
            now.as_object_mut().unwrap().extend(hidden.as_object().unwrap().clone());
            assert_eq!(of(&[(0, now), (20, good.clone()), (40, good.clone())]), None, "{hidden}");
        }

        let factory = |up: bool| json!({NAME: "TP-Link_A1B2_5G", NET: up});
        assert_eq!(of(&[(0, factory(false)), (20, good.clone())]), Some("reset"));
        let twice = [(0, factory(false)), (1, json!({NAME: "TP-Link_A1B2", NET: false})), (20, good.clone())];
        assert_eq!(of(&twice), Some("reset"));
        assert_ne!(of(&[(0, factory(false)), (1, factory(true)), (20, good.clone())]), Some("reset"), "set up again");
        let band = [(0, factory(false)), (1, good.clone()), (2, factory(true)), (3, good.clone())];
        assert_ne!(of(&band), Some("reset"), "the name of its other band");
        let another = json!({NAME: "TP-Link_A1B2", NET: false, "/router/id": "bb22"});
        assert_eq!(of(&[(0, another), (20, good.clone())]), None, "another router");
        let own = json!({NAME: "TP-Link_of_Ali", NET: false});
        assert_eq!(of(&[(0, own), (20, good)]), None, "a name of their own");
    }

    #[test]
    fn a_line_that_comes_and_goes() {
        let states = |all: &[bool]| -> Vec<(i64, Value)> {
            all.iter().enumerate().map(|(i, up)| (i as i64, json!({"/internet/reachable": up}))).collect()
        };
        let drops = |each: &[(i64, Value)], in_run: &[i64], sent: &[&str]| {
            let all = checks(each);
            let sent: Vec<String> = sent.iter().map(|at| at.to_string()).collect();
            history::drops(&all.iter().collect::<Vec<_>>(), in_run, &sent)
        };
        let three = states(&[false, true, false, true]);
        assert!(drops(&three, &[], &[]));
        assert!(!drops(&states(&[false, true, false]), &[], &[]), "two changes");
        assert!(!drops(&states(&[false, false, false, false, true]), &[], &[]));
        assert!(!drops(&three, &[100, 99], &[]), "one run is one check");
        // Two checks, 2 and 8 minutes after the app's own restart.
        let mut ours = checks(&states(&[true, false, true, false]));
        ours[0].scanned_at = "2027-01-10T12:08:00Z".into();
        ours[1].scanned_at = "2027-01-10T12:02:00Z".into();
        let sent = ["2027-01-10T12:00:00Z".to_string()];
        let all: Vec<&Scan> = ours.iter().collect();
        assert!(!history::drops(&all, &[], &sent) && history::drops(&all, &[], &[]));
        for silent in
            [json!({"/gateway_latency": {"received": 0, "answers_tcp": false}}), json!({"/gateway_latency": null})]
        {
            let mut each = three.clone();
            each[2].1.as_object_mut().unwrap().extend(silent.as_object().unwrap().clone());
            assert!(!drops(&each, &[], &[]), "then it isn't the line: {silent}");
        }
        let mut page = three.clone();
        page[1].1["/captive_portal/portal_detected"] = json!(true);
        assert!(!drops(&page, &[], &[]), "a sign-in page that comes back");
    }

    #[test]
    fn closing_the_app_answers_no_and_waits() {
        let (m, events) = manager("close", Pretend::default());
        m.finish(); // Nothing to wait for.
        m.check(true, false).ok().unwrap();
        let id = id_of(&m.state().unwrap(), "interface_disabled");
        m.handle(json!({"do": "fix", "finding_id": id}));
        wait_for(&events, "question");
        let start = std::time::Instant::now();
        m.finish();
        assert!(start.elapsed() < Duration::from_secs(5) && !m.changing.load(Ordering::SeqCst));
        assert_eq!(problem(&m.state().unwrap(), "interface_disabled")["solved"], false);
    }

    // ---- Links, crashes, and the rest of version 0.2.0 ----

    fn quiet(folder: &Path) -> Result<Manager, String> {
        Manager::new(folder, Arc::new(Pretend::default()), Box::new(|_| {}))
    }

    /// The app may run as administrator in a folder anyone can write to.
    #[cfg(unix)]
    #[test]
    fn a_link_in_the_folder_is_refused() {
        use std::os::unix::fs::symlink;
        let base = folder("links");
        let (app, target) = (base.join("app"), base.join("target"));
        std::fs::create_dir_all(&base).unwrap();
        std::fs::write(&target, "keep me").unwrap();
        for name in FILES {
            let _ = std::fs::remove_dir_all(&app);
            std::fs::create_dir(&app).unwrap();
            symlink(&target, app.join(name)).unwrap();
            assert!(quiet(&app).err().unwrap().contains("a link"), "{name}");
            assert_eq!(std::fs::read(&target).unwrap(), b"keep me", "{name}");
        }
        // Also while the app is already open.
        let _ = std::fs::remove_dir_all(&app);
        let m = quiet(&app).unwrap();
        m.check(true, false).ok().unwrap();
        for name in ["network_cache.lock", "settings.json", "credentials.key.vault"] {
            let _ = std::fs::remove_file(app.join(name));
            symlink(&target, app.join(name)).unwrap();
            assert!(m.fix("x", false).is_err_and(|p| p.technical.contains("a link")));
            assert!(m.run(&json!({"do": "settings", "lang": "ar"})).is_err());
            assert!(m.run(&json!({"do": "save_login", "device": "x", "password": "x"})).is_err());
            assert_eq!((m.state().is_err(), m.settings()["lang"].as_str()), (true, Some("en")));
            assert_eq!(std::fs::read(&target).unwrap(), b"keep me", "{name}");
            std::fs::remove_file(app.join(name)).unwrap();
        }
        symlink(&app, base.join("linked")).unwrap();
        assert!(quiet(&base.join("linked")).is_err());
        // The customer's own folder above it may be somewhere else.
        symlink(&base, base.join("home")).unwrap();
        assert!(quiet(&base.join("home/app")).is_ok());
        // As root, another user's file isn't trusted.
        let settings = app.join("settings.json");
        std::fs::write(&settings, "{}").unwrap();
        if std::os::unix::fs::chown(&settings, Some(12345), None).is_ok() {
            assert!(quiet(&app).err().unwrap().contains("another user"));
        }
        remove(&base);
    }

    /// Without the saved data there's nothing to show, but the buttons come back.
    #[test]
    fn the_buttons_come_back_without_a_state() {
        let (m, events) = manager("idle", Pretend::default());
        std::fs::write(m.db(), vec![9; 5000]).unwrap();
        m.handle(json!({"do": "check"}));
        wait_for(&events, "error");
        wait_for(&events, "idle");
    }

    #[test]
    fn a_failed_check_by_itself_is_shown_once_an_hour() {
        let (m, events) = manager("hourly", Pretend { crash: true, ..Default::default() });
        m.check_by_itself();
        assert!(events.try_recv().is_err(), "it's switched off, so nothing happens");
        m.run(&json!({"do": "settings", "check_every_hours": 1})).ok().unwrap();
        m.check_by_itself();
        wait_for(&events, "error");
        assert_eq!(wait_for(&events, "state")["busy"], false);
        m.check_by_itself();
        assert!(events.try_recv().is_err(), "not again a minute later");
        *locked(&m.pause) = Some(Instant::now());
        m.check_by_itself();
        wait_for(&events, "error");
    }

    #[test]
    fn notices_that_the_computer_slept() {
        let (start, after) = (SystemTime::now(), |s| SystemTime::now() + Duration::from_secs(s));
        assert!(!just_woke_up(start, after(61)) && just_woke_up(start, after(3600)));
        assert!(!just_woke_up(after(3600), start), "the clock was set back");
    }

    fn adapter_on(m: &Arc<Manager>, events: &Receiver<Value>) -> i64 {
        m.check(true, false).ok().unwrap();
        let id = id_of(&m.state().unwrap(), "interface_disabled");
        m.handle(json!({"do": "fix", "finding_id": id}));
        wait_for(events, "question");
        m.handle(json!({"do": "answer", "yes": true}));
        wait_for(events, "state")["history"][0]["id"].as_i64().unwrap()
    }

    #[test]
    fn undo_from_the_window_asks_first() {
        let (m, events) = manager("ask-undo", Pretend::default());
        let id = adapter_on(&m, &events);
        for (yes, status) in [(false, "fixed"), (true, "undone")] {
            while events.try_recv().is_ok() {}
            m.handle(json!({"do": "undo", "fix_id": id}));
            let question = wait_for(&events, "question");
            assert_eq!(question["undo"], true);
            let en = question["text"]["en"].as_str().unwrap();
            assert!(en.contains("Wi-Fi") && en.ends_with("off"), "the value it will get: {en}");
            m.handle(json!({"do": "answer", "yes": yes}));
            assert_eq!(wait_for(&events, "state")["history"][0]["status"], status);
        }
    }

    #[test]
    fn says_at_the_start_that_a_repair_was_interrupted() {
        let (m, _) = manager("cut", Pretend::default());
        let change = Difference::new("interface_admin_state", "Wi-Fi", json!(true), json!(false));
        let cache = m.cache().unwrap();
        let scan = cache.write_scan(&json!({}), None).unwrap();
        let details = json!({"changes": [change], "scan_id": scan});
        let id = cache.start_fix("x", "x", "enable_adapter", "started", &details).unwrap();
        cache.start_fix("x", "x", "sync_clock", "fixed", &json!({"changes": []})).unwrap();
        let held = a3_fix::lock(&m.db()).unwrap();
        assert!(quiet(&m.folder).unwrap().notice.lock().unwrap().is_none(), "it's still running");
        drop(held);
        let again = quiet(&m.folder).unwrap();
        assert!(again.notice.lock().unwrap().as_ref().unwrap().en.contains("interrupted"));
        cache.write_scan(&json!({}), None).unwrap();
        assert!(quiet(&m.folder).unwrap().notice.lock().unwrap().is_none(), "not again after a new check");
        cache.finish_fix(id, "fixed", &details).unwrap();
        assert!(quiet(&m.folder).unwrap().notice.lock().unwrap().is_none());
    }

    /// Closed while the repair is still checking: the question that comes later
    /// can't be seen any more, and mustn't wait five minutes for an answer.
    #[test]
    fn closing_before_the_question_answers_it_too() {
        let (m, events) = manager("close-early", Pretend::default());
        m.closing.store(true, Ordering::SeqCst);
        let start = Instant::now();
        assert!(!m.ask(json!({"type": "question", "text": "?"})) && start.elapsed() < Duration::from_secs(1));
        assert!(events.try_recv().is_err(), "nothing is shown");
        assert!(m.start_changing().is_err(), "and no new change starts");
        m.changing.store(false, Ordering::SeqCst);
        m.finish();
        assert!(!m.closing.load(Ordering::SeqCst));
    }

    /// The pretend computer, on which A4 finds the adapter different.
    struct Drifted(Arc<AtomicBool>);

    impl Machine for Drifted {
        fn scan(&self, _: Skip, _: &dyn Fn(&'static str)) -> Value {
            adapter_off()
        }
        fn computer(&self) -> Box<dyn Computer> {
            Box::new(Pc(self.0.clone(), Default::default()))
        }
        fn compare(&self, scan: Scan) -> Comparison {
            let now = json!(self.0.load(Ordering::SeqCst));
            let mut differences = vec![];
            if now == true {
                differences.push(Difference::new("interface_admin_state", "Wi-Fi", json!(false), now));
            }
            Comparison { differences, not_compared: vec![], scan }
        }
    }

    #[test]
    fn going_back_to_an_earlier_check_is_in_the_history_and_can_be_undone() {
        let on: Arc<AtomicBool> = Default::default();
        let (m, events) = open(&folder("back"), Drifted(on.clone()));
        adapter_on(&m, &events);
        assert_eq!(problem(&m.state().unwrap(), "interface_disabled")["solved"], true);
        assert_eq!(m.restore(1, false).ok().unwrap()["differences"][0]["can_restore"], true);
        assert!(on.load(Ordering::SeqCst), "looking changes nothing");
        let result = m.restore(1, true).ok().unwrap();
        assert_eq!((&result["differences"][0]["action"], on.load(Ordering::SeqCst)), (&json!("reverted"), false));
        let state = m.state().unwrap();
        assert_eq!(problem(&state, "interface_disabled")["solved"], false, "it's off again");
        let back = &state["history"][0];
        assert_eq!((&back["status"], &back["can_undo"]), (&json!("fixed"), &json!(true)));
        m.undo(back["id"].as_i64().unwrap()).ok().unwrap();
        assert!(on.load(Ordering::SeqCst));
        assert_eq!(problem(&m.state().unwrap(), "interface_disabled")["solved"], true);
    }

    #[test]
    fn a_full_disk_is_said_in_plain_words() {
        for (technical, en) in [
            ("database x: database or disk is full", "disk is full"),
            ("could not write x: There is not enough space on the disk. (os error 112)", "disk is full"),
            ("database x: attempt to write a readonly database", "only be read"),
        ] {
            let p = Problem::from(technical.to_string());
            assert!(p.plain.en.contains(en) && p.plain.ar != p.plain.en && p.technical == technical);
        }
    }

    /// Two quick taps: each is saved, and the last one wins.
    #[test]
    fn quick_changes_of_the_settings_are_all_kept() {
        let (m, _) = manager("settings-quick", Pretend::default());
        for _ in 0..40 {
            for (lang, hours) in [("ar", 1), ("en", 6)] {
                m.handle(json!({"do": "settings", "check_every_hours": hours}));
                m.handle(json!({"do": "settings", "lang": lang}));
                let settings = m.settings();
                assert_eq!((&settings["lang"], &settings["check_every_hours"]), (&json!(lang), &json!(hours)));
            }
        }
    }

    /// Otherwise the window goes back to its first screen in the middle of a check.
    #[test]
    fn a_job_starts_after_a_state_that_is_just_being_shown() {
        let (m, events) = manager("state-check", Pretend::default());
        let showing = locked(&m.showing);
        m.handle(json!({"do": "check", "quick": true}));
        assert!(events.recv_timeout(Duration::from_millis(300)).is_err() && !m.busy.load(Ordering::SeqCst));
        drop(showing);
        wait_for(&events, "check");
        assert_eq!(wait_for(&events, "state")["busy"], false);
    }

    #[test]
    fn settings_leave_no_other_files() {
        let (m, _) = manager("settings-file", Pretend::default());
        for lang in ["ar", "en", "ar"] {
            m.run(&json!({"do": "settings", "lang": lang})).ok().unwrap();
            assert_eq!(m.settings()["lang"], lang);
        }
        let names = std::fs::read_dir(&m.folder).unwrap().map(|e| e.unwrap().file_name().into_string().unwrap());
        assert_eq!(names.filter(|n| n.contains("settings") || n.ends_with(".new")).count(), 1);
    }
}
