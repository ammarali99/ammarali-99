//! Small helpers shared by every discovery module: which OS we're on,
//! running OS tools with a timeout, and regex/number shortcuts.

use std::io::Read;
use std::process::{Command, Stdio};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

/// The operating system whose tools we should talk to. Passed around as a
/// value (not `#[cfg]`) so every parser compiles, and can be tested, on any
/// machine.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Os {
    Windows,
    Linux,
    MacOs,
}

impl Os {
    pub fn current() -> Os {
        if cfg!(windows) {
            Os::Windows
        } else if cfg!(target_os = "macos") {
            Os::MacOs
        } else {
            Os::Linux
        }
    }
}

/// Problems worth telling the user about. Nothing in A1 fails silently: a
/// check that couldn't run says why.
pub type Errors = Vec<String>;

/// A regex compiled once and reused.
macro_rules! re {
    ($pattern:expr) => {{
        static RE: std::sync::LazyLock<regex::Regex> =
            std::sync::LazyLock::new(|| regex::Regex::new($pattern).expect("valid regex"));
        &*RE
    }};
}
pub(crate) use re;

/// First capture group of the first match.
pub fn cap(re: &regex::Regex, text: &str) -> Option<String> {
    Some(re.captures(text)?.get(1)?.as_str().to_string())
}

pub fn cap_num<T: std::str::FromStr>(re: &regex::Regex, text: &str) -> Option<T> {
    cap(re, text)?.parse().ok()
}

/// Rounds the way Python's round(x, n) does, so both versions export the
/// same numbers.
pub fn round_to(x: f64, places: usize) -> f64 {
    format!("{x:.places$}").parse().unwrap_or(x)
}

/// Forgiving integer parse: "72%", " -42.00 " and "7" all work.
pub fn to_int(value: &str) -> Option<i64> {
    let f: f64 = value.trim().trim_end_matches('%').trim().parse().ok()?;
    f.is_finite().then_some(f as i64)
}

/// The text after the first ':' on a line, trimmed.
pub fn after_colon(line: &str) -> &str {
    line.split_once(':').map_or("", |(_, v)| v.trim())
}

pub struct Output {
    pub ok: bool,
    pub stdout: String,
    pub stderr: String,
}

impl Output {
    /// What the tool said went wrong: stderr, or stdout if stderr is empty.
    pub fn message(&self) -> String {
        let text = if self.stderr.is_empty() { &self.stdout } else { &self.stderr };
        text.trim().to_string()
    }
}

pub enum CmdError {
    NotFound,
    /// Carries whatever the tool had printed before it was stopped.
    TimedOut {
        partial: String,
    },
    Other(String),
}

impl CmdError {
    /// `label` is the command as shown to the user.
    pub fn describe(&self, label: &str) -> String {
        match self {
            CmdError::NotFound => format!("{label} not found"),
            CmdError::TimedOut { .. } => format!("{label} timed out"),
            CmdError::Other(e) => format!("{label} could not be run: {e}"),
        }
    }
}

/// Runs an OS tool, capturing its output, and stops it after `timeout_secs`.
pub fn run(argv: &[&str], timeout_secs: f64) -> Result<Output, CmdError> {
    let mut child = Command::new(argv[0])
        .args(&argv[1..])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| match e.kind() {
            std::io::ErrorKind::NotFound => CmdError::NotFound,
            _ => CmdError::Other(e.to_string()),
        })?;

    // Read both pipes on their own threads, so a chatty tool can't block on
    // a full pipe while we wait for it to exit.
    let stdout = drain(child.stdout.take().expect("piped"));
    let stderr = drain(child.stderr.take().expect("piped"));

    let deadline = Instant::now() + Duration::from_secs_f64(timeout_secs);
    let mut pause = Duration::from_millis(1);
    let status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break status,
            Ok(None) if Instant::now() >= deadline => {
                let _ = child.kill();
                let _ = child.wait();
                // A grandchild may still hold the pipe open, so don't join
                // the reader here -- take what has arrived so far.
                std::thread::sleep(Duration::from_millis(50));
                let partial = decode(&stdout.0.lock().unwrap());
                return Err(CmdError::TimedOut { partial });
            }
            Ok(None) => {
                std::thread::sleep(pause);
                pause = (pause * 2).min(Duration::from_millis(20));
            }
            Err(e) => return Err(CmdError::Other(e.to_string())),
        }
    };
    let finish = |(buf, thread): Drain| {
        let _ = thread.join();
        decode(&buf.lock().unwrap())
    };
    Ok(Output { ok: status.success(), stdout: finish(stdout), stderr: finish(stderr) })
}

type Drain = (Arc<Mutex<Vec<u8>>>, std::thread::JoinHandle<()>);

fn drain(mut pipe: impl Read + Send + 'static) -> Drain {
    let buf = Arc::new(Mutex::new(Vec::new()));
    let sink = buf.clone();
    let thread = std::thread::spawn(move || {
        let mut chunk = [0u8; 8192];
        while let Ok(n) = pipe.read(&mut chunk) {
            if n == 0 {
                break;
            }
            sink.lock().unwrap().extend_from_slice(&chunk[..n]);
        }
    });
    (buf, thread)
}

/// Runs a tool and returns its stdout, or records why it couldn't and
/// returns None. `label` names the command in messages; `missing` is the
/// message to use when the tool isn't installed.
pub fn run_or_report(argv: &[&str], timeout: f64, label: &str, missing: &str, errors: &mut Errors) -> Option<String> {
    match run(argv, timeout) {
        Ok(out) if out.ok => Some(out.stdout),
        Ok(out) => {
            errors.push(format!("{label} failed: {}", out.message()));
            None
        }
        Err(CmdError::NotFound) => {
            errors.push(missing.to_string());
            None
        }
        Err(e) => {
            errors.push(e.describe(label));
            None
        }
    }
}

/// stdout if the tool ran and succeeded, otherwise None with no message --
/// only for optional extras whose absence is normal.
pub fn run_quiet(argv: &[&str], timeout: f64) -> Option<String> {
    run(argv, timeout).ok().filter(|o| o.ok).map(|o| o.stdout)
}

fn decode(bytes: &[u8]) -> String {
    decode_raw(bytes).replace("\r\n", "\n").replace('\r', "\n")
}

#[cfg(not(windows))]
fn decode_raw(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes).replace('\u{FFFD}', "")
}

/// Windows console tools print in the console's code page, not UTF-8, so
/// an Arabic adapter or Wi-Fi name has to be converted from that.
#[cfg(windows)]
fn decode_raw(bytes: &[u8]) -> String {
    use windows_sys::Win32::Globalization::{GetOEMCP, MultiByteToWideChar};
    use windows_sys::Win32::System::Console::GetConsoleOutputCP;
    if bytes.is_ascii() {
        return String::from_utf8_lossy(bytes).into_owned();
    }
    let len = i32::try_from(bytes.len()).unwrap_or(i32::MAX);
    // SAFETY: both calls get a valid pointer/length pair for `bytes`, and
    // `wide` is allocated to exactly the size the first call asked for.
    unsafe {
        let page = match GetConsoleOutputCP() {
            0 => GetOEMCP(),
            cp => cp,
        };
        let needed = MultiByteToWideChar(page, 0, bytes.as_ptr(), len, std::ptr::null_mut(), 0);
        if needed <= 0 {
            return String::from_utf8_lossy(bytes).into_owned();
        }
        let mut wide = vec![0u16; needed as usize];
        MultiByteToWideChar(page, 0, bytes.as_ptr(), len, wide.as_mut_ptr(), needed);
        String::from_utf16_lossy(&wide)
    }
}

/// Runs `work` over `items` on up to `workers` threads, keeping the order.
pub fn parallel_map<T: Sync, R: Send>(items: &[T], workers: usize, work: impl Fn(&T) -> R + Sync) -> Vec<R> {
    let next = std::sync::atomic::AtomicUsize::new(0);
    let done: Mutex<Vec<(usize, R)>> = Mutex::new(Vec::with_capacity(items.len()));
    std::thread::scope(|scope| {
        for _ in 0..workers.min(items.len()) {
            scope.spawn(|| {
                loop {
                    let i = next.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                    let Some(item) = items.get(i) else { break };
                    let result = work(item);
                    done.lock().unwrap().push((i, result));
                }
            });
        }
    });
    let mut done = done.into_inner().unwrap();
    done.sort_by_key(|(i, _)| *i);
    done.into_iter().map(|(_, r)| r).collect()
}

pub fn random_bytes<const N: usize>() -> [u8; N] {
    let mut buf = [0u8; N];
    getrandom::fill(&mut buf).expect("the OS random source is available");
    buf
}
