//! The app: one window over the manager, which runs the engines.
//!
//! The screen itself is `app.html`, built into the program and shown with the
//! browser part of the system: WebView2 on Windows, WebKit elsewhere. Nothing
//! is loaded from the internet and no port is opened, so it works offline and
//! no other program can talk to it.
//!
//! The page sends commands such as {"do": "check"}, and the manager answers
//! with events. This file only passes them on, and does what needs a window:
//! asking Windows for administrator rights, and choosing where to save a report.
//!
//! VERSION: 0.2.1
//!
//! CHANGELOG
//! 0.2.1 -- With engines that also run on a phone. Setting the clock back no longer
//!          makes the saved history unreadable.
//! 0.2.0 -- One copy at a time. The window can't stay on "One moment" any more.
//!          Undo asks first. No check right after sleep. Settings for WebView2
//!          from outside are ignored.
//! 0.1.0 -- First version.

// Without this, Windows opens a black console window next to the app.
#![windows_subsystem = "windows"]

#[path = "manager.rs"]
mod manager;

use clap::Parser;
use manager::{Emit, Manager, RealMachine, check_folder, default_folder, just_woke_up, locked};
use serde_json::{Value, json};
use std::ffi::OsString;
use std::fs::{File, OpenOptions, TryLockError};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime};
use tao::dpi::LogicalSize;
use tao::event::{Event, WindowEvent};
use tao::event_loop::{ControlFlow, EventLoop, EventLoopBuilder, EventLoopProxy};
use tao::window::{Window, WindowBuilder};
use wry::http::{Request, Response};
use wry::{NewWindowResponse, WebContext, WebView, WebViewBuilder};

pub const VERSION: &str = "0.2.1";

const PAGE: &str = include_str!("app.html");

/// The page's own address. Windows can't use a scheme of our own directly.
#[cfg(windows)]
const HOME: &str = "http://app.localhost/";
#[cfg(not(windows))]
const HOME: &str = "app://localhost/";

/// Offline network check and repair, in one window
#[derive(Parser)]
#[command(name = "network_app", version = VERSION)]
struct Args {
    /// Don't ask Windows for administrator rights. Most repairs then won't work
    #[arg(long)]
    no_admin: bool,
    /// Where to keep the app's files, instead of the user's own folder
    #[arg(long, value_name = "FOLDER")]
    data: Option<PathBuf>,
    /// Run this script in the page, for tests
    #[cfg(feature = "self-test")]
    #[arg(long, value_name = "PATH")]
    script: Option<PathBuf>,
}

/// What reaches the window's own thread.
enum Message {
    /// From the manager, for the page.
    Show(Value),
    /// From the page.
    Command(Value),
    /// Nothing is being changed any more, so the app can close.
    Finished,
}

fn page(nonce: &str) -> Response<std::borrow::Cow<'static, [u8]>> {
    // Names on the network are chosen by others. Even if one got into the page
    // as code, only the script with this one-time number may run.
    let policy = format!(
        "default-src 'none'; script-src 'nonce-{nonce}'; style-src 'unsafe-inline'; img-src data:; base-uri 'none'; \
         form-action 'none'"
    );
    Response::builder()
        .header("Content-Type", "text/html; charset=utf-8")
        .header("Content-Security-Policy", policy)
        .body(PAGE.replace("NONCE", nonce).into_bytes().into())
        .expect("the headers are valid")
}

fn open_window(
    events: &EventLoop<Message>,
    context: &mut WebContext,
    to_window: &EventLoopProxy<Message>,
) -> Result<(Window, WebView), String> {
    let window = WindowBuilder::new()
        .with_title("Network App")
        .with_inner_size(LogicalSize::new(1080.0, 800.0))
        .with_min_inner_size(LogicalSize::new(420.0, 480.0));
    #[cfg(windows)]
    let window = {
        use tao::platform::windows::IconExtWindows;
        // The icon build.rs put in the program.
        window.with_window_icon(tao::window::Icon::from_resource(1, None).ok())
    };
    let window = window.build(events).map_err(|e| e.to_string())?;
    let nonce: String = {
        let mut bytes = [0u8; 16];
        getrandom::fill(&mut bytes).map_err(|e| e.to_string())?;
        bytes.iter().map(|b| format!("{b:02x}")).collect()
    };
    let to_window = to_window.clone();
    let view = WebViewBuilder::new_with_web_context(context)
        .with_custom_protocol("app".into(), move |_, _| page(&nonce))
        .with_url("app://localhost/")
        .with_navigation_handler(|url| url.starts_with(HOME) || url.starts_with("app://localhost"))
        .with_new_window_req_handler(|_, _| NewWindowResponse::Deny)
        .with_ipc_handler(move |request: Request<String>| {
            if let Ok(command) = serde_json::from_str(request.body()) {
                let _ = to_window.send_event(Message::Command(command));
            }
        });
    // F5 would load the page again and lose an open question.
    #[cfg(windows)]
    let view = wry::WebViewBuilderExtWindows::with_browser_accelerator_keys(view, false);
    #[cfg(not(target_os = "linux"))]
    let view = view.build(&window);
    #[cfg(target_os = "linux")]
    let view = {
        use tao::platform::unix::WindowExtUnix;
        use wry::WebViewBuilderExtUnix;
        view.build_gtk(window.default_vbox().ok_or("the window has no room for the page")?)
    };
    Ok((window, view.map_err(|e| e.to_string())?))
}

/// Saves the latest report where the customer chooses.
fn save_report(window: &Window, manager: &Manager) -> Result<Option<PathBuf>, String> {
    let arabic = manager.settings()["lang"] == "ar";
    let page = manager.export(if arabic { manager::Lang::Ar } else { manager::Lang::En }, true)?;
    let name = format!("network-report-{}.html", chrono::Local::now().format("%Y-%m-%d"));
    let filter = if arabic { "صفحة ويب" } else { "Web page" };
    let chosen =
        rfd::FileDialog::new().set_parent(window).set_file_name(name).add_filter(filter, &["html"]).save_file();
    let Some(path) = chosen else { return Ok(None) };
    std::fs::write(&path, page).map_err(|e| format!("{}: {e}", path.display()))?;
    Ok(Some(path))
}

/// A message for when there's no window to show it in.
fn fatal(what: &str) {
    let start = "Network App couldn't start.\nلم يتمكن البرنامج من البدء.\n\n";
    let text = if what == ALREADY_OPEN { what.to_string() } else { format!("{start}{what}") };
    eprintln!("{text}");
    #[cfg(windows)]
    {
        use windows_sys::Win32::UI::WindowsAndMessaging::{MB_ICONERROR, MB_OK, MessageBoxW};
        let (text, title) = (windows::wide(&text), windows::wide("Network App"));
        // SAFETY: both are zero-terminated and outlive the call.
        unsafe { MessageBoxW(std::ptr::null_mut(), text.as_ptr(), title.as_ptr(), MB_OK | MB_ICONERROR) };
    }
}

#[cfg(windows)]
mod windows {
    pub fn wide(text: &str) -> Vec<u16> {
        text.encode_utf16().chain([0]).collect()
    }

    pub fn is_admin() -> bool {
        // SAFETY: takes nothing and only answers yes or no.
        unsafe { windows_sys::Win32::UI::Shell::IsUserAnAdmin() != 0 }
    }

    /// Starts the app again with administrator rights. Windows asks the person.
    /// Returns whether they agreed.
    pub fn start_as_admin() -> bool {
        use windows_sys::Win32::UI::{Shell::ShellExecuteW, WindowsAndMessaging::SW_SHOWNORMAL};
        let Ok(program) = std::env::current_exe() else { return false };
        let (verb, program) = (wide("runas"), wide(&program.to_string_lossy()));
        // So that it can never go round in circles.
        let arguments = wide("--no-admin");
        // SAFETY: all texts are zero-terminated and outlive the call.
        let result = unsafe {
            ShellExecuteW(
                std::ptr::null_mut(),
                verb.as_ptr(),
                program.as_ptr(),
                arguments.as_ptr(),
                std::ptr::null(),
                SW_SHOWNORMAL,
            )
        };
        result as usize > 32
    }
}

const ALREADY_OPEN: &str = "The app is already open. Look for its window.\nالبرنامج مفتوح بالفعل. ابحث عن نافذته.";

/// Makes this the only copy of the app until the returned file is dropped. The
/// other one may be closing right now, to start again as administrator.
fn only_copy(folder: &Path, patience: Duration) -> Result<File, String> {
    let path = folder.join("app.lock");
    let fail = |e: std::io::Error| format!("could not use {}: {e}", path.display());
    std::fs::create_dir_all(folder).map_err(fail)?;
    check_folder(folder)?;
    let file = OpenOptions::new().write(true).create(true).truncate(false).open(&path).map_err(fail)?;
    let end = Instant::now() + patience;
    loop {
        match file.try_lock() {
            Ok(()) => return Ok(file),
            Err(TryLockError::Error(e)) => return Err(fail(e)),
            Err(TryLockError::WouldBlock) if Instant::now() > end => return Err(ALREADY_OPEN.into()),
            Err(TryLockError::WouldBlock) => std::thread::sleep(Duration::from_millis(100)),
        }
    }
}

/// Settings of WebView2 that any program of this user can prepare, such as
/// another browser to load. The app has more rights than those programs.
fn browser_settings(names: impl Iterator<Item = OsString>) -> Vec<OsString> {
    names.filter(|n| n.to_string_lossy().to_uppercase().starts_with("WEBVIEW2_")).collect()
}

/// Keeps the reason of a crash, because nobody sees a console.
fn log_crashes(folder: &Path) {
    let (folder, file) = (folder.to_path_buf(), folder.join("crash.log"));
    let usual = std::panic::take_hook();
    std::panic::set_hook(Box::new(move |info| {
        use std::io::Write;
        let log = check_folder(&folder)
            .and_then(|()| OpenOptions::new().create(true).append(true).open(&file).map_err(|e| e.to_string()));
        let _ = log.map(|mut f| writeln!(f, "{} v{VERSION} {info}", chrono::Utc::now().format("%Y-%m-%d %H:%M:%S")));
        usual(info);
    }));
}

fn run(args: Args) -> Result<(), String> {
    let folder = args.data.clone().unwrap_or_else(default_folder);
    let _only = only_copy(&folder, Duration::from_secs(5))?;
    let events = EventLoopBuilder::<Message>::with_user_event().build();
    let proxy = events.create_proxy();
    let to_window = std::sync::Mutex::new(proxy.clone());
    let emit: Emit = Box::new(move |event| {
        let _ = locked(&to_window).send_event(Message::Show(event));
    });
    let manager = Arc::new(Manager::new(&folder, Arc::new(RealMachine), emit)?);
    log_crashes(&folder);

    let mut context = WebContext::new(Some(folder.join("window")));
    let (window, view) = open_window(&events, &mut context, &proxy).map_err(|e| {
        format!(
            "The window needs Microsoft Edge WebView2, which is part of Windows 11 and of most Windows 10 \
             computers.\nتحتاج النافذة إلى Microsoft Edge WebView2.\n\n{e}"
        )
    })?;
    let mut view = Some(view);

    // The clock: checks by itself, if the customer switched that on.
    let clock = manager.clone();
    std::thread::spawn(move || {
        loop {
            let before = SystemTime::now();
            std::thread::sleep(Duration::from_secs(60));
            if !just_woke_up(before, SystemTime::now()) {
                clock.check_by_itself();
            }
        }
    });
    #[cfg(feature = "self-test")]
    let mut script = args.script.as_ref().map(|p| std::fs::read_to_string(p).expect("the test script can be read"));

    events.run(move |event, _, flow| {
        *flow = ControlFlow::Wait;
        let _keep = &context;
        let show = |view: &Option<WebView>, event: &Value| {
            if let Some(view) = view {
                // JSON is also valid JavaScript.
                let _ = view.evaluate_script(&format!("receive({event})"));
            }
        };
        match event {
            Event::UserEvent(Message::Show(event)) => show(&view, &event),
            Event::UserEvent(Message::Finished) => {
                view = None;
                *flow = ControlFlow::Exit;
            }
            Event::UserEvent(Message::Command(command)) => match command["do"].as_str() {
                Some("save_report") => match save_report(&window, &manager) {
                    Ok(None) => {}
                    Ok(Some(path)) => show(&view, &json!({"type": "saved", "path": path.display().to_string()})),
                    Err(e) => show(
                        &view,
                        &json!({"type": "error", "technical": e, "text": {
                            "en": "The report couldn't be saved.", "ar": "تعذر حفظ التقرير."}}),
                    ),
                },
                #[cfg(windows)]
                Some("become_admin") => {
                    if windows::start_as_admin() {
                        view = None;
                        *flow = ControlFlow::Exit;
                    }
                }
                #[cfg(feature = "self-test")]
                Some("test_done") => {
                    println!("{}", command["log"].as_str().unwrap_or_default());
                    view = None;
                    *flow = ControlFlow::ExitWithCode(i32::from(command["ok"] != true));
                }
                _ => {
                    #[cfg(feature = "self-test")]
                    if let (Some("show"), Some(script)) = (command["do"].as_str(), script.take()) {
                        let _ = view.as_ref().map(|v| v.evaluate_script(&script));
                    }
                    manager.handle(command);
                }
            },
            Event::WindowEvent { event: WindowEvent::CloseRequested, .. } => {
                // Closing in the middle of a repair could leave a setting half
                // changed. The window goes away at once, the app a bit later.
                window.set_visible(false);
                let (manager, proxy) = (manager.clone(), proxy.clone());
                std::thread::spawn(move || {
                    manager.finish();
                    let _ = proxy.send_event(Message::Finished);
                });
            }
            _ => {}
        }
    })
}

fn main() -> ExitCode {
    for name in browser_settings(std::env::vars_os().map(|(name, _)| name)) {
        // SAFETY: nothing else runs yet that could read them at the same time.
        unsafe { std::env::remove_var(name) };
    }
    let args = Args::parse();
    #[cfg(windows)]
    if !args.no_admin && args.data.is_none() && !windows::is_admin() && windows::start_as_admin() {
        return ExitCode::SUCCESS;
    }
    match run(args) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            fatal(&e);
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_the_browser_settings_are_removed() {
        let names = ["WEBVIEW2_USER_DATA_FOLDER", "WebView2_Browser_Executable_Folder", "PATH", "MY_WEBVIEW2_X"];
        assert_eq!(browser_settings(names.map(OsString::from).into_iter()), names[..2]);
    }

    #[test]
    fn a_second_copy_waits_and_then_gives_up() {
        let folder = std::env::temp_dir().join(format!("app-{}", std::process::id()));
        let first = only_copy(&folder, Duration::ZERO).unwrap();
        assert_eq!(only_copy(&folder, Duration::from_millis(300)).unwrap_err(), ALREADY_OPEN);
        let closes = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(300));
            drop(first);
        });
        assert!(only_copy(&folder, Duration::from_secs(5)).is_ok());
        closes.join().unwrap();
        std::fs::remove_dir_all(folder).unwrap();
    }
}
