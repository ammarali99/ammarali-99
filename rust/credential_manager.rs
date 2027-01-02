//! The Credential Manager: keeps router and device logins on this computer.
//!
//! Only the Fix Engine (A3) is meant to read a password. Logins are not stored
//! in A6, so they can't end up in a report or in anything A7 sends.
//!
//! All logins are encrypted together in one file. The key to it is in a second
//! file, which on Windows is itself locked to this Windows account by Windows
//! (DPAPI), so copying both files to another computer gives nothing. On a phone
//! Android locks it (Keystore) with a key that never leaves the phone. On Linux
//! and macOS the key file is only readable by its owner; using their key stores
//! (Secret Service, Keychain) is still to do.
//!
//! VERSION: 0.3.0
//!
//! CHANGELOG
//! 0.4.0 -- On a phone: a login for every device, which can be known again at another address.
//! 0.3.0 -- The file's key can be locked by something else than the computer's own
//!          system, which is how a phone keeps the password of its router. A login can
//!          belong to one certain router and not only to an address.
//! 0.2.1 -- Logins saved while the clock was ahead can still be read after it's set
//!          right.
//! 0.2.0 -- Logins saved at the same moment are all kept, and two first starts
//!          at once make one key.
//! 0.1.0 -- First version.

// Other parts of the app load this file too, and none of them uses all of it.
#![allow(dead_code)]

use clap::{CommandFactory, Parser};
use fernet::Fernet;
use serde::{Deserialize, Serialize};
use std::io::{IsTerminal, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;

pub const VERSION: &str = "0.4.0";

pub const DEFAULT_FILE: &str = "credentials.vault";

#[derive(Serialize, Deserialize, Clone, PartialEq, Default)]
pub struct Login {
    /// The device's address, such as 192.168.1.1.
    pub device: String,
    pub username: String,
    pub password: String,
    /// Which router this is for, more exactly than its address. Only on a phone.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub router: String,
    /// What the person calls it, and how it's known again when it has another address: `upnp:` with its number or
    /// `name:` with its own name. Only on a phone, like the next two.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub name: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub known_by: String,
    /// The home it's in: names of devices are only certain there.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub home: String,
    /// Any number, by which the page names this login.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub id: String,
    /// The person was told that the app then goes into this router by itself, for the backup and small repairs.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub by_itself: bool,
}

/// So that a password never ends up in a message by accident.
impl std::fmt::Debug for Login {
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        write!(f, "Login({}, {}, password hidden)", self.device, self.username)
    }
}

/// Locks the vault's own key with something that only this device has.
pub trait KeyLock {
    fn lock(&self, key: &[u8]) -> Result<Vec<u8>, String>;
    fn unlock(&self, stored: &[u8]) -> Result<Vec<u8>, String>;
}

/// What the computer's own system offers for that.
pub struct SystemLock;

impl KeyLock for SystemLock {
    fn lock(&self, key: &[u8]) -> Result<Vec<u8>, String> {
        system_lock::lock(key)
    }
    fn unlock(&self, stored: &[u8]) -> Result<Vec<u8>, String> {
        system_lock::unlock(stored)
    }
}

pub struct Vault {
    file: PathBuf,
    fernet: Fernet,
    logins: Vec<Login>,
}

fn key_path(file: &Path) -> PathBuf {
    file.with_extension("key.vault")
}

/// Only one program at a time changes the files. Free again when the returned
/// file is dropped.
fn lock_files(file: &Path) -> Result<std::fs::File, String> {
    let path = file.with_extension("lock");
    let lock = std::fs::OpenOptions::new().write(true).create(true).truncate(false).open(&path);
    lock.and_then(|f| f.lock().map(|()| f)).map_err(|e| format!("could not use {}: {e}", path.display()))
}

/// Writes a file only its owner can read. In one step, so that a power cut
/// can't leave half a file.
pub fn write_private(path: &Path, bytes: &[u8]) -> Result<(), String> {
    let fail = |e: std::io::Error| format!("could not write {}: {e}", path.display());
    // A name nobody can prepare a link at.
    let name = getrandom::u64().map_err(|e| e.to_string())?;
    let temporary = path.with_extension(format!("{name:016x}.new"));
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
    let mut file = options.open(&temporary).map_err(fail)?;
    let written = file.write_all(bytes).and_then(|()| file.sync_all());
    drop(file);
    written.and_then(|()| std::fs::rename(&temporary, path)).map_err(|e| {
        let _ = std::fs::remove_file(&temporary);
        fail(e)
    })
}

fn read(path: &Path) -> Result<Vec<u8>, String> {
    std::fs::read(path).map_err(|e| format!("could not read {}: {e}", path.display()))
}

impl Vault {
    /// Opens the logins, or starts an empty list. One that can't be read is an
    /// error and stays as it is: it's never replaced by an empty one.
    pub fn open(file: &Path) -> Result<Vault, String> {
        Vault::open_with(file, &SystemLock)
    }

    pub fn open_with(file: &Path, lock: &dyn KeyLock) -> Result<Vault, String> {
        let _lock = lock_files(file)?;
        let key_file = key_path(file);
        let key = if key_file.exists() {
            String::from_utf8(lock.unlock(&read(&key_file)?)?).map_err(|_| "the key isn't valid".to_string())?
        } else if file.exists() {
            return Err(format!("{} exists but its key {} is missing", file.display(), key_file.display()));
        } else {
            let key = Fernet::generate_key();
            write_private(&key_file, &lock.lock(key.as_bytes())?)?;
            key
        };
        let mut vault =
            Vault { file: file.into(), fernet: Fernet::new(&key).ok_or("the key isn't valid")?, logins: vec![] };
        vault.logins = vault.saved()?;
        Ok(vault)
    }

    /// Whether there is one, without opening it.
    pub fn exists(file: &Path) -> bool {
        file.exists() || key_path(file).exists()
    }

    /// Removes the logins and their key.
    pub fn erase(file: &Path) -> Result<(), String> {
        let _lock = lock_files(file)?;
        // The key first: without it the rest says nothing any more.
        for path in [key_path(file), file.to_path_buf()] {
            match std::fs::remove_file(&path) {
                Err(e) if e.kind() != std::io::ErrorKind::NotFound => {
                    return Err(format!("could not remove {}: {e}", path.display()));
                }
                _ => {}
            }
        }
        Ok(())
    }

    /// The logins in the file now.
    fn saved(&self) -> Result<Vec<Login>, String> {
        let file = &self.file;
        if !file.exists() {
            return Ok(vec![]);
        }
        let token = String::from_utf8(read(file)?).unwrap_or_default();
        // The library refuses what is from the future. A clock can be wrong.
        let any_time = u64::MAX / 2;
        let plain = self
            .fernet
            .decrypt_at_time(&token, None, any_time)
            .map_err(|_| format!("{} can't be decrypted", file.display()))?;
        serde_json::from_slice(&plain).map_err(|e| format!("{} isn't valid: {e}", file.display()))
    }

    /// Changes the list as it is in the file now, because another window may
    /// have changed it since. Stores the new list first, and only then uses it.
    fn change<T>(&mut self, change: impl FnOnce(&mut Vec<Login>) -> T) -> Result<T, String> {
        let _lock = lock_files(&self.file)?;
        let mut logins = self.saved()?;
        let result = change(&mut logins);
        let plain = serde_json::to_vec(&logins).map_err(|e| e.to_string())?;
        write_private(&self.file, self.fernet.encrypt(&plain).as_bytes())?;
        self.logins = logins;
        Ok(result)
    }

    /// Which devices have a login, and its username. Never the password.
    pub fn list(&self) -> impl Iterator<Item = (&str, &str)> {
        self.logins.iter().map(|l| (l.device.as_str(), l.username.as_str()))
    }

    pub fn get(&self, device: &str) -> Option<&Login> {
        self.logins.iter().find(|l| l.device == device)
    }

    /// Stores a login, in place of the device's earlier one.
    pub fn set(&mut self, login: Login) -> Result<(), String> {
        if login.device.trim().is_empty() || login.password.is_empty() {
            return Err("a device and a password are needed".into());
        }
        self.change(|logins| {
            logins.retain(|l| l.device != login.device);
            logins.push(login);
        })
    }

    pub fn all(&self) -> &[Login] {
        &self.logins
    }

    /// Changes the list in one step. What `change` returns is returned.
    pub fn edit<T>(&mut self, change: impl FnOnce(&mut Vec<Login>) -> T) -> Result<T, String> {
        self.change(change)
    }

    /// The login of a router. `is_its` knows its name in `Login::router`.
    pub fn of_router(&self, is_its: impl Fn(&str) -> bool) -> Option<&Login> {
        self.logins.iter().find(|l| !l.router.is_empty() && is_its(&l.router))
    }

    /// Puts this login in the place of what is saved for that router, or nothing.
    pub fn set_router(&mut self, is_its: impl Fn(&str) -> bool, login: Option<Login>) -> Result<(), String> {
        if login.as_ref().is_some_and(|l| l.router.is_empty() || l.password.is_empty()) {
            return Err("a router and a password are needed".into());
        }
        self.change(|logins| {
            logins.retain(|l| l.router.is_empty() || !is_its(&l.router));
            logins.extend(login);
        })
    }

    /// Returns whether there was one.
    pub fn remove(&mut self, device: &str) -> Result<bool, String> {
        self.change(|logins| {
            let before = logins.len();
            logins.retain(|l| l.device != device);
            logins.len() < before
        })
    }
}

/// Windows encrypts the key for this account. Elsewhere it's stored as it is,
/// in a file only its owner can read.
mod system_lock {
    #[cfg(not(windows))]
    pub fn lock(key: &[u8]) -> Result<Vec<u8>, String> {
        Ok(key.to_vec())
    }

    #[cfg(not(windows))]
    pub fn unlock(stored: &[u8]) -> Result<Vec<u8>, String> {
        Ok(stored.to_vec())
    }

    #[cfg(windows)]
    pub fn lock(key: &[u8]) -> Result<Vec<u8>, String> {
        dpapi(key, true)
    }

    #[cfg(windows)]
    pub fn unlock(stored: &[u8]) -> Result<Vec<u8>, String> {
        dpapi(stored, false)
    }

    #[cfg(windows)]
    fn dpapi(data: &[u8], protect: bool) -> Result<Vec<u8>, String> {
        use std::ptr::{null, null_mut};
        use windows_sys::Win32::Foundation::LocalFree;
        use windows_sys::Win32::Security::Cryptography::{
            CRYPT_INTEGER_BLOB, CRYPTPROTECT_UI_FORBIDDEN, CryptProtectData, CryptUnprotectData,
        };
        let len = u32::try_from(data.len()).map_err(|_| "the key is too long")?;
        let input = CRYPT_INTEGER_BLOB { cbData: len, pbData: data.as_ptr().cast_mut() };
        let mut output = CRYPT_INTEGER_BLOB { cbData: 0, pbData: null_mut() };
        // SAFETY: `input` describes `data`, which both calls only read. On success
        // Windows points `output` at memory of its own, which is copied and then
        // freed the way the documentation asks.
        unsafe {
            let ok = if protect {
                CryptProtectData(&input, null(), null(), null(), null(), CRYPTPROTECT_UI_FORBIDDEN, &mut output)
            } else {
                CryptUnprotectData(&input, null_mut(), null(), null(), null(), CRYPTPROTECT_UI_FORBIDDEN, &mut output)
            };
            if ok == 0 {
                let why = std::io::Error::last_os_error();
                return Err(format!("Windows couldn't unlock the logins. Another account may have saved them: {why}"));
            }
            let result = std::slice::from_raw_parts(output.pbData, output.cbData as usize).to_vec();
            LocalFree(output.pbData.cast());
            Ok(result)
        }
    }
}

// ---- The program: options and printing ----

/// Offline Credential Manager: keeps device logins encrypted on this computer
#[derive(Parser)]
#[command(name = "credential_manager", version = VERSION)]
struct Args {
    /// List the devices with a login. Never shows a password
    #[arg(long)]
    list: bool,
    /// Save a login for this device. The password is read from the keyboard, so it isn't left in the command history
    #[arg(long, value_name = "DEVICE")]
    set: Option<String>,
    /// The username for --set
    #[arg(long, value_name = "NAME", default_value = "admin")]
    username: String,
    /// Remove a device's login
    #[arg(long, value_name = "DEVICE")]
    remove: Option<String>,
    /// The file the logins are in
    #[arg(long, value_name = "PATH", default_value = DEFAULT_FILE)]
    file: PathBuf,
}

fn run(args: &Args) -> Result<(), String> {
    if !(args.list || args.set.is_some() || args.remove.is_some()) {
        let _ = Args::command().print_help();
        return Ok(());
    }
    let mut vault = Vault::open(&args.file)?;
    if let Some(device) = &args.set {
        if std::io::stdin().is_terminal() {
            print!("Password for {device} (it will be visible while you type): ");
            let _ = std::io::stdout().flush();
        }
        let mut password = String::new();
        std::io::stdin().read_line(&mut password).map_err(|e| e.to_string())?;
        let password = password.trim_end_matches(['\r', '\n']).to_string();
        vault.set(Login { device: device.clone(), username: args.username.clone(), password, ..Login::default() })?;
        println!("Saved the login for {device}.");
    }
    if let Some(device) = &args.remove {
        println!("{}", if vault.remove(device)? { "Removed." } else { "There was no login for that device." });
    }
    if args.list {
        for (device, username) in vault.list() {
            println!("{device}  {username}");
        }
    }
    Ok(())
}

fn main() -> ExitCode {
    match run(&Args::parse()) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("Error: {e}");
            ExitCode::FAILURE
        }
    }
}

/// For the tests: every shape in which a password could have got out.
#[cfg(test)]
pub mod search {
    use base64::prelude::{BASE64_STANDARD, BASE64_STANDARD_NO_PAD, BASE64_URL_SAFE_NO_PAD, Engine};

    fn hex(bytes: &[u8]) -> String {
        bytes.iter().map(|b| format!("{b:02x}")).collect()
    }

    /// The password itself, and what routers are sent instead of it.
    pub fn shapes(name: &str, password: &str) -> Vec<String> {
        use md5::Digest;
        use sha2::Digest as _;
        let mut all = vec![];
        for text in [password.to_string(), format!("{name}{password}"), format!("{name}:{password}")] {
            all.push(hex(&md5::Md5::digest(&text)));
            all.push(hex(&sha2::Sha256::digest(&text)));
            all.extend([BASE64_STANDARD, BASE64_STANDARD_NO_PAD].map(|b| b.encode(&text)));
            all.push(BASE64_URL_SAFE_NO_PAD.encode(&text));
            all.push(text.bytes().map(|b| format!("{b:02x}")).collect());
            all.push(text);
        }
        all
    }

    /// Fails if any of them is in there.
    pub fn is_clean(what: &str, text: &[u8], shapes: &[String]) {
        let text = String::from_utf8_lossy(text).to_lowercase();
        for shape in shapes {
            assert!(!text.contains(&shape.to_lowercase()), "{what} has {shape}");
        }
    }

    /// The same for each file in a folder, and what's below it.
    pub fn folder_is_clean(folder: &std::path::Path, shapes: &[String]) {
        for file in std::fs::read_dir(folder).unwrap() {
            let path = file.unwrap().path();
            if path.is_dir() {
                folder_is_clean(&path, shapes);
            } else {
                is_clean(&path.display().to_string(), &std::fs::read(&path).unwrap(), shapes);
            }
        }
    }

    #[test]
    fn finds_what_it_looks_for() {
        let shapes = shapes("admin", "Zq7!geheim");
        for text in ["xZq7!geheimx", "WnE3IWdlaGVpbQ==", "YWRtaW46WnE3IWdlaGVpbQ", &shapes[0].to_uppercase()] {
            assert!(std::panic::catch_unwind(|| is_clean("a test", text.as_bytes(), &shapes)).is_err(), "{text}");
        }
        is_clean("a test", b"Zq7", &shapes);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn login(device: &str, password: &str) -> Login {
        Login { device: device.into(), username: "admin".into(), password: password.into(), ..Login::default() }
    }

    #[test]
    fn keeps_logins_and_hides_them() {
        let dir = std::env::temp_dir().join(format!("credentials-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let file = dir.join(DEFAULT_FILE);
        let secret = "CANARY-pass-كلمة";
        let mut vault = Vault::open(&file).unwrap();
        vault.set(login("192.168.1.1", "old")).unwrap();
        vault.set(login("192.168.1.1", secret)).unwrap();
        vault.set(login("192.168.1.2", "x")).unwrap();
        assert!(vault.set(login("192.168.1.3", "")).is_err());

        let mut vault = Vault::open(&file).unwrap();
        assert_eq!(vault.get("192.168.1.1").unwrap().password, secret);
        assert_eq!(vault.list().count(), 2);
        assert!(!format!("{:?}", vault.get("192.168.1.1")).contains("CANARY"));
        for f in std::fs::read_dir(&dir).unwrap() {
            let bytes = std::fs::read(f.unwrap().path()).unwrap();
            assert!(!bytes.windows(6).any(|w| w == b"CANARY"));
        }
        assert!(vault.remove("192.168.1.2").unwrap() && !vault.remove("192.168.1.2").unwrap());
        assert_eq!(Vault::open(&file).unwrap().list().count(), 1);

        // Damaged or without its key, it's reported and left alone.
        let good = std::fs::read(&file).unwrap();
        std::fs::write(&file, "nonsense").unwrap();
        assert!(Vault::open(&file).is_err());
        assert_eq!(std::fs::read(&file).unwrap(), b"nonsense");
        std::fs::write(&file, good).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(std::fs::metadata(key_path(&file)).unwrap().permissions().mode() & 0o777, 0o600);
        }
        #[cfg(windows)]
        assert!(Fernet::new(&String::from_utf8_lossy(&std::fs::read(key_path(&file)).unwrap())).is_none());
        std::fs::remove_file(key_path(&file)).unwrap();
        assert!(Vault::open(&file).is_err_and(|e| e.contains("missing")));
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn logins_saved_with_a_fast_clock_stay_readable() {
        let dir = folder("clock");
        let file = dir.join(DEFAULT_FILE);
        let mut vault = Vault::open(&file).unwrap();
        vault.set(login("192.168.1.1", "x")).unwrap();
        let later = chrono::Utc::now().timestamp() as u64 + 7200;
        let token = vault.fernet.encrypt_at_time(&serde_json::to_vec(&vault.logins).unwrap(), later);
        std::fs::write(&file, token).unwrap();
        assert_eq!(Vault::open(&file).unwrap().get("192.168.1.1").unwrap().password, "x");
        std::fs::remove_dir_all(dir).unwrap();
    }

    fn folder(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("credentials-{}-{name}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn odd_and_long_passwords_come_back_unchanged() {
        let dir = folder("odd");
        let file = dir.join(DEFAULT_FILE);
        let long = "\u{1F511}\u{643}\u{644}\u{645}\u{629}".repeat(100_000);
        for password in [" ", "\0", "\r\n", "\"}],", "\u{202E}abc", "e\u{301}", &long] {
            Vault::open(&file).unwrap().set(login("\u{202E}192.168.1.1 \"", password)).unwrap();
            let vault = Vault::open(&file).unwrap();
            assert!(vault.get("\u{202E}192.168.1.1 \"").unwrap().password == password);
        }
        assert!(Vault::open(&file).unwrap().set(login(" \t", "x")).is_err(), "a device is needed");
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn a_damaged_vault_is_reported_and_kept() {
        let dir = folder("damaged");
        let file = dir.join(DEFAULT_FILE);
        Vault::open(&file).unwrap().set(login("192.168.1.1", "secret")).unwrap();
        let (good, good_key) = (std::fs::read(&file).unwrap(), std::fs::read(key_path(&file)).unwrap());
        let mut flipped = good.clone();
        flipped[good.len() / 2] ^= 1;
        for bad in [&good[..good.len() / 2], &flipped, b"", b"\xff\xfe", &[0; 200]] {
            std::fs::write(&file, bad).unwrap();
            let error = Vault::open(&file).err().expect("damage is noticed");
            assert!(!error.contains("secret"));
            assert_eq!(std::fs::read(&file).unwrap(), bad);
        }
        std::fs::write(&file, &good).unwrap();
        for bad in [Fernet::generate_key().as_bytes(), b"", b"\xff\xfe", b"short"] {
            std::fs::write(key_path(&file), bad).unwrap();
            assert!(Vault::open(&file).is_err());
            assert_eq!(std::fs::read(&file).unwrap(), good, "never replaced by an empty one");
        }
        std::fs::write(key_path(&file), good_key).unwrap();
        assert_eq!(Vault::open(&file).unwrap().get("192.168.1.1").unwrap().password, "secret");
        std::fs::remove_dir_all(dir).unwrap();
    }

    /// Each command from the window opens the vault on a thread of its own.
    #[test]
    fn logins_saved_at_the_same_time_are_all_kept() {
        let dir = folder("parallel");
        let file = dir.join(DEFAULT_FILE);
        drop(Vault::open(&file).unwrap());
        let start = std::sync::Barrier::new(8);
        let saved: Vec<Result<(), String>> = std::thread::scope(|s| {
            let save = |i: usize| {
                start.wait();
                Vault::open(&file)?.set(login(&format!("10.0.0.{i}"), "x"))
            };
            let all: Vec<_> = (0..8).map(|i| s.spawn(move || save(i))).collect();
            all.into_iter().map(|t| t.join().unwrap()).collect()
        });
        let kept = Vault::open(&file).map(|v| v.list().count());
        std::fs::remove_dir_all(dir).unwrap();
        assert_eq!(kept, Ok(8), "what each save said: {saved:?}");
    }

    #[test]
    fn a_first_start_twice_at_once_makes_one_key() {
        for round in 0..20 {
            let dir = folder(&format!("first{round}"));
            let file = dir.join(DEFAULT_FILE);
            let start = std::sync::Barrier::new(4);
            std::thread::scope(|s| {
                for i in 0..4 {
                    let (start, file) = (&start, &file);
                    s.spawn(move || {
                        start.wait();
                        let _ = Vault::open(file).and_then(|mut v| v.set(login(&format!("10.0.0.{i}"), "x")));
                    });
                }
            });
            let after = Vault::open(&file).map(|_| ());
            std::fs::remove_dir_all(dir).unwrap();
            assert_eq!(after, Ok(()), "round {round}: the logins can never be read again");
        }
    }
    /// Android's key store, which can lose its key.
    struct Pretend(std::cell::Cell<u8>);

    impl KeyLock for Pretend {
        fn lock(&self, key: &[u8]) -> Result<Vec<u8>, String> {
            Ok(key.iter().map(|b| b ^ self.0.get()).collect())
        }
        fn unlock(&self, stored: &[u8]) -> Result<Vec<u8>, String> {
            if self.0.get() == 0 { Err("Android has no such key".into()) } else { self.lock(stored) }
        }
    }

    #[test]
    fn a_router_has_one_login_and_another_lock() {
        let dir = folder("router");
        let file = dir.join(DEFAULT_FILE);
        let lock = Pretend(0x5A.into());
        let of = |router: &str, password: &str| Login { router: router.into(), ..login("192.168.1.1", password) };
        assert!(!Vault::exists(&file) && Vault::erase(&file).is_ok());
        let mut vault = Vault::open_with(&file, &lock).unwrap();
        vault.set_router(|r| r == "home", Some(of("home", "one"))).unwrap();
        vault.set_router(|r| r == "work", Some(of("work", "two"))).unwrap();
        vault.set_router(|r| r == "home", Some(of("home", "three"))).unwrap();
        for bad in [of("", "x"), of("home", "")] {
            assert!(vault.set_router(|_| true, Some(bad)).is_err());
        }
        let vault = Vault::open_with(&file, &lock).unwrap();
        let password = |router: &str| vault.of_router(|r| r == router).map(|l| l.password.clone());
        assert_eq!(
            [password("home"), password("work"), password("")],
            [Some("three".into()), Some("two".into()), None]
        );
        assert_eq!(vault.list().count(), 2, "two routers can have the same address");

        // The key is really locked, and the file is of no use without it.
        let key = std::fs::read(key_path(&file)).unwrap();
        assert!(Fernet::new(&String::from_utf8_lossy(&key)).is_none());
        assert!(Vault::open(&file).is_err());
        lock.0.set(0);
        assert!(Vault::open_with(&file, &lock).is_err());
        assert!(Vault::exists(&file), "the owner of the vault decides what happens then");
        Vault::erase(&file).unwrap();
        lock.0.set(7);
        assert_eq!(Vault::open_with(&file, &lock).unwrap().list().count(), 0);
        let mut vault = Vault::open_with(&file, &lock).unwrap();
        vault.set_router(|_| true, Some(of("home", "four"))).unwrap();
        vault.set_router(|r| r == "home", None).unwrap();
        assert_eq!(Vault::open_with(&file, &lock).unwrap().list().count(), 0);
        std::fs::remove_dir_all(dir).unwrap();
    }

    /// What a computer saved before there were routers, and what an older app reads.
    #[test]
    fn a_login_without_a_router_looks_as_before() {
        let old = r#"[{"device":"192.168.1.1","username":"admin","password":"x"}]"#;
        let logins: Vec<Login> = serde_json::from_str(old).unwrap();
        assert_eq!(serde_json::to_string(&logins).unwrap(), old);
    }
}
