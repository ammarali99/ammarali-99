//! Module A6: the encrypted local cache every other module writes to.
//!
//! A Rust port of `a6_encrypted_cache_v0.3.0.py`. The database and key files
//! are the same format, so a cache made by either version opens in the other.
//!
//! What is and isn't encrypted: columns A3 and AI1 will filter on (severity,
//! category, ids, times) are readable. Everything that describes the
//! customer's network goes into one encrypted blob per row.
//!
//! Known gap: the key sits in a file next to the database, so this protects a
//! copied database, not a computer someone else controls. The Credential
//! Manager needs the operating system's key store; A6 should move with it.
//!
//! VERSION: 0.10.0
//!
//! CHANGELOG
//! 0.10.0 -- Four new tables for a phone: finished faults that may help others (`cases`),
//!          newer cards with their signature (`libraries`), what the smart helper
//!          suggested on a scan (`advice`), and single values such as "share" (`kept`).
//!          Databases from older versions get them when they're opened.
//! 0.9.0 -- A repair that takes minutes, such as a restart of the router, can note how
//!          far it is while it's running.
//! 0.8.0 -- Stores what a person answered to the app's questions, and A2's verdict
//!          on a scan, in two new tables. Databases from older versions get them
//!          when they're opened.
//! 0.7.1 -- What was saved while the clock was ahead can still be read after it's
//!          set right. Before, everything looked damaged then, and a new start put
//!          the whole history aside.
//! 0.7.0 -- Every row is checked when the app starts, so old damage is noticed
//!          then. A key that isn't text counts as damaged too, and a database that
//!          is busy, read-only or on a full disk never does. Two programs can start
//!          a new cache at the same time. A scan is saved together with its findings.
//!          SQLite's journal is emptied, not deleted, which fails less on Windows,
//!          and a program waits longer while another one is saving.
//! 0.6.0 -- Stores A5's reports, in a new `reports` table. A damaged database can
//!          be set aside for a new one, and old scans can be removed.
//! 0.5.0 -- Stores what the Fix Engine (A3) did, in a new `fixes` table.
//!          Databases from older versions get the table when they're opened.
//! 0.4.0 -- First Rust version. Also opens databases made by v0.2.0, and
//!          refuses to make a new key for a database whose key is missing.

// Other engines load this file too, and none of them uses all of it.
#![allow(dead_code)]

use clap::{CommandFactory, Parser};
use fernet::Fernet;
use rusqlite::{Connection, OptionalExtension, Row, params};
use serde_json::{Value, json};
use std::cell::Cell;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::Duration;

pub const VERSION: &str = "0.10.0";

pub const DEFAULT_DB: &str = "network_cache.db";
pub const DEFAULT_KEY: &str = "network_cache.key";

/// Finding fields stored readable, and those stored encrypted.
const PLAIN: [&str; 6] = ["finding_id", "rule_id", "category", "severity", "fix_classification", "detected_at"];
const SENSITIVE: [&str; 4] = ["target", "summary", "detail", "evidence"];

/// The states of a row in `cases`. The last three are over: nothing changes them any more.
pub const CASE_STATES: [&str; 6] = ["open", "asking", "waiting", "sent", "refused", "dropped"];
const CASE_OVER: [&str; 3] = ["sent", "refused", "dropped"];
/// So many of each kind that is over are kept, to show them.
const KEEP_CASES: u32 = 20;

const TABLES: &str = "
CREATE TABLE IF NOT EXISTS scans (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    scanned_at TEXT NOT NULL,
    source_version TEXT,
    payload BLOB NOT NULL
);
CREATE TABLE IF NOT EXISTS findings (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    scan_id INTEGER REFERENCES scans(id),
    finding_id TEXT NOT NULL,
    rule_id TEXT NOT NULL,
    category TEXT NOT NULL,
    severity TEXT NOT NULL,
    fix_classification TEXT NOT NULL,
    detected_at TEXT NOT NULL,
    payload BLOB NOT NULL
);
CREATE TABLE IF NOT EXISTS snapshots (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    created_at TEXT NOT NULL,
    target TEXT NOT NULL,
    snapshot_type TEXT NOT NULL,
    restored_at TEXT,
    source_scan_id INTEGER REFERENCES scans(id),
    payload BLOB NOT NULL
);
CREATE TABLE IF NOT EXISTS fixes (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    started_at TEXT NOT NULL,
    finished_at TEXT,
    finding_id TEXT NOT NULL,
    rule_id TEXT NOT NULL,
    action TEXT NOT NULL,
    status TEXT NOT NULL,
    payload BLOB NOT NULL
);
CREATE TABLE IF NOT EXISTS reports (
    scan_id INTEGER PRIMARY KEY REFERENCES scans(id),
    created_at TEXT NOT NULL,
    source_version TEXT,
    payload BLOB NOT NULL
);
CREATE TABLE IF NOT EXISTS answers (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    scan_id INTEGER NOT NULL REFERENCES scans(id),
    created_at TEXT NOT NULL,
    question TEXT NOT NULL,
    payload BLOB NOT NULL,
    UNIQUE(scan_id, question)
);
CREATE TABLE IF NOT EXISTS verdicts (
    scan_id INTEGER PRIMARY KEY REFERENCES scans(id),
    created_at TEXT NOT NULL,
    source_version TEXT,
    payload BLOB NOT NULL
);
CREATE TABLE IF NOT EXISTS cases (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    opened_at TEXT NOT NULL,
    changed_at TEXT NOT NULL,
    state TEXT NOT NULL,
    payload BLOB NOT NULL
);
CREATE TABLE IF NOT EXISTS libraries (
    version INTEGER PRIMARY KEY,
    got_at TEXT NOT NULL,
    payload BLOB NOT NULL
);
CREATE TABLE IF NOT EXISTS advice (
    scan_id INTEGER PRIMARY KEY REFERENCES scans(id),
    created_at TEXT NOT NULL,
    source_version TEXT,
    payload BLOB NOT NULL
);
CREATE TABLE IF NOT EXISTS kept (
    name TEXT PRIMARY KEY,
    changed_at TEXT NOT NULL,
    payload BLOB NOT NULL
);
";

const INDEXES: &str = "
CREATE INDEX IF NOT EXISTS idx_findings_scan_id ON findings(scan_id);
CREATE INDEX IF NOT EXISTS idx_findings_severity ON findings(severity);
CREATE INDEX IF NOT EXISTS idx_findings_category ON findings(category);
CREATE INDEX IF NOT EXISTS idx_findings_finding_id ON findings(finding_id);
CREATE INDEX IF NOT EXISTS idx_snapshots_target ON snapshots(target);
CREATE INDEX IF NOT EXISTS idx_snapshots_type ON snapshots(snapshot_type);
CREATE INDEX IF NOT EXISTS idx_snapshots_source_scan_id ON snapshots(source_scan_id);
CREATE INDEX IF NOT EXISTS idx_fixes_finding_id ON fixes(finding_id);
";

const SCAN_COLUMNS: &str = "SELECT id, scanned_at, source_version, payload FROM scans";
const SNAPSHOT_COLUMNS: &str =
    "SELECT id, created_at, target, snapshot_type, restored_at, source_scan_id, payload FROM snapshots";

/// The time now, written the way Python's `datetime.now(utc).isoformat()` does.
pub fn now_utc() -> String {
    chrono::Utc::now().format("%Y-%m-%dT%H:%M:%S%.6f+00:00").to_string()
}

/// Indented JSON using only ASCII characters, as Python writes it. Python on
/// Windows doesn't assume files are UTF-8, so a raw Arabic Wi-Fi name could be
/// read back garbled; an escaped one can't.
pub fn to_ascii_json(value: &Value) -> String {
    escape_non_ascii(&serde_json::to_string_pretty(value).expect("a JSON value always serializes"))
}

fn escape_non_ascii(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for c in text.chars() {
        if c.is_ascii() {
            out.push(c);
        } else {
            for unit in c.encode_utf16(&mut [0; 2]) {
                out.push_str(&format!("\\u{unit:04x}"));
            }
        }
    }
    out
}

/// What went wrong while opening, and whether the files themselves are to blame.
struct Fault {
    text: String,
    damaged: bool,
}

/// Whether an error means damage. Everything here can pass by itself or needs
/// a person, so the files must stay where they are.
fn is_damage(e: &rusqlite::Error) -> bool {
    use rusqlite::ErrorCode::*;
    !matches!(
        e.sqlite_error_code(),
        Some(
            DatabaseBusy
                | DatabaseLocked
                | PermissionDenied
                | AuthorizationForStatementDenied
                | CannotOpen
                | ReadOnly
                | DiskFull
                | SystemIoFailure
                | OutOfMemory
        )
    )
}

/// Only one program at a time makes a new cache here or sets one aside. Free
/// again when the returned file is dropped.
fn lock_files(db: &Path) -> Result<std::fs::File, String> {
    let path = db.with_extension("start.lock");
    let file = std::fs::OpenOptions::new().write(true).create(true).truncate(false).open(&path);
    file.and_then(|f| f.lock().map(|()| f)).map_err(|e| format!("could not use {}: {e}", path.display()))
}

/// The key, or nothing if there's no key yet. An empty file next to no database
/// is a first start that was cut off.
fn read_key(path: &Path, db: &Path) -> Result<Option<String>, Fault> {
    let has_data = std::fs::metadata(db).is_ok_and(|m| m.len() > 0);
    let bytes = match std::fs::read(path) {
        Ok(bytes) if bytes.is_empty() && !has_data => return Ok(None),
        Ok(bytes) => bytes,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound && !has_data => return Ok(None),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            return Err(Fault {
                text: format!(
                    "{} exists but its key file {} is missing, so it can't be read. Put the key back, or delete the \
                     database to start a new one.",
                    db.display(),
                    path.display()
                ),
                damaged: true,
            });
        }
        Err(e) => return Err(Fault { text: format!("key file {}: {e}", path.display()), damaged: false }),
    };
    let key = String::from_utf8(bytes).ok().map(|k| k.trim().to_string()).filter(|k| Fernet::new(k).is_some());
    key.map(Some).ok_or_else(|| Fault { text: format!("{} doesn't hold a valid key", path.display()), damaged: true })
}

/// Makes a key that only its owner can read (Windows has no such file
/// permission). It gets its name when it's complete, so nobody reads half of it.
fn create_key(path: &Path) -> Result<String, String> {
    let fail = |e: std::io::Error| format!("key file {}: {e}", path.display());
    let temporary = path.with_extension("key.new");
    let _ = std::fs::remove_file(&temporary); // From a start that was cut off.
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
    let mut file = options.open(&temporary).map_err(fail)?;
    let key = Fernet::generate_key();
    file.write_all(key.as_bytes()).and_then(|()| file.sync_all()).map_err(fail)?;
    drop(file);
    std::fs::rename(&temporary, path).map_err(fail)?;
    Ok(key)
}

/// Every connection to the database is made here, so that all of them keep the
/// journal in the same way: emptied, not deleted. On Windows a delete goes wrong
/// while another program, such as a virus scanner, looks at the file, and what
/// was just saved is undone again.
pub fn connect(db: &Path) -> rusqlite::Result<Connection> {
    let conn = Connection::open(db)?;
    // Long enough for a slow disk while another program is saving.
    conn.busy_timeout(Duration::from_secs(15))?;
    conn.query_row("PRAGMA journal_mode = TRUNCATE", [], |_| Ok(()))?;
    Ok(conn)
}

pub struct Scan {
    pub id: i64,
    pub scanned_at: String,
    pub source_version: Option<String>,
    pub discovery: Value,
}

pub struct Snapshot {
    pub id: i64,
    pub created_at: String,
    pub target: String,
    pub snapshot_type: String,
    pub restored_at: Option<String>,
    pub source_scan_id: Option<i64>,
    pub state: Value,
    pub reason: Option<String>,
}

/// One thing A3 did, or was doing when it was interrupted.
pub struct Fix {
    pub id: i64,
    pub started_at: String,
    /// Empty while it's running, or if it was cut off.
    pub finished_at: Option<String>,
    pub finding_id: String,
    pub rule_id: String,
    pub action: String,
    pub status: String,
    /// The settings before and after, and what happened. Encrypted.
    pub details: Value,
}

/// A fault that may help others once it's over. Nothing links it to a scan, because old
/// scans are removed.
pub struct CaseRow {
    pub id: i64,
    pub opened_at: String,
    pub changed_at: String,
    /// One of `CASE_STATES`.
    pub state: String,
    pub payload: Value,
}

/// Which findings to return. Leave a field empty to not filter on it.
#[derive(Default)]
pub struct FindingFilter<'a> {
    pub scan_id: Option<i64>,
    pub severity: Option<&'a str>,
    pub category: Option<&'a str>,
    pub fix_classification: Option<&'a str>,
    pub finding_id: Option<&'a str>,
}

/// The readable fields, in the order of `PLAIN`, and the encrypted rest.
type FindingRow<'a> = ([&'a str; 6], Vec<u8>);

fn insert_scan(conn: &Connection, source_version: Option<&str>, payload: &[u8]) -> rusqlite::Result<i64> {
    conn.execute(
        "INSERT INTO scans (scanned_at, source_version, payload) VALUES (?1, ?2, ?3)",
        params![now_utc(), source_version, payload],
    )?;
    Ok(conn.last_insert_rowid())
}

fn insert_findings(conn: &Connection, scan_id: Option<i64>, rows: &[FindingRow]) -> rusqlite::Result<()> {
    for (plain, payload) in rows {
        let [finding_id, rule_id, category, severity, fix, detected_at] = plain;
        conn.execute(
            "INSERT INTO findings (scan_id, finding_id, rule_id, category, severity, fix_classification,
             detected_at, payload) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
            params![scan_id, finding_id, rule_id, category, severity, fix, detected_at, payload],
        )?;
    }
    Ok(())
}

/// Opens what was locked with this key, whenever that was. The library itself
/// refuses anything from the future, which only means that the clock was wrong
/// then or is wrong now.
fn unlock(fernet: &Fernet, token: &str) -> Option<Vec<u8>> {
    const ANY_TIME: u64 = u64::MAX / 2;
    fernet.decrypt_at_time(token, None, ANY_TIME).ok()
}

pub struct Cache {
    conn: Connection,
    fernet: Fernet,
    db: PathBuf,
    key: PathBuf,
    /// Set when reading shows that the files themselves are the problem.
    damaged: Cell<bool>,
}

impl Cache {
    pub fn open(db: &Path, key: &Path) -> Result<Cache, String> {
        // Looked at again below, once no other program is making one.
        let _lock = if matches!(read_key(key, db), Ok(None)) { Some(lock_files(db)?) } else { None };
        Cache::open_files(db, key).map_err(|fault| fault.text)
    }

    fn open_files(db: &Path, key: &Path) -> Result<Cache, Fault> {
        let key_text = match read_key(key, db)? {
            Some(text) => text,
            None => create_key(key).map_err(|text| Fault { text, damaged: false })?,
        };
        let fernet = Fernet::new(&key_text).expect("read_key only returns valid keys");
        let prepare = || -> rusqlite::Result<Connection> {
            let conn = connect(db)?;
            conn.pragma_update(None, "foreign_keys", true)?;
            conn.execute_batch(TABLES)?;
            // Added in v0.3.0; a database from v0.2.0 doesn't have it yet.
            let has_source = conn
                .prepare("SELECT 1 FROM pragma_table_info('snapshots') WHERE name = 'source_scan_id'")?
                .exists([])?;
            if !has_source {
                conn.execute_batch("ALTER TABLE snapshots ADD COLUMN source_scan_id INTEGER REFERENCES scans(id)")?;
            }
            conn.execute_batch(INDEXES)?;
            Ok(conn)
        };
        let fault = |e| Fault { damaged: is_damage(&e), text: format!("database {}: {e}", db.display()) };
        let conn = prepare().map_err(fault)?;
        Ok(Cache { conn, fernet, db: db.into(), key: key.into(), damaged: Cell::new(false) })
    }

    fn fail(&self, e: rusqlite::Error) -> String {
        self.damaged.set(self.damaged.get() || is_damage(&e));
        format!("database {}: {e}", self.db.display())
    }

    fn encrypt(&self, value: &Value) -> Vec<u8> {
        self.fernet.encrypt(escape_non_ascii(&value.to_string()).as_bytes()).into_bytes()
    }

    fn decrypt(&self, blob: &[u8]) -> Result<Value, String> {
        self.decrypt_bytes(blob).and_then(|text| serde_json::from_slice(&text).map_err(|_| self.unreadable()))
    }

    fn decrypt_bytes(&self, blob: &[u8]) -> Result<Vec<u8>, String> {
        let bytes = std::str::from_utf8(blob).ok().and_then(|token| unlock(&self.fernet, token));
        bytes.ok_or_else(|| self.unreadable())
    }

    fn unreadable(&self) -> String {
        self.damaged.set(true);
        format!(
            "Could not decrypt a row in {} with the key at {} -- wrong key file, or the database was tampered with.",
            self.db.display(),
            self.key.display()
        )
    }

    /// Stores one A1 scan and returns its id.
    pub fn write_scan(&self, discovery: &Value, source_version: Option<&str>) -> Result<i64, String> {
        insert_scan(&self.conn, source_version, &self.encrypt(discovery)).map_err(|e| self.fail(e))
    }

    fn read_scan(&self, row: (i64, String, Option<String>, Vec<u8>)) -> Result<Scan, String> {
        let (id, scanned_at, source_version, payload) = row;
        Ok(Scan { id, scanned_at, source_version, discovery: self.decrypt(&payload)? })
    }

    pub fn scan(&self, id: i64) -> Result<Option<Scan>, String> {
        let row = self
            .conn
            .query_row(&format!("{SCAN_COLUMNS} WHERE id = ?1"), [id], |r| r.try_into())
            .optional()
            .map_err(|e| self.fail(e))?;
        row.map(|r| self.read_scan(r)).transpose()
    }

    /// Newest first.
    pub fn scans(&self, limit: u32) -> Result<Vec<Scan>, String> {
        let rows =
            self.query(&format!("{SCAN_COLUMNS} ORDER BY id DESC LIMIT ?1"), params![limit], |r| r.try_into())?;
        rows.into_iter().map(|r| self.read_scan(r)).collect()
    }

    fn query<T>(
        &self,
        sql: &str,
        params: impl rusqlite::Params,
        read: impl FnMut(&Row) -> rusqlite::Result<T>,
    ) -> Result<Vec<T>, String> {
        let run = || -> rusqlite::Result<Vec<T>> { self.conn.prepare(sql)?.query_map(params, read)?.collect() };
        run().map_err(|e| self.fail(e))
    }

    /// Stores A2 findings, all or none, and returns how many.
    pub fn write_findings(&mut self, findings: &[Value], scan_id: Option<i64>) -> Result<usize, String> {
        let rows = self.finding_rows(findings)?;
        let mut store = || -> rusqlite::Result<()> {
            let tx = self.conn.transaction()?;
            insert_findings(&tx, scan_id, &rows)?;
            tx.commit()
        };
        store().map_err(|e| format!("database {}: {e}", self.db.display()))?;
        Ok(rows.len())
    }

    /// Stores a scan together with what A2 found in it, both or neither: a scan
    /// without its findings would look like a healthy network.
    pub fn write_check(
        &mut self,
        discovery: &Value,
        source_version: Option<&str>,
        findings: &[Value],
    ) -> Result<i64, String> {
        let (scan, rows) = (self.encrypt(discovery), self.finding_rows(findings)?);
        let mut store = || -> rusqlite::Result<i64> {
            let tx = self.conn.transaction()?;
            let id = insert_scan(&tx, source_version, &scan)?;
            insert_findings(&tx, Some(id), &rows)?;
            tx.commit()?;
            Ok(id)
        };
        store().map_err(|e| format!("database {}: {e}", self.db.display()))
    }

    /// Splits findings into their readable and their encrypted part.
    fn finding_rows<'a>(&self, findings: &'a [Value]) -> Result<Vec<FindingRow<'a>>, String> {
        let mut rows = Vec::new();
        for f in findings {
            let missing: Vec<&str> = PLAIN.into_iter().filter(|k| !f[*k].is_string()).collect();
            if !missing.is_empty() {
                return Err(format!("Finding is missing required field(s) {}: {f}", missing.join(", ")));
            }
            let sensitive: serde_json::Map<_, _> =
                SENSITIVE.map(|k| (k.to_string(), f[k].clone())).into_iter().collect();
            rows.push((PLAIN.map(|k| f[k].as_str().unwrap_or_default()), self.encrypt(&Value::Object(sensitive))));
        }
        Ok(rows)
    }

    /// Newest first, each with the fields A2 gave it plus `id` and `scan_id`.
    pub fn findings(&self, filter: &FindingFilter) -> Result<Vec<Value>, String> {
        let rows = self.query(
            "SELECT id, scan_id, finding_id, rule_id, category, severity, fix_classification, detected_at, payload
             FROM findings
             WHERE (?1 IS NULL OR scan_id = ?1) AND (?2 IS NULL OR severity = ?2) AND (?3 IS NULL OR category = ?3)
               AND (?4 IS NULL OR fix_classification = ?4) AND (?5 IS NULL OR finding_id = ?5)
             ORDER BY id DESC",
            params![filter.scan_id, filter.severity, filter.category, filter.fix_classification, filter.finding_id],
            |r| {
                let mut finding = json!({"id": r.get::<_, i64>(0)?, "scan_id": r.get::<_, Option<i64>>(1)?});
                for (i, key) in PLAIN.iter().enumerate() {
                    // The column order above is PLAIN's order.
                    finding[*key] = json!(r.get::<_, String>(i + 2)?);
                }
                Ok((finding, r.get::<_, Vec<u8>>(8)?))
            },
        )?;
        rows.into_iter()
            .map(|(mut finding, payload)| {
                let mut sensitive = self.decrypt(&payload)?;
                for key in SENSITIVE {
                    finding[key] = sensitive[key].take();
                }
                Ok(finding)
            })
            .collect()
    }

    /// Records a state, or something A4 did, and returns the row's id.
    /// `source_scan_id` is the A1 scan it was based on.
    pub fn write_snapshot(
        &self,
        target: &str,
        snapshot_type: &str,
        state: &Value,
        reason: Option<&str>,
        source_scan_id: Option<i64>,
    ) -> Result<i64, String> {
        let payload = self.encrypt(&json!({"state": state, "reason": reason}));
        self.conn
            .execute(
                "INSERT INTO snapshots (created_at, target, snapshot_type, source_scan_id, payload)
                 VALUES (?1, ?2, ?3, ?4, ?5)",
                params![now_utc(), target, snapshot_type, source_scan_id, payload],
            )
            .map_err(|e| self.fail(e))?;
        Ok(self.conn.last_insert_rowid())
    }

    fn read_snapshots(&self, sql: &str, params: impl rusqlite::Params) -> Result<Vec<Snapshot>, String> {
        let rows = self.query(sql, params, |r| {
            let snapshot = Snapshot {
                id: r.get(0)?,
                created_at: r.get(1)?,
                target: r.get(2)?,
                snapshot_type: r.get(3)?,
                restored_at: r.get(4)?,
                source_scan_id: r.get(5)?,
                state: Value::Null,
                reason: None,
            };
            Ok((snapshot, r.get::<_, Vec<u8>>(6)?))
        })?;
        rows.into_iter()
            .map(|(mut snapshot, payload)| {
                let mut data = self.decrypt(&payload)?;
                snapshot.state = data["state"].take();
                snapshot.reason = data["reason"].as_str().map(str::to_string);
                Ok(snapshot)
            })
            .collect()
    }

    pub fn snapshot(&self, id: i64) -> Result<Option<Snapshot>, String> {
        Ok(self.read_snapshots(&format!("{SNAPSHOT_COLUMNS} WHERE id = ?1"), [id])?.pop())
    }

    /// Newest first.
    pub fn snapshots(&self, target: Option<&str>, kind: Option<&str>, limit: u32) -> Result<Vec<Snapshot>, String> {
        let sql = format!(
            "{SNAPSHOT_COLUMNS} WHERE (?1 IS NULL OR target = ?1) AND (?2 IS NULL OR snapshot_type = ?2)
             ORDER BY id DESC LIMIT ?3"
        );
        self.read_snapshots(&sql, params![target, kind, limit])
    }

    pub fn mark_snapshot_restored(&self, id: i64) -> Result<(), String> {
        self.conn
            .execute("UPDATE snapshots SET restored_at = ?1 WHERE id = ?2", params![now_utc(), id])
            .map(drop)
            .map_err(|e| self.fail(e))
    }

    /// Records a fix that is about to start, and returns the row's id.
    pub fn start_fix(
        &self,
        finding_id: &str,
        rule_id: &str,
        action: &str,
        status: &str,
        details: &Value,
    ) -> Result<i64, String> {
        self.conn
            .execute(
                "INSERT INTO fixes (started_at, finding_id, rule_id, action, status, payload)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
                params![now_utc(), finding_id, rule_id, action, status, self.encrypt(details)],
            )
            .map_err(|e| self.fail(e))?;
        Ok(self.conn.last_insert_rowid())
    }

    /// Notes how far a running fix is. Changes its details and nothing else, and only
    /// while it has no end: an error means that it isn't noted, so the caller stops.
    pub fn note_fix(&self, id: i64, details: &Value) -> Result<(), String> {
        let noted = self
            .conn
            .execute(
                "UPDATE fixes SET payload = ?1 WHERE id = ?2 AND finished_at IS NULL",
                params![self.encrypt(details), id],
            )
            .map_err(|e| self.fail(e))?;
        if noted == 1 { Ok(()) } else { Err(format!("fix {id} isn't running")) }
    }

    /// Records how a fix ended, or that it was undone.
    pub fn finish_fix(&self, id: i64, status: &str, details: &Value) -> Result<(), String> {
        self.conn
            .execute(
                "UPDATE fixes SET finished_at = ?1, status = ?2, payload = ?3 WHERE id = ?4",
                params![now_utc(), status, self.encrypt(details), id],
            )
            .map(drop)
            .map_err(|e| self.fail(e))
    }

    /// Newest first.
    pub fn fixes(&self, finding_id: Option<&str>, limit: u32) -> Result<Vec<Fix>, String> {
        let rows = self.query(
            "SELECT id, started_at, finished_at, finding_id, rule_id, action, status, payload FROM fixes
             WHERE ?1 IS NULL OR finding_id = ?1 ORDER BY id DESC LIMIT ?2",
            params![finding_id, limit],
            |r| {
                let fix = Fix {
                    id: r.get(0)?,
                    started_at: r.get(1)?,
                    finished_at: r.get(2)?,
                    finding_id: r.get(3)?,
                    rule_id: r.get(4)?,
                    action: r.get(5)?,
                    status: r.get(6)?,
                    details: Value::Null,
                };
                Ok((fix, r.get::<_, Vec<u8>>(7)?))
            },
        )?;
        rows.into_iter().map(|(fix, payload)| Ok(Fix { details: self.decrypt(&payload)?, ..fix })).collect()
    }
}

impl Cache {
    /// Stores the report on a scan, in place of an earlier one.
    pub fn write_report(&self, scan_id: i64, source_version: &str, report: &Value) -> Result<(), String> {
        self.conn
            .execute(
                "INSERT OR REPLACE INTO reports (scan_id, created_at, source_version, payload) VALUES (?1, ?2, ?3, ?4)",
                params![scan_id, now_utc(), source_version, self.encrypt(report)],
            )
            .map(drop)
            .map_err(|e| self.fail(e))
    }

    pub fn report(&self, scan_id: i64) -> Result<Option<Value>, String> {
        let sql = "SELECT payload FROM reports WHERE scan_id = ?1";
        let row = self.query(sql, [scan_id], |r| r.get::<_, Vec<u8>>(0))?.pop();
        row.map(|payload| self.decrypt(&payload)).transpose()
    }

    /// What the person answered to a question of the app about this scan. An answer
    /// takes the place of an earlier one, and None takes it back.
    pub fn write_answer(&self, scan_id: i64, question: &str, answer: Option<&str>) -> Result<(), String> {
        let written = match answer {
            Some(answer) => self.conn.execute(
                "INSERT OR REPLACE INTO answers (scan_id, created_at, question, payload) VALUES (?1, ?2, ?3, ?4)",
                params![scan_id, now_utc(), question, self.encrypt(&json!(answer))],
            ),
            None => self
                .conn
                .execute("DELETE FROM answers WHERE scan_id = ?1 AND question = ?2", params![scan_id, question]),
        };
        written.map(drop).map_err(|e| self.fail(e))
    }

    /// `{question: answer}`, the latest answer last.
    pub fn answers(&self, scan_id: i64) -> Result<Value, String> {
        let sql = "SELECT question, payload FROM answers WHERE scan_id = ?1 ORDER BY id";
        let rows = self.query(sql, [scan_id], |r| Ok((r.get::<_, String>(0)?, r.get::<_, Vec<u8>>(1)?)))?;
        rows.into_iter().map(|(question, payload)| Ok((question, self.decrypt(&payload)?))).collect()
    }

    /// Stores A2's verdict on a scan, in place of an earlier one. Null means that
    /// there is none.
    pub fn write_verdict(&self, scan_id: i64, source_version: &str, verdict: &Value) -> Result<(), String> {
        self.conn
            .execute(
                "INSERT OR REPLACE INTO verdicts (scan_id, created_at, source_version, payload) VALUES (?1, ?2, ?3, ?4)",
                params![scan_id, now_utc(), source_version, self.encrypt(verdict)],
            )
            .map(drop)
            .map_err(|e| self.fail(e))
    }

    pub fn verdict(&self, scan_id: i64) -> Result<Option<Value>, String> {
        let sql = "SELECT payload FROM verdicts WHERE scan_id = ?1";
        let row = self.query(sql, [scan_id], |r| r.get::<_, Vec<u8>>(0))?.pop();
        Ok(row.map(|payload| self.decrypt(&payload)).transpose()?.filter(|v| !v.is_null()))
    }

    /// Stores a case, in place of the one with this number if there's one, and returns its
    /// number. Of those that are over only the newest stay.
    pub fn write_case(&self, id: Option<i64>, state: &str, payload: &Value) -> Result<i64, String> {
        if !CASE_STATES.contains(&state) {
            return Err(format!("a case can't be {state:?}"));
        }
        let (now, blob) = (now_utc(), self.encrypt(payload));
        let store = || -> rusqlite::Result<Option<i64>> {
            let tx = self.conn.unchecked_transaction()?;
            let id = match id {
                Some(id) => {
                    let sql = "UPDATE cases SET changed_at = ?1, state = ?2, payload = ?3 WHERE id = ?4";
                    if tx.execute(sql, params![now, state, blob, id])? == 0 {
                        return Ok(None);
                    }
                    id
                }
                None => {
                    let sql = "INSERT INTO cases (opened_at, changed_at, state, payload) VALUES (?1, ?1, ?2, ?3)";
                    tx.execute(sql, params![now, state, blob])?;
                    tx.last_insert_rowid()
                }
            };
            if CASE_OVER.contains(&state) {
                let old = "SELECT id FROM cases WHERE state = ?1 ORDER BY id DESC LIMIT -1 OFFSET ?2";
                tx.execute(&format!("DELETE FROM cases WHERE id IN ({old})"), params![state, KEEP_CASES])?;
            }
            tx.commit()?;
            Ok(Some(id))
        };
        store().map_err(|e| self.fail(e))?.ok_or_else(|| "there's no such case".into())
    }

    /// Newest first, all or only those in this state.
    pub fn cases(&self, state: Option<&str>, limit: u32) -> Result<Vec<CaseRow>, String> {
        let rows = self.query(
            "SELECT id, opened_at, changed_at, state, payload FROM cases WHERE ?1 IS NULL OR state = ?1
             ORDER BY id DESC LIMIT ?2",
            params![state, limit],
            |r| {
                let case = CaseRow {
                    id: r.get(0)?,
                    opened_at: r.get(1)?,
                    changed_at: r.get(2)?,
                    state: r.get(3)?,
                    payload: Value::Null,
                };
                Ok((case, r.get::<_, Vec<u8>>(4)?))
            },
        )?;
        rows.into_iter().map(|(case, payload)| Ok(CaseRow { payload: self.decrypt(&payload)?, ..case })).collect()
    }

    /// Stores a library of cards as it came, with its signature. Of the others only the one with
    /// the version `second` stays: which ones still count isn't a question of the number alone.
    pub fn write_library(&self, version: u32, signed: &[u8], second: Option<u32>) -> Result<(), String> {
        let blob = self.fernet.encrypt(signed).into_bytes();
        let store = || -> rusqlite::Result<()> {
            let tx = self.conn.unchecked_transaction()?;
            let sql = "INSERT OR REPLACE INTO libraries (version, got_at, payload) VALUES (?1, ?2, ?3)";
            tx.execute(sql, params![version, now_utc(), blob])?;
            tx.execute("DELETE FROM libraries WHERE version NOT IN (?1, ifnull(?2, ?1))", params![version, second])?;
            tx.commit()
        };
        store().map_err(|e| self.fail(e))
    }

    /// The highest version first.
    pub fn libraries(&self) -> Result<Vec<(u32, Vec<u8>)>, String> {
        let sql = "SELECT version, payload FROM libraries ORDER BY version DESC";
        let rows = self.query(sql, [], |r| Ok((r.get::<_, u32>(0)?, r.get::<_, Vec<u8>>(1)?)))?;
        rows.into_iter().map(|(version, payload)| Ok((version, self.decrypt_bytes(&payload)?))).collect()
    }

    /// Stores what the smart helper said about a scan, in place of an earlier advice.
    pub fn write_advice(&self, scan_id: i64, source_version: &str, advice: &Value) -> Result<(), String> {
        self.conn
            .execute(
                "INSERT OR REPLACE INTO advice (scan_id, created_at, source_version, payload) VALUES (?1, ?2, ?3, ?4)",
                params![scan_id, now_utc(), source_version, self.encrypt(advice)],
            )
            .map(drop)
            .map_err(|e| self.fail(e))
    }

    pub fn advice(&self, scan_id: i64) -> Result<Option<Value>, String> {
        let sql = "SELECT payload FROM advice WHERE scan_id = ?1";
        let row = self.query(sql, [scan_id], |r| r.get::<_, Vec<u8>>(0))?.pop();
        row.map(|payload| self.decrypt(&payload)).transpose()
    }

    /// Keeps a single value under a name, in place of an earlier one: "share", "sync", "model".
    pub fn keep(&self, name: &str, value: &Value) -> Result<(), String> {
        self.conn
            .execute(
                "INSERT OR REPLACE INTO kept (name, changed_at, payload) VALUES (?1, ?2, ?3)",
                params![name, now_utc(), self.encrypt(value)],
            )
            .map(drop)
            .map_err(|e| self.fail(e))
    }

    pub fn kept(&self, name: &str) -> Result<Option<Value>, String> {
        let row = self.query("SELECT payload FROM kept WHERE name = ?1", [name], |r| r.get::<_, Vec<u8>>(0))?.pop();
        row.map(|payload| self.decrypt(&payload)).transpose()
    }

    /// Number and time of the latest scans, newest first, without reading them.
    pub fn scan_times(&self, limit: u32) -> Result<Vec<(i64, String)>, String> {
        self.query("SELECT id, scanned_at FROM scans ORDER BY id DESC LIMIT ?1", [limit], |r| r.try_into())
    }

    /// Removes all but the newest `keep` scans, with all that belongs to them.
    /// What A3 and A4 did is always kept: undo needs it.
    pub fn remove_old_scans(&mut self, keep: u32) -> Result<usize, String> {
        let old = "(SELECT id FROM scans ORDER BY id DESC LIMIT -1 OFFSET ?1)";
        let mut remove = || -> rusqlite::Result<usize> {
            let tx = self.conn.transaction()?;
            for table in ["reports", "verdicts", "answers", "advice", "findings"] {
                tx.execute(&format!("DELETE FROM {table} WHERE scan_id IN {old}"), [keep])?;
            }
            tx.execute(&format!("UPDATE snapshots SET source_scan_id = NULL WHERE source_scan_id IN {old}"), [keep])?;
            let removed = tx.execute(&format!("DELETE FROM scans WHERE id IN {old}"), [keep])?;
            tx.commit()?;
            Ok(removed)
        };
        remove().map_err(|e| format!("database {}: {e}", self.db.display()))
    }

    /// Whether everything in the database can still be read, the way the app does.
    fn check(&self) -> Result<(), String> {
        let answer = self.query("PRAGMA quick_check(1)", [], |r| r.get::<_, String>(0))?;
        if answer.first().is_none_or(|a| a != "ok") {
            self.damaged.set(true);
            return Err(format!("the database is damaged: {}", answer.join("; ")));
        }
        // One at a time, because scans are large.
        for (id, _) in self.scan_times(u32::MAX)? {
            self.scan(id)?;
            self.report(id)?;
            self.answers(id)?;
            self.verdict(id)?;
            self.advice(id)?;
        }
        self.cases(None, u32::MAX)?;
        self.libraries()?;
        for name in self.query("SELECT name FROM kept", [], |r| r.get::<_, String>(0))? {
            self.kept(&name)?;
        }
        self.findings(&FindingFilter::default())?;
        self.fixes(None, u32::MAX)?;
        self.snapshots(None, None, u32::MAX).map(drop)
    }

    /// Opens the cache. One that can't be read is moved to a folder of its own,
    /// never deleted, and a new one takes its place. Returns that folder too.
    ///
    /// A database that is only busy, or that this user may not open, is not
    /// damaged: that's an error, and nothing is moved.
    pub fn open_or_replace(db: &Path, key: &Path) -> Result<(Cache, Option<PathBuf>), String> {
        let _lock = lock_files(db)?;
        let opened = Cache::open_files(db, key).and_then(|cache| match cache.check() {
            Ok(()) => Ok(cache),
            Err(text) => Err(Fault { text, damaged: cache.damaged.get() }),
        });
        let problem = match opened {
            Ok(cache) => return Ok((cache, None)),
            Err(fault) if !fault.damaged => return Err(fault.text),
            Err(fault) => fault.text,
        };
        let folder = db.with_file_name(format!("damaged-{}", chrono::Utc::now().format("%Y%m%d-%H%M%S%3f")));
        let fail = |e: std::io::Error| format!("{problem}; and it couldn't be moved to {}: {e}", folder.display());
        std::fs::create_dir(&folder).map_err(fail)?;
        let journal = PathBuf::from(format!("{}-journal", db.display()));
        for file in [db, key, &journal] {
            if let (true, Some(name)) = (file.exists(), file.file_name()) {
                // On Windows a virus scanner can hold a file for a moment.
                let mut tries = 0;
                while let Err(e) = std::fs::rename(file, folder.join(name)) {
                    tries += 1;
                    if tries > 20 {
                        return Err(fail(e));
                    }
                    std::thread::sleep(Duration::from_millis(100));
                }
            }
        }
        let _ = std::fs::write(folder.join("why.txt"), &problem);
        Ok((Cache::open_files(db, key).map_err(|fault| fault.text)?, Some(folder)))
    }
}

/// Writes one row of each kind to a new database, reads them back, and checks
/// that nothing private can be found in the file itself.
pub fn selftest(db: &Path, key: &Path) -> Result<(), String> {
    if db.exists() || key.exists() {
        return Err(format!(
            "Refusing to self-test over an existing {} or {} -- pass --db and --key pointing at throwaway paths.",
            db.display(),
            key.display()
        ));
    }
    let result = selftest_in(db, key);
    for file in [db, key, &db.with_extension("start.lock")] {
        let _ = std::fs::remove_file(file);
    }
    result
}

fn selftest_in(db: &Path, key: &Path) -> Result<(), String> {
    const SECRET: &str = "SELFTEST-CANARY-f3a9c2";
    let mut cache = Cache::open(db, key)?;
    let scan_id = cache.write_scan(&json!({"local_ip": "10.0.0.5", "canary": SECRET}), Some("selftest"))?;
    let finding = json!({
        "finding_id": "selftest_finding", "rule_id": "selftest_rule", "category": "wifi", "severity": "info",
        "target": SECRET, "summary": "selftest", "detail": SECRET, "fix_classification": "not-fixable",
        "evidence": {"marker": SECRET}, "detected_at": now_utc(),
    });
    cache.write_findings(std::slice::from_ref(&finding), Some(scan_id))?;
    let state = json!({"admin_enabled": true, "marker": SECRET});
    let snapshot_id = cache.write_snapshot("selftest", "selftest", &state, Some(SECRET), Some(scan_id))?;
    let fix_id = cache.start_fix("selftest_finding", "selftest_rule", "selftest", "started", &json!({}))?;
    cache.finish_fix(fix_id, "fixed", &state)?;
    cache.write_report(scan_id, "selftest", &json!({}))?;
    cache.write_report(scan_id, "selftest", &state)?;
    for (question, answer) in [("first", Some("x")), ("last", Some("x")), ("gone", Some("x")), ("gone", None)] {
        cache.write_answer(scan_id, question, answer)?;
    }
    cache.write_answer(scan_id, "first", Some(SECRET))?;
    cache.write_verdict(scan_id, "selftest", &Value::Null)?;
    let no_verdict = cache.verdict(scan_id)?;
    cache.write_verdict(scan_id, "selftest", &state)?;

    cache.write_advice(scan_id, "selftest", &state)?;
    cache.write_case(None, "open", &state)?;
    cache.write_library(1, SECRET.as_bytes(), None)?;
    cache.keep("selftest", &state)?;

    let scan = cache.scan(scan_id)?.ok_or("the scan wasn't found again")?;
    let found = cache.findings(&FindingFilter { scan_id: Some(scan_id), ..Default::default() })?;
    let snapshot = cache.snapshot(snapshot_id)?.ok_or("the snapshot wasn't found again")?;
    let fix = cache.fixes(Some("selftest_finding"), 1)?.pop().ok_or("the fix wasn't found again")?;
    let report = cache.report(scan_id)?.ok_or("the report wasn't found again")?;
    let (answers, verdict) = (cache.answers(scan_id)?, cache.verdict(scan_id)?);
    let (advice, case) = (cache.advice(scan_id)?, cache.cases(Some("open"), 1)?.pop().map(|case| case.payload));
    let (libraries, kept) = (cache.libraries()?, cache.kept("selftest")?);
    drop(cache);
    if [&advice, &case, &kept].iter().any(|found| found.as_ref() != Some(&state)) {
        return Err("the advice, the case or the kept value came back different".into());
    }
    if libraries != [(1, SECRET.into())] {
        return Err("the library came back different".into());
    }
    // As text, because the order counts.
    let (answers, expected) = (answers.to_string(), json!({"last": "x", "first": SECRET}).to_string());
    if answers != expected {
        return Err("the answers came back different".into());
    }
    if no_verdict.is_some() || verdict.as_ref() != Some(&state) {
        return Err("the verdict came back different".into());
    }
    if report != state {
        return Err("the report came back different".into());
    }
    if scan.discovery["canary"] != SECRET {
        return Err("the scan came back different".into());
    }
    if found.len() != 1 || PLAIN.iter().chain(&SENSITIVE).any(|k| found[0][*k] != finding[*k]) {
        return Err("the finding came back different".into());
    }
    if snapshot.state != state
        || snapshot.reason.as_deref() != Some(SECRET)
        || snapshot.source_scan_id != Some(scan_id)
        || snapshot.target != "selftest"
    {
        return Err("the snapshot came back different".into());
    }
    if fix.id != fix_id || fix.status != "fixed" || fix.finished_at.is_none() || fix.details != state {
        return Err("the fix came back different".into());
    }
    let raw = std::fs::read(db).map_err(|e| format!("could not read {}: {e}", db.display()))?;
    if raw.windows(SECRET.len()).any(|w| w == SECRET.as_bytes()) {
        return Err("the test text can be read inside the database file, so it isn't being encrypted".into());
    }
    Ok(())
}

// ---- The program: options and printing ----

/// Offline encrypted cache (Module A6): stores scans, findings and rollback events
#[derive(Parser)]
#[command(name = "a6_cache", version = VERSION)]
struct Args {
    /// Database file
    #[arg(long, value_name = "PATH", default_value = DEFAULT_DB)]
    db: PathBuf,
    /// Encryption key file
    #[arg(long, value_name = "PATH", default_value = DEFAULT_KEY)]
    key: PathBuf,
    /// Import an A1 --json export as a new scan
    #[arg(long, value_name = "PATH")]
    import_scan: Option<PathBuf>,
    /// Label to store with an imported scan
    #[arg(long, value_name = "TEXT")]
    source_version: Option<String>,
    /// Import an A2 --json export's findings
    #[arg(long, value_name = "PATH")]
    import_findings: Option<PathBuf>,
    /// Attach --import-findings to this scan, or list only its findings
    #[arg(long, value_name = "ID")]
    scan_id: Option<i64>,
    /// List recent scans
    #[arg(long)]
    list_scans: bool,
    /// List findings
    #[arg(long)]
    list_findings: bool,
    /// List snapshots and rollback events
    #[arg(long)]
    list_snapshots: bool,
    /// Only findings with this severity
    #[arg(long)]
    severity: Option<String>,
    /// Only findings in this category
    #[arg(long)]
    category: Option<String>,
    /// Only snapshots of this target (e.g. an interface name)
    #[arg(long)]
    target: Option<String>,
    /// Most rows for --list-scans and --list-snapshots
    #[arg(long, default_value_t = 10)]
    limit: u32,
    /// Check storing, reading back and encryption on throwaway files, then exit
    #[arg(long)]
    selftest: bool,
}

fn text(v: &Value) -> &str {
    v.as_str().unwrap_or("-")
}

fn read_json(path: &Path) -> Result<Value, String> {
    let bytes = std::fs::read(path).map_err(|e| format!("could not read {}: {e}", path.display()))?;
    let bytes = bytes.strip_prefix(b"\xEF\xBB\xBF").unwrap_or(&bytes);
    serde_json::from_slice(bytes).map_err(|e| format!("{} isn't valid JSON: {e}", path.display()))
}

fn run(args: &Args) -> Result<bool, String> {
    if args.selftest {
        selftest(&args.db, &args.key)?;
        println!(
            "PASS: a scan, a finding, a snapshot and a fix came back unchanged, and the database file doesn't show them."
        );
        return Ok(true);
    }
    let listing = args.list_scans || args.list_findings || args.list_snapshots;
    if !listing && args.import_scan.is_none() && args.import_findings.is_none() {
        return Ok(false);
    }
    let mut cache = Cache::open(&args.db, &args.key)?;
    if let Some(path) = &args.import_scan {
        let id = cache.write_scan(&read_json(path)?, args.source_version.as_deref())?;
        println!("Imported scan from {} as scan id {id}", path.display());
    }
    if let Some(path) = &args.import_findings {
        let data = read_json(path)?;
        let findings = data["findings"].as_array().or(data.as_array());
        let findings = findings.ok_or_else(|| format!("{} holds no list of findings", path.display()))?;
        let count = cache.write_findings(findings, args.scan_id)?;
        let link = args.scan_id.map_or("(no scan id given)".into(), |id| format!("linked to scan id {id}"));
        println!("Imported {count} finding(s) from {} {link}", path.display());
    }
    if args.list_scans {
        let scans = cache.scans(args.limit)?;
        if scans.is_empty() {
            println!("No scans yet.");
        }
        for s in scans {
            println!(
                "[{}] {}  source={}  local_ip={}  gateway={}",
                s.id,
                s.scanned_at,
                s.source_version.as_deref().unwrap_or("-"),
                text(&s.discovery["local_ip"]),
                text(&s.discovery["gateway"])
            );
        }
    }
    if args.list_findings {
        let findings = cache.findings(&FindingFilter {
            scan_id: args.scan_id,
            severity: args.severity.as_deref(),
            category: args.category.as_deref(),
            ..Default::default()
        })?;
        if findings.is_empty() {
            println!("No findings match.");
        }
        for f in findings {
            println!(
                "[{:<8}] scan={} {:<10} {:<15} {}  (id {})",
                text(&f["severity"]).to_uppercase(),
                f["scan_id"].as_i64().map_or("-".into(), |id| id.to_string()),
                text(&f["category"]),
                text(&f["target"]),
                text(&f["summary"]),
                text(&f["finding_id"])
            );
        }
    }
    if args.list_snapshots {
        let snapshots = cache.snapshots(args.target.as_deref(), None, args.limit)?;
        if snapshots.is_empty() {
            println!("No snapshots match.");
        }
        for s in snapshots {
            println!(
                "[{}] {}  {:<24} target={:<12} scan={:<4} {}",
                s.id,
                s.created_at,
                s.snapshot_type,
                s.target,
                s.source_scan_id.map_or("-".into(), |id| id.to_string()),
                s.restored_at.map_or("not restored".into(), |t| format!("restored {t}"))
            );
        }
    }
    Ok(true)
}

fn main() -> ExitCode {
    let args = Args::parse();
    match run(&args) {
        Ok(did_something) => {
            if !did_something {
                let _ = Args::command().print_help();
            }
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

    /// Fresh paths, removed afterwards.
    struct Temp(PathBuf);
    impl Temp {
        fn new(name: &str) -> Temp {
            // A3 loads this file twice, so the tests run twice at the same time.
            let copy = module_path!().replace("::", "-");
            let dir = std::env::temp_dir().join(format!("a6-{}-{copy}-{name}", std::process::id()));
            std::fs::create_dir_all(&dir).unwrap();
            Temp(dir)
        }
        fn paths(&self) -> (PathBuf, PathBuf) {
            (self.0.join("c.db"), self.0.join("c.key"))
        }
    }
    impl Drop for Temp {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn a_running_fix_can_note_how_far_it_is() {
        let t = Temp::new("note");
        let (db, key) = t.paths();
        let cache = Cache::open(&db, &key).unwrap();
        let id = cache.start_fix("f", "r", "restart_router", "started", &json!({"phase": "signing_in"})).unwrap();
        let before = cache.fixes(None, 1).unwrap().pop().unwrap();
        cache.note_fix(id, &json!({"phase": "sending"})).unwrap();
        let after = cache.fixes(None, 1).unwrap().pop().unwrap();
        assert_eq!(after.details["phase"], "sending");
        assert_eq!((after.status, after.started_at, after.finished_at), (before.status, before.started_at, None));
        assert!(cache.note_fix(id + 1, &json!({})).is_err(), "there's no such fix");
        cache.finish_fix(id, "fixed", &json!({"phase": "done"})).unwrap();
        assert!(cache.note_fix(id, &json!({})).is_err(), "it's over");
        assert_eq!(cache.fixes(None, 1).unwrap()[0].details["phase"], "done");
    }

    #[test]
    fn selftest_passes_and_cleans_up() {
        let t = Temp::new("selftest");
        let (db, key) = t.paths();
        selftest(&db, &key).unwrap();
        assert!(!db.exists() && !key.exists());
    }

    #[test]
    fn wrong_or_missing_key_is_reported() {
        let t = Temp::new("key");
        let (db, key) = t.paths();
        Cache::open(&db, &key).unwrap().write_scan(&json!({"a": 1}), None).unwrap();
        std::fs::write(&key, Fernet::generate_key()).unwrap();
        let error = Cache::open(&db, &key).unwrap().scans(1).err().unwrap();
        assert!(error.contains("wrong key file"), "{error}");
        std::fs::remove_file(&key).unwrap();
        assert!(Cache::open(&db, &key).err().unwrap().contains("missing"));
        assert!(!key.exists(), "no new key may be made for an existing database");
    }

    /// A phone or computer whose clock was two hours ahead, and was then set right.
    #[test]
    fn what_was_saved_with_a_fast_clock_stays_readable() {
        let t = Temp::new("clock");
        let (db, key) = t.paths();
        let cache = Cache::open(&db, &key).unwrap();
        cache.start_fix("f", "clock_not_synced", "visit_date", "started", &json!({"what": "x"})).unwrap();
        let later = chrono::Utc::now().timestamp() as u64 + 7200;
        let from_the_future = cache.fernet.encrypt_at_time(br#"{"what": "x"}"#, later).into_bytes();
        cache.conn.execute("UPDATE fixes SET payload = ?1", [from_the_future]).unwrap();
        assert_eq!(cache.fixes(None, 9).unwrap()[0].details["what"], "x");
        drop(cache);
        let (cache, moved) = Cache::open_or_replace(&db, &key).unwrap();
        assert!(moved.is_none() && cache.fixes(None, 9).unwrap().len() == 1, "nothing is damaged");
        // A wrong key is still noticed.
        assert!(unlock(&Fernet::new(&Fernet::generate_key()).unwrap(), &cache.fernet.encrypt(b"x")).is_none());
    }

    #[test]
    fn opens_a_v0_2_0_database() {
        let t = Temp::new("old");
        let (db, key) = t.paths();
        std::fs::write(&key, Fernet::generate_key()).unwrap();
        let old = connect(&db).unwrap();
        old.execute_batch(&TABLES.replace("    source_scan_id INTEGER REFERENCES scans(id),\n", "")).unwrap();
        drop(old);
        let cache = Cache::open(&db, &key).unwrap();
        let id = cache.write_snapshot("x", "y", &json!({}), None, None).unwrap();
        assert_eq!(cache.snapshot(id).unwrap().unwrap().source_scan_id, None);
        cache.mark_snapshot_restored(id).unwrap();
        assert!(cache.snapshots(Some("x"), None, 5).unwrap()[0].restored_at.is_some());
        assert!(cache.snapshots(Some("z"), None, 5).unwrap().is_empty());
    }

    #[test]
    fn json_is_ascii_and_round_trips() {
        let value = json!({"ssid": "شبكة 📶", "x": 1.0});
        let text = to_ascii_json(&value);
        assert!(text.is_ascii());
        assert_eq!(serde_json::from_str::<Value>(&text).unwrap(), value);
    }

    fn finding() -> Value {
        json!({"finding_id": "f", "rule_id": "r", "category": "c", "severity": "info", "fix_classification": "auto-fix",
               "detected_at": "x", "target": "t", "summary": "s", "detail": "d", "evidence": {}})
    }

    /// One row of everything, twice.
    fn fill(cache: &mut Cache) {
        for i in 0..2 {
            let scan = cache.write_scan(&json!({"n": i, "pad": "x".repeat(3000)}), None).unwrap();
            cache.write_findings(&[finding()], Some(scan)).unwrap();
            cache.write_report(scan, "v", &json!({"n": i})).unwrap();
            cache.write_answer(scan, "q", Some("a")).unwrap();
            cache.write_verdict(scan, "v", &json!({"n": i})).unwrap();
            cache.write_snapshot("t", "k", &json!({"n": i}), Some("why"), Some(scan)).unwrap();
            cache.start_fix("f", "r", "a", "fixed", &json!({"n": i})).unwrap();
            cache.write_advice(scan, "v", &json!({"n": i})).unwrap();
            cache.write_case(None, "open", &json!({"n": i})).unwrap();
            cache.write_library(i + 1, b"signed", Some(i)).unwrap();
            cache.keep(["share", "sync"][i as usize], &json!({"n": i})).unwrap();
        }
    }

    fn read_all(cache: &Cache) -> Result<usize, String> {
        let scans = cache.scans(99)?;
        let reports: Vec<_> = scans.iter().map(|s| cache.report(s.id)).collect::<Result<_, _>>()?;
        let answers: Vec<_> = scans.iter().map(|s| cache.answers(s.id)).collect::<Result<_, _>>()?;
        let verdicts: Vec<_> = scans.iter().map(|s| cache.verdict(s.id)).collect::<Result<_, _>>()?;
        let advice: Vec<_> = scans.iter().map(|s| cache.advice(s.id)).collect::<Result<_, _>>()?;
        let kept: Vec<_> = ["share", "sync"].iter().map(|name| cache.kept(name)).collect::<Result<_, _>>()?;
        Ok(scans.len()
            + reports.iter().flatten().count()
            + answers.iter().map(|a| a.as_object().unwrap().len()).sum::<usize>()
            + verdicts.iter().flatten().count()
            + advice.iter().flatten().count()
            + cache.cases(None, 99)?.len()
            + cache.libraries()?.len()
            + kept.iter().flatten().count()
            + cache.findings(&FindingFilter::default())?.len()
            + cache.fixes(None, 99)?.len()
            + cache.snapshots(None, None, 99)?.len())
    }

    #[test]
    fn a_cut_off_database_is_set_aside() {
        let t = Temp::new("cut");
        let (db, key) = t.paths();
        fill(&mut Cache::open(&db, &key).unwrap());
        let (good_db, good_key) = (std::fs::read(&db).unwrap(), std::fs::read(&key).unwrap());
        for part in 0..12 {
            // From just the first bytes to one byte short.
            let len = if part == 0 { 50 } else { good_db.len() * part / 11 - 1 };
            std::fs::write(&db, &good_db[..len]).unwrap();
            std::fs::write(&key, &good_key).unwrap();
            let (cache, moved) = Cache::open_or_replace(&db, &key).unwrap_or_else(|e| panic!("{len} bytes: {e}"));
            // Only the last byte may be missed, and only if nothing was in it.
            let Some(moved) = moved else {
                assert!(part == 11 && read_all(&cache) == Ok(22), "{len} of {} bytes went unnoticed", good_db.len());
                continue;
            };
            assert_eq!(read_all(&cache), Ok(0));
            assert_eq!(std::fs::read(moved.join("c.db")).unwrap(), &good_db[..len], "the old file is kept");
        }
    }

    /// Whatever is wrong with the key file, the app has to start again.
    #[test]
    fn a_damaged_key_is_set_aside() {
        for (i, bad) in [&b""[..], b"\n", b"short", &[0; 44], &[0xFF; 44], "\u{634}".as_bytes()].iter().enumerate() {
            let t = Temp::new(&format!("badkey{i}"));
            let (db, key) = t.paths();
            fill(&mut Cache::open(&db, &key).unwrap());
            std::fs::write(&key, bad).unwrap();
            let result = Cache::open_or_replace(&db, &key);
            let (cache, moved) = result.unwrap_or_else(|e| panic!("with the key {bad:?} the app can't start: {e}"));
            assert!(moved.is_some() && read_all(&cache) == Ok(0));
        }
    }

    /// The check at the start must not call a cache fine that can't be read later.
    #[test]
    fn a_damaged_row_is_found_at_the_start() {
        let mut blocked = Vec::new();
        let new = ["advice", "cases", "libraries", "kept"];
        for table in
            ["scans", "findings", "reports", "snapshots", "fixes", "answers", "verdicts"].into_iter().chain(new)
        {
            for row in 1..=2 {
                let t = Temp::new(&format!("row-{table}{row}"));
                let (db, key) = t.paths();
                fill(&mut Cache::open(&db, &key).unwrap());
                // The row's own number, whatever its column is called.
                let damage = format!("UPDATE {table} SET payload = zeroblob(100) WHERE rowid = {row}");
                assert_eq!(connect(&db).unwrap().execute(&damage, []).unwrap(), 1);
                let (cache, _) = Cache::open_or_replace(&db, &key).unwrap();
                if read_all(&cache).is_err() {
                    blocked.push(format!("{table} {row}"));
                }
            }
        }
        assert!(
            blocked.is_empty(),
            "damage in these rows (1 = old, 2 = new) isn't noticed and now blocks: {blocked:?}"
        );
    }

    #[test]
    fn random_damage_never_blocks_the_start() {
        let t = Temp::new("random");
        let (db, key) = t.paths();
        fill(&mut Cache::open(&db, &key).unwrap());
        let (good_db, good_key) = (std::fs::read(&db).unwrap(), std::fs::read(&key).unwrap());
        let mut seed = 77u64;
        for round in 0..40 {
            let mut bytes = good_db.clone();
            for _ in 0..300 {
                seed = seed.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
                // The first page (tables, layout) only in every other round.
                let from = if round % 2 == 0 { 0 } else { 4096 };
                let at = from + (seed >> 20) as usize % (bytes.len() - from);
                bytes[at] = (seed >> 8) as u8;
            }
            std::fs::write(&db, bytes).unwrap();
            std::fs::write(&key, &good_key).unwrap();
            if let Err(e) = Cache::open_or_replace(&db, &key) {
                panic!("round {round}: the app can't start: {e}");
            }
        }
    }

    #[test]
    fn opens_a_v0_5_0_database_and_older() {
        let t = Temp::new("older");
        let (db, key) = t.paths();
        fill(&mut Cache::open(&db, &key).unwrap());
        for missing in ["kept", "advice", "libraries", "cases", "verdicts", "answers", "reports", "fixes"] {
            connect(&db).unwrap().execute_batch(&format!("DROP TABLE {missing}")).unwrap();
            let (cache, moved) = Cache::open_or_replace(&db, &key).unwrap();
            assert!(moved.is_none() && cache.scans(9).unwrap().len() == 2);
            let latest = cache.scans(1).unwrap()[0].id;
            cache.write_report(latest, "v", &json!({})).unwrap();
            cache.start_fix("f", "r", "a", "fixed", &json!({})).unwrap();
            cache.write_answer(latest, "q", Some("b")).unwrap();
            cache.write_verdict(latest, "v", &json!({})).unwrap();
            cache.write_case(None, "open", &json!({})).unwrap();
            cache.write_library(9, b"x", Some(2)).unwrap();
            cache.write_advice(latest, "v", &json!({})).unwrap();
            cache.keep("share", &json!({})).unwrap();
            assert!(read_all(&cache).is_ok());
        }
    }

    #[test]
    fn answers_and_verdicts_go_with_their_scan() {
        let t = Temp::new("answers");
        let (db, key) = t.paths();
        let mut cache = Cache::open(&db, &key).unwrap();
        fill(&mut cache);
        let ids: Vec<i64> = cache.scan_times(9).unwrap().iter().map(|(id, _)| *id).collect();
        assert_eq!(cache.answers(ids[0]).unwrap(), json!({"q": "a"}));
        assert_eq!((cache.answers(99).unwrap(), cache.verdict(99).unwrap()), (json!({}), None));
        assert_eq!(cache.remove_old_scans(1).unwrap(), 1);
        assert_eq!((cache.answers(ids[1]).unwrap(), cache.verdict(ids[1]).unwrap()), (json!({}), None));
        assert_eq!(
            (cache.answers(ids[0]).unwrap(), cache.verdict(ids[0]).unwrap().is_some()),
            (json!({"q": "a"}), true)
        );
        cache.write_answer(ids[0], "q", None).unwrap();
        cache.write_verdict(ids[0], "v", &Value::Null).unwrap();
        assert_eq!((cache.answers(ids[0]).unwrap(), cache.verdict(ids[0]).unwrap()), (json!({}), None));
    }

    #[test]
    fn an_advice_goes_with_its_scan() {
        let t = Temp::new("advice");
        let (db, key) = t.paths();
        let mut cache = Cache::open(&db, &key).unwrap();
        fill(&mut cache);
        cache.write_advice(2, "v", &json!({"state": "done"})).unwrap();
        assert_eq!(cache.advice(2).unwrap(), Some(json!({"state": "done"})), "the newer one counts");
        assert!(cache.write_advice(99, "v", &json!({})).is_err(), "there's no such scan");
        assert_eq!(cache.advice(99).unwrap(), None);
        assert_eq!(cache.remove_old_scans(1).unwrap(), 1);
        assert_eq!((cache.advice(1).unwrap(), cache.advice(2).unwrap().is_some()), (None, true));
        // What doesn't belong to a scan stays.
        assert_eq!((cache.cases(None, 9).unwrap().len(), cache.libraries().unwrap().len()), (2, 2));
    }

    #[test]
    fn a_case_goes_through_its_states() {
        let t = Temp::new("cases");
        let (db, key) = t.paths();
        let cache = Cache::open(&db, &key).unwrap();
        let first = cache.write_case(None, "open", &json!({"n": 1})).unwrap();
        let second = cache.write_case(None, "open", &json!({"n": 2})).unwrap();
        let opened = cache.cases(None, 9).unwrap().pop().unwrap().opened_at;
        assert_eq!(cache.write_case(Some(first), "waiting", &json!({"n": 3})).unwrap(), first);
        let ids = |state| cache.cases(state, 9).unwrap().iter().map(|case| case.id).collect::<Vec<_>>();
        assert_eq!((ids(None), ids(Some("open")), ids(Some("sent"))), (vec![second, first], vec![second], vec![]));
        let case = cache.cases(Some("waiting"), 9).unwrap().pop().unwrap();
        assert_eq!((case.payload, &case.state[..], &case.opened_at), (json!({"n": 3}), "waiting", &opened));
        assert!(case.changed_at >= opened);
        assert_eq!(cache.cases(None, 1).unwrap().len(), 1);
        // Neither a state nor a case that doesn't exist.
        assert!(cache.write_case(None, "lost", &json!({})).is_err());
        assert!(cache.write_case(Some(99), "open", &json!({})).is_err());
        assert_eq!(cache.cases(None, 9).unwrap().len(), 2);
    }

    #[test]
    fn only_the_newest_cases_that_are_over_stay() {
        let t = Temp::new("over");
        let (db, key) = t.paths();
        let cache = Cache::open(&db, &key).unwrap();
        for state in CASE_STATES {
            for n in 0..KEEP_CASES + 3 {
                cache.write_case(None, state, &json!({"n": n})).unwrap();
            }
        }
        for state in CASE_STATES {
            let left = cache.cases(Some(state), 99).unwrap();
            let expected = if CASE_OVER.contains(&state) { KEEP_CASES } else { KEEP_CASES + 3 };
            assert_eq!((left.len() as u32, &left[0].payload["n"]), (expected, &json!(KEEP_CASES + 2)), "{state}");
        }
    }

    #[test]
    fn a_library_and_its_second_choice_are_kept_as_they_came() {
        let t = Temp::new("libraries");
        let (db, key) = t.paths();
        let cache = Cache::open(&db, &key).unwrap();
        assert_eq!(cache.libraries().unwrap(), []);
        // Any bytes, also such that are no text.
        cache.write_library(4, b"four", None).unwrap();
        cache.write_library(6, &[0, 255, 10], Some(4)).unwrap();
        cache.write_library(5, b"five", Some(6)).unwrap();
        assert_eq!(cache.libraries().unwrap(), [(6, vec![0, 255, 10]), (5, b"five".to_vec())]);
        cache.write_library(5, b"again", Some(6)).unwrap();
        cache.write_library(u32::MAX, b"last", Some(6)).unwrap();
        assert_eq!(cache.libraries().unwrap(), [(u32::MAX, b"last".to_vec()), (6, vec![0, 255, 10])]);
        // One with a lower number can be the only one that still counts.
        cache.write_library(7, b"seven", None).unwrap();
        assert_eq!(cache.libraries().unwrap(), [(7, b"seven".to_vec())]);
    }

    #[test]
    fn a_kept_value_takes_the_place_of_the_last_one() {
        let t = Temp::new("kept");
        let (db, key) = t.paths();
        let cache = Cache::open(&db, &key).unwrap();
        assert_eq!(cache.kept("share").unwrap(), None);
        cache.keep("share", &json!({"yes": false})).unwrap();
        cache.keep("sync", &json!({"last_try": "x"})).unwrap();
        cache.keep("share", &json!({"yes": true, "text": 1})).unwrap();
        drop(cache);
        let cache = Cache::open(&db, &key).unwrap();
        assert_eq!(cache.kept("share").unwrap(), Some(json!({"yes": true, "text": 1})));
        assert_eq!(cache.kept("sync").unwrap(), Some(json!({"last_try": "x"})));
    }

    /// The first start, with a double click.
    #[test]
    fn many_first_starts_at_once() {
        if module_path!().matches("::").count() > 1 {
            return;
        }
        for round in 0..15 {
            let t = Temp::new(&format!("first{round}"));
            let (db, key) = t.paths();
            let start = std::sync::Barrier::new(6);
            let results: Vec<Result<bool, String>> = std::thread::scope(|s| {
                let open = || {
                    start.wait();
                    let (cache, moved) = Cache::open_or_replace(&db, &key)?;
                    cache.write_scan(&json!({}), None)?;
                    Ok(moved.is_none())
                };
                let all: Vec<_> = (0..6).map(|_| s.spawn(open)).collect();
                all.into_iter().map(|t| t.join().unwrap()).collect()
            });
            assert!(
                results.iter().all(|r| *r == Ok(true)),
                "round {round}, (opened a new cache as it should): {results:?}"
            );
            assert_eq!(Cache::open(&db, &key).unwrap().scans(99).map(|s| s.len()), Ok(6));
        }
    }

    #[test]
    fn writes_from_several_programs_all_arrive() {
        if module_path!().matches("::").count() > 1 {
            return; // Slow, so not in every program that has this file.
        }
        let t = Temp::new("parallel");
        let (db, key) = t.paths();
        drop(Cache::open(&db, &key).unwrap());
        std::thread::scope(|s| {
            for _ in 0..4 {
                s.spawn(|| {
                    for _ in 0..8 {
                        let mut cache = Cache::open(&db, &key).unwrap();
                        let scan = cache.write_scan(&json!({}), None).unwrap();
                        cache.write_findings(&[finding(), finding()], Some(scan)).unwrap();
                        let fix = cache.start_fix("f", "r", "a", "started", &json!({})).unwrap();
                        cache.finish_fix(fix, "fixed", &json!({"scan": scan})).unwrap();
                    }
                });
            }
        });
        let cache = Cache::open(&db, &key).unwrap();
        assert_eq!((cache.scans(999).unwrap().len(), cache.fixes(None, 999).unwrap().len()), (32, 32));
        assert_eq!(cache.findings(&FindingFilter::default()).unwrap().len(), 64);
    }

    /// Damaged isn't the same as busy: nothing may be moved then.
    #[test]
    fn a_busy_or_unusable_database_is_left_alone() {
        if module_path!().matches("::").count() > 1 {
            return; // Slow, so not in every program that has this file.
        }
        let t = Temp::new("busy");
        let (db, key) = t.paths();
        fill(&mut Cache::open(&db, &key).unwrap());
        let other = connect(&db).unwrap();
        other.execute_batch("BEGIN EXCLUSIVE").unwrap();
        assert!(Cache::open_or_replace(&db, &key).err().unwrap().contains("locked"));
        other.execute_batch("COMMIT").unwrap();
        assert!(Cache::open_or_replace(&db, &key).unwrap().1.is_none());
        // A folder where the database should be.
        assert!(Cache::open_or_replace(&t.0, &key).is_err() && t.0.exists());
    }

    /// A disk that is full or a file that is read-only gets better by itself.
    #[test]
    fn only_damage_is_called_damage() {
        let error = |code| rusqlite::Error::SqliteFailure(rusqlite::ffi::Error::new(code), None);
        for code in [3, 5, 6, 8, 10, 13, 14] {
            assert!(!is_damage(&error(code)), "{code}");
        }
        for code in [11, 26] {
            assert!(is_damage(&error(code)), "{code}");
        }
    }

    #[test]
    fn a_scan_is_never_saved_without_its_findings() {
        let t = Temp::new("both");
        let (db, key) = t.paths();
        let mut cache = Cache::open(&db, &key).unwrap();
        let id = cache.write_check(&json!({"a": 1}), Some("v"), &[finding()]).unwrap();
        let filter = FindingFilter { scan_id: Some(id), ..Default::default() };
        assert_eq!((cache.scans(9).unwrap().len(), cache.findings(&filter).unwrap().len()), (1, 1));
        cache.conn.execute_batch("DROP TABLE findings").unwrap();
        assert!(cache.write_check(&json!({}), None, &[finding()]).is_err());
        assert_eq!(cache.scans(9).unwrap().len(), 1);
    }
}
