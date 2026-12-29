//! Writes a scan into the encrypted local cache, in exactly the format of
//! `a6_encrypted_cache_v0.3.0.py`, so the Python A2 and A4 can read it.
//! Only the part A1 needs; A6 itself is still the Python module.

use std::io::Write;
use std::path::Path;
use std::time::Duration;

// Copied from A6 v0.3.0. Every statement is "IF NOT EXISTS", so it makes no
// difference which program creates the database.
const SCHEMA: &str = "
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
CREATE INDEX IF NOT EXISTS idx_findings_scan_id ON findings(scan_id);
CREATE INDEX IF NOT EXISTS idx_findings_severity ON findings(severity);
CREATE INDEX IF NOT EXISTS idx_findings_category ON findings(category);
CREATE INDEX IF NOT EXISTS idx_findings_finding_id ON findings(finding_id);
CREATE TABLE IF NOT EXISTS snapshots (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    created_at TEXT NOT NULL,
    target TEXT NOT NULL,
    snapshot_type TEXT NOT NULL,
    restored_at TEXT,
    source_scan_id INTEGER REFERENCES scans(id),
    payload BLOB NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_snapshots_target ON snapshots(target);
CREATE INDEX IF NOT EXISTS idx_snapshots_type ON snapshots(snapshot_type);
CREATE INDEX IF NOT EXISTS idx_snapshots_source_scan_id ON snapshots(source_scan_id);
";

/// Reads the key, or creates one only its owner can read (Windows has no
/// such file permission -- a known gap, see the guide).
fn load_or_create_key(path: &Path) -> Result<String, String> {
    let fail = |e: std::io::Error| format!("key file {}: {e}", path.display());
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
    match options.open(path) {
        Ok(mut file) => {
            let key = fernet::Fernet::generate_key();
            file.write_all(key.as_bytes()).map_err(fail)?;
            Ok(key)
        }
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
            std::fs::read_to_string(path).map(|k| k.trim().to_string()).map_err(fail)
        }
        Err(e) => Err(fail(e)),
    }
}

/// Stores one scan and returns its id.
pub fn write_scan(scan_json: &str, source: &str, db: &Path, key: &Path) -> Result<i64, String> {
    let fernet = fernet::Fernet::new(&load_or_create_key(key)?)
        .ok_or_else(|| format!("{} doesn't hold a valid key", key.display()))?;
    let store = || -> rusqlite::Result<i64> {
        let conn = rusqlite::Connection::open(db)?;
        conn.busy_timeout(Duration::from_secs(5))?;
        conn.execute_batch(SCHEMA)?;
        conn.execute(
            // Same shape as Python's datetime.now(timezone.utc).isoformat().
            "INSERT INTO scans (scanned_at, source_version, payload)
             VALUES (strftime('%Y-%m-%dT%H:%M:%f', 'now') || '000+00:00', ?1, ?2)",
            (source, fernet.encrypt(scan_json.as_bytes()).into_bytes()),
        )?;
        Ok(conn.last_insert_rowid())
    };
    store().map_err(|e| format!("database {}: {e}", db.display()))
}
