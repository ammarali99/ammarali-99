use a6_cache::{Cache, DEFAULT_DB, DEFAULT_KEY, FindingFilter, selftest};
use clap::{CommandFactory, Parser};
use serde_json::Value;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

/// Offline encrypted cache (Module A6): stores scans, findings and rollback events
#[derive(Parser)]
#[command(version)]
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
            "PASS: a scan, a finding and a snapshot came back unchanged, and the database file doesn't show them."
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
