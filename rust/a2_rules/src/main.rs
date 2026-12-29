use a2_rules::{SEVERITIES, evaluate};
use a6_cache::{Cache, DEFAULT_DB, DEFAULT_KEY, to_ascii_json};
use clap::Parser;
use serde_json::{Value, json};
use std::io::{IsTerminal, Read};
use std::path::PathBuf;
use std::process::ExitCode;

/// Offline rule engine (Module A2): reads an A1 scan and flags known issues
#[derive(Parser)]
#[command(version)]
struct Args {
    /// A1's --json export. Without it, reads from another program's output
    #[arg(long, value_name = "PATH", conflicts_with = "cache")]
    input: Option<String>,
    /// Export findings as JSON: to a file if a path is given, otherwise to the screen
    #[arg(long, value_name = "PATH", num_args = 0..=1, default_missing_value = "-")]
    json: Option<String>,
    /// Judge the latest scan in the encrypted cache (A6) and save the findings there
    #[arg(long)]
    cache: bool,
    /// Cache database path
    #[arg(long, value_name = "PATH", default_value = DEFAULT_DB)]
    cache_db: PathBuf,
    /// Cache key file path
    #[arg(long, value_name = "PATH", default_value = DEFAULT_KEY)]
    cache_key: PathBuf,
    /// With --cache, judge this scan instead of the latest
    #[arg(long, value_name = "ID", requires = "cache")]
    cache_scan_id: Option<i64>,
}

fn load_input(path: Option<&str>) -> Result<Value, String> {
    let mut bytes = Vec::new();
    match path {
        None if std::io::stdin().is_terminal() => {
            // Waiting for input here would look like the program had frozen.
            return Err("No scan given. Use --cache to judge the latest saved scan, or --input scan.json.".into());
        }
        None | Some("-") => {
            std::io::stdin().read_to_end(&mut bytes).map_err(|e| format!("could not read the input: {e}"))?;
        }
        Some(path) => bytes = std::fs::read(path).map_err(|e| format!("could not read {path}: {e}"))?,
    }
    let bytes = bytes.strip_prefix(b"\xEF\xBB\xBF").unwrap_or(&bytes);
    serde_json::from_slice(bytes).map_err(|e| format!("Input was not valid JSON: {e}"))
}

fn load_cached(args: &Args) -> Result<(Cache, i64, Value), String> {
    let cache = Cache::open(&args.cache_db, &args.cache_key)?;
    let scan = match args.cache_scan_id {
        Some(id) => cache.scan(id)?.ok_or_else(|| format!("the cache has no scan with id {id}.")),
        None => cache.scans(1)?.pop().ok_or_else(|| "the cache has no scans yet -- run A1 with --cache first.".into()),
    }?;
    Ok((cache, scan.id, scan.discovery))
}

fn print_findings(findings: &[Value], errors: &[String]) {
    if !errors.is_empty() {
        println!("Rule engine errors:");
        for e in errors {
            println!("  ! {e}");
        }
        println!();
    }
    if findings.is_empty() {
        println!("No issues found.");
        return;
    }
    let show = |f: &Value, key: &str| f[key].as_str().unwrap_or("-").to_string();
    let mut counts = Vec::new();
    for severity in SEVERITIES {
        let group: Vec<&Value> = findings.iter().filter(|f| f["severity"] == severity).collect();
        for f in &group {
            println!(
                "[{:<8}] {:<10} {:<15} {}",
                severity.to_uppercase(),
                show(f, "category"),
                show(f, "target"),
                show(f, "summary")
            );
        }
        counts.push(format!("{} {severity}", group.len()));
    }
    println!("\n{} finding(s): {}", findings.len(), counts.join(", "));
}

fn run(args: &Args) -> Result<(), String> {
    let (mut cached, scan) = if args.cache {
        let (cache, id, scan) = load_cached(args).map_err(|e| format!("--cache: {e}"))?;
        (Some((cache, id)), scan)
    } else {
        (None, load_input(args.input.as_deref())?)
    };
    let (findings, errors) = evaluate(&scan);
    print_findings(&findings, &errors);

    // Try both outputs before reporting that either failed.
    let mut failed = Vec::new();
    if let Some((cache, id)) = &mut cached {
        match cache.write_findings(&findings, Some(*id)) {
            Ok(n) => println!("\nCached {n} finding(s) into A6, linked to scan id {id}"),
            Err(e) => failed.push(format!("--cache: failed to save the findings: {e}")),
        }
    }
    if let Some(path) = &args.json {
        let text = to_ascii_json(&json!({"findings": findings, "errors": errors}));
        if path == "-" {
            println!("\n{text}");
        } else {
            match std::fs::write(path, text) {
                Ok(()) => println!("\nWrote JSON results to {path}"),
                Err(e) => failed.push(format!("--json: could not write {path}: {e}")),
            }
        }
    }
    if failed.is_empty() { Ok(()) } else { Err(failed.join("\n")) }
}

fn main() -> ExitCode {
    match run(&Args::parse()) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("{e}");
            ExitCode::FAILURE
        }
    }
}
