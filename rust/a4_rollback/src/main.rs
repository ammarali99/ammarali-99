use a1_discovery::util::Os;
use a4_rollback::{Outcome, actions, baseline, compare, diff::Difference, rollback, verify_and_rollback};
use a6_cache::{Cache, DEFAULT_DB, DEFAULT_KEY};
use clap::{CommandFactory, Parser};
use std::path::PathBuf;
use std::process::ExitCode;

/// Offline snapshot/rollback manager (Module A4): compares this computer's settings with a saved scan and puts back
/// what changed
#[derive(Parser)]
#[command(version)]
struct Args {
    /// Show what changed since the saved scan, without changing anything
    #[arg(long)]
    diff: bool,
    /// Put back everything that changed since the saved scan
    #[arg(long)]
    rollback: bool,
    /// With --rollback, show what would be put back without changing anything
    #[arg(long, requires = "rollback")]
    dry_run: bool,
    /// Compare with this scan instead of the latest
    #[arg(long, value_name = "ID")]
    scan_id: Option<i64>,
    /// Check the internet connection, and roll back if it's down
    #[arg(long)]
    verify_and_rollback: bool,
    /// Switch off the Windows Firewall rule this A2 finding blamed
    #[arg(long, value_name = "FINDING_ID")]
    fix_firewall_finding: Option<String>,
    /// Clear the DNS cache
    #[arg(long)]
    flush_dns_cache: bool,
    /// Set the clock from the internet now
    #[arg(long)]
    sync_clock: bool,
    /// List past rollbacks
    #[arg(long)]
    list_events: bool,
    /// Cache database path
    #[arg(long, value_name = "PATH", default_value = DEFAULT_DB)]
    cache_db: PathBuf,
    /// Cache key file path
    #[arg(long, value_name = "PATH", default_value = DEFAULT_KEY)]
    cache_key: PathBuf,
}

fn print_differences(differences: &[Difference], not_compared: &[String]) {
    for problem in not_compared {
        println!("  ! not compared, because it can't be read now -- {problem}");
    }
    if differences.is_empty() {
        println!("No differences from the baseline scan.");
    }
    for d in differences {
        let tag = d.action.map(|a| format!(" [{a}]")).unwrap_or_default();
        println!("  {:<20} {:<14} baseline={} current={}{tag}", d.category, d.target, d.baseline, d.current);
        if let Some(note) = &d.note {
            println!("    ! {note}");
        }
        if let Some(message) = d.message.as_ref().filter(|_| d.action == Some("failed")) {
            println!("    ! {message}");
        }
    }
    let switched_on =
        |d: &Difference| d.category == "interface_admin_state" && d.action == Some("reverted") && d.baseline == true;
    if differences.iter().any(switched_on) {
        println!(
            "  An adapter was switched back on. Its other settings couldn't be read while it was off, so run --diff \
             again in a minute."
        );
    }
}

/// Returns whether everything asked for worked.
fn run(args: &Args) -> Result<bool, String> {
    let os = Os::current();
    let one_off = args.flush_dns_cache || args.sync_clock || args.fix_firewall_finding.is_some();
    if !(args.diff || args.rollback || args.verify_and_rollback || args.list_events || one_off) {
        let _ = Args::command().print_help();
        return Ok(true);
    }
    let cache = Cache::open(&args.cache_db, &args.cache_key)?;
    let mut ok = true;
    if args.diff {
        let result = compare(os, baseline(&cache, args.scan_id)?);
        println!("Diff against scan id {} (scanned_at={}):", result.scan.id, result.scan.scanned_at);
        print_differences(&result.differences, &result.not_compared);
    }
    if args.rollback {
        let result = rollback(os, &cache, baseline(&cache, args.scan_id)?, args.dry_run);
        println!("{} against scan id {}:", if args.dry_run { "Dry run" } else { "Rollback" }, result.scan.id);
        print_differences(&result.differences, &result.not_compared);
        ok &= result.differences.iter().all(|d| d.action != Some("failed"));
    }
    if args.verify_and_rollback {
        let verdict = verify_and_rollback(os, &cache, args.scan_id)?;
        println!("{}", verdict.message);
        if let Some(result) = verdict.rollback {
            print_differences(&result.differences, &result.not_compared);
            ok &= result.differences.iter().all(|d| d.action != Some("failed"));
        }
    }
    let mut report = |outcome: Outcome| match outcome {
        Ok(message) => println!("{message}"),
        Err(message) => {
            println!("! {message}");
            ok = false;
        }
    };
    if let Some(id) = &args.fix_firewall_finding {
        report(actions::fix_firewall_finding(os, &cache, id));
    }
    if args.flush_dns_cache {
        report(actions::flush_dns_cache(os, &cache));
    }
    if args.sync_clock {
        report(actions::sync_clock(os, &cache));
    }
    if args.list_events {
        let events = cache.snapshots(None, Some("rollback_event"), 50)?;
        if events.is_empty() {
            println!("No rollback events yet.");
        }
        for e in events {
            let differences = e.state["differences"].as_array().map_or(&[][..], Vec::as_slice);
            let count = |action| differences.iter().filter(|d| d["action"] == action).count();
            println!(
                "[{}] {}  scan={}  {} difference(s), {} reverted, {} failed{}",
                e.id,
                e.created_at,
                e.source_scan_id.map_or("-".into(), |id| id.to_string()),
                differences.len(),
                count("reverted"),
                count("failed"),
                if e.state["dry_run"] == true { " (dry run)" } else { "" }
            );
        }
    }
    Ok(ok)
}

fn main() -> ExitCode {
    match run(&Args::parse()) {
        Ok(true) => ExitCode::SUCCESS,
        Ok(false) => ExitCode::FAILURE,
        Err(e) => {
            eprintln!("Error: {e}");
            ExitCode::FAILURE
        }
    }
}
