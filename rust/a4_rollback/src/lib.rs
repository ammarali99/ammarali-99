//! Module A4: compares this computer's network settings with a saved scan and
//! puts back what changed.
//!
//! A Rust port of `a4_snapshot_rollback_v0.4.0.py`. The baseline is any A1
//! scan in the A6 cache, so nothing has to be saved by hand beforehand. A1 is
//! used for reading the live settings, so both sides are read the same way.
//!
//! What it covers: adapter on/off, MTU, DNS servers, DHCP or fixed address,
//! Wi-Fi radio, added hosts-file lines, the system proxy, and Wi-Fi power
//! saving on Linux. Everything else A1 finds is an observation, not a setting.
//! This computer only: router settings need the Credential Manager first.
//!
//! VERSION: 0.5.0
//!
//! CHANGELOG
//! 0.5.0 -- First Rust version. After changing something it reads the setting
//!          again and reports failure if it didn't change. A changed fixed
//!          address is now noticed too. See rust/README.md for the rest.

pub mod actions;
pub mod diff;
pub mod settings;
#[cfg(windows)]
mod windows;

use a1_discovery::{local, probes, util::Os};
use a6_cache::{Cache, Scan};
use diff::{Difference, Live};
use serde_json::{Value, json};
use std::time::Duration;

/// The outcome of one change: what was done, or why it failed.
pub type Outcome = Result<String, String>;

pub struct Comparison {
    pub differences: Vec<Difference>,
    /// Settings that couldn't be read just now, so weren't compared.
    pub not_compared: Vec<String>,
    pub scan: Scan,
}

pub fn baseline(cache: &Cache, scan_id: Option<i64>) -> Result<Scan, String> {
    match scan_id {
        Some(id) => cache.scan(id)?.ok_or_else(|| format!("No scan with id {id} in the cache.")),
        None => cache.scans(1)?.pop().ok_or_else(|| "The cache has no scans yet -- run A1 with --cache first.".into()),
    }
}

/// Compares the live settings with a scan, without changing anything.
pub fn compare(os: Os, scan: Scan) -> Comparison {
    let live = Live::read(os);
    let (differences, not_compared) = diff::differences(os, &scan.discovery, &live);
    Comparison { differences, not_compared, scan }
}

/// Puts back every difference that can be. With `dry_run`, only marks them.
/// Either way the event is recorded in the cache.
pub fn rollback(os: Os, cache: &Cache, scan: Scan, dry_run: bool) -> Comparison {
    let mut result = compare(os, scan);
    for d in &mut result.differences {
        d.action = Some(match (d.revertible, dry_run) {
            (false, _) => "skipped-not-revertible",
            (true, true) => "skipped-dry-run",
            (true, false) => match settings::revert(os, d) {
                Ok(message) => {
                    d.message = Some(message);
                    "reverted"
                }
                Err(message) => {
                    d.message = Some(message);
                    "failed"
                }
            },
        });
    }
    if result.differences.iter().any(|d| d.message.is_some()) {
        check_applied(os, &result.scan.discovery, &mut result.differences);
    }
    let id = result.scan.id;
    let reason = format!("rollback against scan {id}{}", if dry_run { " (dry run)" } else { "" });
    let state = json!({"differences": result.differences, "dry_run": dry_run});
    if let Err(e) = cache.write_snapshot("rollback", "rollback_event", &state, Some(&reason), Some(id)) {
        eprintln!("! this rollback couldn't be recorded in the cache: {e}");
    }
    result
}

/// Reads the settings again: what a tool says about its own success isn't
/// proof. Some changes take a few seconds, so look more than once.
fn check_applied(os: Os, baseline: &Value, tried: &mut [Difference]) {
    for wait in [0, 1, 2, 4] {
        std::thread::sleep(Duration::from_secs(wait));
        let live = Live::read(os);
        let (still, _) = diff::differences(os, baseline, &live);
        let mut pending = false;
        for d in tried.iter_mut().filter(|d| d.message.is_some()) {
            if !live.can_read(d.category) {
                continue; // Can't check, so keep what the tool said.
            }
            let applied = !still.iter().any(|s| s.category == d.category && s.target == d.target);
            if applied {
                d.action = Some("reverted");
            } else if d.action == Some("reverted") || d.action == Some("unconfirmed") {
                d.action = Some("unconfirmed");
                pending = true;
            }
        }
        if !pending {
            return;
        }
    }
    for d in tried.iter_mut().filter(|d| d.action == Some("unconfirmed")) {
        d.action = Some("failed");
        let ran = d.message.take().unwrap_or_default();
        d.message = Some(format!("{ran}, but the setting still isn't back to what it was"));
    }
}

pub struct Verdict {
    pub message: String,
    /// Present only if a rollback was done.
    pub rollback: Option<Comparison>,
}

/// Rolls back if the internet can't be reached. Decided by a real connection,
/// not by pinging the router: many routers ignore ping while working fine.
pub fn verify_and_rollback(os: Os, cache: &Cache, scan_id: Option<i64>) -> Result<Verdict, String> {
    let scan = baseline(cache, scan_id)?;
    let (ip, _) = local::local_ip_and_subnet(os);
    let gateway = local::default_gateway(os, ip);
    let loss = probes::gateway_latency(os, gateway.as_deref())["loss_percent"].clone();
    if probes::internet_reachability()["reachable"] == true {
        let loss = if loss.is_null() { "unknown".into() } else { format!("{loss}%") };
        let message = format!("Still reachable (internet OK, gateway ping loss {loss}) -- no rollback needed.");
        return Ok(Verdict { message, rollback: None });
    }
    let result = rollback(os, cache, scan, false);
    let count = |action| result.differences.iter().filter(|d| d.action == Some(action)).count();
    let (reverted, failed) = (count("reverted"), count("failed"));
    let mut message =
        format!("Internet unreachable -- rolled back against scan {}: {reverted} reverted", result.scan.id);
    if failed > 0 {
        message += &format!(", {failed} FAILED");
    }
    if reverted + failed == 0 {
        message += " (nothing revertible was different)";
    }
    Ok(Verdict { message, rollback: Some(result) })
}
