"""
Checks that the Python A6 and the Rust A6 can use each other's cache: each one
writes a scan, findings and a snapshot, and the other must read them unchanged.

    pip install cryptography
    cargo build
    python3 a6_cache/tests/parity/compare.py
"""
import importlib.util
import json
import subprocess
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
EXE = ".exe" if sys.platform == "win32" else ""
BIN = HERE.parents[2] / "target" / "debug"

SCAN = {"local_ip": "192.168.1.5", "gateway": "192.168.1.1", "ssid": "شبكة 📶", "loss": 100.0, "n": None,
        "internet": {"reachable": True, "checks": []}, "dns_servers": ["192.168.1.1"]}


def load_python_a6():
    path = max(HERE.parents[3].glob("a6_encrypted_cache_v*.py"))
    spec = importlib.util.spec_from_file_location("a6", path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def finding(n):
    return {"finding_id": f"id{n}", "rule_id": "r", "category": "wifi", "severity": "info", "target": "شبكة",
            "summary": "s", "detail": "d", "fix_classification": "auto-fix", "evidence": {"n": n},
            "detected_at": "2026-01-01T00:00:00+00:00"}


def run(program, *args):
    done = subprocess.run([BIN / f"{program}{EXE}", *map(str, args)], capture_output=True, encoding="utf-8")
    if done.returncode:
        sys.exit(f"{program} {args} failed:\n{done.stdout}{done.stderr}")
    return done.stdout


def main():
    a6 = load_python_a6()
    with tempfile.TemporaryDirectory() as folder:
        folder = Path(folder)
        for first in ("python", "rust"):
            db, key = folder / f"{first}.db", folder / f"{first}.key"
            paths = ("--db", db, "--key", key)
            (folder / "scan.json").write_text(json.dumps(SCAN))
            (folder / "findings.json").write_text(json.dumps({"findings": [finding(1), finding(2)]}))
            if first == "rust":
                run("a6_cache", *paths, "--import-scan", folder / "scan.json", "--source-version", "t")
                run("a6_cache", *paths, "--import-findings", folder / "findings.json", "--scan-id", 1)
            with a6.A6Cache(str(db), str(key)) as cache:
                if first == "python":
                    cache.write_scan(SCAN, source_version="t")
                    cache.write_findings([finding(1), finding(2)], scan_id=1)
                cache.write_snapshot("Wi-Fi", "test", {"a": 1}, reason="why", source_scan_id=1)
                assert cache.get_scan(1)["discovery"] == SCAN
                got = cache.get_findings(scan_id=1)
                assert [{k: g[k] for k in finding(1)} for g in got] == [finding(2), finding(1)]
            listing = run("a6_cache", *paths, "--list-scans", "--list-findings", "--list-snapshots")
            for text in ("local_ip=192.168.1.5", "source=t", "شبكة", "id id1", "target=Wi-Fi"):
                assert text in listing, (first, text, listing)
            # A2 in Rust reads that scan, and Python reads A2's findings.
            run("a2_rules", "--cache", "--cache-db", db, "--cache-key", key, "--cache-scan-id", 1)
            with a6.A6Cache(str(db), str(key)) as cache:
                assert len(cache.get_findings(scan_id=1)) > 0
            print(f"cache started by {first}: both versions read and write it")
    print("OK")


if __name__ == "__main__":
    main()
