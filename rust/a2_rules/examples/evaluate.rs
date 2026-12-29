//! Test helper for tests/parity/compare.py: one scan per input line, one
//! `{"findings", "errors"}` per output line.

fn main() {
    for line in std::io::stdin().lines() {
        let scan = serde_json::from_str(&line.expect("readable input")).expect("a JSON scan");
        let (findings, errors) = a2_rules::evaluate(&scan);
        println!("{}", serde_json::json!({"findings": findings, "errors": errors}));
    }
}
