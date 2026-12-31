//! Module AI1: the smart helper.
//!
//! When the rules aren't sure, or a repair didn't help, a language model on the phone
//! itself picks the next step. It works without internet and tells nobody anything. It
//! only sees the signs of A2 in fixed words, never a name or an address, and it can only
//! pick from the list that `choices` makes. It never repairs anything and never says who
//! is to blame: A3 still asks, with all its limits.
//!
//! NOT BUILT YET. These are the agreed calls, and none of them does anything. The plan has
//! the details.
//!
//! VERSION: 0.1.0
//!
//! CHANGELOG
//! 0.1.0 -- First version.

// Other parts of the app load this file too, and none of them uses all of it.
#![allow(dead_code)]
// Until the bodies are there.
#![allow(unused_variables)]

use clap::Parser;
use serde_json::Value;
use std::path::PathBuf;
use std::process::ExitCode;

pub const VERSION: &str = "0.1.0";

/// One thing that may be chosen now. The rules make them; the model never sees anything else.
#[derive(Clone, Debug, PartialEq)]
pub struct Choice {
    /// A fixed word: "ask:light", "do:restart_router", "card:company_up", "check:full", "none".
    pub id: String,
    /// An English line for the model.
    pub words: String,
}

/// What is known about the fault.
pub struct Situation<'a> {
    pub signs: &'a [String],
    pub verdict: &'a Value,
    /// The actions that `a3_fix::offers` has at this moment.
    pub offers: &'a [&'a str],
    /// `a2_rules::nearly`.
    pub nearly: &'a [Value],
    /// [{"what","end"}], as in a case.
    pub tried: &'a [Value],
    /// Whether the last check was a quick one.
    pub quick: bool,
}

/// How sure the model says it is. "low" counts as no answer.
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Sure {
    High,
    Medium,
}

#[derive(Clone, Debug, PartialEq)]
pub struct Advice {
    /// The id of a `Choice`, but never "none".
    pub pick: String,
    pub sure: Sure,
}

/// What may be chosen in this situation, at most 12.
pub fn choices(s: &Situation) -> Vec<Choice> {
    vec![]
}

/// The question to the model: {"system","user","schema","allowed":[..],"max_tokens":48}.
pub fn job(s: &Situation, choices: &[Choice]) -> Value {
    Value::Null
}

/// What the model's answer means. None: nonsense, something that isn't among the choices,
/// "none" or "low".
pub fn judge(answer: &str, choices: &[Choice]) -> Option<Advice> {
    None
}

/// Asks the model. `job` is that of `job` as text, with `model`, `library` and `cache`. It can
/// take a minute or end the whole program, so on a phone it runs in a process of its own.
pub fn think(job: &str) -> Option<String> {
    None
}

// ---- The program: options and printing ----

/// The smart helper (Module AI1): a language model that picks the next step from a fixed list
#[derive(Parser)]
#[command(name = "ai1_advisor", version = VERSION)]
struct Args {
    /// Ask about the situations in this file, or in another program's output with "-"
    #[arg(long, value_name = "PATH", conflicts_with = "try_picks")]
    ask: Option<String>,
    /// Try the model on situations whose good and bad picks are known
    #[arg(long = "try", value_name = "PATH")]
    try_picks: Option<PathBuf>,
    /// The model's file
    #[arg(long, value_name = "PATH")]
    model: Option<PathBuf>,
    /// liblitert-lm.so
    #[arg(long, value_name = "PATH")]
    library_file: Option<PathBuf>,
}

fn main() -> ExitCode {
    let _args = Args::parse();
    eprintln!("The smart helper isn't built yet.");
    ExitCode::FAILURE
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn nothing_is_suggested_yet() {
        let s = Situation {
            signs: &["internet_down".into()],
            verdict: &Value::Null,
            offers: &["restart_router"],
            nearly: &[],
            tried: &[],
            quick: true,
        };
        assert!(choices(&s).is_empty() && job(&s, &[]).is_null());
        let choice = Choice { id: "do:restart_router".into(), words: "restart the router".into() };
        assert_eq!(judge(r#"{"pick":"do:restart_router","sure":"high"}"#, &[choice]), None);
        assert_eq!(think("{}"), None);
    }
}
