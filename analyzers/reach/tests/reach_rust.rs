//! End-to-end tests for Rust static reachability (S71, ADR 0065).

use serde_json::{json, Value};
use std::io::Write;
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};

static COUNTER: AtomicUsize = AtomicUsize::new(0);

struct Project {
    dir: PathBuf,
}

impl Project {
    fn new(files: &[(&str, &str)]) -> Project {
        let dir = std::env::temp_dir().join(format!("deprisk-reach-rs-{}-{}", std::process::id(), COUNTER.fetch_add(1, Ordering::SeqCst)));
        std::fs::create_dir_all(&dir).unwrap();
        for (name, content) in files {
            let path = dir.join(name);
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            std::fs::write(path, content).unwrap();
        }
        Project { dir }
    }
}

impl Drop for Project {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

fn run_raw(request: &Value) -> (i32, Value, String) {
    let mut child = Command::new(env!("CARGO_BIN_EXE_deprisk-reach"))
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child.stdin.take().unwrap().write_all(request.to_string().as_bytes()).unwrap();
    let out = child.wait_with_output().unwrap();
    let json = serde_json::from_slice(&out.stdout).unwrap_or(Value::Null);
    (out.status.code().unwrap_or(-1), json, String::from_utf8_lossy(&out.stderr).to_string())
}

fn analyze(files: &[(&str, &str)], symbols: &[&str], complete: bool) -> Value {
    let project = Project::new(files);
    let request = json!({
        "schemaVersion": 1,
        "language": "rust",
        "root": project.dir.to_string_lossy(),
        "entrypoints": { "mode": "auto", "explicit": [] },
        "targets": [{ "key": "t", "symbols": symbols, "complete": complete }]
    });
    let (code, out, err) = run_raw(&request);
    assert_eq!(code, 0, "analyzer failed: {err}");
    out
}

#[test]
fn direct_use_call_from_main_is_reachable() {
    let out = analyze(
        &[(
            "src/main.rs",
            r#"
use regex::Regex;
fn main() {
    let _re = Regex::new("[a-z]+");
}
"#,
        )],
        &["regex::Regex::new"],
        true,
    );
    assert_eq!(out["language"], "rust");
    assert_eq!(out["results"][0]["label"], "reachable");
}

#[test]
fn multi_hop_call_through_helper_is_reachable() {
    let out = analyze(
        &[(
            "src/main.rs",
            r#"
use serde_json::from_str;
fn parse_cfg(s: &str) { let _ = from_str(s); }
fn main() { parse_cfg("{}"); }
"#,
        )],
        &["serde_json::from_str"],
        true,
    );
    assert_eq!(out["results"][0]["label"], "reachable");
    assert!(out["results"][0]["path"].as_array().unwrap().len() >= 2);
}

#[test]
fn dead_code_is_unreachable_when_complete() {
    let out = analyze(
        &[(
            "src/main.rs",
            r#"
use regex::Regex;
fn unused() { let _ = Regex::new("x"); }
fn main() { println!("hello"); }
"#,
        )],
        &["regex::Regex::new"],
        true,
    );
    assert_eq!(out["results"][0]["label"], "unreachable");
}

#[test]
fn unsafe_block_prevents_unsound_unreachable() {
    let out = analyze(
        &[(
            "src/main.rs",
            r#"
fn main() {
    unsafe { let _x = 1; }
}
"#,
        )],
        &["openssl::ssl::SslConnector::builder"],
        true,
    );
    assert_ne!(out["results"][0]["label"], "unreachable");
    assert!(out["stats"]["reflectionSites"].as_u64().unwrap() >= 1);
}

#[test]
fn rejects_invalid_rust_symbol() {
    let project = Project::new(&[("src/main.rs", "fn main() {}")]);
    let request = json!({
        "schemaVersion": 1,
        "language": "rust",
        "root": project.dir.to_string_lossy(),
        "entrypoints": { "mode": "auto", "explicit": [] },
        "targets": [{ "key": "t", "symbols": ["no_colons"], "complete": true }]
    });
    let (code, _, _) = run_raw(&request);
    assert_eq!(code, 2);
}
