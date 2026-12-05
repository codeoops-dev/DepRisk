//! Adversarial & fuzz-style torture tests for deprisk-reach (S58, ADR 0057).
//! Verifies that malformed, truncated, deeply nested, or binary inputs never panic (exit != 101)
//! and never produce an unsound "unreachable" verdict on broken source files.

use serde_json::{json, Value};
use std::io::Write;
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};

static COUNTER: AtomicUsize = AtomicUsize::new(0);

struct TempDir {
    dir: PathBuf,
}

impl TempDir {
    fn new(files: &[(&str, &[u8])]) -> TempDir {
        let dir = std::env::temp_dir().join(format!("deprisk-adv-{}-{}", std::process::id(), COUNTER.fetch_add(1, Ordering::SeqCst)));
        std::fs::create_dir_all(&dir).unwrap();
        for (name, bytes) in files {
            let path = dir.join(name);
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            std::fs::write(path, bytes).unwrap();
        }
        TempDir { dir }
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

fn invoke(stdin_bytes: &[u8]) -> (i32, Vec<u8>, Vec<u8>) {
    let mut child = Command::new(env!("CARGO_BIN_EXE_deprisk-reach"))
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child.stdin.take().unwrap().write_all(stdin_bytes).unwrap();
    let out = child.wait_with_output().unwrap();
    (out.status.code().unwrap_or(-1), out.stdout, out.stderr)
}

#[test]
fn malformed_json_requests_exit_cleanly_without_panicking() {
    let cases: &[&[u8]] = &[
        b"",
        b"{",
        b"null",
        b"[]",
        b"\x00\xff\xfe\xfd",
        br#"{"schemaVersion": 999}"#,
        br#"{"schemaVersion": 1, "root": "/nonexistent/path/deprisk-adv"}"#,
    ];

    for payload in cases {
        let (code, _, _) = invoke(payload);
        assert_eq!(code, 2, "malformed request must return exit 2, not panic (got {code})");
    }
}

#[test]
fn hostile_csharp_sources_never_panic_and_never_claim_unreachable() {
    let nested = format!("class C {{ void M() {{ {} }} }}", "{".repeat(120) + &"}".repeat(120));
    let truncated = b"namespace Bad { public class X { public static void Main() { var x = ";
    let binary = b"\x00\x01\x02\xff\xfeclass Broken { \x00";

    let proj = TempDir::new(&[("Nested.cs", nested.as_bytes()), ("Truncated.cs", truncated), ("Binary.cs", binary)]);
    let req = json!({
        "schemaVersion": 1,
        "language": "csharp",
        "root": proj.dir.to_string_lossy(),
        "entrypoints": { "mode": "auto" },
        "targets": [{ "key": "t1", "symbols": ["Example.Lib.Danger"], "complete": true }]
    });

    let (code, stdout, stderr) = invoke(req.to_string().as_bytes());
    assert_eq!(code, 0, "stderr: {}", String::from_utf8_lossy(&stderr));
    let doc: Value = serde_json::from_slice(&stdout).unwrap();
    let label = doc["results"][0]["label"].as_str().unwrap();
    assert_ne!(label, "unreachable", "broken/unreadable C# files must never yield 'unreachable'");
}

#[test]
fn hostile_javascript_sources_never_panic_and_never_claim_unreachable() {
    let nested = format!("export function main() {{ {} }}", "(".repeat(120) + "1" + &")".repeat(120));
    let truncated = b"import { parse } from 'bad-lib'; export function main() { const x = ((( ";
    let binary = b"\x00\xff\xfeexport default function(";

    let proj = TempDir::new(&[("nested.js", nested.as_bytes()), ("truncated.ts", truncated), ("binary.mjs", binary)]);
    let req = json!({
        "schemaVersion": 1,
        "language": "javascript",
        "root": proj.dir.to_string_lossy(),
        "entrypoints": { "mode": "auto" },
        "targets": [{ "key": "t1", "symbols": ["bad-lib::parse"], "complete": true }]
    });

    let (code, stdout, stderr) = invoke(req.to_string().as_bytes());
    assert_eq!(code, 0, "stderr: {}", String::from_utf8_lossy(&stderr));
    let doc: Value = serde_json::from_slice(&stdout).unwrap();
    let label = doc["results"][0]["label"].as_str().unwrap();
    assert_ne!(label, "unreachable", "broken/unreadable JS/TS files must never yield 'unreachable'");
}

#[test]
fn hostile_python_sources_never_panic_and_never_claim_unreachable() {
    let nested = format!("def main():\n    x = {}\n", "(".repeat(120) + "1" + &")".repeat(120));
    let truncated = b"import yaml\ndef main():\n    if True:\n        x = ((";
    let binary = b"\x00\xff\xfedef broken(:\x00";

    let proj = TempDir::new(&[("nested.py", nested.as_bytes()), ("truncated.py", truncated), ("binary.py", binary)]);
    let req = json!({
        "schemaVersion": 1,
        "language": "python",
        "root": proj.dir.to_string_lossy(),
        "entrypoints": { "mode": "auto" },
        "targets": [{ "key": "t1", "symbols": ["yaml.load"], "complete": true }]
    });

    let (code, stdout, stderr) = invoke(req.to_string().as_bytes());
    assert_eq!(code, 0, "stderr: {}", String::from_utf8_lossy(&stderr));
    let doc: Value = serde_json::from_slice(&stdout).unwrap();
    let label = doc["results"][0]["label"].as_str().unwrap();
    assert_ne!(label, "unreachable", "broken/unreadable Python files must never yield 'unreachable'");
}

#[test]
fn hostile_java_sources_never_panic_and_never_claim_unreachable() {
    let nested = format!("public class C {{ public static void main(String[] a) {{ {} }} }}", "{".repeat(120) + &"}".repeat(120));
    let truncated = b"package bad; public class X { public static void main(String[] a) { var x = ";
    let binary = b"\x00\x01\x02\xff\xfeclass Broken { \x00";

    let proj = TempDir::new(&[("Nested.java", nested.as_bytes()), ("Truncated.java", truncated), ("Binary.java", binary)]);
    let req = json!({
        "schemaVersion": 1,
        "language": "java",
        "root": proj.dir.to_string_lossy(),
        "entrypoints": { "mode": "auto" },
        "targets": [{ "key": "t1", "symbols": ["org.yaml.snakeyaml.Yaml.load"], "complete": true }]
    });

    let (code, stdout, stderr) = invoke(req.to_string().as_bytes());
    assert_eq!(code, 0, "stderr: {}", String::from_utf8_lossy(&stderr));
    let doc: Value = serde_json::from_slice(&stdout).unwrap();
    let label = doc["results"][0]["label"].as_str().unwrap();
    assert_ne!(label, "unreachable", "broken/unreadable Java files must never yield 'unreachable'");
}

#[test]
fn hostile_rust_sources_never_panic_and_never_claim_unreachable() {
    let nested = format!("fn main() {{ {} }}", "{".repeat(120) + &"}".repeat(120));
    let truncated = b"use regex::Regex; fn main() { let x = (((";
    let binary = b"\x00\x01\x02\xff\xfefn broken() { \x00";

    let proj = TempDir::new(&[("src/nested.rs", nested.as_bytes()), ("src/truncated.rs", truncated), ("src/binary.rs", binary)]);
    let req = json!({
        "schemaVersion": 1,
        "language": "rust",
        "root": proj.dir.to_string_lossy(),
        "entrypoints": { "mode": "auto" },
        "targets": [{ "key": "t1", "symbols": ["regex::Regex::new"], "complete": true }]
    });

    let (code, stdout, stderr) = invoke(req.to_string().as_bytes());
    assert_eq!(code, 0, "stderr: {}", String::from_utf8_lossy(&stderr));
    let doc: Value = serde_json::from_slice(&stdout).unwrap();
    let label = doc["results"][0]["label"].as_str().unwrap();
    assert_ne!(label, "unreachable", "broken/unreadable Rust files must never yield 'unreachable'");
}

#[test]
fn hostile_go_sources_never_panic_and_never_claim_unreachable() {
    let nested = format!("package main\nfunc main() {{ _ = {} }}\n", "(".repeat(120) + "1" + &")".repeat(120));
    let truncated = b"package main\nimport \"golang.org/x/net/html\"\nfunc main() { _ = (((";
    let binary = b"\x00\x01\x02\xff\xfepackage broken\nfunc (\x00";

    let proj = TempDir::new(&[("nested.go", nested.as_bytes()), ("truncated.go", truncated), ("binary.go", binary)]);
    let req = json!({
        "schemaVersion": 1,
        "language": "go",
        "root": proj.dir.to_string_lossy(),
        "entrypoints": { "mode": "auto" },
        "targets": [{ "key": "t1", "symbols": ["golang.org/x/net/html.Parse"], "complete": true }]
    });

    let (code, stdout, stderr) = invoke(req.to_string().as_bytes());
    assert_eq!(code, 0, "stderr: {}", String::from_utf8_lossy(&stderr));
    let doc: Value = serde_json::from_slice(&stdout).unwrap();
    let label = doc["results"][0]["label"].as_str().unwrap();
    assert_ne!(label, "unreachable", "broken/unreadable Go files must never yield 'unreachable'");
}

#[test]
fn hostile_php_sources_never_panic_and_never_claim_unreachable() {
    let nested = format!("<?php\n$x = {};\n", "(".repeat(120) + "1" + &")".repeat(120));
    let truncated = b"<?php\nnamespace Bad;\nclass X { public function handle() { $a = (((";
    let binary = b"<?php\n\x00\x01\x02\xff\xfefunction broken(\x00";

    let proj = TempDir::new(&[("nested.php", nested.as_bytes()), ("truncated.php", truncated), ("binary.php", binary)]);
    let req = json!({
        "schemaVersion": 1,
        "language": "php",
        "root": proj.dir.to_string_lossy(),
        "entrypoints": { "mode": "auto" },
        "targets": [{ "key": "t1", "symbols": ["GuzzleHttp\\Client::request"], "complete": true }]
    });

    let (code, stdout, stderr) = invoke(req.to_string().as_bytes());
    assert_eq!(code, 0, "stderr: {}", String::from_utf8_lossy(&stderr));
    let doc: Value = serde_json::from_slice(&stdout).unwrap();
    let label = doc["results"][0]["label"].as_str().unwrap();
    assert_ne!(label, "unreachable", "broken/unreadable PHP files must never yield 'unreachable'");
}
