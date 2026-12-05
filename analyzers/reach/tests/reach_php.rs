//! End-to-end tests for PHP static reachability (S71, ADR 0065).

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
        let dir = std::env::temp_dir().join(format!("deprisk-reach-php-{}-{}", std::process::id(), COUNTER.fetch_add(1, Ordering::SeqCst)));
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
        "language": "php",
        "root": project.dir.to_string_lossy(),
        "entrypoints": { "mode": "auto", "explicit": [] },
        "targets": [{ "key": "t", "symbols": symbols, "complete": complete }]
    });
    let (code, out, err) = run_raw(&request);
    assert_eq!(code, 0, "analyzer failed: {err}");
    out
}

#[test]
fn direct_static_and_instance_call_is_reachable() {
    let out = analyze(
        &[(
            "index.php",
            r#"<?php
use GuzzleHttp\Client;
$client = new Client();
$client->request('GET', 'https://example.test');
"#,
        )],
        &["GuzzleHttp\\Client::request"],
        true,
    );
    assert_eq!(out["language"], "php");
    assert_eq!(out["results"][0]["label"], "reachable");
}

#[test]
fn scoped_static_call_via_controller_is_reachable() {
    let out = analyze(
        &[(
            "Controller.php",
            r#"<?php
namespace App;
use Symfony\Component\HttpFoundation\Request;
class HomeController {
    public function handle() {
        return Request::createFromGlobals();
    }
}
"#,
        )],
        &["Symfony\\Component\\HttpFoundation\\Request::createFromGlobals"],
        true,
    );
    assert_eq!(out["results"][0]["label"], "reachable");
}

#[test]
fn private_dead_method_is_unreachable_when_complete() {
    let out = analyze(
        &[(
            "Controller.php",
            r#"<?php
namespace App;
use GuzzleHttp\Client;
class HomeController {
    public function handle() { return "ok"; }
    private function unused() {
        $c = new Client();
        $c->request('GET', '/');
    }
}
"#,
        )],
        &["GuzzleHttp\\Client::request"],
        true,
    );
    assert_eq!(out["results"][0]["label"], "unreachable");
}

#[test]
fn dynamic_call_user_func_prevents_unsound_unreachable() {
    let out = analyze(
        &[(
            "index.php",
            r#"<?php
call_user_func($cb, $arg);
"#,
        )],
        &["GuzzleHttp\\Client::request"],
        true,
    );
    assert_ne!(out["results"][0]["label"], "unreachable");
    assert!(out["stats"]["reflectionSites"].as_u64().unwrap() >= 1);
}

#[test]
fn rejects_invalid_php_symbol() {
    let project = Project::new(&[("index.php", "<?php echo 1;")]);
    let request = json!({
        "schemaVersion": 1,
        "language": "php",
        "root": project.dir.to_string_lossy(),
        "entrypoints": { "mode": "auto", "explicit": [] },
        "targets": [{ "key": "t", "symbols": ["invalid_symbol"], "complete": true }]
    });
    let (code, _, _) = run_raw(&request);
    assert_eq!(code, 2);
}
