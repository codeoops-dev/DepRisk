//! End-to-end tests for Python static reachability (S65, ADR 0061).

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
        let dir = std::env::temp_dir().join(format!("deprisk-reach-py-{}-{}", std::process::id(), COUNTER.fetch_add(1, Ordering::SeqCst)));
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

fn analyze_with(files: &[(&str, &str)], symbols: &[&str], complete: bool, entrypoints: Value) -> Value {
    let project = Project::new(files);
    let request = json!({
        "schemaVersion": 1,
        "language": "python",
        "root": project.dir.to_string_lossy(),
        "entrypoints": entrypoints,
        "targets": [{ "key": "t", "symbols": symbols, "complete": complete }]
    });
    let (code, out, err) = run_raw(&request);
    assert_eq!(code, 0, "analyzer failed: {err}");
    out
}

fn expect(out: &Value, expected_label: &str, expected_reason: &str) {
    let r = &out["results"][0];
    assert_eq!(
        (r["label"].as_str().unwrap(), r["reason"].as_str().unwrap()),
        (expected_label, expected_reason),
        "diagnostics: {}",
        out["diagnostics"]
    );
}

#[test]
fn direct_import_call_is_reachable_with_static_path() {
    let out = analyze_with(
        &[("app.py", "import yaml\n\ndef main():\n    return yaml.load('a: 1')\n")],
        &["yaml.load"],
        true,
        json!({ "mode": "auto" }),
    );
    assert_eq!(out["language"], "python");
    expect(&out, "reachable", "static-path");
    assert_eq!(out["results"][0]["symbol"], "yaml.load");
}

#[test]
fn safe_alternative_without_vulnerable_call_is_unreachable_when_complete() {
    let out = analyze_with(
        &[("app.py", "import yaml\n\ndef main():\n    return yaml.safe_load('a: 1')\n")],
        &["yaml.load"],
        true,
        json!({ "mode": "auto" }),
    );
    expect(&out, "unreachable", "no-path");
}

#[test]
fn incomplete_symbol_list_is_never_unreachable() {
    let out = analyze_with(
        &[("app.py", "import yaml\n\ndef main():\n    return yaml.safe_load('a: 1')\n")],
        &["yaml.load"],
        false,
        json!({ "mode": "auto" }),
    );
    expect(&out, "unknown", "symbol-list-incomplete");
}

#[test]
fn from_import_and_instance_method_via_inferred_type_is_reachable() {
    let src =
        "from urllib3 import PoolManager\n\ndef main():\n    http = PoolManager()\n    return http.request('GET', 'https://example.com')\n";
    let out = analyze_with(&[("client.py", src)], &["urllib3.PoolManager.request"], true, json!({ "mode": "auto" }));
    expect(&out, "reachable", "static-path");
}

#[test]
fn cross_module_call_chain_is_followed() {
    let files = [
        ("app.py", "import helper\n\ndef main():\n    helper.parse('x')\n"),
        ("helper.py", "import yaml as y\n\ndef parse(data):\n    return y.unsafe_load(data)\n"),
    ];
    let out = analyze_with(&files, &["yaml.unsafe_load"], true, json!({ "mode": "auto" }));
    expect(&out, "reachable", "static-path");
    let path = out["results"][0]["path"].as_array().unwrap();
    assert!(path.len() >= 2, "expected multi-hop path, got {path:?}");
}

#[test]
fn decorated_web_handler_is_an_auto_entrypoint() {
    let src = "import yaml\n\n@app.route('/upload')\ndef upload():\n    return yaml.load('x')\n";
    let out = analyze_with(&[("routes.py", src)], &["yaml.load"], true, json!({ "mode": "auto" }));
    expect(&out, "reachable", "static-path");
}

#[test]
fn dynamic_eval_exec_getattr_and_importlib_mark_reflection_uncertainty() {
    for snippet in [
        "def main():\n    eval('1+1')\n",
        "def main():\n    exec('x=1')\n",
        "def main():\n    getattr(obj, 'load')()\n",
        "def main():\n    __import__('yaml')\n",
        "import importlib\ndef main():\n    importlib.import_module('yaml')\n",
    ] {
        let out = analyze_with(&[("app.py", snippet)], &["yaml.load"], true, json!({ "mode": "auto" }));
        expect(&out, "unknown", "unresolved-reflection");
        assert!(out["stats"]["reflectionSites"].as_u64().unwrap() >= 1);
    }
}

#[test]
fn wildcard_import_matches_dynamically() {
    let out =
        analyze_with(&[("app.py", "from yaml import *\n\ndef main():\n    load('x')\n")], &["yaml.load"], true, json!({ "mode": "auto" }));
    expect(&out, "possibly-reachable", "dynamic-path");
}

#[test]
fn unresolved_receiver_with_matching_method_name_is_unknown() {
    let out = analyze_with(&[("app.py", "def main(loader):\n    loader.load('x')\n")], &["yaml.load"], true, json!({ "mode": "auto" }));
    expect(&out, "unknown", "unresolved-receiver");
}

#[test]
fn explicit_entrypoint_and_none_mode_work() {
    let src = "import yaml\n\ndef worker():\n    return yaml.load('x')\n\ndef safe():\n    return 1\n";
    let reach = analyze_with(&[("jobs.py", src)], &["yaml.load"], true, json!({ "mode": "none", "explicit": ["jobs.py::worker"] }));
    expect(&reach, "reachable", "static-path");

    let unreach = analyze_with(&[("jobs.py", src)], &["yaml.load"], true, json!({ "mode": "none", "explicit": ["jobs.py::safe"] }));
    expect(&unreach, "unreachable", "no-path");
}

#[test]
fn venv_and_pycache_directories_are_skipped() {
    let files = [
        ("app.py", "def main():\n    return 42\n"),
        (".venv/lib/evil.py", "import yaml\nyaml.load('x')\n"),
        ("__pycache__/cached.py", "import yaml\nyaml.load('x')\n"),
    ];
    let out = analyze_with(&files, &["yaml.load"], true, json!({ "mode": "auto" }));
    expect(&out, "unreachable", "no-path");
    assert_eq!(out["stats"]["files"], 1);
}

#[test]
fn invalid_python_symbol_is_rejected_with_exit_2() {
    let project = Project::new(&[("app.py", "x = 1\n")]);
    let request = json!({
        "schemaVersion": 1,
        "language": "python",
        "root": project.dir.to_string_lossy(),
        "targets": [{ "key": "t", "symbols": ["yaml"], "complete": true }]
    });
    let (code, _, _) = run_raw(&request);
    assert_eq!(code, 2);
}
