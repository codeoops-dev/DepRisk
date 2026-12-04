//! End-to-end tests for Java static reachability (S65, ADR 0061).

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
        let dir =
            std::env::temp_dir().join(format!("deprisk-reach-java-{}-{}", std::process::id(), COUNTER.fetch_add(1, Ordering::SeqCst)));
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
        "language": "java",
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
fn main_calling_imported_library_method_is_reachable() {
    let src = r#"
package com.example;
import com.fasterxml.jackson.databind.ObjectMapper;

public class App {
    public static void main(String[] args) throws Exception {
        ObjectMapper mapper = new ObjectMapper();
        mapper.readValue("{}", Object.class);
    }
}
"#;
    let out =
        analyze_with(&[("src/App.java", src)], &["com.fasterxml.jackson.databind.ObjectMapper.readValue"], true, json!({ "mode": "auto" }));
    assert_eq!(out["language"], "java");
    expect(&out, "reachable", "static-path");
    assert_eq!(out["results"][0]["symbol"], "com.fasterxml.jackson.databind.ObjectMapper.readValue");
}

#[test]
fn unused_vulnerable_method_is_unreachable_when_complete() {
    let src = r#"
package com.example;
import com.fasterxml.jackson.databind.ObjectMapper;

public class App {
    public static void main(String[] args) {
        ObjectMapper mapper = new ObjectMapper();
        mapper.toString();
    }
}
"#;
    let out = analyze_with(
        &[("src/App.java", src)],
        &["com.fasterxml.jackson.databind.ObjectMapper.enableDefaultTyping"],
        true,
        json!({ "mode": "auto" }),
    );
    expect(&out, "unreachable", "no-path");
}

#[test]
fn spring_rest_controller_endpoint_is_auto_entrypoint() {
    let src = r#"
package com.example.web;
import org.yaml.snakeyaml.Yaml;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.bind.annotation.PostMapping;

@RestController
public class UploadController {
    @PostMapping("/upload")
    public Object upload(String body) {
        Yaml yaml = new Yaml();
        return yaml.load(body);
    }
}
"#;
    let out = analyze_with(&[("UploadController.java", src)], &["org.yaml.snakeyaml.Yaml.load"], true, json!({ "mode": "auto" }));
    expect(&out, "reachable", "static-path");
}

#[test]
fn constructor_symbol_and_wildcard_are_matched() {
    let src = r#"
package com.example;
import org.yaml.snakeyaml.Yaml;

public class App {
    public static void main(String[] args) {
        var y = new Yaml();
    }
}
"#;
    expect(
        &analyze_with(&[("App.java", src)], &["org.yaml.snakeyaml.Yaml.#ctor"], true, json!({ "mode": "auto" })),
        "reachable",
        "static-path",
    );
    expect(
        &analyze_with(&[("App.java", src)], &["org.yaml.snakeyaml.Yaml.*"], true, json!({ "mode": "auto" })),
        "reachable",
        "static-path",
    );
}

#[test]
fn interface_polymorphic_dispatch_is_possibly_reachable() {
    let files = [
        (
            "App.java",
            r#"
package com.example;
public class App {
    public static void main(String[] args) {
        Parser p = getParser();
        p.parse("x");
    }
    static Parser getParser() { return null; }
}
"#,
        ),
        ("Parser.java", "package com.example;\npublic interface Parser { void parse(String s); }\n"),
        (
            "YamlParser.java",
            r#"
package com.example;
import org.yaml.snakeyaml.Yaml;
public class YamlParser implements Parser {
    public void parse(String s) {
        new Yaml().load(s);
    }
}
"#,
        ),
    ];
    let out = analyze_with(&files, &["org.yaml.snakeyaml.Yaml.load"], true, json!({ "mode": "auto" }));
    expect(&out, "possibly-reachable", "dynamic-path");
}

#[test]
fn class_for_name_and_method_invoke_mark_reflection_uncertainty() {
    let for_name = r#"
package com.example;
public class App {
    public static void main(String[] args) throws Exception {
        Class.forName(args[0]);
    }
}
"#;
    let out1 = analyze_with(&[("App.java", for_name)], &["org.yaml.snakeyaml.Yaml.load"], true, json!({ "mode": "auto" }));
    expect(&out1, "unknown", "unresolved-reflection");
    assert!(out1["stats"]["reflectionSites"].as_u64().unwrap() >= 1);

    let invoke = r#"
package com.example;
import java.lang.reflect.Method;
public class App {
    public static void main(String[] args) throws Exception {
        Method m = null;
        m.invoke(null);
    }
}
"#;
    let out2 = analyze_with(&[("App.java", invoke)], &["org.yaml.snakeyaml.Yaml.load"], true, json!({ "mode": "auto" }));
    expect(&out2, "unknown", "unresolved-reflection");
}

#[test]
fn explicit_entrypoint_and_public_api_mode_work() {
    let src = r#"
package com.example;
import org.yaml.snakeyaml.Yaml;

public class Lib {
    public void danger(String s) {
        new Yaml().load(s);
    }
    public void safe() {}
}
"#;
    expect(
        &analyze_with(&[("Lib.java", src)], &["org.yaml.snakeyaml.Yaml.load"], true, json!({ "mode": "public-api" })),
        "reachable",
        "static-path",
    );
    expect(
        &analyze_with(
            &[("Lib.java", src)],
            &["org.yaml.snakeyaml.Yaml.load"],
            true,
            json!({ "mode": "none", "explicit": ["com.example.Lib.safe"] }),
        ),
        "unreachable",
        "no-path",
    );
}

#[test]
fn target_and_build_directories_are_skipped() {
    let files = [
        ("src/App.java", "package com.example;\npublic class App { public static void main(String[] args) {} }\n"),
        ("target/generated/Gen.java", "package com.example;\nimport org.yaml.snakeyaml.Yaml;\npublic class Gen { public static void main(String[] args) { new Yaml().load(\"x\"); } }\n"),
    ];
    let out = analyze_with(&files, &["org.yaml.snakeyaml.Yaml.load"], true, json!({ "mode": "auto" }));
    expect(&out, "unreachable", "no-path");
    assert_eq!(out["stats"]["files"], 1);
}
