//! PHP static reachability analyzer (ADR 0065).
//! Parses `.php` files with `tree-sitter-php` (`LANGUAGE_PHP`), builds a conservative call graph over top-level scripts,
//! namespaced functions, and class methods, resolves `namespace` / `use` aliases and `$var = new Class()` bindings,
//! marks dynamic/reflective constructs (`eval`, `call_user_func`, `call_user_func_array`, variable function/method calls,
//! `ReflectionClass`/`ReflectionMethod`) as reflection uncertainty so unsound `unreachable` verdicts are never emitted,
//! and delegates shortest-path labeling to the shared `reach::label_targets` engine.

use crate::analyze::{Dest, Edge, EdgeKind, Graph, Uncertainty};
use crate::discover::{self, FileClass};
use crate::program::text;
use crate::protocol::*;
use crate::reach::{self, Entry, Names};
use crate::targets::TargetIndex;
use sha2::{Digest, Sha256};
use std::collections::{HashMap, HashSet};
use std::fmt::Write as _;
use std::path::Path;
use tree_sitter::{Node, Tree};

const MAX_DIAGNOSTICS: usize = 200;
const MAX_TOTAL_SOURCE_BYTES: usize = 512 * 1024 * 1024;
const MAX_AST_DEPTH: usize = 256;
const PHP_SKIPPED_DIRS: &[&str] = &["vendor", "cache"];

// ---- symbol validation -----------------------------------------------------------------------------------------------------------

fn is_php_ident(s: &str) -> bool {
    let mut chars = s.chars();
    matches!(chars.next(), Some(c) if c.is_ascii_alphabetic() || c == '_') && chars.all(|c| c.is_ascii_alphanumeric() || c == '_')
}

/// Validates a PHP symbol: `Namespace\Class::method`, `Namespace\Class::*`, `Namespace\func`, or `Namespace\*`, max 512 chars.
pub fn split_symbol(symbol: &str) -> Result<(String, Option<String>), String> {
    if symbol.is_empty() || symbol.len() > 512 {
        return Err("PHP symbol is empty or longer than 512 characters".to_string());
    }
    let clean = symbol.trim_start_matches('\\');
    let (owner, member) = if let Some((o, m)) = clean.rsplit_once("::") {
        (o, m)
    } else if let Some((o, m)) = clean.rsplit_once('\\') {
        (o, m)
    } else {
        return Err(format!("invalid PHP symbol '{}': expected Namespace\\Class::method or Namespace\\func", crate::safe(symbol)));
    };
    let owner_parts: Vec<&str> = owner.split('\\').collect();
    if owner_parts.is_empty() || !owner_parts.iter().all(|p| is_php_ident(p)) || !(is_php_ident(member) || member == "*") {
        return Err(format!("'{}' is not a valid PHP symbol", crate::safe(symbol)));
    }
    Ok((owner.to_string(), if member == "*" { None } else { Some(member.to_string()) }))
}

// ---- program model ---------------------------------------------------------------------------------------------------------------

struct PhpFile {
    rel: String,
    namespace: String,
    src: String,
    tree: Tree,
    imports: HashMap<String, String>,
    script_fn: usize,
    has_script_stmts: bool,
    top_funcs: HashMap<String, usize>,
    class_methods: HashMap<String, HashMap<String, usize>>,
}

struct PhpFunc {
    id: String,
    file: usize,
    name: String,
    class_fq: Option<String>,
    is_script: bool,
    is_public: bool,
}

struct PhpNames<'a> {
    funcs: &'a [PhpFunc],
    files: &'a [PhpFile],
}

impl Names for PhpNames<'_> {
    fn method_id(&self, m: usize) -> String {
        self.funcs[m].id.clone()
    }

    fn method_file(&self, m: usize) -> Option<String> {
        self.files.get(self.funcs[m].file).map(|f| f.rel.clone())
    }
}

// ---- entry point -----------------------------------------------------------------------------------------------------------------

pub fn execute(request: &Request) -> Result<Output, String> {
    let index = TargetIndex::build_with(&request.targets, split_symbol)?;
    let root = Path::new(&request.root);
    let discovery = discover::discover_with_skip(root, request.limits.max_files, PHP_SKIPPED_DIRS, |name| {
        if name.ends_with(".php") {
            FileClass::Source
        } else {
            FileClass::Ignore
        }
    })?;

    let mut diagnostics: Vec<Diagnostic> = Vec::new();
    let mut stats = Stats::default();
    let mut incomplete = false;
    for (path, reason) in &discovery.skipped {
        stats.files_skipped += 1;
        push_diag(&mut diagnostics, Some(path.clone()), reason.clone());
    }

    let mut parser = tree_sitter::Parser::new();
    parser.set_language(&tree_sitter_php::LANGUAGE_PHP.into()).map_err(|e| format!("grammar error: {e}"))?;
    let file_timeout = std::time::Duration::from_millis(request.limits.file_timeout_ms);

    let mut files: Vec<PhpFile> = Vec::new();
    let mut funcs: Vec<PhpFunc> = Vec::new();
    let mut digest_lines = String::new();
    let mut total = 0usize;

    for file in &discovery.files {
        let too_big = std::fs::metadata(&file.path).map(|m| m.len() as usize > request.limits.max_file_bytes).unwrap_or(true);
        if too_big {
            stats.files_skipped += 1;
            incomplete = true;
            push_diag(&mut diagnostics, Some(file.rel.clone()), "file too large or unreadable; not analyzed".to_string());
            continue;
        }
        let Ok(bytes) = std::fs::read(&file.path) else {
            stats.files_skipped += 1;
            incomplete = true;
            push_diag(&mut diagnostics, Some(file.rel.clone()), "unreadable; not analyzed".to_string());
            continue;
        };
        total += bytes.len();
        let _ = writeln!(digest_lines, "{}  {}", hex(&Sha256::digest(&bytes)), file.rel);
        if total > MAX_TOTAL_SOURCE_BYTES {
            return Err("sources exceed the total size limit".to_string());
        }
        let src = String::from_utf8_lossy(&bytes).to_string();
        parser.reset();
        match crate::parse_with_deadline(&mut parser, &src, file_timeout) {
            Some(tree) => {
                if tree.root_node().has_error() {
                    stats.files_with_errors += 1;
                    incomplete = true;
                    push_diag(&mut diagnostics, Some(file.rel.clone()), "syntax the parser could not read completely".to_string());
                }
                stats.files += 1;
                let file_idx = files.len();
                let script_fn = funcs.len();
                funcs.push(PhpFunc {
                    id: format!("{}::<script>", file.rel),
                    file: file_idx,
                    name: "<script>".to_string(),
                    class_fq: None,
                    is_script: true,
                    is_public: false,
                });
                files.push(PhpFile {
                    rel: file.rel.clone(),
                    namespace: String::new(),
                    src,
                    tree,
                    imports: HashMap::new(),
                    script_fn,
                    has_script_stmts: false,
                    top_funcs: HashMap::new(),
                    class_methods: HashMap::new(),
                });
                let tree_copy = files[file_idx].tree.clone();
                collect_declarations(file_idx, tree_copy.root_node(), &mut files, &mut funcs);
            }
            None => {
                stats.files_skipped += 1;
                incomplete = true;
                push_diag(&mut diagnostics, Some(file.rel.clone()), "parse timed out; not analyzed".to_string());
            }
        }
    }

    let mut global_funcs: HashMap<String, Vec<usize>> = HashMap::new();
    let mut global_methods: HashMap<String, Vec<usize>> = HashMap::new();
    for (idx, f) in funcs.iter().enumerate() {
        if f.is_script {
            continue;
        }
        global_funcs.entry(f.id.clone()).or_default().push(idx);
        if let Some(cls) = &f.class_fq {
            global_methods.entry(format!("{cls}::{}", f.name)).or_default().push(idx);
            let short = cls.rsplit('\\').next().unwrap_or(cls);
            global_methods.entry(format!("{short}::{}", f.name)).or_default().push(idx);
        } else {
            global_funcs.entry(f.name.clone()).or_default().push(idx);
        }
    }

    let mut graph = Graph { edges: vec![Vec::new(); funcs.len()], uncertain: vec![Vec::new(); funcs.len()], reflection_sites: 0 };

    for file_idx in 0..files.len() {
        let tree_copy = files[file_idx].tree.clone();
        analyze_file(file_idx, tree_copy.root_node(), &files, &global_funcs, &global_methods, &index, &mut graph);
    }

    let entries = collect_entrypoints(&files, &funcs, &request.entrypoints, &mut diagnostics);
    let names = PhpNames { funcs: &funcs, files: &files };
    let results = reach::label_targets(&names, &graph, &index, &request.targets, &entries, &reach::Completeness { incomplete });

    stats.types = files.iter().map(|f| f.class_methods.len()).sum();
    stats.methods = funcs.len();
    stats.edges = graph.edges.iter().map(|e| e.len()).sum();
    stats.entrypoints = entries.len();
    stats.reflection_sites = graph.reflection_sites;

    let mut shown: Vec<EntrypointOut> =
        entries.iter().map(|e| EntrypointOut { method: funcs[e.method].id.clone(), kind: e.kind.to_string() }).collect();
    shown.sort_by(|a, b| a.method.cmp(&b.method));
    shown.truncate(200);

    Ok(Output {
        schema_version: SCHEMA_VERSION,
        analyzer: AnalyzerInfo { name: "deprisk-reach", version: env!("CARGO_PKG_VERSION") },
        language: "php",
        source_digest: hex(&Sha256::digest(digest_lines.as_bytes())),
        stats,
        entrypoints: shown,
        results,
        diagnostics,
    })
}

// ---- declaration collection ------------------------------------------------------------------------------------------------------

fn collect_declarations(file_idx: usize, root: Node<'_>, files: &mut [PhpFile], funcs: &mut Vec<PhpFunc>) {
    let mut cursor = root.walk();
    for child in root.children(&mut cursor) {
        match child.kind() {
            "php_tag" | "text" | "comment" | "declare_statement" => {}
            "namespace_definition" => {
                if let Some(name_n) = child.child_by_field_name("name") {
                    files[file_idx].namespace = text(name_n, &files[file_idx].src).trim().trim_start_matches('\\').to_string();
                }
                if let Some(body) = child.child_by_field_name("body") {
                    collect_declarations(file_idx, body, files, funcs);
                }
            }
            "namespace_use_declaration" => {
                let src = files[file_idx].src.clone();
                let mut pairs = Vec::new();
                collect_use_clauses(child, &src, &mut pairs, 0);
                for (alias, fq) in pairs {
                    files[file_idx].imports.insert(alias, fq);
                }
            }
            "function_definition" => {
                if let Some(name_n) = child.child_by_field_name("name") {
                    let name = text(name_n, &files[file_idx].src).trim().to_string();
                    let id = qualify(&files[file_idx].namespace, &name);
                    let idx = funcs.len();
                    funcs.push(PhpFunc { id, file: file_idx, name: name.clone(), class_fq: None, is_script: false, is_public: true });
                    files[file_idx].top_funcs.insert(name, idx);
                }
            }
            "class_declaration" | "trait_declaration" => {
                if let Some(name_n) = child.child_by_field_name("name") {
                    let cls_name = text(name_n, &files[file_idx].src).trim().to_string();
                    let cls_fq = qualify(&files[file_idx].namespace, &cls_name);
                    if let Some(body) = child.child_by_field_name("body") {
                        let mut bcur = body.walk();
                        for member in body.children(&mut bcur) {
                            if member.kind() == "method_declaration" {
                                if let Some(mname_n) = member.child_by_field_name("name") {
                                    let mname = text(mname_n, &files[file_idx].src).trim().to_string();
                                    let is_public = is_php_public(member, &files[file_idx].src);
                                    let id = format!("{cls_fq}::{mname}");
                                    let idx = funcs.len();
                                    funcs.push(PhpFunc {
                                        id,
                                        file: file_idx,
                                        name: mname.clone(),
                                        class_fq: Some(cls_fq.clone()),
                                        is_script: false,
                                        is_public,
                                    });
                                    files[file_idx].class_methods.entry(cls_fq.clone()).or_default().insert(mname, idx);
                                }
                            }
                        }
                    }
                }
            }
            _ => {
                if child.is_named() {
                    files[file_idx].has_script_stmts = true;
                }
            }
        }
    }
}

fn qualify(ns: &str, name: &str) -> String {
    if ns.is_empty() {
        name.to_string()
    } else {
        format!("{ns}\\{name}")
    }
}

fn is_php_public(method_node: Node<'_>, src: &str) -> bool {
    let mut c = method_node.walk();
    for ch in method_node.children(&mut c) {
        if ch.kind() == "visibility_modifier" {
            let v = text(ch, src).trim();
            return v.eq_ignore_ascii_case("public");
        }
    }
    true
}

fn collect_use_clauses(node: Node<'_>, src: &str, pairs: &mut Vec<(String, String)>, depth: usize) {
    if depth > MAX_AST_DEPTH {
        return;
    }
    if node.kind() == "namespace_use_clause" {
        let raw = text(node, src).trim();
        let (path_part, alias_part) =
            if let Some((p, a)) = raw.rsplit_once(" as ") { (p.trim(), Some(a.trim().to_string())) } else { (raw, None) };
        let fq = path_part.trim_start_matches('\\').to_string();
        let alias = alias_part.unwrap_or_else(|| fq.rsplit('\\').next().unwrap_or(&fq).to_string());
        if !alias.is_empty() && !fq.is_empty() {
            pairs.push((alias, fq));
        }
        return;
    }
    let mut c = node.walk();
    for ch in node.children(&mut c) {
        collect_use_clauses(ch, src, pairs, depth + 1);
    }
}

// ---- call graph construction -----------------------------------------------------------------------------------------------------

#[allow(clippy::too_many_arguments)]
fn analyze_file(
    file_idx: usize,
    root: Node<'_>,
    files: &[PhpFile],
    global_funcs: &HashMap<String, Vec<usize>>,
    global_methods: &HashMap<String, Vec<usize>>,
    index: &TargetIndex,
    graph: &mut Graph,
) {
    let mut script_vars: HashMap<String, String> = HashMap::new();
    walk_top(file_idx, root, files, global_funcs, global_methods, index, &mut script_vars, graph, 0);
}

#[allow(clippy::too_many_arguments)]
fn walk_top(
    file_idx: usize,
    node: Node<'_>,
    files: &[PhpFile],
    global_funcs: &HashMap<String, Vec<usize>>,
    global_methods: &HashMap<String, Vec<usize>>,
    index: &TargetIndex,
    script_vars: &mut HashMap<String, String>,
    graph: &mut Graph,
    depth: usize,
) {
    if depth > MAX_AST_DEPTH {
        return;
    }
    let file = &files[file_idx];
    let src = &file.src;
    let mut cursor = node.walk();
    for child in node.children(&mut cursor) {
        match child.kind() {
            "namespace_definition" => {
                if let Some(body) = child.child_by_field_name("body") {
                    walk_top(file_idx, body, files, global_funcs, global_methods, index, script_vars, graph, depth + 1);
                }
            }
            "function_definition" => {
                if let (Some(name_n), Some(body)) = (child.child_by_field_name("name"), child.child_by_field_name("body")) {
                    let name = text(name_n, src).trim();
                    if let Some(&fn_idx) = file.top_funcs.get(name) {
                        let mut vars: HashMap<String, String> = HashMap::new();
                        analyze_body(file_idx, fn_idx, None, body, files, global_funcs, global_methods, index, &mut vars, graph, 0);
                    }
                }
            }
            "class_declaration" | "trait_declaration" => {
                if let (Some(name_n), Some(body)) = (child.child_by_field_name("name"), child.child_by_field_name("body")) {
                    let cls_fq = qualify(&file.namespace, text(name_n, src).trim());
                    let mut bcur = body.walk();
                    for member in body.children(&mut bcur) {
                        if member.kind() == "method_declaration" {
                            if let (Some(mname_n), Some(mbody)) = (member.child_by_field_name("name"), member.child_by_field_name("body")) {
                                let mname = text(mname_n, src).trim();
                                if let Some(&fn_idx) = file.class_methods.get(&cls_fq).and_then(|m| m.get(mname)) {
                                    let mut vars: HashMap<String, String> = HashMap::new();
                                    vars.insert("$this".to_string(), cls_fq.clone());
                                    analyze_body(
                                        file_idx,
                                        fn_idx,
                                        Some(&cls_fq),
                                        mbody,
                                        files,
                                        global_funcs,
                                        global_methods,
                                        index,
                                        &mut vars,
                                        graph,
                                        0,
                                    );
                                }
                            }
                        }
                    }
                }
            }
            _ => {
                analyze_body(
                    file_idx,
                    file.script_fn,
                    None,
                    child,
                    files,
                    global_funcs,
                    global_methods,
                    index,
                    script_vars,
                    graph,
                    depth + 1,
                );
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn analyze_body(
    file_idx: usize,
    caller: usize,
    self_cls: Option<&str>,
    node: Node<'_>,
    files: &[PhpFile],
    global_funcs: &HashMap<String, Vec<usize>>,
    global_methods: &HashMap<String, Vec<usize>>,
    index: &TargetIndex,
    vars: &mut HashMap<String, String>,
    graph: &mut Graph,
    depth: usize,
) {
    if depth > MAX_AST_DEPTH {
        return;
    }
    let file = &files[file_idx];
    let src = &file.src;
    let line = node.start_position().row + 1;

    match node.kind() {
        "assignment_expression" => {
            if let (Some(lhs), Some(rhs)) = (node.child_by_field_name("left"), node.child_by_field_name("right")) {
                let var = text(lhs, src).trim().to_string();
                if var.starts_with('$') {
                    if let Some(ty) = infer_php_type(rhs, file) {
                        vars.insert(var, ty);
                    }
                }
            }
        }
        "object_creation_expression" => {
            let mut c = node.walk();
            for ch in node.children(&mut c) {
                if matches!(ch.kind(), "name" | "qualified_name") {
                    let cls = resolve_php_name(text(ch, src).trim(), file);
                    if matches!(cls.as_str(), "ReflectionClass" | "ReflectionMethod" | "ReflectionFunction") {
                        graph.reflection_sites += 1;
                        graph.uncertain[caller].push(Uncertainty::Reflection);
                    }
                    for sym in index.match_external(&cls, "__construct") {
                        push_edge(graph, caller, Dest::Sym(sym), line);
                    }
                    break;
                }
            }
        }
        "function_call_expression" => {
            if let Some(fnode) = node.child_by_field_name("function") {
                let raw = text(fnode, src).trim();
                if raw.starts_with('$') || matches!(raw, "eval" | "call_user_func" | "call_user_func_array") {
                    graph.reflection_sites += 1;
                    graph.uncertain[caller].push(Uncertainty::Reflection);
                } else {
                    let resolved = resolve_php_name(raw, file);
                    if let Some((owner, member)) = resolved.rsplit_once('\\') {
                        for sym in index.match_external(owner, member) {
                            push_edge(graph, caller, Dest::Sym(sym), line);
                        }
                    }
                    if let Some(ms) = global_funcs.get(&resolved) {
                        for &m in ms {
                            push_edge(graph, caller, Dest::Method(m), line);
                        }
                    }
                    if let Some(ms) = global_funcs.get(raw) {
                        for &m in ms {
                            push_edge(graph, caller, Dest::Method(m), line);
                        }
                    }
                }
            }
        }
        "scoped_call_expression" => {
            if let (Some(scope), Some(name_n)) = (node.child_by_field_name("scope"), node.child_by_field_name("name")) {
                let scope_raw = text(scope, src).trim();
                let method = text(name_n, src).trim();
                if scope_raw.starts_with('$') || method.starts_with('$') {
                    graph.reflection_sites += 1;
                    graph.uncertain[caller].push(Uncertainty::Reflection);
                } else {
                    let cls = if matches!(scope_raw, "self" | "static") {
                        self_cls.unwrap_or(scope_raw).to_string()
                    } else {
                        resolve_php_name(scope_raw, file)
                    };
                    for sym in index.match_external(&cls, method) {
                        push_edge(graph, caller, Dest::Sym(sym), line);
                    }
                    if let Some(ms) = global_methods.get(&format!("{cls}::{method}")) {
                        for &m in ms {
                            push_edge(graph, caller, Dest::Method(m), line);
                        }
                    }
                }
            }
        }
        "member_call_expression" => {
            if let (Some(obj), Some(name_n)) = (node.child_by_field_name("object"), node.child_by_field_name("name")) {
                let obj_raw = text(obj, src).trim();
                let method = text(name_n, src).trim();
                if method.starts_with('$') {
                    graph.reflection_sites += 1;
                    graph.uncertain[caller].push(Uncertainty::Reflection);
                } else if let Some(cls) = vars.get(obj_raw) {
                    for sym in index.match_external(cls, method) {
                        push_edge(graph, caller, Dest::Sym(sym), line);
                    }
                    if let Some(ms) = global_methods.get(&format!("{cls}::{method}")) {
                        for &m in ms {
                            push_edge(graph, caller, Dest::Method(m), line);
                        }
                    }
                }
            }
        }
        _ => {}
    }

    let mut c = node.walk();
    for ch in node.children(&mut c) {
        analyze_body(file_idx, caller, self_cls, ch, files, global_funcs, global_methods, index, vars, graph, depth + 1);
    }
}

fn infer_php_type(rhs: Node<'_>, file: &PhpFile) -> Option<String> {
    if rhs.kind() == "object_creation_expression" {
        let mut c = rhs.walk();
        for ch in rhs.children(&mut c) {
            if matches!(ch.kind(), "name" | "qualified_name") {
                return Some(resolve_php_name(text(ch, &file.src).trim(), file));
            }
        }
    }
    None
}

fn resolve_php_name(raw: &str, file: &PhpFile) -> String {
    if let Some(abs) = raw.strip_prefix('\\') {
        return abs.to_string();
    }
    let parts: Vec<&str> = raw.split('\\').collect();
    if let Some(mapped) = file.imports.get(parts[0]) {
        if parts.len() == 1 {
            return mapped.clone();
        }
        return format!("{mapped}\\{}", parts[1..].join("\\"));
    }
    qualify(&file.namespace, raw)
}

fn push_edge(graph: &mut Graph, caller: usize, to: Dest, line: usize) {
    if !graph.edges[caller].iter().any(|e| e.to == to) {
        graph.edges[caller].push(Edge { to, kind: EdgeKind::Static, line });
    }
}

// ---- entrypoints -----------------------------------------------------------------------------------------------------------------

fn collect_entrypoints(files: &[PhpFile], funcs: &[PhpFunc], cfg: &EntrypointSpec, diagnostics: &mut Vec<Diagnostic>) -> Vec<Entry> {
    let mut entries: Vec<Entry> = Vec::new();
    let mut seen: HashSet<usize> = HashSet::new();
    let add = |entries: &mut Vec<Entry>, seen: &mut HashSet<usize>, m: usize, kind: &'static str| {
        if seen.insert(m) {
            entries.push(Entry { method: m, kind, dynamic_only: false });
        }
    };

    if cfg.mode == "auto" {
        for f in files {
            if f.has_script_stmts {
                add(&mut entries, &mut seen, f.script_fn, "script");
            }
        }
        for (i, f) in funcs.iter().enumerate() {
            if !f.is_script && f.is_public && matches!(f.name.as_str(), "__invoke" | "handle" | "index") {
                add(&mut entries, &mut seen, i, "handler");
            }
        }
        if entries.is_empty() {
            for (i, f) in funcs.iter().enumerate() {
                if !f.is_script && f.is_public {
                    add(&mut entries, &mut seen, i, "public-api");
                }
            }
        }
    } else if cfg.mode == "public-api" {
        for (i, f) in funcs.iter().enumerate() {
            if !f.is_script && f.is_public {
                add(&mut entries, &mut seen, i, "public-api");
            }
        }
    }

    for explicit in &cfg.explicit {
        let mut matched = false;
        for (i, f) in funcs.iter().enumerate() {
            if f.id == *explicit || f.name == *explicit {
                add(&mut entries, &mut seen, i, "explicit");
                matched = true;
            }
        }
        if !matched {
            push_diag(diagnostics, None, format!("explicit entrypoint '{}' did not match any PHP function", crate::safe(explicit)));
        }
    }

    entries
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().fold(String::with_capacity(bytes.len() * 2), |mut s, b| {
        let _ = write!(s, "{b:02x}");
        s
    })
}

fn push_diag(list: &mut Vec<Diagnostic>, file: Option<String>, message: String) {
    if list.len() < MAX_DIAGNOSTICS {
        list.push(Diagnostic { file, message });
    }
}
