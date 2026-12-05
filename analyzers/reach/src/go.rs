//! Go static reachability analyzer (ADR 0065).
//! Parses `.go` files (excluding `*_test.go`) with `tree-sitter-go`, builds a conservative call graph over packages,
//! functions, and receiver methods, resolves `import` aliases and local variable bindings, marks `reflect` usage as
//! reflection uncertainty so unsound `unreachable` verdicts are never emitted, and delegates shortest-path labeling
//! to the shared `reach::label_targets` engine.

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
const GO_SKIPPED_DIRS: &[&str] = &["vendor", "testdata"];

// ---- symbol validation -----------------------------------------------------------------------------------------------------------

fn is_go_ident(s: &str) -> bool {
    let mut chars = s.chars();
    matches!(chars.next(), Some(c) if c.is_ascii_alphabetic() || c == '_') && chars.all(|c| c.is_ascii_alphanumeric() || c == '_')
}

fn is_go_import_path(s: &str) -> bool {
    if s.is_empty() || s.contains("..") || s.starts_with('/') || s.ends_with('/') {
        return false;
    }
    s.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '/' | '.' | '-' | '_'))
}

/// Validates a Go symbol: `<importPath>.<Symbol>`, `<importPath>.<Type>.<Method>`, or `<importPath>.*`, max 512 chars.
pub fn split_symbol(symbol: &str) -> Result<(String, Option<String>), String> {
    if symbol.is_empty() || symbol.len() > 512 {
        return Err("Go symbol is empty or longer than 512 characters".to_string());
    }
    let Some((owner, member)) = symbol.rsplit_once('.') else {
        return Err(format!("invalid Go symbol '{}': expected import/path.Symbol or import/path.*", crate::safe(symbol)));
    };
    if !is_go_import_path(owner) || !(is_go_ident(member) || member == "*") {
        return Err(format!("'{}' is not a valid Go symbol", crate::safe(symbol)));
    }
    Ok((owner.to_string(), if member == "*" { None } else { Some(member.to_string()) }))
}

// ---- program model ---------------------------------------------------------------------------------------------------------------

struct GoFile {
    rel: String,
    package: String,
    src: String,
    tree: Tree,
    imports: HashMap<String, String>,
    dot_imports: Vec<String>,
    imports_reflect: bool,
    top_funcs: HashMap<String, usize>,
    methods: HashMap<String, HashMap<String, usize>>,
}

struct GoFunc {
    id: String,
    file: usize,
    package: String,
    name: String,
    recv_type: Option<String>,
    is_exported: bool,
    is_http_handler: bool,
}

struct GoNames<'a> {
    funcs: &'a [GoFunc],
    files: &'a [GoFile],
}

impl Names for GoNames<'_> {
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
    let discovery = discover::discover_with_skip(root, request.limits.max_files, GO_SKIPPED_DIRS, |name| {
        if name.ends_with(".go") && !name.ends_with("_test.go") {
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
    parser.set_language(&tree_sitter_go::LANGUAGE.into()).map_err(|e| format!("grammar error: {e}"))?;
    let file_timeout = std::time::Duration::from_millis(request.limits.file_timeout_ms);

    let mut files: Vec<GoFile> = Vec::new();
    let mut funcs: Vec<GoFunc> = Vec::new();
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
                files.push(GoFile {
                    rel: file.rel.clone(),
                    package: String::new(),
                    src,
                    tree,
                    imports: HashMap::new(),
                    dot_imports: Vec::new(),
                    imports_reflect: false,
                    top_funcs: HashMap::new(),
                    methods: HashMap::new(),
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

    let mut pkg_funcs: HashMap<(String, String), Vec<usize>> = HashMap::new();
    let mut pkg_methods: HashMap<(String, String, String), Vec<usize>> = HashMap::new();
    for (idx, f) in funcs.iter().enumerate() {
        if let Some(rt) = &f.recv_type {
            pkg_methods.entry((f.package.clone(), rt.clone(), f.name.clone())).or_default().push(idx);
        } else {
            pkg_funcs.entry((f.package.clone(), f.name.clone())).or_default().push(idx);
        }
    }

    let mut graph = Graph { edges: vec![Vec::new(); funcs.len()], uncertain: vec![Vec::new(); funcs.len()], reflection_sites: 0 };

    for file_idx in 0..files.len() {
        let tree_copy = files[file_idx].tree.clone();
        analyze_file(file_idx, tree_copy.root_node(), &files, &funcs, &pkg_funcs, &pkg_methods, &index, &mut graph);
    }

    let entries = collect_entrypoints(&funcs, &request.entrypoints, &mut diagnostics);
    let names = GoNames { funcs: &funcs, files: &files };
    let results = reach::label_targets(&names, &graph, &index, &request.targets, &entries, &reach::Completeness { incomplete });

    stats.types = files.iter().map(|f| f.methods.len()).sum();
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
        language: "go",
        source_digest: hex(&Sha256::digest(digest_lines.as_bytes())),
        stats,
        entrypoints: shown,
        results,
        diagnostics,
    })
}

// ---- declaration collection ------------------------------------------------------------------------------------------------------

fn collect_declarations(file_idx: usize, root: Node<'_>, files: &mut [GoFile], funcs: &mut Vec<GoFunc>) {
    let mut cursor = root.walk();
    for child in root.children(&mut cursor) {
        match child.kind() {
            "package_clause" => {
                let mut c = child.walk();
                for sub in child.children(&mut c) {
                    if sub.kind() == "package_identifier" {
                        files[file_idx].package = text(sub, &files[file_idx].src).trim().to_string();
                    }
                }
            }
            "import_declaration" => {
                let src = files[file_idx].src.clone();
                let mut imports = Vec::new();
                let mut dots = Vec::new();
                let mut uses_reflect = false;
                collect_imports(child, &src, &mut imports, &mut dots, &mut uses_reflect, 0);
                for (alias, path) in imports {
                    files[file_idx].imports.insert(alias, path);
                }
                files[file_idx].dot_imports.extend(dots);
                if uses_reflect {
                    files[file_idx].imports_reflect = true;
                }
            }
            "function_declaration" => {
                if let Some(name_node) = child.child_by_field_name("name") {
                    let name = text(name_node, &files[file_idx].src).trim().to_string();
                    let pkg = if files[file_idx].package.is_empty() { "main".to_string() } else { files[file_idx].package.clone() };
                    let is_exported = name.chars().next().map(|c| c.is_ascii_uppercase()).unwrap_or(false);
                    let params = child.child_by_field_name("parameters").map(|p| text(p, &files[file_idx].src)).unwrap_or("");
                    let is_http_handler = name == "ServeHTTP" || params.contains("ResponseWriter");
                    let id = format!("{pkg}.{name}");
                    let idx = funcs.len();
                    funcs.push(GoFunc {
                        id,
                        file: file_idx,
                        package: pkg,
                        name: name.clone(),
                        recv_type: None,
                        is_exported,
                        is_http_handler,
                    });
                    files[file_idx].top_funcs.insert(name, idx);
                }
            }
            "method_declaration" => {
                if let Some(name_node) = child.child_by_field_name("name") {
                    let name = text(name_node, &files[file_idx].src).trim().to_string();
                    let recv =
                        child.child_by_field_name("receiver").map(|r| extract_receiver_type(r, &files[file_idx].src)).unwrap_or_default();
                    if !recv.is_empty() {
                        let pkg = if files[file_idx].package.is_empty() { "main".to_string() } else { files[file_idx].package.clone() };
                        let is_exported = name.chars().next().map(|c| c.is_ascii_uppercase()).unwrap_or(false);
                        let params = child.child_by_field_name("parameters").map(|p| text(p, &files[file_idx].src)).unwrap_or("");
                        let is_http_handler = name == "ServeHTTP" || params.contains("ResponseWriter");
                        let id = format!("{pkg}.{recv}.{name}");
                        let idx = funcs.len();
                        funcs.push(GoFunc {
                            id,
                            file: file_idx,
                            package: pkg,
                            name: name.clone(),
                            recv_type: Some(recv.clone()),
                            is_exported,
                            is_http_handler,
                        });
                        files[file_idx].methods.entry(recv).or_default().insert(name, idx);
                    }
                }
            }
            _ => {}
        }
    }
}

fn extract_receiver_type(recv_node: Node<'_>, src: &str) -> String {
    let raw = text(recv_node, src);
    // e.g. `(s *Server)` or `(Server)` -> `Server`
    let inner = raw.trim().trim_start_matches('(').trim_end_matches(')').trim();
    let last = inner.split_whitespace().last().unwrap_or(inner);
    last.trim_start_matches('*').split('[').next().unwrap_or(last).trim().to_string()
}

fn collect_imports(
    node: Node<'_>,
    src: &str,
    imports: &mut Vec<(String, String)>,
    dots: &mut Vec<String>,
    uses_reflect: &mut bool,
    depth: usize,
) {
    if depth > MAX_AST_DEPTH {
        return;
    }
    if node.kind() == "import_spec" {
        if let Some(path_node) = node.child_by_field_name("path") {
            let path = text(path_node, src).trim().trim_matches('"').trim_matches('`').to_string();
            if path == "reflect" {
                *uses_reflect = true;
            }
            let alias = node.child_by_field_name("name").map(|n| text(n, src).trim().to_string());
            match alias.as_deref() {
                Some("_") => {}
                Some(".") => dots.push(path),
                Some(a) => imports.push((a.to_string(), path)),
                None => {
                    let default_alias = path.rsplit('/').next().unwrap_or(&path).to_string();
                    imports.push((default_alias, path));
                }
            }
        }
        return;
    }
    let mut c = node.walk();
    for ch in node.children(&mut c) {
        collect_imports(ch, src, imports, dots, uses_reflect, depth + 1);
    }
}

// ---- call graph construction -----------------------------------------------------------------------------------------------------

#[allow(clippy::too_many_arguments)]
fn analyze_file(
    file_idx: usize,
    root: Node<'_>,
    files: &[GoFile],
    funcs: &[GoFunc],
    pkg_funcs: &HashMap<(String, String), Vec<usize>>,
    pkg_methods: &HashMap<(String, String, String), Vec<usize>>,
    index: &TargetIndex,
    graph: &mut Graph,
) {
    let file = &files[file_idx];
    let src = &file.src;
    if file.imports_reflect {
        graph.reflection_sites += 1;
        for (idx, f) in funcs.iter().enumerate() {
            if f.file == file_idx {
                graph.uncertain[idx].push(Uncertainty::Reflection);
            }
        }
    }

    let mut cursor = root.walk();
    for child in root.children(&mut cursor) {
        match child.kind() {
            "function_declaration" => {
                if let (Some(name_node), Some(body)) = (child.child_by_field_name("name"), child.child_by_field_name("body")) {
                    let name = text(name_node, src).trim();
                    if let Some(&fn_idx) = file.top_funcs.get(name) {
                        let mut vars: HashMap<String, String> = HashMap::new();
                        analyze_body(file_idx, fn_idx, None, body, files, pkg_funcs, pkg_methods, index, &mut vars, graph, 0);
                    }
                }
            }
            "method_declaration" => {
                if let (Some(name_node), Some(body)) = (child.child_by_field_name("name"), child.child_by_field_name("body")) {
                    let name = text(name_node, src).trim();
                    let recv = child.child_by_field_name("receiver").map(|r| extract_receiver_type(r, src)).unwrap_or_default();
                    let recv_var = child.child_by_field_name("receiver").and_then(|r| extract_receiver_var(r, src));
                    if let Some(&fn_idx) = file.methods.get(&recv).and_then(|m| m.get(name)) {
                        let mut vars: HashMap<String, String> = HashMap::new();
                        if let Some(rv) = recv_var {
                            vars.insert(rv, recv.clone());
                        }
                        analyze_body(file_idx, fn_idx, Some(&recv), body, files, pkg_funcs, pkg_methods, index, &mut vars, graph, 0);
                    }
                }
            }
            _ => {}
        }
    }
}

fn extract_receiver_var(recv_node: Node<'_>, src: &str) -> Option<String> {
    let inner = text(recv_node, src).trim().trim_start_matches('(').trim_end_matches(')').trim();
    let mut parts = inner.split_whitespace();
    let first = parts.next()?;
    let _second = parts.next()?;
    Some(first.to_string())
}

#[allow(clippy::too_many_arguments)]
fn analyze_body(
    file_idx: usize,
    caller: usize,
    self_ty: Option<&str>,
    node: Node<'_>,
    files: &[GoFile],
    pkg_funcs: &HashMap<(String, String), Vec<usize>>,
    pkg_methods: &HashMap<(String, String, String), Vec<usize>>,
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
        "short_var_declaration" => {
            if let (Some(lhs), Some(rhs)) = (node.child_by_field_name("left"), node.child_by_field_name("right")) {
                let var = text(lhs, src).split(',').next().unwrap_or("").trim().to_string();
                if is_go_ident(&var) {
                    if let Some(ty) = infer_go_type(rhs, file) {
                        vars.insert(var, ty);
                    }
                }
            }
        }
        "var_spec" => {
            if let Some(name_n) = node.child_by_field_name("name") {
                let var = text(name_n, src).trim().to_string();
                if is_go_ident(&var) {
                    if let Some(ty_n) = node.child_by_field_name("type") {
                        let raw = text(ty_n, src).trim().trim_start_matches('*');
                        vars.insert(var, resolve_go_type(raw, file));
                    }
                }
            }
        }
        "call_expression" => {
            if let Some(func_node) = node.child_by_field_name("function") {
                resolve_go_call(file_idx, caller, self_ty, func_node, line, files, pkg_funcs, pkg_methods, index, vars, graph);
            }
        }
        _ => {}
    }

    let mut c = node.walk();
    for ch in node.children(&mut c) {
        analyze_body(file_idx, caller, self_ty, ch, files, pkg_funcs, pkg_methods, index, vars, graph, depth + 1);
    }
}

fn resolve_go_type(raw: &str, file: &GoFile) -> String {
    let clean = raw.trim().trim_start_matches('*').trim_start_matches('&');
    if let Some((pkg, ty)) = clean.split_once('.') {
        if let Some(import_path) = file.imports.get(pkg) {
            return format!("{import_path}.{ty}");
        }
    }
    clean.to_string()
}

fn infer_go_type(rhs: Node<'_>, file: &GoFile) -> Option<String> {
    let raw = text(rhs, &file.src).trim();
    // Handle `pkg.NewThing(...)` -> importPath or `&pkg.Thing{}` -> importPath.Thing
    if let Some(before_brace) = raw.strip_prefix('&').and_then(|s| s.split('{').next()) {
        return Some(resolve_go_type(before_brace.trim(), file));
    }
    if let Some(before_paren) = raw.split('(').next() {
        let trimmed = before_paren.trim();
        if let Some((pkg, _)) = trimmed.split_once('.') {
            if let Some(import_path) = file.imports.get(pkg) {
                return Some(import_path.clone());
            }
        }
    }
    None
}

#[allow(clippy::too_many_arguments)]
fn resolve_go_call(
    file_idx: usize,
    caller: usize,
    _self_ty: Option<&str>,
    func_node: Node<'_>,
    line: usize,
    files: &[GoFile],
    pkg_funcs: &HashMap<(String, String), Vec<usize>>,
    pkg_methods: &HashMap<(String, String, String), Vec<usize>>,
    index: &TargetIndex,
    vars: &HashMap<String, String>,
    graph: &mut Graph,
) {
    let file = &files[file_idx];
    let src = &file.src;

    if func_node.kind() == "selector_expression" {
        let Some(operand) = func_node.child_by_field_name("operand") else { return };
        let Some(field) = func_node.child_by_field_name("field") else { return };
        let op = text(operand, src).trim();
        let member = text(field, src).trim();

        if op == "reflect" || matches!(member, "MethodByName" | "FieldByName") {
            graph.reflection_sites += 1;
            graph.uncertain[caller].push(Uncertainty::Reflection);
        }

        // 1. Imported package call: `alias.Symbol(...)`
        if let Some(import_path) = file.imports.get(op) {
            for sym in index.match_external(import_path, member) {
                push_edge(graph, caller, Dest::Sym(sym), line);
            }
            // Local package match by last path segment
            let short_pkg = import_path.rsplit('/').next().unwrap_or(import_path);
            if let Some(ms) = pkg_funcs.get(&(short_pkg.to_string(), member.to_string())) {
                for &m in ms {
                    push_edge(graph, caller, Dest::Method(m), line);
                }
            }
        }

        // 2. Method call on typed local variable: `v.Method(...)`
        if let Some(var_ty) = vars.get(op) {
            for sym in index.match_external(var_ty, member) {
                push_edge(graph, caller, Dest::Sym(sym), line);
            }
            let pkg = if file.package.is_empty() { "main".to_string() } else { file.package.clone() };
            let short_ty = var_ty.rsplit('.').next().unwrap_or(var_ty);
            if let Some(ms) = pkg_methods.get(&(pkg, short_ty.to_string(), member.to_string())) {
                for &m in ms {
                    push_edge(graph, caller, Dest::Method(m), line);
                }
            }
        }
        return;
    }

    // Direct call: `Func(...)`
    let name = text(func_node, src).trim();
    let pkg = if file.package.is_empty() { "main".to_string() } else { file.package.clone() };
    if let Some(ms) = pkg_funcs.get(&(pkg, name.to_string())) {
        for &m in ms {
            push_edge(graph, caller, Dest::Method(m), line);
        }
    }
    for dot in &file.dot_imports {
        for sym in index.match_external(dot, name) {
            push_edge(graph, caller, Dest::Sym(sym), line);
        }
    }
}

fn push_edge(graph: &mut Graph, caller: usize, to: Dest, line: usize) {
    if !graph.edges[caller].iter().any(|e| e.to == to) {
        graph.edges[caller].push(Edge { to, kind: EdgeKind::Static, line });
    }
}

// ---- entrypoints -----------------------------------------------------------------------------------------------------------------

fn collect_entrypoints(funcs: &[GoFunc], cfg: &EntrypointSpec, diagnostics: &mut Vec<Diagnostic>) -> Vec<Entry> {
    let mut entries: Vec<Entry> = Vec::new();
    let mut seen: HashSet<usize> = HashSet::new();
    let add = |entries: &mut Vec<Entry>, seen: &mut HashSet<usize>, m: usize, kind: &'static str| {
        if seen.insert(m) {
            entries.push(Entry { method: m, kind, dynamic_only: false });
        }
    };

    if cfg.mode == "auto" {
        for (i, f) in funcs.iter().enumerate() {
            if f.recv_type.is_none() && f.package == "main" && f.name == "main" {
                add(&mut entries, &mut seen, i, "main");
            } else if f.recv_type.is_none() && f.name == "init" {
                add(&mut entries, &mut seen, i, "init");
            } else if f.is_http_handler {
                add(&mut entries, &mut seen, i, "http-handler");
            }
        }
        if entries.is_empty() {
            for (i, f) in funcs.iter().enumerate() {
                if f.is_exported {
                    add(&mut entries, &mut seen, i, "public-api");
                }
            }
        }
    } else if cfg.mode == "public-api" {
        for (i, f) in funcs.iter().enumerate() {
            if f.is_exported {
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
            push_diag(diagnostics, None, format!("explicit entrypoint '{}' did not match any Go function", crate::safe(explicit)));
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
