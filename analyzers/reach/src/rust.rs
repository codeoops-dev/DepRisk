//! Rust static reachability analyzer (ADR 0065).
//! Parses `.rs` files with `tree-sitter-rust`, builds a conservative call graph over modules, free functions, and `impl`
//! methods, resolves `use` declarations and local variable bindings, marks `unsafe` blocks, `extern` FFI blocks, and
//! dynamic dispatch (`dyn Trait`) as reflection uncertainty so unsound `unreachable` verdicts are never emitted, and
//! delegates shortest-path labeling to the shared `reach::label_targets` engine.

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
const RUST_SKIPPED_DIRS: &[&str] = &["target", ".cargo", "vendor"];

// ---- symbol validation -----------------------------------------------------------------------------------------------------------

fn is_rust_ident(s: &str) -> bool {
    let mut chars = s.chars();
    matches!(chars.next(), Some(c) if c.is_ascii_alphabetic() || c == '_') && chars.all(|c| c.is_ascii_alphanumeric() || c == '_')
}

/// Validates a Rust symbol: `::`-separated ASCII identifiers (`crate_name::func`, `regex::Regex::new`, `openssl::ssl::*`),
/// at least two segments, max 512 chars.
pub fn split_symbol(symbol: &str) -> Result<(String, Option<String>), String> {
    if symbol.is_empty() || symbol.len() > 512 {
        return Err("Rust symbol is empty or longer than 512 characters".to_string());
    }
    let parts: Vec<&str> = symbol.split("::").collect();
    if parts.len() < 2 {
        return Err(format!("invalid Rust symbol '{}': expected crate::symbol or crate::*", crate::safe(symbol)));
    }
    let last = parts[parts.len() - 1];
    if !(is_rust_ident(last) || last == "*") || !parts[..parts.len() - 1].iter().all(|p| is_rust_ident(p)) {
        return Err(format!("'{}' is not a valid Rust symbol", crate::safe(symbol)));
    }
    let (owner, member) = symbol.rsplit_once("::").expect("at least two parts");
    Ok((owner.to_string(), if member == "*" { None } else { Some(member.to_string()) }))
}

// ---- program model ---------------------------------------------------------------------------------------------------------------

struct RsFile {
    rel: String,
    module: String,
    src: String,
    tree: Tree,
    imports: HashMap<String, String>,
    wildcard_imports: Vec<String>,
    top_funcs: HashMap<String, usize>,
    impl_methods: HashMap<String, HashMap<String, usize>>,
}

struct RsFunc {
    id: String,
    file: usize,
    name: String,
    impl_type: Option<String>,
    is_pub: bool,
    is_main_attr: bool,
    is_extern: bool,
}

struct RsNames<'a> {
    funcs: &'a [RsFunc],
    files: &'a [RsFile],
}

impl Names for RsNames<'_> {
    fn method_id(&self, m: usize) -> String {
        self.funcs[m].id.clone()
    }

    fn method_file(&self, m: usize) -> Option<String> {
        self.files.get(self.funcs[m].file).map(|f| f.rel.clone())
    }
}

fn rel_to_module(rel: &str) -> String {
    let trimmed = rel.strip_suffix(".rs").unwrap_or(rel);
    let trimmed = trimmed.strip_prefix("src/").unwrap_or(trimmed);
    let trimmed =
        trimmed.strip_suffix("/mod").or_else(|| trimmed.strip_suffix("/lib")).or_else(|| trimmed.strip_suffix("/main")).unwrap_or(trimmed);
    if matches!(trimmed, "lib" | "main" | "mod" | "") {
        "crate".to_string()
    } else {
        trimmed.replace('/', "::")
    }
}

// ---- entry point -----------------------------------------------------------------------------------------------------------------

pub fn execute(request: &Request) -> Result<Output, String> {
    let index = TargetIndex::build_with(&request.targets, split_symbol)?;
    let root = Path::new(&request.root);
    let discovery = discover::discover_with_skip(root, request.limits.max_files, RUST_SKIPPED_DIRS, |name| {
        if name.ends_with(".rs") {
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
    parser.set_language(&tree_sitter_rust::LANGUAGE.into()).map_err(|e| format!("grammar error: {e}"))?;
    let file_timeout = std::time::Duration::from_millis(request.limits.file_timeout_ms);

    let mut files: Vec<RsFile> = Vec::new();
    let mut funcs: Vec<RsFunc> = Vec::new();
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
                let module = rel_to_module(&file.rel);
                files.push(RsFile {
                    rel: file.rel.clone(),
                    module,
                    src,
                    tree,
                    imports: HashMap::new(),
                    wildcard_imports: Vec::new(),
                    top_funcs: HashMap::new(),
                    impl_methods: HashMap::new(),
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
        global_funcs.entry(f.id.clone()).or_default().push(idx);
        if let Some(ty) = &f.impl_type {
            global_methods.entry(format!("{ty}::{}", f.name)).or_default().push(idx);
        } else {
            global_funcs.entry(f.name.clone()).or_default().push(idx);
        }
    }

    let mut graph = Graph { edges: vec![Vec::new(); funcs.len()], uncertain: vec![Vec::new(); funcs.len()], reflection_sites: 0 };

    for file_idx in 0..files.len() {
        let tree_copy = files[file_idx].tree.clone();
        analyze_file(file_idx, tree_copy.root_node(), &files, &funcs, &global_funcs, &global_methods, &index, &mut graph);
    }

    let entries = collect_entrypoints(&funcs, &request.entrypoints, &mut diagnostics);
    let names = RsNames { funcs: &funcs, files: &files };
    let results = reach::label_targets(&names, &graph, &index, &request.targets, &entries, &reach::Completeness { incomplete });

    stats.types = files.iter().map(|f| f.impl_methods.len()).sum();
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
        language: "rust",
        source_digest: hex(&Sha256::digest(digest_lines.as_bytes())),
        stats,
        entrypoints: shown,
        results,
        diagnostics,
    })
}

// ---- declaration collection ------------------------------------------------------------------------------------------------------

fn collect_declarations(file_idx: usize, root: Node<'_>, files: &mut [RsFile], funcs: &mut Vec<RsFunc>) {
    let mod_prefix = files[file_idx].module.clone();
    collect_items(file_idx, root, &mod_prefix, files, funcs, 0);
}

fn collect_items(file_idx: usize, node: Node<'_>, mod_prefix: &str, files: &mut [RsFile], funcs: &mut Vec<RsFunc>, depth: usize) {
    if depth > MAX_AST_DEPTH {
        return;
    }
    let mut cursor = node.walk();
    let mut pending_main_attr = false;
    for child in node.children(&mut cursor) {
        match child.kind() {
            "attribute_item" => {
                let attr = text(child, &files[file_idx].src);
                if attr.contains("main") || attr.contains("no_mangle") || attr.contains("export_name") {
                    pending_main_attr = true;
                }
            }
            "use_declaration" => {
                pending_main_attr = false;
                if let Some(arg) = child.child_by_field_name("argument") {
                    let src = files[file_idx].src.clone();
                    let mut imports = Vec::new();
                    let mut wildcards = Vec::new();
                    collect_use_tree(arg, "", &src, &mut imports, &mut wildcards, 0);
                    for (alias, fq) in imports {
                        files[file_idx].imports.insert(alias, fq);
                    }
                    files[file_idx].wildcard_imports.extend(wildcards);
                }
            }
            "function_item" => {
                if let Some(name_node) = child.child_by_field_name("name") {
                    let name = text(name_node, &files[file_idx].src).to_string();
                    let header = text(child, &files[file_idx].src);
                    let is_pub = has_visibility(child);
                    let is_extern = header.contains("extern \"") || header.contains("extern '");
                    let id = format!("{mod_prefix}::{name}");
                    let idx = funcs.len();
                    funcs.push(RsFunc {
                        id,
                        file: file_idx,
                        name: name.clone(),
                        impl_type: None,
                        is_pub,
                        is_main_attr: pending_main_attr,
                        is_extern,
                    });
                    files[file_idx].top_funcs.insert(name, idx);
                }
                pending_main_attr = false;
            }
            "impl_item" => {
                pending_main_attr = false;
                let ty_name = child.child_by_field_name("type").map(|n| clean_type_name(text(n, &files[file_idx].src))).unwrap_or_default();
                if !ty_name.is_empty() {
                    if let Some(body) = child.child_by_field_name("body") {
                        let mut bcur = body.walk();
                        for member in body.children(&mut bcur) {
                            if member.kind() == "function_item" {
                                if let Some(mname_node) = member.child_by_field_name("name") {
                                    let mname = text(mname_node, &files[file_idx].src).to_string();
                                    let is_pub = has_visibility(member);
                                    let id = format!("{mod_prefix}::{ty_name}::{mname}");
                                    let idx = funcs.len();
                                    funcs.push(RsFunc {
                                        id,
                                        file: file_idx,
                                        name: mname.clone(),
                                        impl_type: Some(ty_name.clone()),
                                        is_pub,
                                        is_main_attr: false,
                                        is_extern: false,
                                    });
                                    files[file_idx].impl_methods.entry(ty_name.clone()).or_default().insert(mname, idx);
                                }
                            }
                        }
                    }
                }
            }
            "mod_item" => {
                pending_main_attr = false;
                if let (Some(name_node), Some(body)) = (child.child_by_field_name("name"), child.child_by_field_name("body")) {
                    let sub = text(name_node, &files[file_idx].src);
                    let next_prefix = format!("{mod_prefix}::{sub}");
                    collect_items(file_idx, body, &next_prefix, files, funcs, depth + 1);
                }
            }
            _ => {
                if !child.is_extra() {
                    pending_main_attr = false;
                }
            }
        }
    }
}

fn has_visibility(node: Node<'_>) -> bool {
    let mut cursor = node.walk();
    for child in node.children(&mut cursor) {
        if child.kind() == "visibility_modifier" {
            return true;
        }
    }
    false
}

fn clean_type_name(raw: &str) -> String {
    let stripped = raw.split('<').next().unwrap_or(raw).trim();
    stripped.rsplit("::").next().unwrap_or(stripped).trim().to_string()
}

fn collect_use_tree(
    node: Node<'_>,
    prefix: &str,
    src: &str,
    imports: &mut Vec<(String, String)>,
    wildcards: &mut Vec<String>,
    depth: usize,
) {
    if depth > MAX_AST_DEPTH {
        return;
    }
    match node.kind() {
        "scoped_identifier" | "identifier" | "crate" | "super" | "self" => {
            let full = join_path(prefix, text(node, src).trim().trim_start_matches("::"));
            if let Some(last) = full.rsplit("::").next() {
                if last == "self" {
                    if let Some((owner, _)) = full.rsplit_once("::") {
                        if let Some(alias) = owner.rsplit("::").next() {
                            imports.push((alias.to_string(), owner.to_string()));
                        }
                    }
                } else {
                    imports.push((last.to_string(), full));
                }
            }
        }
        "use_as_clause" => {
            if let (Some(path_n), Some(alias_n)) = (node.child_by_field_name("path"), node.child_by_field_name("alias")) {
                let full = join_path(prefix, text(path_n, src).trim().trim_start_matches("::"));
                let alias = text(alias_n, src).trim().to_string();
                imports.push((alias, full));
            }
        }
        "use_wildcard" => {
            let raw = text(node, src).trim().trim_end_matches("::*").trim_end_matches('*').trim_start_matches("::");
            let full = join_path(prefix, raw);
            if !full.is_empty() {
                wildcards.push(full);
            }
        }
        "scoped_use_list" => {
            let sub_prefix = node
                .child_by_field_name("path")
                .map(|p| join_path(prefix, text(p, src).trim().trim_start_matches("::")))
                .unwrap_or_else(|| prefix.to_string());
            if let Some(list) = node.child_by_field_name("list") {
                collect_use_tree(list, &sub_prefix, src, imports, wildcards, depth + 1);
            }
        }
        "use_list" => {
            let mut cursor = node.walk();
            for child in node.children(&mut cursor) {
                if child.is_named() {
                    collect_use_tree(child, prefix, src, imports, wildcards, depth + 1);
                }
            }
        }
        _ => {}
    }
}

fn join_path(prefix: &str, suffix: &str) -> String {
    if prefix.is_empty() {
        suffix.to_string()
    } else if suffix.is_empty() {
        prefix.to_string()
    } else {
        format!("{prefix}::{suffix}")
    }
}

// ---- call graph construction -----------------------------------------------------------------------------------------------------

#[allow(clippy::too_many_arguments)]
fn analyze_file(
    file_idx: usize,
    node: Node<'_>,
    files: &[RsFile],
    funcs: &[RsFunc],
    global_funcs: &HashMap<String, Vec<usize>>,
    global_methods: &HashMap<String, Vec<usize>>,
    index: &TargetIndex,
    graph: &mut Graph,
) {
    let mod_prefix = files[file_idx].module.clone();
    walk_items_for_analysis(file_idx, node, &mod_prefix, files, funcs, global_funcs, global_methods, index, graph, 0);
}

#[allow(clippy::too_many_arguments)]
fn walk_items_for_analysis(
    file_idx: usize,
    node: Node<'_>,
    mod_prefix: &str,
    files: &[RsFile],
    funcs: &[RsFunc],
    global_funcs: &HashMap<String, Vec<usize>>,
    global_methods: &HashMap<String, Vec<usize>>,
    index: &TargetIndex,
    graph: &mut Graph,
    depth: usize,
) {
    if depth > MAX_AST_DEPTH {
        return;
    }
    let src = &files[file_idx].src;
    let mut cursor = node.walk();
    for child in node.children(&mut cursor) {
        match child.kind() {
            "function_item" => {
                if let Some(name_node) = child.child_by_field_name("name") {
                    let name = text(name_node, src);
                    let id = format!("{mod_prefix}::{name}");
                    if let Some(&fn_idx) = global_funcs.get(&id).and_then(|v| v.first()) {
                        if let Some(body) = child.child_by_field_name("body") {
                            let mut vars: HashMap<String, String> = HashMap::new();
                            analyze_body(
                                file_idx,
                                fn_idx,
                                None,
                                body,
                                files,
                                funcs,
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
            "impl_item" => {
                let ty_name = child.child_by_field_name("type").map(|n| clean_type_name(text(n, src))).unwrap_or_default();
                if let Some(body) = child.child_by_field_name("body") {
                    let mut bcur = body.walk();
                    for member in body.children(&mut bcur) {
                        if member.kind() == "function_item" {
                            if let Some(mname_node) = member.child_by_field_name("name") {
                                let mname = text(mname_node, src);
                                let id = format!("{mod_prefix}::{ty_name}::{mname}");
                                if let Some(&fn_idx) = global_funcs.get(&id).and_then(|v| v.first()) {
                                    if let Some(mbody) = member.child_by_field_name("body") {
                                        let mut vars: HashMap<String, String> = HashMap::new();
                                        analyze_body(
                                            file_idx,
                                            fn_idx,
                                            Some(&ty_name),
                                            mbody,
                                            files,
                                            funcs,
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
            }
            "mod_item" => {
                if let (Some(name_node), Some(body)) = (child.child_by_field_name("name"), child.child_by_field_name("body")) {
                    let sub = text(name_node, src);
                    let next_prefix = format!("{mod_prefix}::{sub}");
                    walk_items_for_analysis(
                        file_idx,
                        body,
                        &next_prefix,
                        files,
                        funcs,
                        global_funcs,
                        global_methods,
                        index,
                        graph,
                        depth + 1,
                    );
                }
            }
            "foreign_mod_item" => {
                // FFI declaration block introduces conservative uncertainty for all functions in this file.
                graph.reflection_sites += 1;
                for (idx, f) in funcs.iter().enumerate() {
                    if f.file == file_idx {
                        graph.uncertain[idx].push(Uncertainty::Reflection);
                    }
                }
            }
            _ => {}
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn analyze_body(
    file_idx: usize,
    caller: usize,
    self_ty: Option<&str>,
    node: Node<'_>,
    files: &[RsFile],
    funcs: &[RsFunc],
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
        "unsafe_block" | "dynamic_type" => {
            graph.reflection_sites += 1;
            graph.uncertain[caller].push(Uncertainty::Reflection);
        }
        "let_declaration" => {
            if let Some(pat) = node.child_by_field_name("pattern") {
                let var_name = text(pat, src).trim().trim_start_matches("mut ").trim().to_string();
                if is_rust_ident(&var_name) {
                    if let Some(ty) = node.child_by_field_name("type") {
                        let resolved = resolve_path(text(ty, src).trim().trim_start_matches('&').trim_start_matches("mut ").trim(), file);
                        vars.insert(var_name.clone(), resolved);
                    } else if let Some(val) = node.child_by_field_name("value") {
                        if let Some(inferred) = infer_expr_type(val, file) {
                            vars.insert(var_name, inferred);
                        }
                    }
                }
            }
        }
        "call_expression" => {
            if let Some(func_node) = node.child_by_field_name("function") {
                resolve_call(file_idx, caller, self_ty, func_node, line, files, funcs, global_funcs, global_methods, index, vars, graph);
            }
        }
        _ => {}
    }

    let mut cursor = node.walk();
    for child in node.children(&mut cursor) {
        analyze_body(file_idx, caller, self_ty, child, files, funcs, global_funcs, global_methods, index, vars, graph, depth + 1);
    }
}

fn infer_expr_type(node: Node<'_>, file: &RsFile) -> Option<String> {
    let src = &file.src;
    match node.kind() {
        "call_expression" => {
            let f = node.child_by_field_name("function")?;
            let raw = text(f, src).trim();
            let resolved = resolve_path(raw, file);
            if let Some((owner, _)) = resolved.rsplit_once("::") {
                Some(owner.to_string())
            } else {
                None
            }
        }
        "struct_expression" => {
            let n = node.child_by_field_name("name")?;
            Some(resolve_path(text(n, src).trim(), file))
        }
        "try_expression" | "await_expression" | "reference_expression" | "parenthesized_expression" => {
            let mut c = node.walk();
            for ch in node.children(&mut c) {
                if ch.is_named() {
                    if let Some(t) = infer_expr_type(ch, file) {
                        return Some(t);
                    }
                }
            }
            None
        }
        _ => None,
    }
}

fn resolve_path(raw: &str, file: &RsFile) -> String {
    let cleaned = raw.trim().trim_start_matches("::");
    // Strip turbofish generics like `Foo::<T>::bar` -> `Foo::bar`
    let mut out = String::with_capacity(cleaned.len());
    let mut angle = 0usize;
    let bytes = cleaned.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if i + 2 < bytes.len() && bytes[i] == b':' && bytes[i + 1] == b':' && bytes[i + 2] == b'<' {
            angle += 1;
            i += 3;
            continue;
        }
        if bytes[i] == b'<' {
            angle += 1;
            i += 1;
            continue;
        }
        if bytes[i] == b'>' && angle > 0 {
            angle -= 1;
            i += 1;
            continue;
        }
        if angle == 0 {
            out.push(bytes[i] as char);
        }
        i += 1;
    }
    let parts: Vec<&str> = out.split("::").filter(|p| !p.is_empty()).collect();
    if parts.is_empty() {
        return out;
    }
    if let Some(mapped) = file.imports.get(parts[0]) {
        if parts.len() == 1 {
            return mapped.clone();
        }
        return format!("{mapped}::{}", parts[1..].join("::"));
    }
    parts.join("::")
}

#[allow(clippy::too_many_arguments)]
fn resolve_call(
    file_idx: usize,
    caller: usize,
    self_ty: Option<&str>,
    func_node: Node<'_>,
    line: usize,
    files: &[RsFile],
    _funcs: &[RsFunc],
    global_funcs: &HashMap<String, Vec<usize>>,
    global_methods: &HashMap<String, Vec<usize>>,
    index: &TargetIndex,
    vars: &HashMap<String, String>,
    graph: &mut Graph,
) {
    let file = &files[file_idx];
    let src = &file.src;

    if func_node.kind() == "field_expression" {
        // Method call: `receiver.method(...)`
        let Some(field) = func_node.child_by_field_name("field") else { return };
        let Some(value) = func_node.child_by_field_name("value") else { return };
        let method = text(field, src).trim();
        let recv_raw = text(value, src).trim();

        let mut matched_any = false;
        if recv_raw == "self" {
            if let Some(ty) = self_ty {
                if let Some(&m) = file.impl_methods.get(ty).and_then(|map| map.get(method)) {
                    push_edge(graph, caller, Dest::Method(m), line);
                    matched_any = true;
                }
            }
        } else if let Some(var_ty) = vars.get(recv_raw) {
            for sym in index.match_external(var_ty, method) {
                push_edge(graph, caller, Dest::Sym(sym), line);
                matched_any = true;
            }
            let short_ty = var_ty.rsplit("::").next().unwrap_or(var_ty);
            if let Some(ms) = global_methods.get(&format!("{short_ty}::{method}")) {
                for &m in ms {
                    push_edge(graph, caller, Dest::Method(m), line);
                    matched_any = true;
                }
            }
        }
        if !matched_any {
            if let Some(inferred) = infer_expr_type(value, file) {
                for sym in index.match_external(&inferred, method) {
                    push_edge(graph, caller, Dest::Sym(sym), line);
                }
            }
        }
        return;
    }

    let raw = text(func_node, src).trim();
    let resolved = resolve_path(raw, file);

    // 1. External symbol match via resolved `owner::member`
    if let Some((owner, member)) = resolved.rsplit_once("::") {
        for sym in index.match_external(owner, member) {
            push_edge(graph, caller, Dest::Sym(sym), line);
        }
    } else {
        // Unqualified call: check wildcard imports `use crate::foo::*;`
        for wc in &file.wildcard_imports {
            for sym in index.match_external(wc, &resolved) {
                push_edge(graph, caller, Dest::Sym(sym), line);
            }
        }
    }

    // 2. Internal function / impl method match
    if let Some(&m) = file.top_funcs.get(&resolved) {
        push_edge(graph, caller, Dest::Method(m), line);
    }
    if let Some(ms) = global_funcs.get(&resolved) {
        for &m in ms {
            push_edge(graph, caller, Dest::Method(m), line);
        }
    }
    if let Some(stripped) = resolved.strip_prefix("crate::") {
        if let Some(ms) = global_funcs.get(stripped) {
            for &m in ms {
                push_edge(graph, caller, Dest::Method(m), line);
            }
        }
    }
    if let Some((owner, member)) = resolved.rsplit_once("::") {
        let short_ty = owner.rsplit("::").next().unwrap_or(owner);
        if let Some(ms) = global_methods.get(&format!("{short_ty}::{member}")) {
            for &m in ms {
                push_edge(graph, caller, Dest::Method(m), line);
            }
        }
    }
}

fn push_edge(graph: &mut Graph, caller: usize, to: Dest, line: usize) {
    if !graph.edges[caller].iter().any(|e| e.to == to) {
        graph.edges[caller].push(Edge { to, kind: EdgeKind::Static, line });
    }
}

// ---- entrypoints -----------------------------------------------------------------------------------------------------------------

fn collect_entrypoints(funcs: &[RsFunc], cfg: &EntrypointSpec, diagnostics: &mut Vec<Diagnostic>) -> Vec<Entry> {
    let mut entries: Vec<Entry> = Vec::new();
    let mut seen: HashSet<usize> = HashSet::new();
    let add = |entries: &mut Vec<Entry>, seen: &mut HashSet<usize>, m: usize, kind: &'static str| {
        if seen.insert(m) {
            entries.push(Entry { method: m, kind, dynamic_only: false });
        }
    };

    if cfg.mode == "auto" {
        for (i, f) in funcs.iter().enumerate() {
            if f.impl_type.is_none() && (f.name == "main" || f.is_main_attr || f.is_extern) {
                add(&mut entries, &mut seen, i, "main");
            }
        }
        if entries.is_empty() {
            for (i, f) in funcs.iter().enumerate() {
                if f.is_pub {
                    add(&mut entries, &mut seen, i, "public-api");
                }
            }
        }
    } else if cfg.mode == "public-api" {
        for (i, f) in funcs.iter().enumerate() {
            if f.is_pub {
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
            push_diag(diagnostics, None, format!("explicit entrypoint '{}' did not match any Rust function", crate::safe(explicit)));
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
