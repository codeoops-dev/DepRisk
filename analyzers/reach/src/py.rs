//! Python static reachability analyzer (ADR 0061).
//! Parses `.py` files with `tree-sitter-python`, builds a conservative call graph over modules, functions, and class methods,
//! resolves imports and local variable bindings, marks dynamic/reflective constructs (`eval`, `exec`, `getattr`, `__import__`,
//! `importlib.import_module`) as reflection uncertainty so unsound `unreachable` verdicts are never emitted, and delegates
//! shortest-path labeling to the shared `reach::label_targets` engine.

use crate::analyze::{Dest, Edge, EdgeKind, Graph, Uncertainty};
use crate::discover::{self, FileClass};
use crate::program::text;
use crate::protocol::*;
use crate::reach::{self, Completeness, Entry, Names};
use crate::targets::TargetIndex;
use sha2::{Digest, Sha256};
use std::collections::{HashMap, HashSet};
use std::fmt::Write as _;
use std::path::Path;
use tree_sitter::{Node, Tree};

const MAX_DIAGNOSTICS: usize = 200;
const MAX_TOTAL_SOURCE_BYTES: usize = 512 * 1024 * 1024;
const MAX_AST_DEPTH: usize = 256;
const PY_SKIPPED_DIRS: &[&str] =
    &[".venv", "venv", "__pycache__", ".tox", ".pytest_cache", ".mypy_cache", ".ruff_cache", "site-packages", "dist", "build", ".eggs"];

// ---- symbol validation -----------------------------------------------------------------------------------------------------------

fn is_py_ident(s: &str) -> bool {
    let mut chars = s.chars();
    matches!(chars.next(), Some(c) if c.is_ascii_alphabetic() || c == '_') && chars.all(|c| c.is_ascii_alphanumeric() || c == '_')
}

/// Validates a Python symbol: dotted ASCII identifiers (`module.func`, `pkg.sub.Class.method`, `module.*`, `pkg.Class.*`),
/// at least two segments, max 512 chars.
pub fn split_symbol(symbol: &str) -> Result<(String, Option<String>), String> {
    if symbol.is_empty() || symbol.len() > 512 {
        return Err("Python symbol is empty or longer than 512 characters".to_string());
    }
    let parts: Vec<&str> = symbol.split('.').collect();
    if parts.len() < 2 {
        return Err(format!("invalid Python symbol '{}': expected module.symbol or module.*", crate::safe(symbol)));
    }
    let last = parts[parts.len() - 1];
    if !(is_py_ident(last) || last == "*") || !parts[..parts.len() - 1].iter().all(|p| is_py_ident(p)) {
        return Err(format!("'{}' is not a valid Python symbol", crate::safe(symbol)));
    }
    let (owner, member) = symbol.rsplit_once('.').expect("at least two parts");
    Ok((owner.to_string(), if member == "*" { None } else { Some(member.to_string()) }))
}

// ---- program model ---------------------------------------------------------------------------------------------------------------

struct PyFile {
    rel: String,
    module: String,
    src: String,
    tree: Tree,
    imports: HashMap<String, String>,
    wildcard_imports: Vec<String>,
    local_imported_modules: Vec<String>,
    has_main_guard: bool,
    module_fn: usize,
    top_funcs: HashMap<String, usize>,
    classes: HashMap<String, usize>,
}

struct PyClass {
    name: String,
    methods: HashMap<String, usize>,
}

struct PyFunc {
    id: String,
    file: usize,
    name: String,
    class: Option<usize>,
    is_module: bool,
    decorated: bool,
}

struct PyNames<'a> {
    funcs: &'a [PyFunc],
    files: &'a [PyFile],
}

impl Names for PyNames<'_> {
    fn method_id(&self, m: usize) -> String {
        self.funcs[m].id.clone()
    }

    fn method_file(&self, m: usize) -> Option<String> {
        self.files.get(self.funcs[m].file).map(|f| f.rel.clone())
    }
}

fn rel_to_module(rel: &str) -> String {
    let trimmed = rel.strip_suffix(".py").unwrap_or(rel);
    let trimmed = trimmed.strip_suffix("/__init__").or_else(|| trimmed.strip_suffix("__init__")).unwrap_or(trimmed);
    trimmed.replace('/', ".")
}

fn resolve_relative_module(current_module: &str, rel: &str, dots: usize, rest: &str) -> String {
    let is_init = rel.ends_with("__init__.py");
    let mut parts: Vec<&str> = if current_module.is_empty() { Vec::new() } else { current_module.split('.').collect() };
    let pops = if is_init { dots.saturating_sub(1) } else { dots };
    for _ in 0..pops {
        parts.pop();
    }
    if !rest.is_empty() {
        for seg in rest.split('.') {
            if !seg.is_empty() {
                parts.push(seg);
            }
        }
    }
    parts.join(".")
}

// ---- entry point -----------------------------------------------------------------------------------------------------------------

pub fn execute(request: &Request) -> Result<Output, String> {
    let index = TargetIndex::build_with(&request.targets, split_symbol)?;
    let root = Path::new(&request.root);
    let discovery = discover::discover_with_skip(root, request.limits.max_files, PY_SKIPPED_DIRS, |name| {
        if name.ends_with(".py") {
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
    parser.set_language(&tree_sitter_python::LANGUAGE.into()).map_err(|e| format!("grammar error: {e}"))?;
    let file_timeout = std::time::Duration::from_millis(request.limits.file_timeout_ms);

    let mut files: Vec<PyFile> = Vec::new();
    let mut funcs: Vec<PyFunc> = Vec::new();
    let mut classes: Vec<PyClass> = Vec::new();
    let mut module_to_file: HashMap<String, usize> = HashMap::new();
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
                if !module.is_empty() {
                    module_to_file.insert(module.clone(), file_idx);
                }
                let module_fn = funcs.len();
                funcs.push(PyFunc {
                    id: format!("{}::<module>", file.rel),
                    file: file_idx,
                    name: "<module>".to_string(),
                    class: None,
                    is_module: true,
                    decorated: false,
                });
                let mut py_file = PyFile {
                    rel: file.rel.clone(),
                    module,
                    src,
                    tree,
                    imports: HashMap::new(),
                    wildcard_imports: Vec::new(),
                    local_imported_modules: Vec::new(),
                    has_main_guard: false,
                    module_fn,
                    top_funcs: HashMap::new(),
                    classes: HashMap::new(),
                };
                let tree_clone = py_file.tree.clone();
                collect_declarations(file_idx, tree_clone.root_node(), &mut py_file, &mut funcs, &mut classes);
                files.push(py_file);
            }
            None => {
                stats.files_skipped += 1;
                incomplete = true;
                push_diag(&mut diagnostics, Some(file.rel.clone()), "parse timed out; not analyzed".to_string());
            }
        }
    }

    let mut analyzer = PyAnalyzer {
        files: &files,
        classes: &classes,
        module_to_file: &module_to_file,
        targets: &index,
        edges: vec![Vec::new(); funcs.len()],
        uncertain: vec![Vec::new(); funcs.len()],
        seen: HashSet::new(),
        reflection_sites: 0,
    };
    analyzer.analyze_all();

    let graph = Graph { edges: analyzer.edges, uncertain: analyzer.uncertain, reflection_sites: analyzer.reflection_sites };
    let entries = compute_entrypoints(&files, &funcs, &module_to_file, &request.entrypoints, &mut diagnostics);
    let names = PyNames { funcs: &funcs, files: &files };
    let results = reach::label_targets(&names, &graph, &index, &request.targets, &entries, &Completeness { incomplete });

    stats.types = classes.len();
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
        language: "python",
        source_digest: hex(&Sha256::digest(digest_lines.as_bytes())),
        stats,
        entrypoints: shown,
        results,
        diagnostics,
    })
}

// ---- phase 1: declarations & imports ---------------------------------------------------------------------------------------------

fn collect_declarations(file_idx: usize, root: Node, file: &mut PyFile, funcs: &mut Vec<PyFunc>, classes: &mut Vec<PyClass>) {
    let src = file.src.clone();
    let rel = file.rel.clone();
    let module = file.module.clone();

    let mut cursor = root.walk();
    for child in root.children(&mut cursor) {
        collect_stmt(child, file_idx, &src, &rel, &module, None, false, file, funcs, classes, 0);
    }
}

#[allow(clippy::too_many_arguments)]
fn collect_stmt(
    node: Node,
    file_idx: usize,
    src: &str,
    rel: &str,
    module: &str,
    class_idx: Option<usize>,
    decorated: bool,
    file: &mut PyFile,
    funcs: &mut Vec<PyFunc>,
    classes: &mut Vec<PyClass>,
    depth: usize,
) {
    if depth > MAX_AST_DEPTH {
        return;
    }
    match node.kind() {
        "decorated_definition" => {
            if let Some(def) = node.child_by_field_name("definition") {
                collect_stmt(def, file_idx, src, rel, module, class_idx, true, file, funcs, classes, depth + 1);
            }
        }
        "function_definition" => {
            let Some(name_node) = node.child_by_field_name("name") else { return };
            let name = text(name_node, src).to_string();
            let id = match class_idx {
                Some(c) => format!("{rel}::{}.{}", classes[c].name, name),
                None => format!("{rel}::{name}"),
            };
            let idx = funcs.len();
            funcs.push(PyFunc { id, file: file_idx, name: name.clone(), class: class_idx, is_module: false, decorated });
            match class_idx {
                Some(c) => {
                    classes[c].methods.insert(name, idx);
                }
                None => {
                    file.top_funcs.insert(name, idx);
                }
            }
        }
        "class_definition" => {
            let Some(name_node) = node.child_by_field_name("name") else { return };
            let name = text(name_node, src).to_string();
            let c_idx = classes.len();
            classes.push(PyClass { name: name.clone(), methods: HashMap::new() });
            file.classes.insert(name, c_idx);
            if let Some(body) = node.child_by_field_name("body") {
                let mut bc = body.walk();
                for stmt in body.children(&mut bc) {
                    collect_stmt(stmt, file_idx, src, rel, module, Some(c_idx), false, file, funcs, classes, depth + 1);
                }
            }
        }
        "import_statement" => {
            collect_import(node, src, file);
        }
        "import_from_statement" => {
            collect_import_from(node, src, rel, module, file);
        }
        "if_statement" => {
            if let Some(cond) = node.child_by_field_name("condition") {
                let ctext = text(cond, src);
                if ctext.contains("__name__") && ctext.contains("__main__") {
                    file.has_main_guard = true;
                }
            }
            let mut cc = node.walk();
            for ch in node.named_children(&mut cc) {
                if ch.kind() == "block" || ch.kind() == "elif_clause" || ch.kind() == "else_clause" {
                    let mut bc = ch.walk();
                    for st in ch.children(&mut bc) {
                        collect_stmt(st, file_idx, src, rel, module, class_idx, false, file, funcs, classes, depth + 1);
                    }
                }
            }
        }
        "try_statement" | "with_statement" => {
            let mut cc = node.walk();
            for ch in node.named_children(&mut cc) {
                if matches!(ch.kind(), "block" | "except_clause" | "else_clause" | "finally_clause") {
                    let mut bc = ch.walk();
                    for st in ch.children(&mut bc) {
                        collect_stmt(st, file_idx, src, rel, module, class_idx, false, file, funcs, classes, depth + 1);
                    }
                }
            }
        }
        _ => {}
    }
}

fn collect_import(node: Node, src: &str, file: &mut PyFile) {
    let mut cursor = node.walk();
    for child in node.named_children(&mut cursor) {
        match child.kind() {
            "dotted_name" => {
                let target = text(child, src).trim().to_string();
                if let Some(top) = target.split('.').next() {
                    file.imports.insert(top.to_string(), top.to_string());
                }
                file.local_imported_modules.push(target);
            }
            "aliased_import" => {
                let name = child.child_by_field_name("name").map(|n| text(n, src).trim().to_string());
                let alias = child.child_by_field_name("alias").map(|n| text(n, src).trim().to_string());
                if let (Some(target), Some(al)) = (name, alias) {
                    file.imports.insert(al, target.clone());
                    file.local_imported_modules.push(target);
                }
            }
            _ => {}
        }
    }
}

fn collect_import_from(node: Node, src: &str, rel: &str, current_module: &str, file: &mut PyFile) {
    let Some(mod_node) = node.child_by_field_name("module_name") else { return };
    let base_module = match mod_node.kind() {
        "relative_import" => {
            let raw = text(mod_node, src).trim();
            let dots = raw.chars().take_while(|&c| c == '.').count();
            let rest = &raw[dots..];
            resolve_relative_module(current_module, rel, dots, rest)
        }
        _ => text(mod_node, src).trim().to_string(),
    };
    if !base_module.is_empty() {
        file.local_imported_modules.push(base_module.clone());
    }

    let mut cursor = node.walk();
    for child in node.children(&mut cursor) {
        if child.id() == mod_node.id() {
            continue;
        }
        match child.kind() {
            "wildcard_import" => {
                if !base_module.is_empty() {
                    file.wildcard_imports.push(base_module.clone());
                }
            }
            "dotted_name" => {
                let sym = text(child, src).trim().to_string();
                let full = if base_module.is_empty() { sym.clone() } else { format!("{base_module}.{sym}") };
                file.imports.insert(sym, full.clone());
                file.local_imported_modules.push(full);
            }
            "aliased_import" => {
                let name = child.child_by_field_name("name").map(|n| text(n, src).trim().to_string());
                let alias = child.child_by_field_name("alias").map(|n| text(n, src).trim().to_string());
                if let (Some(sym), Some(al)) = (name, alias) {
                    let full = if base_module.is_empty() { sym } else { format!("{base_module}.{sym}") };
                    file.imports.insert(al, full.clone());
                    file.local_imported_modules.push(full);
                }
            }
            _ => {}
        }
    }
}

// ---- phase 2: body walk & call-graph edges ---------------------------------------------------------------------------------------

struct PyAnalyzer<'a> {
    files: &'a [PyFile],
    classes: &'a [PyClass],
    module_to_file: &'a HashMap<String, usize>,
    targets: &'a TargetIndex,
    edges: Vec<Vec<Edge>>,
    uncertain: Vec<Vec<Uncertainty>>,
    seen: HashSet<(usize, bool, usize, bool)>,
    reflection_sites: usize,
}

impl<'a> PyAnalyzer<'a> {
    fn analyze_all(&mut self) {
        for file_idx in 0..self.files.len() {
            let root = self.files[file_idx].tree.root_node();
            let mod_fn = self.files[file_idx].module_fn;
            // Record edges from importing local modules to their `<module>` init node.
            for imported in &self.files[file_idx].local_imported_modules {
                if let Some(&target_file) = self.module_to_file.get(imported) {
                    if target_file != file_idx {
                        self.add_edge(mod_fn, Dest::Method(self.files[target_file].module_fn), EdgeKind::Static, 1);
                    }
                }
            }
            // Bare module wildcard symbol matches (e.g., `pkg.*` on `import pkg`).
            for target_mod in self.files[file_idx].imports.values() {
                self.match_module_wildcards(mod_fn, target_mod, 1);
            }
            let mut locals = HashMap::new();
            self.walk_body(root, file_idx, mod_fn, None, &mut locals, 0);
        }
    }

    fn add_edge(&mut self, from: usize, to: Dest, kind: EdgeKind, line: usize) {
        let dest_id = match to {
            Dest::Method(m) | Dest::Sym(m) => m,
        };
        let key = (from, matches!(to, Dest::Sym(_)), dest_id, kind == EdgeKind::Dynamic);
        if self.seen.insert(key) {
            self.edges[from].push(Edge { to, kind, line });
        }
    }

    fn add_uncertainty(&mut self, from: usize, u: Uncertainty) {
        if !self.uncertain[from].contains(&u) {
            self.uncertain[from].push(u);
        }
    }

    fn record_reflection(&mut self, from: usize) {
        self.reflection_sites += 1;
        self.add_uncertainty(from, Uncertainty::Reflection);
    }

    fn walk_body(
        &mut self,
        node: Node,
        file_idx: usize,
        cur_fn: usize,
        cur_class: Option<usize>,
        locals: &mut HashMap<String, String>,
        depth: usize,
    ) {
        if depth > MAX_AST_DEPTH {
            self.add_uncertainty(cur_fn, Uncertainty::Incomplete);
            return;
        }
        let src = &self.files[file_idx].src;
        match node.kind() {
            "decorated_definition" => {
                // Analyze decorator expressions in the enclosing scope (e.g. `@pkg.route(...)`).
                let mut cursor = node.walk();
                for child in node.children(&mut cursor) {
                    if child.kind() == "decorator" {
                        self.walk_body(child, file_idx, cur_fn, cur_class, locals, depth + 1);
                    }
                }
                if let Some(def) = node.child_by_field_name("definition") {
                    self.walk_body(def, file_idx, cur_fn, cur_class, locals, depth + 1);
                }
                return;
            }
            "function_definition" => {
                let Some(name_node) = node.child_by_field_name("name") else { return };
                let name = text(name_node, src);
                let target_fn = match cur_class {
                    Some(c) => self.classes[c].methods.get(name).copied(),
                    None => self.files[file_idx].top_funcs.get(name).copied(),
                };
                if let Some(fn_idx) = target_fn {
                    let mut fn_locals = HashMap::new();
                    if let Some(params) = node.child_by_field_name("parameters") {
                        self.collect_param_types(params, file_idx, &mut fn_locals);
                    }
                    if let Some(body) = node.child_by_field_name("body") {
                        self.walk_body(body, file_idx, fn_idx, cur_class, &mut fn_locals, depth + 1);
                    }
                }
                return;
            }
            "class_definition" => {
                let Some(name_node) = node.child_by_field_name("name") else { return };
                let name = text(name_node, src);
                if let Some(&c_idx) = self.files[file_idx].classes.get(name) {
                    if let Some(body) = node.child_by_field_name("body") {
                        let mut cls_locals = HashMap::new();
                        self.walk_body(body, file_idx, cur_fn, Some(c_idx), &mut cls_locals, depth + 1);
                    }
                }
                return;
            }
            "assignment" => {
                if let (Some(left), Some(right)) = (node.child_by_field_name("left"), node.child_by_field_name("right")) {
                    if left.kind() == "identifier" {
                        let var = text(left, src).to_string();
                        if let Some(ty_node) = node.child_by_field_name("type") {
                            if let Some(resolved) = self.resolve_expr_chain(ty_node, file_idx, locals) {
                                locals.insert(var.clone(), resolved);
                            }
                        }
                        if let Some(resolved) = self.infer_rhs_type(right, file_idx, locals) {
                            locals.insert(var, resolved);
                        }
                    }
                }
            }
            "call" => {
                self.handle_call(node, file_idx, cur_fn, cur_class, locals);
            }
            _ => {}
        }

        let mut cursor = node.walk();
        for child in node.children(&mut cursor) {
            self.walk_body(child, file_idx, cur_fn, cur_class, locals, depth + 1);
        }
    }

    fn collect_param_types(&self, params: Node, file_idx: usize, locals: &mut HashMap<String, String>) {
        let src = &self.files[file_idx].src;
        let mut cursor = params.walk();
        for child in params.named_children(&mut cursor) {
            if matches!(child.kind(), "typed_parameter" | "typed_default_parameter") {
                let mut name: Option<String> = None;
                let mut ty_node: Option<Node> = child.child_by_field_name("type");
                let mut cc = child.walk();
                for sub in child.named_children(&mut cc) {
                    if sub.kind() == "identifier" && name.is_none() {
                        name = Some(text(sub, src).to_string());
                    } else if sub.kind() == "type" && ty_node.is_none() {
                        ty_node = Some(sub);
                    }
                }
                if let (Some(v), Some(t)) = (name, ty_node) {
                    if let Some(resolved) = self.resolve_expr_chain(t, file_idx, locals) {
                        locals.insert(v, resolved);
                    }
                }
            }
        }
    }

    fn infer_rhs_type(&self, rhs: Node, file_idx: usize, locals: &HashMap<String, String>) -> Option<String> {
        match rhs.kind() {
            "call" => rhs.child_by_field_name("function").and_then(|f| self.resolve_expr_chain(f, file_idx, locals)),
            "identifier" | "attribute" => self.resolve_expr_chain(rhs, file_idx, locals),
            "await" => rhs.named_child(0).and_then(|inner| self.infer_rhs_type(inner, file_idx, locals)),
            _ => None,
        }
    }

    fn resolve_expr_chain(&self, node: Node, file_idx: usize, locals: &HashMap<String, String>) -> Option<String> {
        let src = &self.files[file_idx].src;
        match node.kind() {
            "type" => node.named_child(0).and_then(|c| self.resolve_expr_chain(c, file_idx, locals)),
            "identifier" => {
                let name = text(node, src);
                if let Some(bound) = locals.get(name) {
                    return Some(bound.clone());
                }
                if let Some(imp) = self.files[file_idx].imports.get(name) {
                    return Some(imp.clone());
                }
                Some(name.to_string())
            }
            "attribute" => {
                let obj = node.child_by_field_name("object")?;
                let attr = node.child_by_field_name("attribute")?;
                let attr_name = text(attr, src);
                let base = self.resolve_expr_chain(obj, file_idx, locals)?;
                Some(format!("{base}.{attr_name}"))
            }
            "call" => {
                // Chained call such as `urllib3.PoolManager().request(...)`: treat the callee as the return type chain.
                let func = node.child_by_field_name("function")?;
                self.resolve_expr_chain(func, file_idx, locals)
            }
            _ => None,
        }
    }

    fn handle_call(&mut self, call_node: Node, file_idx: usize, cur_fn: usize, cur_class: Option<usize>, locals: &HashMap<String, String>) {
        let src = &self.files[file_idx].src;
        let line = call_node.start_position().row + 1;
        let Some(func_node) = call_node.child_by_field_name("function") else { return };

        // Check callback arguments: passing a local function by name adds a dynamic edge.
        if let Some(args) = call_node.child_by_field_name("arguments") {
            let mut ac = args.walk();
            for arg in args.named_children(&mut ac) {
                let candidate = if arg.kind() == "keyword_argument" { arg.child_by_field_name("value") } else { Some(arg) };
                if let Some(expr) = candidate {
                    if expr.kind() == "identifier" {
                        let aname = text(expr, src);
                        if let Some(&f_idx) = self.files[file_idx].top_funcs.get(aname) {
                            self.add_edge(cur_fn, Dest::Method(f_idx), EdgeKind::Dynamic, line);
                        }
                    }
                }
            }
        }

        // Dynamic / reflective calls (ADR 0061: never emit unsound unreachable).
        if func_node.kind() == "identifier" {
            let bare = text(func_node, src);
            if matches!(bare, "eval" | "exec" | "compile" | "getattr" | "setattr" | "delattr" | "__import__" | "globals" | "locals") {
                self.record_reflection(cur_fn);
                return;
            }
        }

        let resolved = self.resolve_expr_chain(func_node, file_idx, locals);

        if let Some(ref fq) = resolved {
            if matches!(
                fq.as_str(),
                "importlib.import_module"
                    | "builtins.eval"
                    | "builtins.exec"
                    | "builtins.getattr"
                    | "builtins.setattr"
                    | "builtins.__import__"
                    | "builtins.compile"
            ) {
                self.record_reflection(cur_fn);
                return;
            }

            // 1. Direct match against external target symbols (exact or prefix wildcard).
            let mut matched_external = self.match_external_chain(cur_fn, fq, EdgeKind::Static, line);

            // 2. Wildcard imports (`from yaml import *` + `load(...)`).
            if !matched_external && !fq.contains('.') {
                for wild_mod in &self.files[file_idx].wildcard_imports {
                    let candidate = format!("{wild_mod}.{fq}");
                    if self.match_external_chain(cur_fn, &candidate, EdgeKind::Dynamic, line) {
                        matched_external = true;
                    }
                }
            }

            // 3. Project-internal resolution.
            let matched_internal = self.match_internal_call(file_idx, cur_fn, cur_class, func_node, fq, line);

            // 4. Unresolved receiver check: `unknown_obj.member(...)` where `member` is a target symbol's member.
            if !matched_external && !matched_internal && func_node.kind() == "attribute" {
                if let Some(attr) = func_node.child_by_field_name("attribute") {
                    let member = text(attr, src);
                    for &sym in self.targets.with_member(member) {
                        self.add_uncertainty(cur_fn, Uncertainty::NameMatch(sym));
                    }
                }
            }
        } else if func_node.kind() == "attribute" {
            if let Some(attr) = func_node.child_by_field_name("attribute") {
                let member = text(attr, src);
                for &sym in self.targets.with_member(member) {
                    self.add_uncertainty(cur_fn, Uncertainty::NameMatch(sym));
                }
            }
        } else if func_node.kind() == "subscript" {
            // Dynamic dispatch such as `handlers[name](...)` or `globals()[name](...)`.
            self.record_reflection(cur_fn);
        }
    }

    fn match_module_wildcards(&mut self, from: usize, module_path: &str, line: usize) {
        let mut cur = module_path;
        loop {
            for &sym in self.targets.type_syms(cur) {
                if self.targets.syms[sym].member.is_none() {
                    self.add_edge(from, Dest::Sym(sym), EdgeKind::Static, line);
                }
            }
            match cur.rsplit_once('.') {
                Some((parent, _)) => cur = parent,
                None => break,
            }
        }
    }

    fn match_external_chain(&mut self, from: usize, fq: &str, kind: EdgeKind, line: usize) -> bool {
        let mut hit = false;
        // Exact match `owner.member` and owner wildcard `owner.*`.
        if let Some((owner, member)) = fq.rsplit_once('.') {
            for sym in self.targets.match_external(owner, member) {
                self.add_edge(from, Dest::Sym(sym), kind, line);
                hit = true;
            }
            // Also check parent prefix wildcards (e.g., `urllib3.*` when calling `urllib3.PoolManager.request`).
            let mut prefix = owner;
            while let Some((parent, _)) = prefix.rsplit_once('.') {
                for &sym in self.targets.type_syms(parent) {
                    if self.targets.syms[sym].member.is_none() {
                        self.add_edge(from, Dest::Sym(sym), kind, line);
                        hit = true;
                    }
                }
                prefix = parent;
            }
        }
        // Calling a class constructor `pkg.Class(...)` also matches `pkg.Class.*` and `pkg.Class.__init__`.
        for &sym in self.targets.type_syms(fq) {
            if self.targets.syms[sym].member.is_none() || self.targets.syms[sym].member.as_deref() == Some("__init__") {
                self.add_edge(from, Dest::Sym(sym), kind, line);
                hit = true;
            }
        }
        hit
    }

    fn match_internal_call(
        &mut self,
        file_idx: usize,
        cur_fn: usize,
        cur_class: Option<usize>,
        func_node: Node,
        fq: &str,
        line: usize,
    ) -> bool {
        let src = &self.files[file_idx].src;
        // `self.method(...)` or `cls.method(...)`
        if func_node.kind() == "attribute" {
            if let (Some(obj), Some(attr)) = (func_node.child_by_field_name("object"), func_node.child_by_field_name("attribute")) {
                let obj_text = text(obj, src);
                let attr_name = text(attr, src);
                if matches!(obj_text, "self" | "cls") {
                    if let Some(c_idx) = cur_class {
                        if let Some(&m) = self.classes[c_idx].methods.get(attr_name) {
                            self.add_edge(cur_fn, Dest::Method(m), EdgeKind::Static, line);
                            return true;
                        }
                    }
                }
            }
        }

        // Same-file top-level function or class constructor.
        if let Some(&f_idx) = self.files[file_idx].top_funcs.get(fq) {
            self.add_edge(cur_fn, Dest::Method(f_idx), EdgeKind::Static, line);
            return true;
        }
        if let Some(&c_idx) = self.files[file_idx].classes.get(fq) {
            if let Some(&init_fn) = self.classes[c_idx].methods.get("__init__") {
                self.add_edge(cur_fn, Dest::Method(init_fn), EdgeKind::Static, line);
            }
            return true;
        }

        // Local class method call via inferred local type (`obj.method` where `fq` is `ClassName.method`).
        if let Some((owner, member)) = fq.rsplit_once('.') {
            if let Some(&c_idx) = self.files[file_idx].classes.get(owner) {
                if let Some(&m) = self.classes[c_idx].methods.get(member) {
                    self.add_edge(cur_fn, Dest::Method(m), EdgeKind::Static, line);
                    return true;
                }
            }
            // Cross-module function call: `pkg.mod.func`.
            if let Some(&target_file) = self.module_to_file.get(owner) {
                if let Some(&f_idx) = self.files[target_file].top_funcs.get(member) {
                    self.add_edge(cur_fn, Dest::Method(f_idx), EdgeKind::Static, line);
                    return true;
                }
                if let Some(&c_idx) = self.files[target_file].classes.get(member) {
                    if let Some(&init_fn) = self.classes[c_idx].methods.get("__init__") {
                        self.add_edge(cur_fn, Dest::Method(init_fn), EdgeKind::Static, line);
                    }
                    return true;
                }
            }
            // Cross-module class method call: `pkg.mod.Class.method`.
            if let Some((mod_part, class_name)) = owner.rsplit_once('.') {
                if let Some(&target_file) = self.module_to_file.get(mod_part) {
                    if let Some(&c_idx) = self.files[target_file].classes.get(class_name) {
                        if let Some(&m) = self.classes[c_idx].methods.get(member) {
                            self.add_edge(cur_fn, Dest::Method(m), EdgeKind::Static, line);
                            return true;
                        }
                    }
                }
            }
        }
        false
    }
}

// ---- phase 3: entrypoints --------------------------------------------------------------------------------------------------------

fn compute_entrypoints(
    files: &[PyFile],
    funcs: &[PyFunc],
    module_to_file: &HashMap<String, usize>,
    spec: &EntrypointSpec,
    diagnostics: &mut Vec<Diagnostic>,
) -> Vec<Entry> {
    let mut entries = Vec::new();
    let mut seen = vec![false; funcs.len()];
    let mut add = |entries: &mut Vec<Entry>, m: usize, kind: &'static str| {
        if !seen[m] {
            seen[m] = true;
            entries.push(Entry { method: m, kind, dynamic_only: false });
        }
    };

    if spec.mode == "auto" {
        let mut imported_files: HashSet<usize> = HashSet::new();
        for f in files {
            for imp in &f.local_imported_modules {
                if let Some(&tf) = module_to_file.get(imp) {
                    imported_files.insert(tf);
                } else if let Some((parent, _)) = imp.rsplit_once('.') {
                    if let Some(&tf) = module_to_file.get(parent) {
                        imported_files.insert(tf);
                    }
                }
            }
        }

        for (fi, f) in files.iter().enumerate() {
            if f.has_main_guard || !imported_files.contains(&fi) {
                add(&mut entries, f.module_fn, "module");
            }
        }

        for (i, func) in funcs.iter().enumerate() {
            if func.decorated {
                add(&mut entries, i, "framework");
            } else if !func.is_module && func.class.is_none() && func.name == "main" {
                add(&mut entries, i, "main");
            }
        }
    } else if spec.mode == "public-api" {
        for (i, func) in funcs.iter().enumerate() {
            if func.is_module {
                add(&mut entries, i, "module");
            } else if !func.name.starts_with('_') {
                add(&mut entries, i, "public-api");
            }
        }
    }

    for name in &spec.explicit {
        let before = entries.len();
        let file_wild = name.strip_suffix("::*");
        for (i, func) in funcs.iter().enumerate() {
            let matches = match file_wild {
                Some(rel) => files[func.file].rel == rel,
                None => func.id == *name,
            };
            if matches {
                add(&mut entries, i, "explicit");
            }
        }
        if entries.len() == before {
            push_diag(diagnostics, None, format!("explicit entrypoint '{}' matches no Python function", crate::safe(name)));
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
