//! Java static reachability analyzer (ADR 0061).
//! Parses `.java` files with `tree-sitter-java`, builds a conservative call graph over types, constructors, and methods,
//! resolves imports, fields, local variables, and polymorphic overrides, marks reflective constructs (`Class.forName`,
//! `Method.invoke`, `java.lang.reflect`, `Proxy.newProxyInstance`, `MethodHandles.lookup`) as reflection uncertainty so
//! unsound `unreachable` verdicts are never emitted, and delegates shortest-path labeling to `reach::label_targets`.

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
const JAVA_SKIPPED_DIRS: &[&str] = &["target", "build", ".gradle", ".mvn", ".idea", ".settings"];

// ---- program model ---------------------------------------------------------------------------------------------------------------

struct JavaFile {
    rel: String,
    package: String,
    src: String,
    tree: Tree,
    type_imports: HashMap<String, String>,
    wildcard_packages: Vec<String>,
    static_imports: HashMap<String, String>,
    static_wildcards: Vec<String>,
    imports_reflect: bool,
}

struct JavaType {
    file: usize,
    fq: String,
    is_public: bool,
    is_controller: bool,
    is_servlet: bool,
    bases: Vec<String>,
    fields: HashMap<String, String>,
    methods: Vec<usize>,
    init_method: usize,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum JavaMethodKind {
    Normal,
    Ctor,
    Init,
}

struct JavaMethod {
    id: String,
    file: usize,
    ty: usize,
    name: String,
    kind: JavaMethodKind,
    is_public: bool,
    is_static: bool,
    is_framework_entry: bool,
}

struct JavaNames<'a> {
    methods: &'a [JavaMethod],
    files: &'a [JavaFile],
}

impl Names for JavaNames<'_> {
    fn method_id(&self, m: usize) -> String {
        self.methods[m].id.clone()
    }

    fn method_file(&self, m: usize) -> Option<String> {
        self.files.get(self.methods[m].file).map(|f| f.rel.clone())
    }
}

// ---- entry point -----------------------------------------------------------------------------------------------------------------

pub fn execute(request: &Request) -> Result<Output, String> {
    // Java symbols share the exact dotted FQN syntax with C# (`pkg.Class.method`, `pkg.Class.#ctor`, `pkg.Class.*`).
    let index = TargetIndex::build(&request.targets)?;
    let root = Path::new(&request.root);
    let discovery = discover::discover_with_skip(root, request.limits.max_files, JAVA_SKIPPED_DIRS, |name| {
        if name.ends_with(".java") {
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
    parser.set_language(&tree_sitter_java::LANGUAGE.into()).map_err(|e| format!("grammar error: {e}"))?;
    let file_timeout = std::time::Duration::from_millis(request.limits.file_timeout_ms);

    let mut files: Vec<JavaFile> = Vec::new();
    let mut types: Vec<JavaType> = Vec::new();
    let mut methods: Vec<JavaMethod> = Vec::new();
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
                let mut jf = JavaFile {
                    rel: file.rel.clone(),
                    package: String::new(),
                    src,
                    tree,
                    type_imports: HashMap::new(),
                    wildcard_packages: Vec::new(),
                    static_imports: HashMap::new(),
                    static_wildcards: Vec::new(),
                    imports_reflect: false,
                };
                let tree_clone = jf.tree.clone();
                collect_file(file_idx, tree_clone.root_node(), &mut jf, &mut types, &mut methods);
                files.push(jf);
            }
            None => {
                stats.files_skipped += 1;
                incomplete = true;
                push_diag(&mut diagnostics, Some(file.rel.clone()), "parse timed out; not analyzed".to_string());
            }
        }
    }

    let mut type_by_fq: HashMap<String, usize> = HashMap::new();
    let mut subtypes: HashMap<String, Vec<usize>> = HashMap::new();
    for (ti, t) in types.iter().enumerate() {
        type_by_fq.insert(t.fq.clone(), ti);
        for base in &t.bases {
            let resolved = resolve_type_name(&files[t.file], &type_by_fq, base);
            subtypes.entry(resolved).or_default().push(ti);
            subtypes.entry(base.clone()).or_default().push(ti);
        }
    }

    let mut analyzer = JavaAnalyzer {
        files: &files,
        types: &types,
        methods: &methods,
        type_by_fq: &type_by_fq,
        subtypes: &subtypes,
        targets: &index,
        edges: vec![Vec::new(); methods.len()],
        uncertain: vec![Vec::new(); methods.len()],
        seen: HashSet::new(),
        reflection_sites: 0,
    };
    analyzer.analyze_all();

    let graph = Graph { edges: analyzer.edges, uncertain: analyzer.uncertain, reflection_sites: analyzer.reflection_sites };
    let entries = compute_entrypoints(&types, &methods, &request.entrypoints, &mut diagnostics);
    let names = JavaNames { methods: &methods, files: &files };
    let results = reach::label_targets(&names, &graph, &index, &request.targets, &entries, &Completeness { incomplete });

    stats.types = types.len();
    stats.methods = methods.len();
    stats.edges = graph.edges.iter().map(|e| e.len()).sum();
    stats.entrypoints = entries.iter().filter(|e| methods[e.method].kind != JavaMethodKind::Init).count();
    stats.reflection_sites = graph.reflection_sites;

    let mut shown: Vec<EntrypointOut> = entries
        .iter()
        .filter(|e| methods[e.method].kind != JavaMethodKind::Init)
        .map(|e| EntrypointOut { method: methods[e.method].id.clone(), kind: e.kind.to_string() })
        .collect();
    shown.sort_by(|a, b| a.method.cmp(&b.method));
    shown.truncate(200);

    Ok(Output {
        schema_version: SCHEMA_VERSION,
        analyzer: AnalyzerInfo { name: "deprisk-reach", version: env!("CARGO_PKG_VERSION") },
        language: "java",
        source_digest: hex(&Sha256::digest(digest_lines.as_bytes())),
        stats,
        entrypoints: shown,
        results,
        diagnostics,
    })
}

// ---- phase 1: declarations & imports ---------------------------------------------------------------------------------------------

fn collect_file(file_idx: usize, root: Node, file: &mut JavaFile, types: &mut Vec<JavaType>, methods: &mut Vec<JavaMethod>) {
    let src = file.src.clone();

    let mut cursor = root.walk();
    for child in root.children(&mut cursor) {
        match child.kind() {
            "package_declaration" => {
                let mut pc = child.walk();
                for part in child.named_children(&mut pc) {
                    if matches!(part.kind(), "scoped_identifier" | "identifier") {
                        file.package = text(part, &src).trim().to_string();
                        break;
                    }
                }
            }
            "import_declaration" => {
                parse_import(child, &src, file);
            }
            "class_declaration" | "interface_declaration" | "enum_declaration" | "record_declaration" => {
                collect_type(child, file_idx, &src, &file.package, None, types, methods, 0);
            }
            _ => {}
        }
    }
}

fn parse_import(node: Node, src: &str, file: &mut JavaFile) {
    let raw = text(node, src).trim();
    let is_static = raw.starts_with("import static ") || raw.contains(" static ");
    let has_asterisk = raw.contains(".*");
    let mut name = String::new();
    let mut cursor = node.walk();
    for ch in node.named_children(&mut cursor) {
        if matches!(ch.kind(), "scoped_identifier" | "identifier") {
            name = text(ch, src).trim().to_string();
            break;
        }
    }
    if name.is_empty() {
        return;
    }
    if name.starts_with("java.lang.reflect") {
        file.imports_reflect = true;
    }
    if is_static {
        if has_asterisk {
            file.static_wildcards.push(name);
        } else if let Some((_, member)) = name.rsplit_once('.') {
            file.static_imports.insert(member.to_string(), name);
        }
    } else if has_asterisk {
        file.wildcard_packages.push(name);
    } else if let Some((_, simple)) = name.rsplit_once('.') {
        file.type_imports.insert(simple.to_string(), name);
    }
}

fn strip_generics_and_arrays(raw: &str) -> String {
    let mut out = String::new();
    let mut depth = 0usize;
    for ch in raw.chars() {
        match ch {
            '<' => depth += 1,
            '>' => depth = depth.saturating_sub(1),
            '[' | ']' | ' ' | '\t' | '\r' | '\n' if depth == 0 => {}
            _ if depth == 0 => out.push(ch),
            _ => {}
        }
    }
    out
}

fn has_modifier(node: Node, src: &str, keyword: &str) -> bool {
    let mut cursor = node.walk();
    for ch in node.children(&mut cursor) {
        if ch.kind() == "modifiers" {
            let mut mc = ch.walk();
            for m in ch.children(&mut mc) {
                if text(m, src) == keyword {
                    return true;
                }
            }
        }
    }
    false
}

fn annotation_names(node: Node, src: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut cursor = node.walk();
    for ch in node.children(&mut cursor) {
        if ch.kind() == "modifiers" {
            let mut mc = ch.walk();
            for m in ch.children(&mut mc) {
                if matches!(m.kind(), "annotation" | "marker_annotation") {
                    if let Some(name) = m.child_by_field_name("name") {
                        let raw = text(name, src);
                        let simple = raw.rsplit('.').next().unwrap_or(raw);
                        out.push(simple.to_string());
                    }
                }
            }
        }
    }
    out
}

fn is_controller_annotation(ann: &str) -> bool {
    matches!(
        ann,
        "RestController" | "Controller" | "RequestMapping" | "Path" | "WebServlet" | "SpringBootApplication" | "Endpoint" | "GrpcService"
    )
}

fn is_framework_method_annotation(ann: &str) -> bool {
    matches!(
        ann,
        "RequestMapping"
            | "GetMapping"
            | "PostMapping"
            | "PutMapping"
            | "DeleteMapping"
            | "PatchMapping"
            | "GET"
            | "POST"
            | "PUT"
            | "DELETE"
            | "PATCH"
            | "Path"
            | "Scheduled"
            | "EventListener"
            | "KafkaListener"
            | "RabbitListener"
            | "JmsListener"
            | "SqsListener"
            | "Bean"
            | "PostConstruct"
    )
}

#[allow(clippy::too_many_arguments)]
fn collect_type(
    node: Node,
    file_idx: usize,
    src: &str,
    package: &str,
    outer_fq: Option<&str>,
    types: &mut Vec<JavaType>,
    methods: &mut Vec<JavaMethod>,
    depth: usize,
) {
    if depth > MAX_AST_DEPTH {
        return;
    }
    let Some(name_node) = node.child_by_field_name("name") else { return };
    let simple = text(name_node, src).to_string();
    let fq = match outer_fq {
        Some(outer) => format!("{outer}.{simple}"),
        None if !package.is_empty() => format!("{package}.{simple}"),
        None => simple.clone(),
    };
    let is_public = has_modifier(node, src, "public");
    let anns = annotation_names(node, src);
    let is_controller = anns.iter().any(|a| is_controller_annotation(a)) || simple.ends_with("Controller");

    let mut bases = Vec::new();
    let mut cursor = node.walk();
    for ch in node.children(&mut cursor) {
        if matches!(ch.kind(), "superclass" | "super_interfaces" | "extends_interfaces") {
            let mut bc = ch.walk();
            for sub in ch.named_children(&mut bc) {
                if sub.kind() == "type_list" {
                    let mut tc = sub.walk();
                    for t in sub.named_children(&mut tc) {
                        let clean = strip_generics_and_arrays(text(t, src));
                        if !clean.is_empty() {
                            bases.push(clean);
                        }
                    }
                } else {
                    let clean = strip_generics_and_arrays(text(sub, src));
                    if !clean.is_empty() {
                        bases.push(clean);
                    }
                }
            }
        }
    }
    let is_servlet = bases.iter().any(|b| b == "HttpServlet" || b.ends_with(".HttpServlet"));

    let ty_idx = types.len();
    let init_method = methods.len();
    methods.push(JavaMethod {
        id: format!("{fq}.<init>"),
        file: file_idx,
        ty: ty_idx,
        name: "<init>".to_string(),
        kind: JavaMethodKind::Init,
        is_public: false,
        is_static: true,
        is_framework_entry: false,
    });
    types.push(JavaType {
        file: file_idx,
        fq: fq.clone(),
        is_public,
        is_controller,
        is_servlet,
        bases,
        fields: HashMap::new(),
        methods: vec![init_method],
        init_method,
    });

    if let Some(body) = node.child_by_field_name("body") {
        let mut bc = body.walk();
        for member in body.children(&mut bc) {
            match member.kind() {
                "field_declaration" => {
                    if let Some(ty_node) = member.child_by_field_name("type") {
                        let ftype = strip_generics_and_arrays(text(ty_node, src));
                        let mut fc = member.walk();
                        for sub in member.children(&mut fc) {
                            if sub.kind() == "variable_declarator" {
                                if let Some(vn) = sub.child_by_field_name("name") {
                                    types[ty_idx].fields.insert(text(vn, src).to_string(), ftype.clone());
                                }
                            }
                        }
                    }
                }
                "method_declaration" => {
                    if let Some(mn) = member.child_by_field_name("name") {
                        let mname = text(mn, src).to_string();
                        let m_anns = annotation_names(member, src);
                        let m_public = has_modifier(member, src, "public");
                        let m_static = has_modifier(member, src, "static");
                        let m_fw = m_anns.iter().any(|a| is_framework_method_annotation(a));
                        let m_idx = methods.len();
                        methods.push(JavaMethod {
                            id: format!("{fq}.{mname}"),
                            file: file_idx,
                            ty: ty_idx,
                            name: mname,
                            kind: JavaMethodKind::Normal,
                            is_public: m_public,
                            is_static: m_static,
                            is_framework_entry: m_fw,
                        });
                        types[ty_idx].methods.push(m_idx);
                    }
                }
                "constructor_declaration" | "compact_constructor_declaration" => {
                    let m_public = has_modifier(member, src, "public");
                    let m_idx = methods.len();
                    methods.push(JavaMethod {
                        id: format!("{fq}.#ctor"),
                        file: file_idx,
                        ty: ty_idx,
                        name: "#ctor".to_string(),
                        kind: JavaMethodKind::Ctor,
                        is_public: m_public,
                        is_static: false,
                        is_framework_entry: false,
                    });
                    types[ty_idx].methods.push(m_idx);
                }
                "class_declaration" | "interface_declaration" | "enum_declaration" | "record_declaration" => {
                    collect_type(member, file_idx, src, package, Some(&fq), types, methods, depth + 1);
                }
                _ => {}
            }
        }
    }
}

// ---- phase 2: body walk & call-graph edges ---------------------------------------------------------------------------------------

fn resolve_type_name(file: &JavaFile, type_by_fq: &HashMap<String, usize>, raw: &str) -> String {
    let clean = strip_generics_and_arrays(raw);
    if clean.contains('.') {
        return clean;
    }
    if let Some(imp) = file.type_imports.get(&clean) {
        return imp.clone();
    }
    if !file.package.is_empty() {
        let same_pkg = format!("{}.{clean}", file.package);
        if type_by_fq.contains_key(&same_pkg) {
            return same_pkg;
        }
    }
    if type_by_fq.contains_key(&clean) {
        return clean;
    }
    clean
}

struct JavaAnalyzer<'a> {
    files: &'a [JavaFile],
    types: &'a [JavaType],
    methods: &'a [JavaMethod],
    type_by_fq: &'a HashMap<String, usize>,
    subtypes: &'a HashMap<String, Vec<usize>>,
    targets: &'a TargetIndex,
    edges: Vec<Vec<Edge>>,
    uncertain: Vec<Vec<Uncertainty>>,
    seen: HashSet<(usize, bool, usize, bool)>,
    reflection_sites: usize,
}

impl<'a> JavaAnalyzer<'a> {
    fn analyze_all(&mut self) {
        for file_idx in 0..self.files.len() {
            let root = self.files[file_idx].tree.root_node();
            let pkg = self.files[file_idx].package.clone();
            let mut cursor = root.walk();
            for ch in root.children(&mut cursor) {
                if matches!(ch.kind(), "class_declaration" | "interface_declaration" | "enum_declaration" | "record_declaration") {
                    self.walk_type(ch, file_idx, &pkg, None, 0);
                }
            }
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

    fn walk_type(&mut self, node: Node, file_idx: usize, package: &str, outer_fq: Option<&str>, depth: usize) {
        if depth > MAX_AST_DEPTH {
            return;
        }
        let src = &self.files[file_idx].src;
        let Some(name_node) = node.child_by_field_name("name") else { return };
        let simple = text(name_node, src);
        let fq = match outer_fq {
            Some(outer) => format!("{outer}.{simple}"),
            None if !package.is_empty() => format!("{package}.{simple}"),
            None => simple.to_string(),
        };
        let Some(&ty_idx) = self.type_by_fq.get(&fq) else { return };
        let init_m = self.types[ty_idx].init_method;

        let Some(body) = node.child_by_field_name("body") else { return };
        let mut method_cursor = 0usize;
        let mut ctor_cursor = 0usize;
        let normal_methods: Vec<usize> =
            self.types[ty_idx].methods.iter().copied().filter(|&m| self.methods[m].kind == JavaMethodKind::Normal).collect();
        let ctor_methods: Vec<usize> =
            self.types[ty_idx].methods.iter().copied().filter(|&m| self.methods[m].kind == JavaMethodKind::Ctor).collect();

        let mut bc = body.walk();
        for member in body.children(&mut bc) {
            match member.kind() {
                "field_declaration" | "static_initializer" => {
                    let mut locals = HashMap::new();
                    self.walk_expr_stmt(member, file_idx, ty_idx, init_m, &mut locals, depth + 1);
                }
                "method_declaration" => {
                    if let Some(&m_idx) = normal_methods.get(method_cursor) {
                        method_cursor += 1;
                        let mut locals = HashMap::new();
                        if let Some(params) = member.child_by_field_name("parameters") {
                            self.collect_params(params, file_idx, &mut locals);
                        }
                        if let Some(mbody) = member.child_by_field_name("body") {
                            self.walk_expr_stmt(mbody, file_idx, ty_idx, m_idx, &mut locals, depth + 1);
                        }
                    }
                }
                "constructor_declaration" | "compact_constructor_declaration" => {
                    if let Some(&m_idx) = ctor_methods.get(ctor_cursor) {
                        ctor_cursor += 1;
                        let mut locals = HashMap::new();
                        if let Some(params) = member.child_by_field_name("parameters") {
                            self.collect_params(params, file_idx, &mut locals);
                        }
                        if let Some(mbody) = member.child_by_field_name("body") {
                            self.walk_expr_stmt(mbody, file_idx, ty_idx, m_idx, &mut locals, depth + 1);
                        }
                    }
                }
                "class_declaration" | "interface_declaration" | "enum_declaration" | "record_declaration" => {
                    self.walk_type(member, file_idx, package, Some(&fq), depth + 1);
                }
                _ => {}
            }
        }
    }

    fn collect_params(&self, params: Node, file_idx: usize, locals: &mut HashMap<String, String>) {
        let src = &self.files[file_idx].src;
        let mut cursor = params.walk();
        for ch in params.named_children(&mut cursor) {
            if matches!(ch.kind(), "formal_parameter" | "spread_parameter") {
                if let (Some(t), Some(n)) = (ch.child_by_field_name("type"), ch.child_by_field_name("name")) {
                    let fq_t = self.resolve_type(file_idx, text(t, src));
                    locals.insert(text(n, src).to_string(), fq_t);
                }
            }
        }
    }

    fn resolve_type(&self, file_idx: usize, raw: &str) -> String {
        let resolved = resolve_type_name(&self.files[file_idx], self.type_by_fq, raw);
        if !resolved.contains('.') {
            // Check wildcard packages against known target types!
            for pkg in &self.files[file_idx].wildcard_packages {
                let candidate = format!("{pkg}.{resolved}");
                if self.targets.has_type(&candidate) || self.type_by_fq.contains_key(&candidate) {
                    return candidate;
                }
            }
        }
        resolved
    }

    fn walk_expr_stmt(
        &mut self,
        node: Node,
        file_idx: usize,
        ty_idx: usize,
        cur_m: usize,
        locals: &mut HashMap<String, String>,
        depth: usize,
    ) {
        if depth > MAX_AST_DEPTH {
            self.add_uncertainty(cur_m, Uncertainty::Incomplete);
            return;
        }
        let src = &self.files[file_idx].src;
        match node.kind() {
            "local_variable_declaration" => {
                let decl_ty = node.child_by_field_name("type").map(|t| strip_generics_and_arrays(text(t, src)));
                let mut cursor = node.walk();
                for ch in node.children(&mut cursor) {
                    if ch.kind() == "variable_declarator" {
                        if let Some(vn) = ch.child_by_field_name("name") {
                            let vname = text(vn, src).to_string();
                            if let Some(ref dt) = decl_ty {
                                if dt == "var" {
                                    if let Some(val) = ch.child_by_field_name("value") {
                                        if let Some(inferred) = self.infer_expr_type(val, file_idx, ty_idx, locals) {
                                            locals.insert(vname, inferred);
                                        }
                                    }
                                } else {
                                    let resolved = self.resolve_type(file_idx, dt);
                                    locals.insert(vname, resolved);
                                }
                            }
                        }
                    }
                }
            }
            "enhanced_for_statement" => {
                if let (Some(t), Some(n)) = (node.child_by_field_name("type"), node.child_by_field_name("name")) {
                    let resolved = self.resolve_type(file_idx, text(t, src));
                    locals.insert(text(n, src).to_string(), resolved);
                }
            }
            "object_creation_expression" => {
                self.handle_new(node, file_idx, cur_m);
            }
            "method_invocation" => {
                self.handle_invocation(node, file_idx, ty_idx, cur_m, locals);
            }
            "method_reference" => {
                self.handle_method_ref(node, file_idx, ty_idx, cur_m, locals);
            }
            _ => {}
        }

        let mut cursor = node.walk();
        for ch in node.children(&mut cursor) {
            self.walk_expr_stmt(ch, file_idx, ty_idx, cur_m, locals, depth + 1);
        }
    }

    fn infer_expr_type(&self, node: Node, file_idx: usize, ty_idx: usize, locals: &HashMap<String, String>) -> Option<String> {
        let src = &self.files[file_idx].src;
        match node.kind() {
            "object_creation_expression" => node.child_by_field_name("type").map(|t| self.resolve_type(file_idx, text(t, src))),
            "identifier" => {
                let name = text(node, src);
                if let Some(t) = locals.get(name) {
                    return Some(t.clone());
                }
                if let Some(ft) = self.types[ty_idx].fields.get(name) {
                    return Some(self.resolve_type(file_idx, ft));
                }
                // Static receiver (e.g., `ClassName` or `LogManager`)
                Some(self.resolve_type(file_idx, name))
            }
            "this" => Some(self.types[ty_idx].fq.clone()),
            "scoped_identifier" | "field_access" => {
                let raw = text(node, src).trim();
                if let Some(stripped) = raw.strip_prefix("this.") {
                    if let Some(ft) = self.types[ty_idx].fields.get(stripped) {
                        return Some(self.resolve_type(file_idx, ft));
                    }
                }
                Some(self.resolve_type(file_idx, raw))
            }
            "parenthesized_expression" => node.named_child(0).and_then(|c| self.infer_expr_type(c, file_idx, ty_idx, locals)),
            "cast_expression" => node.child_by_field_name("type").map(|t| self.resolve_type(file_idx, text(t, src))),
            _ => None,
        }
    }

    fn handle_new(&mut self, node: Node, file_idx: usize, cur_m: usize) {
        let src = &self.files[file_idx].src;
        let line = node.start_position().row + 1;
        let Some(ty_node) = node.child_by_field_name("type") else { return };
        let resolved = self.resolve_type(file_idx, text(ty_node, src));

        // External target constructor or wildcard.
        for sym in self.targets.match_external(&resolved, "#ctor") {
            self.add_edge(cur_m, Dest::Sym(sym), EdgeKind::Static, line);
        }

        // Local project type constructors + init.
        if let Some(&t_idx) = self.type_by_fq.get(&resolved) {
            self.add_edge(cur_m, Dest::Method(self.types[t_idx].init_method), EdgeKind::Static, line);
            for &m in &self.types[t_idx].methods {
                if self.methods[m].kind == JavaMethodKind::Ctor {
                    self.add_edge(cur_m, Dest::Method(m), EdgeKind::Static, line);
                }
            }
        }
    }

    fn handle_invocation(&mut self, node: Node, file_idx: usize, ty_idx: usize, cur_m: usize, locals: &HashMap<String, String>) {
        let src = &self.files[file_idx].src;
        let line = node.start_position().row + 1;
        let Some(name_node) = node.child_by_field_name("name") else { return };
        let method_name = text(name_node, src);
        let obj_node = node.child_by_field_name("object");

        // Reflective / dynamic constructs (ADR 0061: never emit unsound unreachable).
        if let Some(obj) = obj_node {
            let obj_text = text(obj, src).trim();
            let obj_type = self.infer_expr_type(obj, file_idx, ty_idx, locals);
            let is_reflect_call = (matches!(obj_text, "Class" | "java.lang.Class") && method_name == "forName")
                || (matches!(obj_text, "Proxy" | "java.lang.reflect.Proxy") && method_name == "newProxyInstance")
                || (matches!(obj_text, "MethodHandles" | "java.lang.invoke.MethodHandles") && method_name == "lookup")
                || (matches!(method_name, "getMethod" | "getDeclaredMethod" | "getConstructor" | "getDeclaredConstructor" | "newInstance")
                    && (self.files[file_idx].imports_reflect
                        || obj_type
                            .as_deref()
                            .map(|t| matches!(t, "Class" | "java.lang.Class" | "Constructor" | "java.lang.reflect.Constructor"))
                            .unwrap_or(false)))
                || (method_name == "invoke"
                    && (self.files[file_idx].imports_reflect
                        || obj_type.as_deref().map(|t| matches!(t, "Method" | "java.lang.reflect.Method")).unwrap_or(false)));
            if is_reflect_call {
                self.record_reflection(cur_m);
                return;
            }

            if let Some(recv_fq) = obj_type {
                let matched_ext = self.match_external_method(cur_m, &recv_fq, method_name, EdgeKind::Static, line);
                let matched_int = self.match_internal_method(cur_m, &recv_fq, method_name, line);
                if !matched_ext && !matched_int {
                    // Check wildcard packages if receiver was an unresolved simple name.
                    let mut wild_hit = false;
                    if !recv_fq.contains('.') {
                        for pkg in &self.files[file_idx].wildcard_packages {
                            let cand = format!("{pkg}.{recv_fq}");
                            if self.match_external_method(cur_m, &cand, method_name, EdgeKind::Dynamic, line) {
                                wild_hit = true;
                            }
                        }
                    }
                    if !wild_hit {
                        for &sym in self.targets.with_member(method_name) {
                            self.add_uncertainty(cur_m, Uncertainty::NameMatch(sym));
                        }
                    }
                }
            } else {
                for &sym in self.targets.with_member(method_name) {
                    self.add_uncertainty(cur_m, Uncertainty::NameMatch(sym));
                }
            }
        } else {
            // Bare call `method(...)`: current type, inherited types, static imports, or static wildcards.
            let mut hit = self.match_internal_method(cur_m, &self.types[ty_idx].fq, method_name, line);
            if let Some(imp) = self.files[file_idx].static_imports.get(method_name) {
                if let Some((owner, member)) = imp.rsplit_once('.') {
                    if self.match_external_method(cur_m, owner, member, EdgeKind::Static, line) {
                        hit = true;
                    }
                    if self.match_internal_method(cur_m, owner, member, line) {
                        hit = true;
                    }
                }
            }
            for sw in &self.files[file_idx].static_wildcards {
                if self.match_external_method(cur_m, sw, method_name, EdgeKind::Dynamic, line) {
                    hit = true;
                }
                if self.match_internal_method(cur_m, sw, method_name, line) {
                    hit = true;
                }
            }
            if !hit {
                // Inherited method from a base class?
                for base in &self.types[ty_idx].bases {
                    let base_fq = self.resolve_type(file_idx, base);
                    if self.match_external_method(cur_m, &base_fq, method_name, EdgeKind::Static, line) {
                        hit = true;
                    }
                    if self.match_internal_method(cur_m, &base_fq, method_name, line) {
                        hit = true;
                    }
                }
            }
            let _ = hit;
        }
    }

    fn handle_method_ref(&mut self, node: Node, file_idx: usize, ty_idx: usize, cur_m: usize, locals: &HashMap<String, String>) {
        let src = &self.files[file_idx].src;
        let line = node.start_position().row + 1;
        let raw = text(node, src);
        let Some((lhs, rhs)) = raw.split_once("::") else { return };
        let lhs = lhs.trim();
        let rhs = rhs.trim();
        let member = if rhs == "new" { "#ctor" } else { rhs };
        let recv_fq = if let Some(t) = locals.get(lhs) {
            t.clone()
        } else if let Some(ft) = self.types[ty_idx].fields.get(lhs) {
            self.resolve_type(file_idx, ft)
        } else {
            self.resolve_type(file_idx, lhs)
        };
        self.match_external_method(cur_m, &recv_fq, member, EdgeKind::Dynamic, line);
        self.match_internal_method(cur_m, &recv_fq, member, line);
    }

    fn match_external_method(&mut self, from: usize, type_fq: &str, member: &str, kind: EdgeKind, line: usize) -> bool {
        let syms = self.targets.match_external(type_fq, member);
        if syms.is_empty() {
            return false;
        }
        for sym in syms {
            self.add_edge(from, Dest::Sym(sym), kind, line);
        }
        true
    }

    fn match_internal_method(&mut self, from: usize, type_fq: &str, member: &str, line: usize) -> bool {
        let mut hit = false;
        if let Some(&t_idx) = self.type_by_fq.get(type_fq) {
            self.add_edge(from, Dest::Method(self.types[t_idx].init_method), EdgeKind::Static, line);
            for &m in &self.types[t_idx].methods {
                if self.methods[m].name == member {
                    self.add_edge(from, Dest::Method(m), EdgeKind::Static, line);
                    hit = true;
                }
            }
        }
        // Polymorphic dispatch: overriding implementations in subclasses/implementors.
        if let Some(subs) = self.subtypes.get(type_fq) {
            for &sub_idx in subs {
                for &m in &self.types[sub_idx].methods {
                    if self.methods[m].name == member {
                        self.add_edge(from, Dest::Method(m), EdgeKind::Dynamic, line);
                        hit = true;
                    }
                }
            }
        }
        hit
    }
}

// ---- phase 3: entrypoints --------------------------------------------------------------------------------------------------------

fn compute_entrypoints(types: &[JavaType], methods: &[JavaMethod], spec: &EntrypointSpec, diagnostics: &mut Vec<Diagnostic>) -> Vec<Entry> {
    let mut entries = Vec::new();
    let mut seen = vec![false; methods.len()];
    let mut add = |entries: &mut Vec<Entry>, m: usize, kind: &'static str| {
        if !seen[m] {
            seen[m] = true;
            entries.push(Entry { method: m, kind, dynamic_only: false });
        }
        let init = types[methods[m].ty].init_method;
        if !seen[init] {
            seen[init] = true;
            entries.push(Entry { method: init, kind, dynamic_only: false });
        }
    };

    for (i, m) in methods.iter().enumerate() {
        let t = &types[m.ty];
        match m.kind {
            JavaMethodKind::Normal => {
                if spec.mode == "auto" {
                    if m.name == "main" && m.is_public && m.is_static {
                        add(&mut entries, i, "main");
                        continue;
                    }
                    if m.is_framework_entry {
                        add(&mut entries, i, "framework");
                        continue;
                    }
                    if t.is_controller && m.is_public && !m.is_static {
                        add(&mut entries, i, "controller");
                        continue;
                    }
                    if t.is_servlet && matches!(m.name.as_str(), "doGet" | "doPost" | "doPut" | "doDelete" | "service") {
                        add(&mut entries, i, "controller");
                        continue;
                    }
                }
                if spec.mode == "public-api" && m.is_public && t.is_public {
                    add(&mut entries, i, "public-api");
                }
            }
            JavaMethodKind::Ctor => {
                if spec.mode == "public-api" && m.is_public && t.is_public {
                    add(&mut entries, i, "public-api");
                }
            }
            JavaMethodKind::Init => {}
        }
    }

    for name in &spec.explicit {
        let before = entries.len();
        let wildcard = name.strip_suffix(".*");
        for (i, m) in methods.iter().enumerate() {
            if m.kind == JavaMethodKind::Init {
                continue;
            }
            let matches = match wildcard {
                Some(ty_fq) => types[m.ty].fq == ty_fq,
                None => m.id == *name,
            };
            if matches {
                add(&mut entries, i, "explicit");
            }
        }
        if entries.len() == before {
            push_diag(diagnostics, None, format!("explicit entrypoint '{}' matches no Java method", crate::safe(name)));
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
