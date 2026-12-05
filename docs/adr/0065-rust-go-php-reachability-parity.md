# ADR 0065: Complete 7-Language Static Reachability Parity (Rust, Go, PHP)

- **Status:** Accepted (S71, v1.6.0)
- **Date:** 2026-12-05
- **Supersedes / Extends:** ADR 0012 (C# reachability), ADR 0019 (JS/TS reachability), ADR 0061 (Python and Java reachability)

## Context

Through v1.5.0, DepRisk parsed dependency lockfiles and hypergraphs for **7 ecosystems** (NuGet, npm/pnpm/Yarn, PyPI, Maven/Gradle, Cargo, Go Modules, Composer), while the native `deprisk-reach` static analyzer supported 4 languages (C#, JavaScript/TypeScript, Python, Java). Cargo, Go, and Composer returned `unknown (no-analyzer)` whenever reachability was requested.

## Decision

Extend `analyzers/reach/` (`deprisk-reach`, `#![forbid(unsafe_code)]`, Rust MSRV 1.89) with three first-class tree-sitter front ends so all 7 lockfile ecosystems have equal static reachability support:

1. **Rust (`language: "rust"`, ecosystem `cargo`, `src/rust.rs`):**
   - Grammar: `tree-sitter-rust` (`0.23.x`).
   - Symbol syntax: `::`-separated ASCII identifiers (`crate::func`, `regex::Regex::new`, `hyper::*`).
   - Resolves `use` declarations (including aliases, nested `use_list`, and wildcards), `impl` methods, local `let` type bindings, and `mod` hierarchies.
   - Conservative reflection/dynamic uncertainty: `unsafe_block`, `foreign_mod_item` (FFI), and `dynamic_type` (`dyn Trait`) record `Uncertainty::Reflection` so unsound `unreachable` verdicts are never emitted.
2. **Go (`language: "go"`, ecosystem `go`, `src/go.rs`):**
   - Grammar: `tree-sitter-go` (`0.23.x`).
   - Symbol syntax: `<import/path>.<Symbol>` or `<import/path>.*` (e.g., `golang.org/x/net/html.Parse`).
   - Resolves package `import` aliases, dot imports, receiver methods, and short variable declarations; skips `vendor`, `testdata`, and `*_test.go`.
   - Conservative reflection uncertainty: importing `"reflect"` or calling `reflect.*` / `MethodByName` / `FieldByName` records `Uncertainty::Reflection`.
3. **PHP (`language: "php"`, ecosystem `composer`, `src/php.rs`):**
   - Grammar: `tree-sitter-php` (`0.23.x`, `LANGUAGE_PHP`).
   - Symbol syntax: `Namespace\Class::method`, `Namespace\Class::*`, `Namespace\func`, or `Namespace\*`.
   - Resolves `namespace` / `use` aliases, top-level scripts, class methods, static scoped calls, and `$var = new Class()` instance method bindings; skips `vendor`.
   - Conservative reflection/dynamic uncertainty: `eval`, `call_user_func`, `call_user_func_array`, variable function/method calls (`$fn()`, `$obj->$m()`), and `ReflectionClass`/`ReflectionMethod`/`ReflectionFunction` record `Uncertainty::Reflection`.

Wire all three languages through `SymbolLanguages`, `SymbolSyntax`, `SymbolMapLoader`, `SymbolTemplate`, `ReachProtocol`, `ReachService.LanguageOf`, JSON schemas (`reach-request.v1`, `reach-result.v1`, `symbol-map.v1`), and add curated starter packs under `data/symbols/curated/` (`cargo-curated.json`, `go-curated.json`, `composer-curated.json`, bringing the curated pack to 44 advisories across all 7 ecosystems).

## Consequences

- Every ecosystem DepRisk scans (7/7) now supports offline static call-graph reachability in the same single native binary (`deprisk-reach`), with zero network calls and zero execution of analyzed code.
- Conservative soundness invariants (ADR 0012) hold uniformly across all 7 languages: incomplete symbol maps, parse errors, skipped files, or reflection/FFI/unsafe constructs never produce `unreachable`.
