# ADR 0054: Rust / Cargo and Go ecosystem support (`--ecosystem cargo`, `--ecosystem go`)

- **Status:** Accepted
- **Date:** 2026-12-04

## Context

Following Python / PyPI (ADR 0053), Rust (`Cargo.lock`, OSV `crates.io`) and Go (`go.mod`, OSV `Go`) are the next two primary systems and cloud-native ecosystems. DepRisk itself ships a Rust workspace (`analyzers/reach/Cargo.lock`), enabling immediate dogfooding on real lockfiles.

Adding Cargo and Go must preserve all DepRisk invariants:
1. Zero external NuGet dependencies in product assemblies.
2. Zero network calls and zero execution of target repository code or toolchains (`cargo`, `go`).
3. Strictly additive `v1` JSON schema extensions (`"cargo"`, `"go"` added to the `ecosystem` enum).
4. Explicit multi-ecosystem disambiguation: repositories containing both NuGet and Cargo files (including DepRisk itself) require `--ecosystem` when scanned at the repository root.

## Decision

### 1. `Ecosystem.Cargo` and `Ecosystem.Go` (`DepRisk.Core`)

- Add `Ecosystem.Cargo` (`id: "cargo"`, `osvName: "crates.io"`, `displayName: "Cargo"`) using strict SemVer 2.0 version parsing.
- Add `Ecosystem.Go` (`id: "go"`, `osvName: "Go"`, `displayName: "Go"`) using Go SemVer parsing (optional leading `v` stripped before strict SemVer 2.0 parsing, so `v1.2.3` from `go.mod` and `1.2.3` from OSV `Go` advisories compare identically, including pseudo-versions such as `v0.0.0-20240101120000-abcdef123456` and `+incompatible`).

### 2. Offline Cargo & Go ingestion (`DepRisk.Data`)

- **Rust / Cargo (`DepRisk.Data.Cargo`):**
  - `CargoLockFileLocator` locates `Cargo.lock` via bounded, symlink-skipping `FileFinder`.
  - `CargoLockParser` reads `[[package]]` blocks (`name`, `version`, `source`, `dependencies`). Local workspace/root crates (without `source`) identify the project name and direct dependencies; external crates (with `source`) become resolved packages and hyperedges.
- **Go (`DepRisk.Data.Go`):**
  - `GoModLocator` locates `go.mod` via `FileFinder`.
  - `GoModParser` reads `module <path>` and both single-line and block `require (...)` entries. Entries without `// indirect` are marked direct (`isDirect: true`); entries with `// indirect` are marked transitive (`isDirect: false`).
- **SBOM & OpenVEX:**
  - `SbomParser` reads `pkg:cargo/<name>@<version>` and `pkg:golang/<namespace>/<name>@<version>` Package URLs in CycloneDX and SPDX JSON SBOMs.
  - `OpenVexWriter.PackageUrl` emits `pkg:cargo/...` for `cargo` and `pkg:golang/...` for `go`.

### 3. Reachability boundary

As with PyPI (ADR 0053), `ReachService` maps unsupported languages (`cargo`, `go`) to `unknown` (never `unreachable`), preserving DepRisk's soundness guarantee until dedicated Rust/Go call-graph frontends are added.

## Consequences

- `scan`, `graph`, `match`, `rank`, `ci`, `explain`, `vex`, `symbols template`, and `audit` all work offline for Rust/Cargo (`Cargo.lock`), Go (`go.mod`), and `pkg:cargo`/`pkg:golang` SBOMs.
- CI dogfoods DepRisk's own `analyzers/reach/Cargo.lock` and a `go.mod` fixture against the frozen `v1` schemas.
