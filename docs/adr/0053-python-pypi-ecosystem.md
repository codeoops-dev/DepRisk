# ADR 0053: Python / PyPI ecosystem support (`--ecosystem pypi`)

- **Status:** Accepted
- **Date:** 2026-12-04

## Context

Through `v1.1.0`, DepRisk supported NuGet (`nuget`) and npm (`npm`). Python / PyPI is one of the highest-volume ecosystems in both enterprise services and research/ML pipelines, and OSV publishes a complete offline `PyPI/all.zip` advisory dump.

Adding Python / PyPI must preserve all DepRisk invariants:
1. **Zero external NuGet dependencies** in product assemblies (`Core`, `Data`, `Audit`, `Cli`).
2. **Zero network calls** and **zero execution** of target Python code or `setup.py`.
3. **PEP 440 & PEP 503 fidelity**: PyPI package names are case-insensitive with `[-_.]+` normalized to `-` (PEP 503), and versions/specifiers follow PEP 440 (epochs, variable-length release tuples, `a`/`b`/`rc`/`post`/`dev` ordering, `~=`, `==1.2.*`, etc.).
4. **Backward-compatible `v1` schemas**: adding `"pypi"` to the `ecosystem` enum in `schemas/*.v1.schema.json` is strictly additive under `docs/stability.md`.

## Decision

### 1. `Ecosystem.PyPI`, PEP 503 normalization, and PEP 440 versioning (`DepRisk.Core`)

- Add `Ecosystem.PyPI` (`id: "pypi"`, `osvName: "PyPI"`, `displayName: "PyPI"`) to `Ecosystem.All`.
- Add `Ecosystem.NormalizePackageName(string)`: identity for NuGet/npm; PEP 503 canonical lowercase hyphenated normalization (`[-_.]+` → `-`) for PyPI.
- Implement `Pep440Version` (total ordering per PEP 440: epoch, normalized release tuple, `dev` < `a` < `b` < `rc` < final < `post`, ignoring local `+...` segments in public ordering) and `Pep440VersionRange` (comma-separated clauses supporting `==`, `!=`, `===`, `>=`, `<=`, `>`, `<`, `~=`, and trailing `.*` wildcards).
- Update `AdvisoryIndex` to normalize PyPI package names with PEP 503 and evaluate PyPI OSV `ECOSYSTEM`/`SEMVER` ranges and explicit `versions` lists using `Pep440Version`.
- Update `HypergraphBuilder` to evaluate PyPI hyperedge requirements using `Pep440Version` and `Pep440VersionRange` with PEP 503 key lookup.

### 2. Offline Python lockfile & SBOM ingestion (`DepRisk.Data`)

Add bounded, zero-dependency, symlink-refusing parsers under `DepRisk.Data.PyPi`:
- **`uv.lock`**: reads `[[package]]` entries (`name`, `version`, `dependencies`) and identifies direct dependencies from local/virtual/editable workspace root entries.
- **`poetry.lock`**: reads `[[package]]` entries (`name`, `version`, `[package.dependencies]` specifiers); when `pyproject.toml` sits beside it (non-symlink), reads direct dependencies from `[tool.poetry.dependencies]` or `[project]` and includes `pyproject.toml` in the audit inputs digest.
- **`requirements.txt`**: reads pinned `name==version` entries (stripping extras `[...]`, environment markers `; ...`, comments `# ...`, and `--hash=...` continuations); all pinned entries are marked direct.
- **Directory discovery (`PyPiLockFileLocator`)**: skips `.git`, `.venv`, `venv`, `__pycache__`, `node_modules`, `bin`, `obj`, and reparse points. Per-directory precedence: `uv.lock` > `poetry.lock` > `requirements.txt` so a project is never double-counted.
- **SBOM & OpenVEX**: extend `SbomParser` to read `pkg:pypi/<name>@<version>` Package URLs in CycloneDX and SPDX JSON SBOMs, and extend `OpenVexWriter.PackageUrl` to emit `pkg:pypi/...`.

### 3. Reachability boundary

Static call-graph reachability in `analyzers/reach` currently covers C# and JS/TS. For PyPI projects, `ReachService` already maps unsupported languages to `unknown` (never `unreachable`), preserving the "no verdict quieter than evidence" invariant until a Python reachability frontend is added in a future slice.

## Consequences

- `scan`, `graph`, `match`, `rank`, `ci`, `explain`, `vex`, `symbols template`, and `audit` all work offline for Python / PyPI projects (`uv.lock`, `poetry.lock`, pinned `requirements.txt`, and `pkg:pypi` SBOMs).
- Zero external dependencies are added, and all 21 `v1` schemas remain strictly backward-compatible.
