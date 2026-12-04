---
name: deprisk
description: Offline, zero-telemetry dependency security triage, reachability analysis, OpenVEX export, and verified remediation planning using DepRisk (via `deprisk mcp` or the `deprisk` CLI) across NuGet, npm/pnpm/Yarn, PyPI, Cargo, Go, Maven/Gradle, and Composer.
---

# DepRisk — Offline Dependency Security & Remediation Skill

Use this skill whenever the user asks you to audit dependencies, triage CVEs/GHSAs, check whether a vulnerability is actually reachable in their codebase, generate SARIF/OpenVEX reports, or compute a budget-constrained upgrade plan using **DepRisk**.

## Core Security & Epistemic Rules

1. **100% Offline, Zero Telemetry:** DepRisk never calls the network. Advisory feeds (OSV `.zip`/dir/JSON), EPSS CSVs, CISA KEV JSON, and symbol maps are always local files supplied by the user (or unpacked from a DSSE-signed offline bundle via `deprisk bundle import`). Never invent or hallucinate CVE/EPSS/KEV data.
2. **Prefer `deprisk mcp` when connected:** If the `deprisk` MCP server (`deprisk mcp`) is configured in your environment, call its read-only tools (`deprisk_doctor`, `deprisk_scan`, `deprisk_graph`, `deprisk_match`, `deprisk_rank`, `deprisk_reach`, `deprisk_explain`, `deprisk_plan`, `deprisk_verify`, `deprisk_license`, `deprisk_audit_verify`) first. Otherwise run `deprisk <command> --format json` via the terminal.
3. **`unknown` Reachability Is Never Safe:**
   - `reachable`: static call-graph path found from entrypoint to vulnerable symbol.
   - `possibly-reachable`: path exists through dynamic dispatch/reflection.
   - `unreachable`: no path in the conservative over-approximated graph (requires a `complete: true` symbol map and zero skipped source files).
   - `unknown`: missing symbol map or unsupported construct — **always treat as potentially reachable** and never suppress it.
4. **Human-in-the-Loop Mutation Boundary:**
   - Never run `deprisk apply --write` automatically without explicit user approval.
   - Always present the verified `plan.v1` summary (and optional `deprisk apply <plan> --dry-run` preview) to the user and let them approve or execute `--write`.
5. **Preserve Exit Code Semantics:**
   - `0`: success / policy satisfied
   - `1`: policy gate failed (`ci`)
   - `2`: plan verification failed (`plan` / `verify` / `apply`)
   - `3`: cryptographic or integrity failure (audit log tamper, invalid VEX/bundle signature, analyzer SHA-256 mismatch) — **stop immediately and alert the user**
   - `4`: input or configuration error
   - `5`: internal error

## Supported Ecosystems (7 Native + SBOM)

| Ecosystem | `--ecosystem` | Detected Lockfiles / Manifests | Reachability |
|---|---|---|---|
| .NET / NuGet | `nuget` | `project.assets.json`, `packages.lock.json` | C# (`deprisk-reach`) |
| JavaScript / TypeScript | `npm` | `package-lock.json` (v1–v3), `pnpm-lock.yaml` (v6/v9), `yarn.lock` (v1 & Berry v2+) | JS/TS (`deprisk-reach`) |
| Python / PyPI | `pypi` | `uv.lock`, `poetry.lock`, pinned `requirements.txt` | Python (`deprisk-reach`, ADR 0061) |
| Rust / Cargo | `cargo` | `Cargo.lock` | Graph & OSV |
| Go | `go` | `go.mod` | Graph & OSV |
| Java / Maven & Gradle | `maven` | `pom.xml` (XXE-hardened), `gradle.lockfile` | Java (`deprisk-reach`, ADR 0061) |
| PHP / Composer | `composer` | `composer.lock` | Graph & OSV |
| SBOM | `auto` / explicit | CycloneDX 1.2–1.7 & SPDX 2.2–2.3 JSON | OSV & OpenVEX |

## Standard Investigation Workflow

### Step 1: Verify the local installation
- MCP: `deprisk_doctor()`
- CLI: `deprisk doctor --format json`
- Confirm `deprisk` is healthy and check whether the bundled `deprisk-reach` analyzer SHA-256 check passed.

### Step 2: Inventory the resolved dependency graph
- MCP: `deprisk_scan(path=".", ecosystem="auto")`
- CLI: `deprisk scan . --format json`
- If the repository contains multiple ecosystems (for example a .NET backend + pnpm/Yarn frontend), pass `--ecosystem nuget` and `--ecosystem npm` in separate calls.
- Optional constraint check: `deprisk_graph(path=".", ecosystem=...)` to spot violated version ranges.

### Step 3: Match and rank against local offline OSV advisories
- Ask the user for the path to their local OSV advisory dump (`.zip`, directory, or `.json`), and optional local `epss` / `kev` / `symbols` paths if not configured in `deprisk.toml`.
- MCP: `deprisk_rank(path=".", advisories="...", epss="...", kev="...", symbols="...")`
- CLI: `deprisk rank . --advisories <path> --format json`

### Step 4: Deep-dive top findings (Reachability + Explain)
- For C# or JS/TS projects with symbol maps:
  - MCP: `deprisk_reach(path=".", advisories="...", symbols="...")`
  - MCP: `deprisk_explain(advisoryId="GHSA-...", advisories="...", symbols="...")`
- Report exact evidence: package ID, installed version, fixed version, direct vs. transitive, KEV/EPSS/CVSS, reachability verdict, and call path (if any).

### Step 5: Compute & verify a remediation plan (Read-Only)
- When an offline `catalog.json` is available:
  - MCP: `deprisk_plan(path=".", advisories="...", catalog="catalog.json", budget="6h", solver="milp")`
  - MCP: `deprisk_verify(plan="plan.json", path=".", advisories="...", catalog="catalog.json")` (pass `kernel` if `deprisk-kernel` is available for Ada/SPARK P1–P6 verification).
- Summarize the verified upgrades, effort cost, and risk reduction.
- Give the user the exact CLI command to preview and apply:
  ```bash
  deprisk apply plan.json --dry-run .
  deprisk apply plan.json --write . --advisories <osv> --catalog catalog.json
  ```
