# DepRisk

**Offline-first, reachability-aware dependency vulnerability triage, SPDX license gating, visual HTML/SVG/Mermaid reporting, and formally verified remediation planning — from your terminal.**

Zero network calls during analysis. Zero telemetry. Zero execution of analyzed code.

---

## 3-Step Quick Start

```bash
# 1. Install the global CLI (bundles the native 7-language reachability analyzer)
dotnet tool install -g DepRisk.Cli
deprisk doctor

# 2. Download an OSV ecosystem feed once (e.g., NuGet, npm, PyPI, Maven, Cargo, Go, Composer)
#    plus optional FIRST EPSS and CISA KEV feeds, then run completely offline:
deprisk rank . --advisories osv-nuget.zip --epss epss.csv.gz --kev kev.json \
  --format html --out report.html --vscode-links

# 3. Enforce a CI policy gate (vulnerabilities + reachability + SPDX licenses)
deprisk ci . --advisories osv-nuget.zip --kev kev.json \
  --fail-on "kev&fixable,cvss>=9,reachable,license-denied" \
  --license-deny GPL-3.0-only,AGPL-3.0-only \
  --format md --out summary.md
```

Run `deprisk <command> --help` for options and examples on any command.

---

## 7/7 Ecosystem Parity

| Ecosystem | Lockfiles & Manifests | Static Reachability (`deprisk-reach`) | Curated Symbols | SPDX License Gate |
|---|---|---|---|---|
| **NuGet (.NET)** | `project.assets.json`, `packages.lock.json` | C# (`tree-sitter-c-sharp`) | `nuget-curated.json` | `catalog.v1` / SBOM |
| **npm / pnpm / Yarn** | `package-lock.json` (v1–v3), `pnpm-lock.yaml` (v6/v9), `yarn.lock` (v1/Berry) | JS / TS (`tree-sitter-javascript/typescript`) | `npm-curated.json` | `package-lock.json` / `pnpm-lock.yaml` |
| **PyPI (Python)** | `uv.lock`, `poetry.lock`, pinned `requirements.txt` | Python (`tree-sitter-python`) | `pypi-curated.json` | SBOM / `catalog.v1` |
| **Maven / Gradle** | `pom.xml` (XXE-hardened), `gradle.lockfile` | Java (`tree-sitter-java`) | `java-curated.json` | `pom.xml` / SBOM |
| **Cargo (Rust)** | `Cargo.lock` | Rust (`tree-sitter-rust`) | `cargo-curated.json` | SBOM / `catalog.v1` |
| **Go Modules** | `go.mod` | Go (`tree-sitter-go`) | `go-curated.json` | SBOM / `catalog.v1` |
| **Composer (PHP)** | `composer.lock` | PHP (`tree-sitter-php`) | `composer-curated.json` | `composer.lock` |

Also reads **CycloneDX** and **SPDX** SBOMs directly.

---

## Key Capabilities

- **Interactive Offline Visual Reports (`--format html|md`):** Self-contained single-file HTML (`Content-Security-Policy: default-src 'none'`, zero JS, zero CDN) with clickable inline `<svg>` dependency & reachability call graphs, bounded `±3`-line call-site code snippets, opt-in `--vscode-links`, and GitHub-ready Mermaid `flowchart LR` Markdown diagrams (`graph`, `rank`, `ci`, `plan`, `explain`, `license`).
- **Conservative 7-Language Static Reachability (`reach`):** Bundled native Rust binary (`#![forbid(unsafe_code)]`) for `linux-x64`, `linux-musl-x64`, `linux-arm64`, `osx-x64`, `osx-arm64`, `win-x64`, and `win-arm64`, verified against its embedded SHA-256 before every run (exit `3` on tamper).
- **Offline SPDX License Policy Gate (`license`, `ci`):** Evaluates compound SPDX expressions (`AND`/`OR`/`WITH`) against `--allow`, `--deny`, and `--fail-on-unknown` policies.
- **Verified Remediation Planning (`plan`, `verify`, `apply`):** Computes budget-constrained upgrade plans (`--solver greedy|milp|external`) verified against invariants P1–P5 in C# and P1–P6 in the GNATprove-verified Ada/SPARK kernel (`kernel/spark/`).
- **Supply-Chain Attestation & Audit (`vex`, `bundle`, `audit`, `mcp`):** DSSE/in-toto signed OpenVEX 0.2.0 statements, signed offline data bundles, hash-chained Ed25519 audit logs, and a read-only offline **MCP stdio server** (`deprisk mcp`, 11 tools) for AI coding agents.

---

## Offline Feeds & Exit Codes

DepRisk never accesses the network. Download feeds once on a connected machine (or configure paths in `deprisk.toml`):
- **OSV:** `https://osv-vulnerabilities.storage.googleapis.com/<Ecosystem>/all.zip` (`NuGet`, `npm`, `PyPI`, `Maven`, `crates.io`, `Go`, `Packagist`)
- **FIRST EPSS:** `https://epss.empiricalsecurity.com/epss_scores-current.csv.gz`
- **CISA KEV:** `https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json`

**Exit codes:** `0` success · `1` policy gate failed · `2` plan verification failed · `3` integrity failure (audit log, DSSE signature, or analyzer checksum) · `4` input/config error · `5` internal error.

- **Repository, standalone binaries, Docker (`ghcr.io/codeoops-dev/deprisk`), & GitHub Action:** https://github.com/codeoops-dev/DepRisk
- **License:** Apache-2.0
