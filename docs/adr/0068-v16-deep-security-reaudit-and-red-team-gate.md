# ADR 0068: Deep Security Re-Audit and Red-Team Gate for v1.6.0 Features

- **Status:** Accepted (S74, v1.6.0)
- **Date:** 2026-12-05
- **Extends:** ADR 0055 (Static Security Bans), ADR 0056 (Red-Team & Zero-Leakage), ADR 0057 (Adversarial Torture Tests)

## Context

Between v1.4.0 and v1.6.0, DepRisk added substantial new capabilities:
- Five new static reachability front ends in Rust (`python`, `java`, `rust`, `go`, `php` — achieving 7/7 parity).
- Self-contained offline HTML and Markdown reports (`OfflineReportRenderer`), pure inline `<svg>` and Mermaid visual graphs (`OfflineGraphVisualizer`), bounded offline source snippets (`OfflineSourceSnippetReader`), and opt-in `--vscode-links`.
- Offline SPDX license policy engine (`LicenseService`, `LicenseCommand`, `deprisk_license` MCP tool).

Before shipping v1.6.0, we performed a dedicated security re-audit to confirm that none of these additions weakened DepRisk's zero-network, zero-code-execution, zero-leakage, or memory-safety guarantees.

## Decision

Add permanent automated red-team regression gates covering four new threat classes (`T39–T42`):

1. **T39 — 7/7 Rust Reachability Adversarial Torture (`analyzers/reach/tests/adversarial.rs`):**
   - Deeply nested, truncated, and binary inputs for `rust`, `go`, and `php` (joining `csharp`, `javascript`, `python`, `java`) must never panic (exit != 101) and never emit an unsound `unreachable` verdict.
2. **T40 — HTML/SVG XSS, Mermaid Directive Injection, VS Code URI Injection & Snippet Confinement (`V16SecurityAuditRedTeamTests.cs`):**
   - Verifies hostile package/symbol strings (`<script>`, `onload=`, `click n0 "javascript:..."`) are neutralized in inline SVG and Mermaid outputs under `Content-Security-Policy: default-src 'none'`.
   - Verifies `vscode://file/...` URIs strictly encode special characters and block scheme/attribute breakout.
   - Verifies `OfflineSourceSnippetReader` rejects path traversal (`../`, `..\`), absolute paths, NUL bytes, symlinks, and files > 2 MiB.
3. **T41 — SPDX License Ingestion Hardening (`V16SecurityAuditRedTeamTests.cs`):**
   - Verifies `deprisk license` blocks XXE DTD entities in `pom.xml`, fails cleanly (exit `4`) on 140-level JSON depth bombs in `package-lock.json`, and HTML-encodes hostile SPDX strings.
4. **T42 — Secret Zero-Leakage Across New Outputs (`V16SecurityAuditRedTeamTests.cs`):**
   - Injects canary secrets into `DEPRISK_KEY_PASSPHRASE` and `GITHUB_TOKEN` and asserts zero-byte leakage across `doctor`, `graph --format html|md`, and `license --format html|md`.

## Consequences

- Every v1.5.0–v1.6.0 surface is permanently guarded by automated red-team tests that run on every commit and PR.
- `docs/security-assurance.md` traces `T1–T42` to concrete automated proofs.
