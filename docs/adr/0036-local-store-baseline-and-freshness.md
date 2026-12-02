# ADR 0036: Local store under `.deprisk/`, gate on new findings only, and data freshness policy

- **Status:** Accepted
- **Date:** 2026-12-02

## Context

Teams adopting DepRisk in CI often inherit existing vulnerabilities and want a policy gate that blocks **newly introduced** findings while still reporting everything. Separately, offline analysis relies on locally supplied advisory, EPSS, and KEV files (Threats T16, T17): if a CI pipeline stops refreshing those files, findings silently go stale. Both needs require a small local state mechanism and a freshness gate without adding external database dependencies yet (D34).

## Decision

### 1. Local store behind `ILocalStore` (`FileLocalStore`)

- `DepRisk.Core.Store.ILocalStore` defines the storage contract (`ReadBaseline`, `WriteBaseline`). Future SQLite (ADR 0002) and PostgreSQL backends implement the same interface without changing command logic.
- The first implementation (`DepRisk.Data.Store.FileLocalStore`) writes plain JSON files under `.deprisk/store/` (specifically `.deprisk/store/baseline.json`, schema `schemas/store-baseline.v1.schema.json`), using atomic write-and-move, no symbolic links, a 16 MiB size limit, and strict `schemaVersion == 1` validation.
- Store location: `--store <dir>` if passed, else the `.deprisk` directory of an initialized audit store (found via `AuditStore.Find`), else `<cwd>/.deprisk`.

### 2. Baseline and gate on new findings only (`deprisk ci`)

- **Finding identity:** `(advisoryId, packageId, packageVersion)` (case-insensitive package id; ordinal advisory id and version). Upgrading a package to another still-vulnerable version or introducing a new advisory on the same package counts as a new finding.
- **`--save-baseline`:** writes the current run's findings as the baseline snapshot in the local store and records the change in the audit log.
- **`--only-new`** (or `[policy] only_new = true` in `deprisk.toml`):
  - Requires `--fail-on` (using `--only-new` without `--fail-on` is exit 4).
  - Requires an existing baseline for the same ecosystem; if no baseline exists or the ecosystem differs, DepRisk fails closed with exit 4 (never treats a missing baseline as "gate passed").
  - Only findings **not** in the baseline are evaluated against `--fail-on`. All findings are still written to the table/JSON/SARIF output so nothing is silently hidden.

### 3. Data freshness policy (`--max-data-age <days>` / `[policy] data_freshness_days`)

- Accepts a whole number of days from `1` to `3650`.
- Checked on `deprisk ci` against the clock (`CliContext.Clock()`):
  - **EPSS (`--epss`):** uses the published `score_date` header inside the CSV; missing or unreadable date fails freshness.
  - **KEV (`--kev`):** uses the published `dateReleased` field inside the JSON; missing or unreadable date fails freshness.
  - **Advisories (`--advisories`):** local OSV files carry no top-level published date until signed bundles arrive (v0.5), so the UTC last-modified time of the file (or newest `.json` file in a directory) is checked and labeled as `(file modified YYYY-MM-DD)`.
- Any source older than `maxAgeDays` (or with an unreadable published date) fails `deprisk ci` with **exit code 1** (`ExitCode.PolicyGateFailed`), prints every stale source on stderr, and records the freshness failure in the audit log.

### 4. `deprisk doctor`

`doctor` reports a `store` check: `info` if no baseline exists yet, `ok` with finding count and timestamp if valid, or `warn` if `.deprisk/store/baseline.json` is corrupt.

## Consequences

- Zero new NuGet dependencies.
- Teams can adopt `deprisk ci --fail-on ... --only-new` without being blocked by legacy findings, while every finding remains visible in reports and SARIF.
- Stale offline data is caught explicitly in CI instead of silently producing false assurance (Threats T16, T17).

## Known limits

- Advisory freshness uses file modification time until signed offline bundles (v0.5) carry a signed published timestamp; copying a stale zip without preserving mtime can reset its file timestamp.
- Only one baseline snapshot is stored per `.deprisk/store/` directory (no per-branch history yet).
