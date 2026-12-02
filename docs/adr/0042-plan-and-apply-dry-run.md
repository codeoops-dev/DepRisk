# ADR 0042: `deprisk plan` and `deprisk apply --dry-run`

- **Status:** Accepted
- **Date:** 2026-12-02

## Context

S34–S36 established the offline candidate catalog (`catalog.v1`), integer effort model, `plan.v1` schema, optimizer protocol, greedy baseline (`GreedyOptimizer`), and independent P1–P5 plan verifier (`PlanVerifier`). This slice connects them into the user-facing `deprisk plan` and `deprisk apply --dry-run` commands.

## Decision

### 1. `deprisk plan`

```text
deprisk plan [path] --advisories <...> --catalog <catalog.json>
             [--budget 6h] [--pin <pkg>]... [--no-major <pkg>]... [--license-allow <spdx>]...
             [--format table|json] [--out <file>] (analysis & deprisk.toml options)
```

- Runs `RankPipeline` (offline scan, advisory match, optional EPSS/KEV/reachability/risk model), loads `catalog.v1`, prunes candidates via `CandidatePruner`, solves with `GreedyOptimizer` (default; pluggable MILP+CVaR solver in S38), and verifies the result with `PlanVerifier` (P1–P5).
- **Fail closed on verification failure:** if `PlanVerifier` reports any violation, `PlanService` throws `PlanVerificationException` and `CliApp` exits with **exit code 2** (`ExitCode.PlanVerificationFailed`) without writing a plan.
- Defaults come from `deprisk.toml` (`[plan]` and `[policy].license_allow`); CLI flags always override. Default budget is `6h` (360 effort minutes).
- Audited as `plan` with `inputsDigest` covering scan, advisories, catalog, policy, and optional config.

### 2. `deprisk apply <plan.json> --dry-run`

- Reads and validates `<plan.json>` (`plan.v1`), scans local manifest files read-only (`.csproj` / `Directory.Packages.props` for NuGet; `package.json` for npm), and reports the exact manifest changes that would be applied (`file`, `package`, `from -> to`), plus any transitive upgrades that do not appear in a direct manifest.
- In v0.3, `--dry-run` is **required** (running `apply` without `--dry-run` exits with code 4): mutating manifests and running sandboxed validation waits for the formally verified SPARK kernel in v0.4.
- Audited as `apply-dry-run`.

## Consequences

- Users can generate verified, deterministic `plan.v1` remediation plans and preview manifest edits completely offline.
- Exit code 2 (`PlanVerificationFailed`) is now live and wired end to end.

## Known limits

- Uses `greedy-baseline` until S38 adds the MILP+CVaR external solver.
- `apply` supports `--dry-run` only (read-only preview); actual file editing and build/test rollback arrive after v0.4's SPARK kernel.
