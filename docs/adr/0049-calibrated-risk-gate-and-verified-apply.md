# ADR 0049: Calibrated risk-quantile policy gate terms and verified `deprisk apply --write` with rollback

- **Status:** Accepted
- **Date:** 2026-12-02

## Context

Two items remained before v1.0 readiness:
1. Per `docs/roadmap.md`, gating CI on risk quantiles (`risk-mean`, `risk-p50`, `risk-p90`, `risk-p95`, `risk-cvar95`) must be supported **only** when a calibrated `--risk-params <file>` is supplied, and must be refused as an input error with placeholder defaults so no build ever fails on an uncalibrated number.
2. `deprisk apply` in v0.3 supported `--dry-run` only while waiting for the formally verified Ada/SPARK kernel (v0.4). Now that `kernel/spark/` and `VerifyPlanService` are shipped, `deprisk apply --write` can safely edit project manifests **only after independent plan verification succeeds**, with automatic in-memory snapshot rollback on any I/O failure.

## Decision

### 1. Calibrated risk-quantile gate terms (`PolicyExpression` + `RankCommand`)

- Extend `PolicyExpression` with `UsesRiskQuantiles` and comparison terms (`>=` and `>`):
  - `risk-mean>=N`, `risk-p50>=N`, `risk-p90>=N`, `risk-p95>=N`, `risk-cvar95>=N` (with `N >= 0`).
- In `deprisk ci`, if `policy.UsesRiskQuantiles` is true:
  - Require `--model risk` AND a custom `--risk-params <file>` (`Calibration != "uncalibrated-defaults"`).
  - Otherwise fail immediately with `InvalidInputException` (exit code `4`).

### 2. Verified `deprisk apply --write` with atomic rollback (`ApplyCommand`)

- `deprisk apply <plan.json>` requires **either** `--dry-run` (read-only preview) **or** `--write` (verified manifest update); passing neither or both is an input error (exit code `4`).
- In `--write` mode:
  1. Require `--advisories <...>` and `--catalog <file>` (or from `deprisk.toml`), with optional `--kernel <exe>` (Ada/SPARK P1–P6), `--budget`, `--pin`, `--no-major`, `--license-allow`.
  2. Run `VerifyPlanService.Run(...)` **before modifying any file**. If `Verdict.Accepted` is false, throw `PlanVerificationException` (exit code `2`) and leave all project files untouched.
  3. Snapshot original bytes of every target manifest (`.csproj`, `Directory.Packages.props`, or `package.json`), compute all edits in memory, write updated files, and automatically restore every modified file from its snapshot if any write fails.
  4. Record every modified file in the signed audit log.

## Consequences

- Closes both remaining pre-v1.0 feature gaps while strictly preserving DepRisk's safety invariants: no gate ever fires on placeholder risk numbers, and no manifest is ever edited from an unverified plan.
