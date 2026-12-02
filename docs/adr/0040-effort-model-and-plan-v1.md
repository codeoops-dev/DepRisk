# ADR 0040: Effort cost model, `plan.v1` schema, and `[plan]` policy configuration

- **Status:** Accepted
- **Date:** 2026-12-02

## Context

To prepare for the untrusted optimizer process (S36) and the Ada/SPARK verification kernel (v0.4), DepRisk needs three contracts fixed before any solver code is written (D35):

1. a deterministic, integer-scaled effort cost model (`docs/method.md` section 5) so the SPARK kernel can verify budget property P3 without floating-point arithmetic (ADR 0003);
2. a versioned remediation plan format (`plan.v1`, `docs/method.md` section 7);
3. `[plan]` policy settings in `deprisk.toml` (`budget`, `solver`, `pin`, `no_major`, `catalog`, plus `[policy] license_allow`).

## Decision

### 1. Integer-scaled effort model (`DepRisk.Core.Planning.EffortModel`)

- **Units:** integer **effort minutes** (`1h = 60`). Budgets accept `"6h"`, `"90m"`, `"1.5h"`, `"2h30m"`, or plain integer minutes (range: 1 minute to 10,000 hours).
- **Change classes (`SemverChangeClass`) and uncalibrated default costs** (`base + use`, with `γ = 1`):

| Change class | Base (min) | Default `use` (min) | Total (min) | Equivalent |
|---|---:|---:|---:|---|
| `none` (`v == v0`) | 0 | 0 | 0 | 0h |
| `patch` | 30 | 0 | 30 | 0.5h |
| `minor` | 90 | 30 | 120 | 2h |
| `prerelease` | 120 | 60 | 180 | 3h |
| `downgrade` | 240 | 60 | 300 | 5h |
| `major` | 360 | 120 | 480 | 8h |

- Every plan records `"effortCalibration": "uncalibrated-defaults"` until effort weights are fitted on real upgrade history.

### 2. Plan schema (`schemas/plan.v1.schema.json`)

A `plan.v1` JSON document records:
- `schemaVersion` (`1`), `tool`, `ecosystem`, `solver` (`name`, `version`), `effortCalibration`;
- `inputs` (`scanDigest`, `advisoriesDigest`, `catalogDigest`, `policyDigest`);
- `parameters` (`budgetMinutes`, `samples`, `seed` as decimal string, `riskAversion`, `cvarAlpha`);
- `changes` (only changed packages: `package`, `from`, `to`, `changeClass`, `costMinutes`);
- `claimedFixed` (sorted advisory ids the plan claims to fix);
- `summary` (`packagesChanged`, `totalCostMinutes`, `budgetMinutes`, `advisoriesBefore`, `advisoriesFixed`).

Serialization is deterministic (sorted changes and advisory ids, LF line endings). Parsing is strict and bounded (16 MiB, depth 16, no symlinks, `schemaVersion == 1`, `additionalProperties: false`).

### 3. `[plan]` and `[policy].license_allow` in `deprisk.toml`

- `[plan]`: `budget` (parsed via `EffortBudget.TryParse`), `solver` (`"greedy"` | `"highs"` | `"cbc"`), `pin` (package id list), `no_major` (package id list), `catalog` (path resolved relative to config directory).
- `[policy]`: adds `license_allow` (SPDX license allow-list).

## Consequences

- The optimizer (S36), `deprisk plan` / `apply --dry-run` (S37), and the SPARK kernel (v0.4) share one integer cost scale and one strict JSON contract.
- Zero new NuGet dependencies.

## Known limits

- Default effort costs are uncalibrated heuristics (`uncalibrated-defaults`); API-diff-based `use` scoring is later work.
