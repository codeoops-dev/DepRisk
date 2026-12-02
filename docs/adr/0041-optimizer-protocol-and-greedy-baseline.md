# ADR 0041: Optimizer JSON protocol, solver-free greedy baseline, and independent plan verification (P1–P5)

- **Status:** Accepted
- **Date:** 2026-12-02

## Context

Per ADR 0003 and D35, DepRisk treats the remediation optimizer as **untrusted** and keeps solvers swappable behind a versioned JSON protocol (`optimize-request.v1` / `optimize-result.v1`). Before plugging in a MILP+CVaR solver (S38) and the formally verified Ada/SPARK kernel (v0.4), we need:

1. the versioned optimizer protocol schemas;
2. a deterministic, solver-free **greedy baseline** (`GreedyOptimizer`) that runs with zero external dependencies and gives benchmarks and verification a reference baseline;
3. an independent **plan verifier** (`PlanVerifier`) that checks properties P1–P5 on any optimizer output and refuses invalid plans (exit code 2, `ExitCode.PlanVerificationFailed`).

## Decision

### 1. Optimizer protocol (`schemas/optimize-request.v1.schema.json`, `schemas/optimize-result.v1.schema.json`)

- **Request (`optimize-request.v1`):** `schemaVersion = 1`, `ecosystem`, `budgetMinutes`, `riskAversion`, `cvarAlpha`, `packages` (each with `id`, `currentVersion`, and pruned `candidates` carrying `version`, `costMinutes`, `license`, `fixedAdvisories`, `dependencies`), and `advisories` (each with `id`, `package`, `weight`, and optional scenario weights for MILP+CVaR).
- **Result (`optimize-result.v1`):** `schemaVersion = 1`, `solver` (`name`, `version`), `status` (`"optimal"` | `"feasible"` | `"infeasible"`), `selected` (`packageId -> version`), `claimedFixed`, and `totalCostMinutes`.

### 2. Solver-free greedy baseline (`DepRisk.Core.Planning.GreedyOptimizer`)

- Implements `IPlanOptimizer` in pure C# with zero external dependencies.
- Starts at `currentVersion` for every package and iteratively picks the feasible candidate upgrade `(p, v)` with the highest risk-reduction per effort minute (`Δrisk / max(1, costMinutes)`), tie-broken deterministically by `Δrisk` descending, `costMinutes` ascending, `package` ordinal ascending, `version` ascending.
- Only accepts upgrades that fit the remaining integer `budgetMinutes` and do not introduce new dependency range violations against the selected versions.

### 3. Independent plan verification (`DepRisk.Core.Planning.PlanVerifier`)

Checks every `OptimizeResult` independently of the solver:
- **P1 (Uniqueness):** every package in the problem has exactly one chosen version that belongs to its candidate set `V_p`.
- **P2 (Consistency):** every declared dependency requirement of every chosen package version is satisfied by the chosen versions (when both packages are in the problem and the range is parseable).
- **P3 (Budget):** exact checked integer sum of chosen `costMinutes` equals `totalCostMinutes` and is `<= budgetMinutes`.
- **P4 (Policy):** pinned packages stay at `currentVersion`; `noMajor` packages do not increase major version; allowed-license policies are respected for every changed package.
- **P5 (Fix claims):** every advisory in `claimedFixed` is genuinely fixed by the chosen version of its package.

Any violation fails verification (mapped to exit code 2 in `deprisk plan`).

## Consequences

- `deprisk plan` (S37) can produce and verify real plans out of the box using `greedy-baseline`, with zero solver installation required.
- Any future MILP+CVaR solver (S38) plugs into the exact same `IPlanOptimizer` / `optimize-request.v1` boundary and is checked by the exact same verifier (and later the SPARK kernel).

## Known limits

- `GreedyOptimizer` is a heuristic baseline, not globally optimal (especially under coupled hyperedge upgrades or tail-risk CVaR objectives); MILP+CVaR (S38) addresses that.
- `PlanVerifier` is written in C# and is not formally proven; v0.4 replaces/augments it with the GNATprove-verified Ada/SPARK kernel (P1–P6).
