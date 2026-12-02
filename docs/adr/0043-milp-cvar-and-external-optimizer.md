# ADR 0043: MILP + CVaR remediation objective and pluggable external optimizer process

- **Status:** Accepted
- **Date:** 2026-12-02

## Context

S36 (ADR 0041) introduced the versioned optimizer protocol (`optimize-request.v1` / `optimize-result.v1`), the solver-free `greedy-baseline`, and the independent P1–P5 plan verifier. S37 (ADR 0042) wired `deprisk plan` and `deprisk apply --dry-run`.

`greedy-baseline` is fast and solver-free, but it optimizes expected single-step gain per minute; it can miss globally optimal coupled upgrades (hyperedge/dependency-range interactions) and does not optimize the **tail-risk CVaR objective** specified in `docs/method.md` section 6:

```
minimize   (1 − ρ) · E[L(x)]  +  ρ · CVaR_α(L(x))
```

where `L_s(x) = Σ_a R_a^s · (1 − fixed_a(x))` is the scenario loss across Monte Carlo scenarios `s ∈ S`.

## Decision

### 1. Optional per-advisory scenario draws in `optimize-request.v1`

- Add optional `scenarios` (`number[]`, finite, `>= 0`) to each entry in `advisories` in `schemas/optimize-request.v1.schema.json` (backwards-compatible additive field).
- When `deprisk plan` runs with `--method risk` (the uncertainty model), `PlanService` samples deterministic scenario losses `R_a^s` per advisory using the exact same `RiskModel` stream and seed (bounded to at most `200` optimization scenarios for tractability) and includes them in `OptimizeRequest`.
- When `scenarios` is omitted (e.g., baseline ranking), `L_0(x) = Σ_a weight_a · (1 − fixed_a(x))` is treated as a single-scenario distribution (`E = CVaR = L_0`).

### 2. Exact CVaR objective, CPLEX LP formulation, and built-in `milp-cvar` solver (`DepRisk.Core.Planning`)

- **`CvarObjective.Evaluate(request, fixedAdvisories)`**: computes exact `E[L(x)]`, exact empirical Rockafellar–Uryasev `CVaR_α(L(x))`, and combined `(1 − ρ)·E[L(x)] + ρ·CVaR_α(L(x))`.
- **`MilpCvarLpWriter.Write(request)`**: emits the exact Rockafellar–Uryasev MILP from `docs/method.md` section 6 in standard CPLEX LP format (`Minimize`, binary `x_{p,v}`, continuous `eta` and `u_s >= 0`, uniqueness, budget, dependency-range compatibility, and CVaR linearization constraints) so external MILP solvers (HiGHS, CBC, SCIP, GLPK) can solve or cross-check it directly.
- **`MilpCvarOptimizer : IPlanOptimizer`** (`solver = "milp-cvar"`): deterministic, zero-dependency branch-and-bound MILP+CVaR optimizer seeded with the `GreedyOptimizer` incumbent, using admissible lower bounds, dependency-range forward checking, integer budget pruning, and a strict node limit (`MaxNodes = 200_000`). Reports `status = "optimal"` when the search completes, or `"feasible"` when the node limit is reached.

### 3. Untrusted external optimizer process (`DepRisk.Data.Planning.ExternalOptimizer`)

- Runs any user-supplied optimizer executable behind `IOptimizerProcess` / `OptimizerProcess` using the same isolation rules as `AnalyzerProcess` (ADR 0023):
  - `UseShellExecute = false`, no shell, no arguments;
  - `optimize-request.v1` JSON written to `stdin`;
  - `optimize-result.v1` JSON read from `stdout` with a hard size cap (64 MiB) and a hard timeout (default 30 s, killing the entire process tree on timeout);
  - output strictly parsed by `OptimizerProtocolJson.ParseResult` and **always verified independently** by `PlanVerifier.Verify` (P1–P5) before any plan is emitted.
- **Security boundary (mirroring T32 for `--analyzer`):** `--optimizer <path>` is CLI-only and is never read from `deprisk.toml`.

### 4. CLI flags on `deprisk plan`

- `--solver greedy|milp|external` (default: `[plan].solver` from `deprisk.toml`, or `greedy` when unset).
- `--optimizer <path>` (required when `--solver external`; refused with `--solver greedy|milp`).
- `--risk-aversion <ρ>` (`0..1`, default `0.3`).
- `--cvar-alpha <α>` (`(0,1)`, default `0.95`).

## Consequences

- `deprisk plan --solver milp` solves the exact CVaR + dependency-constrained remediation problem deterministically with zero external dependencies and beats `greedy-baseline` on coupled upgrades and tail-risk tradeoffs.
- `deprisk plan --solver external --optimizer <exe>` enables plugging in HiGHS, CBC, or any custom optimizer while keeping the optimizer strictly untrusted (any P1–P5 violation exits with code `2`).
- Completes v0.3; v0.4 will add the GNATprove-verified Ada/SPARK verification kernel (`deprisk verify`) behind the same plan and constraint boundary.
