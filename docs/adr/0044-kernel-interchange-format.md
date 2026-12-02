# ADR 0044: Minimal integer-only verification kernel interchange format (`kernel-input.v1` / `kernel-verdict.v1`)

- **Status:** Accepted
- **Date:** 2026-12-02

## Context

Per ADR 0003 and `docs/method.md` section 7, the Ada/SPARK verification kernel must stay small enough to prove completely with GNATprove (P1–P6, zero unproven VCs) and must use **scaled-integer arithmetic only** (no floating point, no dynamic JSON parsing inside the trusted computing base).

Before implementing the Ada/SPARK kernel (`kernel/spark/`, S40) and `deprisk verify` (S41), we define the exact minimal interchange format between the .NET host and the kernel.

## Decision

### 1. Integer-only line protocol (`kernel-input.v1`)

The .NET host encodes an `(OptimizeRequest, OptimizeResult, PlanVerificationPolicy)` triple into a deterministic, strictly bounded, ASCII line-based integer format (`kernel-input.v1`):

```text
KERNEL_INPUT 1
COUNTS <num_packages> <num_advisories> <num_dep_rules> <num_forbidden> <num_claims>
BUDGET <budget_minutes> <reported_total_cost_minutes>
PKG <pkg_id> <cand_count> <selected_cand> <pinned_cand_or_0>
CAND <pkg_id> <cand_id> <cost_minutes>
DEP <req_pkg> <req_cand> <dep_pkg> <allowed_count> <allowed_cand_1> ... <allowed_cand_k>
FORBID <pkg_id> <cand_id>
FIX <adv_id> <pkg_id> <cand_id>
CLAIM <adv_id>
END
```

All identifiers are deterministic 1-based integers (`pkg_id ∈ 1..MaxPackages`, `cand_id ∈ 1..MaxCandidatesPerPackage`, `adv_id ∈ 1..MaxAdvisories`).
All costs and budgets are non-negative 32-bit integers (`0 .. 1_000_000_000`) so `Long_Long_Integer` / bounded 64-bit sums in Ada/SPARK cannot overflow.

### 2. Fixed hard bounds (for SPARK static arrays & P6 proof)

| Bound | Limit | Purpose |
|---|---:|---|
| `MaxPackages` | `1024` | Bounded package table |
| `MaxCandidatesPerPackage` | `64` | Bounded candidate table per package (after deterministic pruning) |
| `MaxAdvisories` | `4096` | Bounded advisory table |
| `MaxDepRules` | `16384` | Bounded dependency compatibility rules |
| `MaxForbidden` | `4096` | Bounded policy-forbidden `(pkg, cand)` pairs (no-major + license allow-list) |
| `MaxFixes` | `16384` | Bounded `(adv, pkg, cand)` fix relations |
| `MaxCostMinutes` | `1_000_000_000` | Overflow-free integer cost bound |

Inputs exceeding these bounds are rejected by the encoder before invoking the kernel.

### 3. Mapping of P1–P5 into integer checks

- **P1 (Uniqueness):** `PKG` records cover `1..num_packages` exactly once, with `selected_cand ∈ 1..cand_count` (if the untrusted solver selected a missing/unknown package or out-of-set version, the encoder emits `selected_cand = 0` so the kernel deterministically rejects P1).
- **P2 (Consistency):** for every `DEP` rule where `Selected(req_pkg) == req_cand`, `Selected(dep_pkg)` must appear in `allowed_cand_1..k`.
- **P3 (Budget):** `Σ_{p=1..N} Cost(p, Selected(p)) == reported_total_cost_minutes` and `<= budget_minutes`.
- **P4 (Policy):** if `pinned_cand_or_0 > 0`, `Selected(pkg_id) == pinned_cand_or_0`; for every `FORBID(pkg, cand)`, `Selected(pkg) != cand` (encodes both `no_major` and `license_allow`).
- **P5 (Fix claims):** for every `CLAIM(adv_id)`, there exists a `FIX(adv_id, p, c)` with `Selected(p) == c`.

### 4. Kernel verdict (`kernel-verdict.v1`)

- On stdout, the kernel emits either `ACCEPT` (exit code `0`) or one or more `REJECT <P1|P2|P3|P4|P5> <detail>` lines (exit code `2`), or `ERROR <detail>` on malformed input (exit code `4`).
- The structured JSON output of `deprisk verify --format json` follows `schemas/kernel-verdict.v1.schema.json`, explicitly naming the verifier (`"spark-kernel"` or `"csharp-reference"`) and the checked properties (`P1`–`P6` for SPARK, `P1`–`P5` for C# reference).

## Consequences

- The Ada/SPARK kernel needs zero JSON parsing, zero floating-point arithmetic, and zero dynamic heap allocation.
- Every property P1–P5 is encoded losslessly as pure integers, and P6 (absence of runtime errors) is provable by GNATprove over fixed-size arrays and bounded integer types.
