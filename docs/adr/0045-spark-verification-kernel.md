# ADR 0045: Formally verified Ada/SPARK plan verification kernel (`kernel/spark/`, P1–P6)

- **Status:** Accepted
- **Date:** 2026-12-02

## Context

Per ADR 0003 and `docs/method.md` section 7, DepRisk treats every remediation optimizer as **untrusted** and verifies plans with a small, formally proven Ada/SPARK kernel using scaled-integer arithmetic only. S39 (ADR 0044) defined the integer-only `kernel-input.v1` interchange format.

## Decision

### 1. Project layout (`kernel/spark/`)

- `kernel/spark/alire.toml`: Alire manifest declaring `gnatprove` dependency and executable `deprisk-kernel`.
- `kernel/spark/deprisk_kernel.gpr`: GNAT project file building `deprisk-kernel` from `src/`.
- `kernel/spark/src/verifier.ads` and `kernel/spark/src/verifier.adb` (`pragma SPARK_Mode (On)`): pure, zero-I/O, zero-heap, integer-only verification core with formal SPARK contracts proving:
  - **P1 (Uniqueness):** every package `1..Num_Packages` has a selected candidate in `1..Cand_Num`.
  - **P2 (Consistency):** every dependency rule `(Req_Pkg, Req_Cand) -> Dep_Pkg ∈ Allowed_Mask` (exact 64-bit bitmask over `1..Max_Candidates`) is satisfied.
  - **P3 (Budget):** exact overflow-free integer sum of `Costs (P, Selected (P))` equals `Reported_Cost` and is `<= Budget`.
  - **P4 (Policy):** pinned packages stay at their pinned candidate; no forbidden `(Pkg, Cand)` pair (`no_major` or disallowed license) is selected.
  - **P5 (Fix claims):** every claimed fixed advisory `A` is backed by a `FIX (A, Pkg, Cand)` matching `Selected (Pkg) = Cand`.
  - **P6 (Absence of runtime errors):** zero integer overflow, zero array index out of bounds, zero range check failure — proven by GNATprove.
- `kernel/spark/src/main.adb` (`pragma SPARK_Mode (Off)`): minimal `Ada.Text_IO` shell reading `kernel-input.v1` from `stdin`, validating bounds, calling `Verifier.Verify`, and printing `ACCEPT` (exit `0`), `REJECT <P1..P5> ...` (exit `2`), or `ERROR ...` (exit `4`).

### 2. CI proof gate (`.github/workflows/ci.yml`)

Add a `spark-kernel` job on `ubuntu-latest` using `alire-project/setup-alire@v6` that:
1. Builds `deprisk-kernel` via `alr build`.
2. Runs `alr exec -- gnatprove -P deprisk_kernel.gpr --mode=prove --level=2 --warnings=error` — **fails the build if any verification condition is unproven** (ADR 0003).
3. Runs end-to-end smoke tests feeding valid and tampered `kernel-input.v1` payloads (P1, P2, P3, P4, P5 violations) to `bin/deprisk-kernel` and asserting exact exit codes (`0` vs `2` vs `4`).

## Consequences

- The trusted verification core (`verifier.ads` + `verifier.adb`) is ~220 lines of pure SPARK with zero external libraries, zero floating point, and zero dynamic allocation.
- S41 will wire `deprisk verify <plan>` to invoke `deprisk-kernel` via a strict child-process runner and record the verdict in the audit log.
