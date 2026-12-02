# ADR 0046: `deprisk verify <plan>` and isolated SPARK kernel runner

- **Status:** Accepted
- **Date:** 2026-12-02

## Context

S39 (ADR 0044) defined `kernel-input.v1` and `schemas/kernel-verdict.v1.schema.json`. S40 (ADR 0045) delivered the formally verified Ada/SPARK kernel (`kernel/spark/`, P1–P6 proven by GNATprove in CI). Now users and CI pipelines need a first-class CLI command (`deprisk verify <plan.json>`) to verify any `plan.v1` artifact against the project's dependency graph, advisories, candidate catalog, and policy constraints.

## Decision

### 1. Independent problem reconstruction (`VerifyPlanService`)

`deprisk verify <plan.json> [path] --advisories <...> --catalog <file>` never trusts the plan's own summary fields:
- It re-scans the project dependency graph (`ScanService`), re-loads the OSV advisories (`AdvisorySnapshotLoader`) and candidate catalog (`CandidateCatalogLoader`), and re-computes exact integer costs (`EffortModel`) and fixed advisories for every package candidate.
- It maps `plan.Changes`, `plan.ClaimedFixed`, and `plan.Summary.TotalCostMinutes` onto the reconstructed problem so any tampering (changed version, forged fix claim, underreported cost, or violated dependency range/policy) is caught deterministically.

### 2. Isolated SPARK kernel process (`KernelProcess` / `IKernelProcess`)

- When `--kernel <exe>` is given (CLI-only; never read from `deprisk.toml`), `VerifyPlanService` encodes `kernel-input.v1`, runs the SPARK binary with `UseShellExecute = false`, no shell, no arguments, bounded stdout/stderr, and a hard timeout (default 30 s, process-tree kill), and parses `ACCEPT` / `REJECT` via `KernelOutputParser`.
- Verdict reports `verifier.kind = "spark-kernel"` and `propertiesChecked = ["P1", "P2", "P3", "P4", "P5", "P6"]`.
- When `--kernel` is omitted, `VerifyPlanService` runs the C# reference `PlanVerifier` and honestly reports `verifier.kind = "csharp-reference"` and `propertiesChecked = ["P1", "P2", "P3", "P4", "P5"]` (never claiming SPARK/P6 when the SPARK binary did not run).

### 3. CLI contract (`deprisk verify`)

- Exit code `0` (`ExitCode.Success`) when `accepted == true`.
- Exit code `2` (`ExitCode.PlanVerificationFailed`) when `accepted == false`.
- Exit code `4` (`ExitCode.InvalidInput`) on malformed inputs or missing files.
- Supports `--format table|json` (`schemas/kernel-verdict.v1.schema.json`), `--out <file>`, and records an entry in the signed audit log.

## Consequences

- Completes v0.4 (`kernel/spark/` + `deprisk verify`).
- Users can verify any plan offline with either the C# reference verifier or the GNATprove-verified Ada/SPARK binary.
