# DepRisk v1.0 Stability & Compatibility Contract

Starting with **`1.0.0`**, DepRisk follows Semantic Versioning 2.0.0 for its CLI, exit codes, JSON schemas, and verification kernel interchange format.

## 1. Frozen Exit Codes (`1.x`)

Exit codes never change meaning in `1.x`:

| Code | Name | Meaning |
|---:|---|---|
| `0` | `Success` | Command completed and policy/verification succeeded |
| `1` | `PolicyGateFailed` | Policy gate (`deprisk ci --fail-on`, `symbols check --fail-on`, `--max-data-age`) failed |
| `2` | `PlanVerificationFailed` | Plan verification failed (P1–P5 or Ada/SPARK P1–P6) |
| `3` | `AuditIntegrityFailure` | Cryptographic/integrity failure: audit log tampering, invalid DSSE VEX/bundle signature or tampered file, or bundled analyzer SHA-256 mismatch |
| `4` | `InvalidInput` | Invalid arguments, malformed input, missing required feed, or uncalibrated risk gate refusal |
| `5` | `InternalError` | Unexpected internal error |

## 2. Frozen `v1` Public Schemas (21/21 CI-Validated)

Every JSON file emitted or consumed by DepRisk carries `"schemaVersion": 1` and is validated by `check-jsonschema` in CI against its schema in [`schemas/`](../schemas/README.md).

- **Additive changes** (new optional properties) may be introduced in `1.x` minor releases without bumping `schemaVersion`.
- **Breaking changes** (removing/renaming properties, tightening required fields, or changing semantics) require a new `v2` schema file, a new `schemaVersion`, an ADR, and a major release (`2.0.0`).

## 3. Verification Kernel Boundary (`kernel-input.v1`)

- The integer-only `kernel-input.v1` line format (ADR 0044) and `ACCEPT` / `REJECT P1..P5` / `ERROR` stdout contract are frozen in `1.x`.
- The Ada/SPARK verification core (`kernel/spark/src/verifier.ads`, `verifier.adb`) must continue to prove **100% of verification conditions (P1–P6)** under GNATprove (`--mode=prove --level=2 --warnings=error`) on every commit in CI.

## 4. Offline & Security Invariants

The following invariants hold in every `1.x` release:
- **Zero network calls** during any CLI command.
- **Zero execution** of analyzed repository code.
- **Zero NuGet package dependencies** in product assemblies (`DepRisk.Core`, `DepRisk.Data`, `DepRisk.Audit`, `DepRisk.Cli`).
- Executable paths (`--analyzer`, `--optimizer`, `--kernel`, `--git`) and signing keys (`--key`) are **CLI-only** and are never read from `deprisk.toml`.
- No verdict is ever quieter than the evidence for it (risk quantile gates refuse uncalibrated defaults; `unreachable` requires `complete: true` symbol maps and clean static analysis; `apply --write` refuses unverified plans).

## 5. Honest Scope Note for `1.0.0`

- All CLI commands, schemas, MILP+CVaR planning, DSSE bundles, GitHub Action, and the GNATprove-verified Ada/SPARK kernel are complete and tested in CI.
- The built-in Monte Carlo risk priors remain **uncalibrated defaults** until calibrated on a team's own labeled cases (`deprisk bench calibrate`), and the starter symbol maps in `data/symbols/` intentionally keep `complete: false`. See [`docs/real-world-validation.md`](real-world-validation.md) for running and recording reproducible real-world evaluations.
