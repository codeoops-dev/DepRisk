# ADR 0057: Supply-chain hardening, Rust `#![forbid(unsafe_code)]`, adversarial fuzzing, and Self-SBOM

- **Status:** Accepted
- **Date:** 2026-12-04

## Context

DepRisk parses untrusted source code (`analyzers/reach`, Rust) and verifies untrusted optimization plans (`kernel/spark`, Ada/SPARK), and ships signed artifacts across NuGet, GitHub Releases, and GHCR. To provide end-to-end supply-chain and memory-safety assurance in `v1.3.0`:

1. The Rust reachability analyzer must enforce memory safety at compile time (`#![forbid(unsafe_code)]`), audit its own `Cargo.lock` dependencies against RustSec in CI, and survive hostile/malformed C# and JS/TS inputs without panicking or emitting unsound `unreachable` labels.
2. The GNATprove-verified Ada/SPARK kernel (`deprisk-kernel`) must be stress-tested in CI against adversarial stdin inputs (integer overflows, negative budgets, multi-megabyte garbage, truncated protocols) to confirm clean `ERROR` (exit `4`) handling with zero crashes or hangs.
3. Every DepRisk release must ship a deterministic, machine-readable **Self-SBOM** (`deprisk-<version>.cdx.json`, CycloneDX 1.5) recording DepRisk's zero-NuGet-dependency .NET assemblies, its pinned Rust `Cargo.lock` crates, and the Ada/SPARK kernel.

## Decision

### 1. Rust memory safety & adversarial suite (`analyzers/reach/`)

- Add `#![forbid(unsafe_code)]` to `analyzers/reach/src/main.rs`.
- Add `analyzers/reach/tests/adversarial.rs` feeding malformed/truncated/deeply-nested/binary C# and JS/TS inputs and invalid JSON requests to `deprisk-reach` and asserting zero panics (exit != `101`) and zero unsound `unreachable` verdicts.
- Add `rustsec/audit-check@v2` to the `reach-analyzer` Linux CI job to fail on any known RustSec vulnerability in `analyzers/reach/Cargo.lock`.

### 2. Ada/SPARK kernel adversarial stdin fuzzing (`.github/workflows/ci.yml`)

Extend the `spark-kernel` CI job with an adversarial stdin fuzz matrix:
- Integer overflows (`99999999999999999999`), negative budgets/counts, truncated protocol lines, empty stdin, and 5 MiB of garbage data.
- Every case must terminate cleanly within 5 seconds with exit code `4` (`ERROR ...`) and never return `ACCEPT` or crash.

### 3. Deterministic DepRisk Self-SBOM (`build/generate-self-sbom.py`)

- Add a zero-dependency Python 3 script `build/generate-self-sbom.py` that reads `Directory.Build.props`, `analyzers/reach/Cargo.lock`, and `kernel/spark/alire.toml` and emits a deterministic CycloneDX 1.5 JSON SBOM (`deprisk-<version>.cdx.json`).
- Verify the Self-SBOM in CI (`build-test` job) by running `deprisk scan` on it directly (`--ecosystem cargo`), proving DepRisk can ingest its own release SBOM.
- Generate and attach `deprisk-<version>.cdx.json` to every GitHub Release in `.github/workflows/release.yml` (included in `SHA256SUMS` and `actions/attest-build-provenance@v3`).

## Consequences

- Memory safety (`#![forbid(unsafe_code)]` in Rust, SPARK AoRTE P6 in Ada), RustSec dependency auditing, adversarial parser/kernel fuzzing, and Self-SBOM publication are all continuously enforced in CI and releases.
