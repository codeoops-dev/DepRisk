# ADR 0052: Official multi-stage non-root Docker image on GHCR (Option C)

- **Status:** Accepted
- **Date:** 2026-12-04

## Context

Containerized CI pipelines, air-gapped hosts, and cross-platform teams often prefer running security scanners inside a locked-down, immutable container (`docker run --rm --network none ...`) without installing .NET, Rust, or Ada/SPARK toolchains on the host.

With Option A (NuGet global tool) and Option B (standalone self-contained archives, ADR 0051) shipped, Option C completes DepRisk's three-channel distribution model by publishing an official image to GitHub Container Registry (`ghcr.io/codeoops-dev/deprisk`).

## Decision

### 1. Multi-stage root `Dockerfile` and `.dockerignore`

Build a minimal, non-root `linux/amd64` container image in four stages:
1. **`reach-builder`** (`rust:1.89.0-bookworm`): builds `analyzers/reach` with `cargo build --release --locked` (matching `analyzers/reach/rust-toolchain.toml`, ADR 0031).
2. **`kernel-builder`** (`debian:bookworm-slim` + `gnat` / `gprbuild`): builds `kernel/spark/bin/deprisk-kernel` directly from the SPARK-verified sources (`kernel/spark/deprisk_kernel.gpr`, proven by GNATprove in CI `spark-kernel` job, ADR 0045).
3. **`cli-builder`** (`mcr.microsoft.com/dotnet/sdk:10.0`): stages `deprisk-reach` under `src/DepRisk.Cli/analyzers/linux-x64/` and publishes `DepRisk.Cli` as a self-contained single-file executable with `-p:BundleAnalyzers=true -p:AllowMissingAnalyzers=true` so the run-time SHA-256 checksum of `deprisk-reach` is embedded in `deprisk` (`ADR 0034`).
4. **`runtime`** (`mcr.microsoft.com/dotnet/runtime-deps:10.0`): copies `/opt/deprisk/deprisk`, `/opt/deprisk/analyzers/linux-x64/deprisk-reach`, `/opt/deprisk/deprisk-kernel`, `LICENSE`, and `THIRD-PARTY-NOTICES.md`, creates a non-root user `deprisk` (`uid 10001`), sets `USER deprisk`, `WORKDIR /work`, `ENV PATH="/opt/deprisk:${PATH}"`, and `ENTRYPOINT ["/opt/deprisk/deprisk"]`.

### 2. CI verification (`docker-smoke` in `.github/workflows/ci.yml`)

On every push and pull request, build the image and verify inside `--network none` containers:
- Non-root UID (`id -u != 0`).
- `deprisk --version` and `deprisk doctor --format json` (finding and verifying `deprisk-reach`).
- `deprisk reach` on `tests/fixtures/reach` mounted read-only at `/work`.
- `/opt/deprisk/deprisk-kernel` accepting a valid `KERNEL_INPUT 1` payload.

### 3. Automated GHCR publishing (`.github/workflows/release.yml`)

Add a `publish-docker` job (after `publish`) with `packages: write`, `id-token: write`, and `attestations: write`:
- Pushes `ghcr.io/codeoops-dev/deprisk:<version>` (and `:latest` for stable, non-prerelease tags).
- Attests OCI build provenance via `actions/attest-build-provenance@v3` (`push-to-registry: true`).

## Consequences

- Users on any Docker-capable host can run the full DepRisk stack (`deprisk` + Rust `deprisk-reach` + Ada/SPARK `deprisk-kernel`) with `--network none` and zero host toolchain dependencies.
- GHCR pull counters provide public, zero-telemetry adoption visibility for container users.
