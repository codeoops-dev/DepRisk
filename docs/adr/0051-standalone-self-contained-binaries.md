# ADR 0051: Standalone self-contained native archives (Option B)

- **Status:** Accepted
- **Date:** 2026-12-04

## Context

Installing DepRisk as a .NET global tool (`dotnet tool install -g DepRisk.Cli`) requires the .NET 10 SDK on the target machine. Many security teams, CI runners, and air-gapped hosts do not have the .NET SDK installed and expect a single downloadable archive verified by SHA-256 checksums.

At the same time, standalone archives must preserve DepRisk's security guarantees:
1. Run-time SHA-256 verification of the bundled Rust reachability analyzer (`ADR 0034`).
2. Zero network calls during execution.
3. Reproducible `SHA256SUMS` and GitHub build provenance attestations (`actions/attest-build-provenance`).
4. Inclusion of the GNATprove-verified Ada/SPARK plan checker (`deprisk-kernel`, `ADR 0045`) on `linux-x64` so Linux users can run `deprisk verify --kernel` without installing Alire or GNAT.

## Decision

### 1. Reusable workflow `.github/workflows/standalone-build.yml`

Build and smoke-test self-contained single-file archives for three primary platforms:
- `linux-x64` (`deprisk-<version>-linux-x64.tar.gz`, built on `ubuntu-latest`)
- `osx-arm64` (`deprisk-<version>-osx-arm64.tar.gz`, built on `macos-15`)
- `win-x64` (`deprisk-<version>-win-x64.zip`, built on `windows-latest`)

Each platform publishes `src/DepRisk.Cli/DepRisk.Cli.csproj` with:
- `--self-contained true`
- `-p:PackAsTool=false` (so tool-packaging metadata does not conflict with single-file self-contained publish)
- `-p:PublishSingleFile=true -p:IncludeNativeLibrariesForSelfExtract=true`
- `-p:BundleAnalyzers=true -p:AllowMissingAnalyzers=true` with that platform's `deprisk-reach` staged under `src/DepRisk.Cli/analyzers/<rid>/`, embedding its SHA-256 inside the `deprisk` executable (`ADR 0034`).

### 2. Archive layout

Each archive extracts to `deprisk-<version>-<rid>/` containing:
- `deprisk` (or `deprisk.exe` on Windows)
- `analyzers/<rid>/deprisk-reach` (or `deprisk-reach.exe`) — placed under `analyzers/<rid>/` rather than as a sibling so `AnalyzerLocator` enforces the embedded ADR 0034 SHA-256 check before executing it
- `deprisk-kernel` (`linux-x64` only, built and proven with `gnatprove --mode=prove --level=2 --warnings=error` in the same workflow)
- `LICENSE` and `THIRD-PARTY-NOTICES.md`

### 3. Verification and release integration

- Every platform runner smoke-tests the extracted standalone binary (`--version`, `doctor --format json`, and `reach` against the C# reachability fixture without `--analyzer`, proving the bundled analyzer is found and passes its SHA-256 check). On `linux-x64`, the bundled `deprisk-kernel` binary is also smoke-tested.
- `.github/workflows/ci.yml` invokes `standalone-build.yml` after `analyzers` so regressions are caught before release.
- `.github/workflows/release.yml` invokes `standalone-build.yml` after `analyzers`, attests build provenance for all standalone archives, includes all archives + `.nupkg` in `SHA256SUMS`, and attaches everything to the GitHub Release.

## Consequences

- Users on Linux (`x64`), macOS (`arm64`), and Windows (`x64`) can run DepRisk with zero .NET installation while retaining bundled reachability analysis (with run-time SHA-256 verification) and, on Linux, the formally verified Ada/SPARK kernel.
- Download counts per OS archive are automatically tracked by GitHub Releases and surfaced in the zero-telemetry `metrics-snapshot.yml` workflow (`ADR 0050`).
