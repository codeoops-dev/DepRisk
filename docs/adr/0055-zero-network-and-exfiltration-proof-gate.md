# ADR 0055: Zero-network & zero-exfiltration proof gate (static API ban + Linux `unshare --net`)

- **Status:** Accepted
- **Date:** 2026-12-04

## Context

DepRisk's primary security invariants state that:
1. No CLI command ever makes a network call or phones home (zero telemetry, air-gapped ready).
2. Product assemblies (`DepRisk.Core`, `DepRisk.Data`, `DepRisk.Audit`, `DepRisk.Cli`) carry zero external NuGet `PackageReference` dependencies.
3. No analyzed repository code is ever executed, and external subprocesses are strictly confined to audited, user-specified or SHA-256-verified executables (`UseShellExecute = false`).

To move from *policy claims* to *machine-verifiable proof* in `v1.3.0`, CI must enforce both a static source/project ban and an OS kernel-level network-isolation proof on every push and pull request.

## Decision

### 1. Static API, Subprocess & Zero-Dependency Ban (`tests/DepRisk.Core.Tests/SecurityStaticBanTests.cs`)

Add automated unit tests that scan every product source file under `src/DepRisk.*/**/*.cs` and every product project file `src/DepRisk.*/*.csproj`:
- **Banned networking APIs:** `System.Net.Http`, `HttpClient`, `HttpMessageHandler`, `WebClient`, `WebRequest`, `HttpWebRequest`, `System.Net.Sockets`, `TcpClient`, `UdpClient`, `System.Net.Dns`, `SmtpClient`, `ClientWebSocket`.
- **Banned unsafe execution / deserialization APIs:** `UseShellExecute = true`, `UseShellExecute=true`, `BinaryFormatter`, `Assembly.LoadFrom`, `Assembly.LoadFile`, `Assembly.UnsafeLoadFrom`, `DtdProcessing.Parse`.
- **Strict subprocess allowlist:** Only four audited files (`AnalyzerProcess.cs`, `ExternalOptimizer.cs`, `KernelProcess.cs`, `SymbolMineService.cs`) may reference `ProcessStartInfo`, and every one of them must explicitly set `UseShellExecute = false`.
- **Zero NuGet dependency lock:** Every product `.csproj` under `src/` must contain zero `<PackageReference` elements.

### 2. Kernel-Level Offline Proof in CI (`offline-proof` job in `.github/workflows/ci.yml`)

Add a dedicated `offline-proof` Linux CI job that builds `DepRisk.Cli`, `analyzers/reach`, and `kernel/spark`, stages all test inputs locally, and runs the complete end-to-end CLI pipeline inside an isolated Linux network namespace (`unshare -r -n`):
- First proves inside the namespace that outbound networking fails with `ENETUNREACH` / `OSError`.
- Executes `init`, `doctor`, `scan` (NuGet, npm, PyPI, Cargo, Go), `graph`, `match`, `rank` (`baseline` and `--model risk`), `reach` (with real Rust analyzer), `symbols template`, `symbols check`, `explain`, `vex` (DSSE-signed), `vex verify`, `catalog check`, `plan --solver milp`, `verify --kernel` (with real Ada/SPARK binary), `apply --write`, `bundle create|verify|import`, `ci` (SARIF), and `audit verify`.
- Any attempted DNS lookup or outbound socket fails at the Linux kernel boundary.

## Consequences

- Zero-network, zero-dependency, and subprocess-confinement invariants are continuously machine-verified on every commit.
- Security teams can independently reproduce the kernel-isolated proof locally with `unshare -r -n` or `docker run --network none`.
