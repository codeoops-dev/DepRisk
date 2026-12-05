# DepRisk Security Assurance Dossier (`v1.5.0`)

This document provides **machine-verifiable, reproducible evidence** for DepRisk's security claims. Every claim below maps directly to a concrete automated test, static ban, OS kernel-level isolation proof, formal GNATprove verification condition, or CI provenance gate that runs on every push and release.

> **Verification rule:** Nothing in this dossier relies on trust-me prose. Every check can be re-run independently from source.

---

## 1. Executive Summary of Assurance Layers

| Layer | Guarantee | Enforcement Mechanism | Source / CI Gate |
|---|---|---|---|
| **Zero Network & Zero Exfiltration** | Zero outbound sockets, DNS lookups, or telemetry in any CLI command | Static API ban (`System.Net.Http`, `Sockets`, `Dns`, etc.) + Linux kernel network namespace (`sudo unshare -n`) | `SecurityStaticBanTests.cs`, `.github/workflows/ci.yml` (`offline-proof`), ADR 0055 |
| **Zero External .NET Dependencies** | Zero NuGet `PackageReference`s in all 4 product assemblies (`Core`, `Data`, `Audit`, `Cli`) | Automated `.csproj` scan + CycloneDX 1.5 Self-SBOM | `SecurityStaticBanTests.cs`, `build/generate-self-sbom.py`, ADR 0055, ADR 0057 |
| **Subprocess Confinement** | Only 4 audited files may spawn subprocesses, all with `UseShellExecute = false` | Static allowlist scan across `src/` | `SecurityStaticBanTests.cs`, ADR 0055 |
| **Secret Zero-Leakage** | Environment secrets (`DEPRISK_KEY_PASSPHRASE`, `GITHUB_TOKEN`, `AWS_SECRET_ACCESS_KEY`, `NUGET_API_KEY`) never appear in stdout, stderr, `audit.log`, keys, or artifacts | Canary secret injection across 12-command encrypted-key workflow | `SecretZeroLeakageTests.cs`, ADR 0056 |
| **Formal Verification (P1–P6)** | Remediation plans independently verified by an integer-only Ada/SPARK kernel proven free of runtime errors | `gnatprove --mode=prove --level=2 --warnings=error` (0 unproven VCs) + adversarial stdin fuzzing (4096-byte line cap) | `kernel/spark/`, `.github/workflows/ci.yml` (`spark-kernel`), ADR 0045, ADR 0057 |
| **Rust Memory Safety & Audit** | Reachability analyzer contains zero `unsafe` code, zero known RustSec advisories, and survives hostile inputs | `#![forbid(unsafe_code)]`, `cargo audit`, `analyzers/reach/tests/adversarial.rs`, run-time SHA-256 verification | `analyzers/reach/src/main.rs`, `ci.yml` (`reach-analyzer`, `package`), ADR 0034, ADR 0057 |
| **Malicious-Repo Red-Team** | Hostile repos cannot smuggle CLI-only flags, escape via symlinks, crash parsers with JSON depth bombs, traverse zips, or inject ANSI/CRLF into logs/terminals | Automated red-team unit test suites | `RedTeamSecurityTests.cs`, `MaliciousRepoRedTeamTests.cs`, ADR 0056 |
| **Release Supply-Chain Integrity** | Every release across NuGet, GitHub Releases, and GHCR carries checksums, Self-SBOM, and OIDC build provenance | OIDC Trusted Publishing, `SHA256SUMS`, `deprisk-<version>.cdx.json`, `actions/attest-build-provenance@v3` | `.github/workflows/release.yml`, ADR 0050–0052, ADR 0057 |

---

## 2. Threat-to-Evidence Traceability Matrix

Maps the threats in [docs/threat-model.md](threat-model.md) (`T1–T38`) directly to reproducible verification evidence:

| Threat ID | Threat Summary | Automated Proof / Enforcement |
|---|---|---|
| **T1, T15, T20** | Malicious lockfiles, SBOMs, or advisories cause memory corruption or DoS (JSON bombs, zip bombs, oversized files) | `MaliciousRepoRedTeamTests.cs` (128-level JSON bombs across 5 parsers, zip-slip archive test), `AdvisorySnapshotLoader` decompressed-byte caps, `analyzers/reach` `#![forbid(unsafe_code)]` + `adversarial.rs` |
| **T2** | Scanned repository code executed during analysis | `SecurityStaticBanTests.cs` (strict 4-file `ProcessStartInfo` allowlist, `UseShellExecute = false`, zero `Assembly.LoadFrom`/`BinaryFormatter`) |
| **T3** | Path traversal or symlink escape reads/writes outside project root | `MaliciousRepoRedTeamTests.cs` (symlink escape rejection on `poetry.lock`/`pyproject.toml`), `OfflineBundle` zip-slip rejection (exit `3`), `ApplyCommand` atomic rollback |
| **T4, T16, T17** | Poisoned, tampered, or stale offline data bundles / EPSS / KEV feeds | DSSE ECDSA P-256 verify-before-extract (`deprisk bundle verify\|import`, exit `3`), `--max-data-age` freshness gate (exit `1`), ADR 0036, ADR 0047 |
| **T5, T14, T30** | Compromised release artifacts, swapped binaries, or supply-chain tampering | OIDC Trusted Publishing (NuGet), `SHA256SUMS`, `actions/attest-build-provenance@v3` (NuGet, Standalone, Self-SBOM, GHCR), `deprisk-reach` run-time SHA-256 check (exit `3`, ADR 0034), `cargo audit`, `build/generate-self-sbom.py` |
| **T6, T7** | Audit log tampering, truncation, or unprotected signing key | Hash-chained RFC 8785 canonical JSON + ECDSA P-256 signatures, `deprisk audit verify --head <hash>`, PKCS#8 passphrase encryption (`init --encrypt`), owner-only file permissions (ADR 0030) |
| **T8** | Untrusted optimizer produces inconsistent, over-budget, or dishonest remediation plan | Ada/SPARK kernel `kernel/spark/` proving P1–P6 via `gnatprove --mode=prove --level=2 --warnings=error` + E2E tampered-plan rejection (exit `2`) + adversarial stdin fuzzing (exit `4`) |
| **T10** | Source code, metadata, or findings exfiltrated over network or telemetry | `SecurityStaticBanTests.cs` (zero networking APIs in `src/`) + Linux `sudo unshare -n` CI proof (`offline-proof` job running all 34 CLI commands including `deprisk mcp`, `license`, and HTML/MD reports with `ENETUNREACH` verified at kernel level) + Docker `--network none` smoke test |
| **T11** | Secrets (`DEPRISK_KEY_PASSPHRASE`, `GITHUB_TOKEN`, `AWS_SECRET_ACCESS_KEY`, `NUGET_API_KEY`) leak into logs or artifacts | `SecretZeroLeakageTests.cs` (byte-level zero-leakage assertion across stdout, stderr, `audit.log`, `audit.key`, and all generated JSON/SARIF/VEX/plan/verdict outputs) |
| **T12, T22, T24, T28, T31** | False reassurance from `unreachable` or `not_affected` claims | Complete-symbol-list guard (ADR 0023), path/symbol consistency check (ADR 0026, ADR 0037), strict VEX `not_affected` re-verification (ADR 0016), draft symbol refusal (`complete: null`, ADR 0024), `adversarial.rs` asserting broken files never yield `unreachable` |
| **T13, T32** | Hostile `deprisk.toml` smuggles executable paths, signing keys, or output paths | `RedTeamSecurityTests.cs` (rejects `analyzer`, `optimizer`, `kernel`, `git`, `key`, `key_file`, `passphrase`, `out` in `deprisk.toml` with exit `4`), `StrictToml` bounded parser (ADR 0035) |
| **T18, T19** | Terminal escape injection or JSONL/DOT log forging | `RedTeamSecurityTests.cs` verifying `SafeText.Clean` strips ANSI CSI/OSC, C0/C1 controls, Unicode line/paragraph separators, and `CRLF` |
| **T21, T27** | Hostile C# or JS/TS source code crashes or hangs reachability analyzer | `analyzers/reach/tests/adversarial.rs` (deeply nested, truncated, and binary C#/JS/TS sources + malformed JSON requests), `#![forbid(unsafe_code)]`, per-file parse timeouts and byte caps |
| **T23, T25, T26** | Uncalibrated placeholder risk numbers silently gating CI or leaking benchmark data | Risk-quantile gate refusal on placeholder defaults (exit `4`, ADR 0049), temporal leakage guard in `deprisk bench` (exit `4`, ADR 0017), `dev`-only calibration (ADR 0018) |
| **T29** | Forged or replayed signed OpenVEX documents | DSSE PAE signing + independent OpenSSL verification in CI (`reach-e2e`), exit `3` on tamper or wrong key (ADR 0021) |
| **T33** | Hostile local git clone triggers hooks/filters during `deprisk symbols mine` | Hardened offline `git` invocation (`GIT_ALLOW_PROTOCOL=`, `core.hooksPath=`, `core.fsmonitor=false`, `diff.external=`, `UseShellExecute = false`, ADR 0038) |
| **T34** | Poisoned `catalog.v1` or `.nuspec` triggers XXE or memory exhaustion | `DtdProcessing.Prohibit` + null `XmlResolver`, 2 MiB `.nuspec` cap, 64 MiB / depth-16 catalog cap, credential masking (ADR 0039) |
| **T35 (New)** | Multi-ecosystem lockfile/module ingestion (`PyPI`, `Cargo`, `Go`) introduces unbounded parsing or version confusion | Bounded `MaxPackages`/`MaxEntries = 50,000`, symlink-skipping `FileFinder`, exact PEP 440/503 (`Pep440Version`, `Pep440VersionRange`) and Go/Cargo SemVer validation, CI schema contract tests (ADR 0053, ADR 0054) |
| **T36** | Adversarial stdin (5 MiB single line, integer overflow, negative budget) crashes Ada/SPARK kernel | Bounded 4096-byte line buffer + catch-all exception handler in `kernel/spark/src/main.adb` + CI adversarial stdin fuzzing (`spark-kernel` job, ADR 0057) |
| **T39 (New)** | Hostile Python, Java, Rust, Go, or PHP sources crash or hang `deprisk-reach` or emit false `unreachable` | `analyzers/reach/tests/adversarial.rs` (7/7 languages tortured with deep nesting, truncation, binary bytes), `#![forbid(unsafe_code)]`, `MAX_AST_DEPTH = 256`, per-file parse deadlines (ADR 0061, ADR 0065, ADR 0068) |
| **T40 (New)** | Malicious package/advisory/code strings inject XSS, Mermaid directives, `vscode://` breakouts, or read outside source root | `V16SecurityAuditRedTeamTests.cs` + `OfflineReportRendererTests.cs` + `VisualGraphReportTests.cs`: `CSP: default-src 'none'`, pure-C# HTML encoder, Mermaid label sanitizer, strict `vscode://file/` URI encoding, `OfflineSourceSnippetReader` root/symlink/2 MiB confinement (ADR 0063, ADR 0066, ADR 0068) |
| **T41 (New)** | Hostile `pom.xml` XXE, JSON depth bombs, or XSS license fields attack `deprisk license` | `V16SecurityAuditRedTeamTests.cs` (XXE DTD prohibition, 140-level JSON bomb exits `4`, HTML-encoded SPDX output, ADR 0064, ADR 0068) |
| **T42 (New)** | Environment secrets leak into new HTML/Markdown/SVG/license/graph reports | `V16SecurityAuditRedTeamTests.cs` canary zero-leakage assertions across `doctor`, `graph --format html|md`, and `license --format html|md` (ADR 0068) |

---

## 3. Reproducing the Entire Audit Independently

```bash
# 1. Static API ban, subprocess allowlist, zero-NuGet check, canary zero-leakage, and red-team suites
dotnet test -c Release

# 2. Rust memory safety (#![forbid(unsafe_code)]), clippy, adversarial torture tests, and RustSec audit
cd analyzers/reach
cargo fmt --check
cargo clippy --all-targets --locked -- -D warnings
cargo test --locked
cargo audit
cd ../..

# 3. Ada/SPARK formal proof (P1–P6, zero unproven VCs)
cd kernel/spark
alr -n build
alr -n exec -- gnatprove -P deprisk_kernel.gpr --mode=prove --level=2 --warnings=error
cd ../..

# 4. Generate and dogfood-scan DepRisk's own CycloneDX 1.5 Self-SBOM
python3 build/generate-self-sbom.py --out deprisk-self.cdx.json
dotnet run -c Release --project src/DepRisk.Cli -- scan deprisk-self.cdx.json --ecosystem cargo --format json

# 5. Kernel-level offline proof (Linux) or container offline proof (Docker)
docker build -t deprisk:audit .
docker run --rm --network none deprisk:audit doctor --format json
```
