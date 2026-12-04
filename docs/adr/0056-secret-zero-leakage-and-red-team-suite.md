# ADR 0056: Secret zero-leakage canary suite and malicious-repository red-team tests

- **Status:** Accepted
- **Date:** 2026-12-04

## Context

DepRisk runs inside developer workstations, CI runners, and air-gapped environments where sensitive credentials (`DEPRISK_KEY_PASSPHRASE`, `GITHUB_TOKEN`, `AWS_SECRET_ACCESS_KEY`, `NUGET_API_KEY`) coexist in the process environment alongside untrusted repositories, lockfiles, SBOMs, advisories, and archives.

Following the static API ban and kernel-level `unshare -n` offline proof (ADR 0055), `v1.3.0` requires an automated adversarial test suite that continuously verifies:
1. **Zero secret leakage** across every CLI output stream, JSON/SARIF/VEX/plan/verdict artifact, `.deprisk/audit.log`, and `.deprisk/audit.key`.
2. **CLI-only security boundaries** cannot be bypassed via `deprisk.toml` config smuggling.
3. **Hostile parsers inputs** (deeply nested JSON bombs, zip-slip archives, oversized files, symlink escapes, and XML DTD / billion-laughs payloads) are rejected cleanly without crashes, hangs, or out-of-tree file reads.
4. **Terminal and log injection** payloads (ANSI CSI/OSC escapes, C0/C1 control characters, CRLF log forging) are sanitized before display or logging.

## Decision

Add three dedicated adversarial test suites run in every `dotnet test -c Release` invocation:

1. **`tests/DepRisk.Cli.Tests/SecretZeroLeakageTests.cs`:**
   - Injects four unique canary secrets (`DEPRISK_KEY_PASSPHRASE`, `GITHUB_TOKEN`, `AWS_SECRET_ACCESS_KEY`, `NUGET_API_KEY`) into `CliContext`.
   - Executes an end-to-end encrypted-key CLI workflow (`init --encrypt`, `doctor`, `scan`, `graph`, `match`, `rank`, `ci --format sarif`, `vex`, `catalog check`, `plan`, `verify`, `audit verify`).
   - Scans every byte of `stdout`, `stderr`, `.deprisk/*`, and all generated JSON/SARIF/VEX/plan/verdict files asserting zero occurrences of any canary secret.

2. **`tests/DepRisk.Core.Tests/RedTeamSecurityTests.cs`:**
   - Verifies that `DepRiskConfig.Parse` rejects every attempt to smuggle CLI-only security parameters (`analyzer`, `optimizer`, `kernel`, `git`, `key`, `key_file`, `passphrase`, `out`) in any `deprisk.toml` section.
   - Verifies that `SafeText.Clean` neutralizes ANSI escape sequences, C0/C1 control characters, Unicode line/paragraph separators, and CRLF log-forging payloads.

3. **`tests/DepRisk.Data.Tests/MaliciousRepoRedTeamTests.cs`:**
   - Feeds deeply nested JSON bombs (depth > 64) to `NuGetAssetsParser`, `NpmLockParser`, `SbomParser`, `OsvParser`, and `CandidateCatalogLoader` and asserts clean `InvalidInputException` rejection.
   - Feeds zip-slip traversal archives (`../../evil.json`) and oversized entries to `AdvisorySnapshotLoader` and asserts clean rejection without writing outside the destination.
   - Tests symlink-escape rejection on adjacent manifest reads (`package.json` beside `package-lock.json`, `pyproject.toml` beside `poetry.lock`) when OS symlink creation is permitted (always enforced on Linux CI).

## Consequences

- Regressions in secret handling, config boundaries, parser DoS limits, symlink confinement, or terminal/log sanitization immediately fail CI.
