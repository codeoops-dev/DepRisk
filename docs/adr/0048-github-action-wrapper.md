# ADR 0048: Official GitHub Action wrapper (`action.yml`)

- **Status:** Accepted
- **Date:** 2026-12-02

## Context

`deprisk ci` already provides policy gating (`--fail-on`, `--only-new`, `--max-data-age`) and SARIF 2.1.0 output for GitHub Code Scanning. To make CI adoption a 10-line workflow step without duplicating tool installation, bundle verification, and SARIF wiring in every repository, DepRisk ships an official composite GitHub Action at the repository root (`action.yml`).

## Decision

### 1. Composite Action (`action.yml`)

- Runs on Linux (`bash`) with `actions/setup-dotnet` or pre-installed .NET 10 SDK.
- **Injection-safe input handling:** every `${{ inputs.* }}` is bound through `env:` variables and passed as quoted array elements to `deprisk`, never interpolated directly into shell scripts.
- **Tool resolution:**
  - If `cli-path` is provided (for self-testing or air-gapped runners), invokes `dotnet "$CLI_PATH"`.
  - Otherwise installs `DepRisk.Cli` into a local tool path (`--tool-path`) at the requested `version` (or `--prerelease` if unset).
- **Optional signed offline bundle import:** if `bundle` is provided (requires `bundle-pubkey`), runs `deprisk bundle import` into a scratch directory first and wires the verified `advisories`/`epss`/`kev`/`symbols` files automatically.
- **Outputs & exit propagation:** sets `outputs.exit-code` and `outputs.output-file` before exiting with `deprisk ci`'s exact exit code (`0` pass, `1` gate failed, `3` integrity failure, `4` input error), so subsequent `if: always()` steps (such as `github/codeql-action/upload-sarif`) can still upload the SARIF file.

### 2. CI self-test (`.github/workflows/ci.yml`)

Add a `github-action` job on `ubuntu-latest` that builds `DepRisk.Cli` from source and invokes `uses: ./` end-to-end, verifying SARIF output generation and policy gate enforcement.

## Consequences

- Completes v0.5 (`deprisk bundle` + GitHub Action wrapper).
- Any regression in `action.yml` is caught automatically by the `github-action` CI job.
