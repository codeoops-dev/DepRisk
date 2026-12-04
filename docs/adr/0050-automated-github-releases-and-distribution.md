# ADR 0050: Automated GitHub Releases, live distribution badges, and zero-telemetry metrics

- **Status:** Accepted
- **Date:** 2026-12-04

## Context

Through `v1.0.0`, pushing a `v*` tag triggered `.github/workflows/release.yml` to build all 7 bundled Rust reachability analyzers, pack `DepRisk.Cli.<version>.nupkg`, attest build provenance, and publish to `nuget.org` via OIDC Trusted Publishing. However:

1. No GitHub Release was created automatically for `v*` tags, leaving the repository without a GitHub `Latest` release page, auto-generated release notes, or directly downloadable release assets.
2. `README.md` displayed static badges only, giving visitors no live view of the latest release version, NuGet package status, or public download counts.
3. Because DepRisk strictly enforces **zero telemetry** (no phone-home code in the CLI, ever), maintainers need a zero-telemetry way to inspect adoption across channels (NuGet + GitHub Releases + repository engagement) using only public registry and GitHub APIs.

## Decision

### 1. Automated GitHub Release creation in `.github/workflows/release.yml`

- Add a dedicated `github-release` job in `.github/workflows/release.yml` that depends on `publish` (so a GitHub Release is only published after `verify-package.py`, build provenance attestation, and the NuGet push succeed).
- Grant `contents: write` strictly to the `github-release` job (keeping `contents: read` at the workflow root and on `publish`).
- Download the verified `package` artifact (`artifacts/DepRisk.Cli.<version>.nupkg`), generate a `SHA256SUMS` file for the attached release assets, and create the GitHub Release using `gh release create`:
  - `--generate-notes` for automatic release notes from merged PRs/commits.
  - Automatically marks prerelease tags (containing `-`, e.g., `v1.1.0-rc.1`) with `--prerelease`, and stable tags with `--latest`.
  - Attaches `artifacts/DepRisk.Cli.<version>.nupkg` and `artifacts/SHA256SUMS` (and is structured so S50 standalone native archives attach cleanly to the same release).

### 2. Live Shields.io badges in `README.md`

- Add live badges to the `README.md` header alongside the existing license, air-gapped, and zero-telemetry badges:
  - GitHub Release (`https://img.shields.io/github/v/release/codeoops-dev/DepRisk`)
  - NuGet Version (`https://img.shields.io/nuget/v/DepRisk.Cli`)
  - NuGet Downloads (`https://img.shields.io/nuget/dt/DepRisk.Cli`)
  - GitHub Release Downloads (`https://img.shields.io/github/downloads/codeoops-dev/DepRisk/total`)
  - CI Workflow Status (`https://github.com/codeoops-dev/DepRisk/actions/workflows/ci.yml/badge.svg`)

### 3. Zero-telemetry adoption metrics workflow (`.github/workflows/metrics-snapshot.yml`)

- Add a read-only (`contents: read`) scheduled (weekly) and `workflow_dispatch` workflow that queries only public endpoints:
  - NuGet registration/search API (`api.nuget.org` / `azuresearch-usnc.nuget.org`) for total and per-version `DepRisk.Cli` downloads.
  - GitHub REST API (`repos/codeoops-dev/DepRisk` and `repos/codeoops-dev/DepRisk/releases`) for stars, forks, watchers, and per-release / per-asset download counts.
- Write a clean Markdown summary table to `$GITHUB_STEP_SUMMARY` without committing noise to the repository and without adding any telemetry or network code to DepRisk itself.

## Consequences

- Every `v*` release tag now automatically updates both `nuget.org` and GitHub Releases with verified artifacts, checksums, and release notes.
- Maintainers and users have transparent, live visibility into release status and public download counts with **zero telemetry** in the CLI.
- Provides the release-publishing foundation that S50 (standalone self-contained binaries) and S51 (GHCR Docker image) will plug into directly.
