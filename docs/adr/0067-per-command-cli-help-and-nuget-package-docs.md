# ADR 0067: Per-Command CLI Help and Concise NuGet Package Documentation

- **Status:** Accepted (S73, v1.6.0)
- **Date:** 2026-12-05

## Context

Previously, `deprisk <command> --help` failed with `unknown option '--help'`, forcing users to scan the full top-level `deprisk --help` wall of text. Similarly, `src/DepRisk.Cli/PACKAGE.md` (rendered on `nuget.org`) opened with a dense single-paragraph summary and did not present a concise 3-step quick start or the 7/7 ecosystem parity matrix.

## Decision

1. Add `src/DepRisk.Cli/CommandHelp.cs` covering all 21 CLI commands (`init`, `scan`, `graph`, `match`, `reach`, `symbols`, `catalog`, `plan`, `verify`, `apply`, `explain`, `vex`, `rank`, `ci`, `license`, `bench`, `audit`, `bundle`, `mcp`, `doctor`, `version`), invoked by:
   - `deprisk <command> --help`
   - `deprisk <command> -h`
   - `deprisk help <command>`
2. Keep the top-level `deprisk --help` `Commands:` section synchronized with `DocsConsistencyTests` while updating it for 7-language reachability, `graph --format md|html`, and `help [cmd]`.
3. Redesign `src/DepRisk.Cli/PACKAGE.md` for `nuget.org` with a 3-step Quick Start, 7/7 Ecosystem Parity table, Key Capabilities overview, offline feed URLs, and exit codes.

## Consequences

- Every command now offers fast, zero-friction inline documentation with concrete examples.
- The `nuget.org` package page accurately reflects the full `v1.6.0` feature set in a scannable format.
