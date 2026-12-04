# ADR 0058: Modern frontend lockfile support (`pnpm-lock.yaml` and `yarn.lock`)

- **Status:** Accepted
- **Date:** 2026-12-04

## Context

Frontend JavaScript and TypeScript applications (React, Next.js, Vue, Angular, Vite, Svelte) frequently pull in hundreds of transitive packages for UI components, bundlers, and styling utilities, and a large share of modern frontend repositories use **pnpm** (`pnpm-lock.yaml`, v6 and v9) or **Yarn** (`yarn.lock`, Classic v1 and Berry v2+) rather than npm's `package-lock.json`.

DepRisk's Rust reachability analyzer (`analyzers/reach`) already supports JavaScript and TypeScript (`ADR 0019`, `ADR 0020`). Adding offline, zero-dependency parsers for `pnpm-lock.yaml` and `yarn.lock` under `Ecosystem.Npm` unlocks the entire DepRisk pipeline (`scan`, `graph`, `match`, `rank`, `reach`, `explain`, `vex`, `ci`, `sarif`) for modern frontend repositories with zero schema breaking changes.

## Decision

### 1. Discovery and precedence (`NpmLockFileLocator`)

Extend `NpmLockFileLocator` to recognize `package-lock.json`, `pnpm-lock.yaml`, and `yarn.lock` using the existing bounded, symlink-skipping `FileFinder`. When multiple lockfiles exist in the same directory, per-directory precedence is `package-lock.json` > `pnpm-lock.yaml` > `yarn.lock` so a project is never double-counted.

### 2. Zero-dependency `PnpmLockParser` (`src/DepRisk.Data/Npm/PnpmLockParser.cs`)

- Parses both **pnpm v6** (`packages:` with `/name@version` keys and top-level `dependencies:` / `devDependencies:`) and **pnpm v9** (`importers:` -> `'.':` -> `dependencies:`/`devDependencies:`/`optionalDependencies:`, `packages:` with `'name@version':`, and `snapshots:` with transitive `dependencies:`).
- Strips peer-dependency context suffixes (e.g., `pkg@1.2.3(react@18.2.0)` → `pkg`, `1.2.3`) and handles scoped packages (`@scope/pkg@1.2.3`).
- Validates package names with `NpmLockParser.IsValidPackageName` and bounds package counts (`MaxPackages = 50,000`).

### 3. Zero-dependency `YarnLockParser` (`src/DepRisk.Data/Npm/YarnLockParser.cs`)

- Parses both **Yarn Classic (v1)** (`"name@^1.0.0":` + `version "1.2.3"` + `dependencies:`) and **Yarn Berry (v2/v3/v4 YAML)** (`"name@npm:^1.0.0":` + `version: 1.2.3` + `dependencies:`).
- Reads an adjacent `package.json` (when present and non-symlink, recorded in `ExtraInputs` for the audit digest) to identify direct dependencies and project name; falls back to root nodes with no incoming dependency edges when `package.json` is absent.

## Consequences

- Frontend repositories using npm, pnpm, or Yarn all work offline under `--ecosystem npm` (or auto-detection) with full JS/TS reachability analysis, hypergraph validation, OSV `npm` matching, SARIF, and signed OpenVEX.
- Zero external NuGet dependencies and zero schema changes are required.
