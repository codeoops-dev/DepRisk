# ADR 0035: Project configuration via `deprisk.toml` (strict TOML subset)

- **Status:** Accepted
- **Date:** 2026-12-02

## Context

Until now every DepRisk setting (advisory data path, EPSS/KEV paths, symbol maps, reachability entrypoints, risk model options, CI policy gate, VEX metadata) had to be repeated on every command line. The README and roadmap (D34) specify a project configuration file `deprisk.toml` parsed by DepRisk itself in a strict subset of TOML, keeping the product projects free of third-party NuGet dependencies.

## Decision

**Read an optional `deprisk.toml` using DepRisk's own strict TOML subset parser, with CLI options always overriding the file.**

### 1. Strict TOML subset (`DepRisk.Core.Config.StrictToml`)

Every accepted file is valid TOML 1.0, and anything outside the subset is an input error (exit code 4) with a line number, never silently ignored:

- **Tables:** `[section]` and `[section.subsection]` with bare keys (`A-Za-z0-9_-`). Duplicate table headers and `[[array-of-tables]]` are rejected.
- **Keys:** bare keys (`A-Za-z0-9_-`) or single-line basic strings (`"..."`). Duplicate keys in the same table and dotted left-hand keys are rejected.
- **Values:**
  - Basic strings `"..."` (single-line; standard TOML escapes `\"`, `\\`, `\b`, `\f`, `\n`, `\r`, `\t`, `\uXXXX`, `\UXXXXXXXX`; no unescaped control characters).
  - Literal strings `'...'` (single-line; no escaping; no unescaped control characters).
  - Booleans `true`, `false`.
  - Decimal integers with optional sign and single `_` digit separators (no leading zeros, no hex/octal/binary).
  - Finite decimal floats (no `inf` or `nan`).
  - Arrays `[ ... ]` (single-line or multi-line, optional trailing comma, comments allowed inside multi-line arrays; no nested arrays or inline tables).
- **Comments:** `#` to end of line.
- **Bounds:** maximum file size 1 MiB, maximum 5,000 lines, maximum 1,000 keys, maximum 1,000 elements per array; symbolic links are not followed.

### 2. Schema (`DepRiskConfig`)

Only sections and keys for commands that exist today are accepted; unknown sections or unknown keys are errors (exit code 4). Future v0.3/v0.4 sections (`[plan]`, `[apply]`, `[assets]`, `[audit]`) will be added additively when their commands land.

- `[project]`: `ecosystem` (`auto` | `nuget` | `npm`), `strict` (bool)
- `[data]`: `advisories`, `epss`, `kev`, `symbols` (file/directory paths, resolved relative to the directory containing `deprisk.toml`)
- `[reach]`: `source` (directory path, relative to config directory), `entrypoints_mode` (`auto` | `public-api` | `none`), `entrypoints` (array of entrypoint names), `timeout_seconds` (1..3600)
- `[risk]`: `model` (`baseline` | `risk`), `samples` (100..200000), `seed` (0..2^64-1), `rank_by` (`mean` | `p50` | `p90` | `p95` | `cvar95` | `cvar`), `params` (path, relative to config directory)
- `[policy]`: `fail_on` (validated with `PolicyExpression.TryParse`), `symbols_fail_on` (validated with `SymbolCheck.ParseGate`)
- `[vex]`: `product`, `author`, `role`

### 3. Security boundary: what `deprisk.toml` may never configure

`deprisk.toml` often lives inside a scanned repository and may come from an untrusted source. It therefore **never** accepts:

- an analyzer executable path (`--analyzer`, `DEPRISK_REACH`), so a repository cannot cause DepRisk to execute an arbitrary binary;
- signing keys, key locations, or passphrases;
- output file paths (`--out`), so a repository cannot redirect writes to arbitrary locations.

### 4. Discovery, precedence, `doctor`, and auditing

- **Discovery:** commands that use configuration look for `deprisk.toml` in the working directory when neither `--config <file>` nor `--no-config` is given. If absent, nothing is loaded and behavior is identical to before. Passing both `--config` and `--no-config` is an error (exit 4).
- **Precedence:** every command-line option overrides the corresponding `deprisk.toml` setting (including `--entrypoint`, which replaces `[reach].entrypoints`). Settings in `[risk]` apply only when the effective model is `risk`; settings in `[reach]` apply only when reachability is active (`reach`, or when `symbols` is configured/passed). All sections are still validated on load so misconfiguration is never hidden.
- **`deprisk doctor`:** if `deprisk.toml` is present in the working directory, `doctor` parses and validates it and reports `ok` (with its short SHA-256) or `warn` (with the validation error).
- **Audit log:** when a `deprisk.toml` is loaded, its SHA-256 is folded into the command's `inputsDigest` so configuration changes are recorded in the tamper-evident log (Threat T13).

## Consequences

- Zero new NuGet dependencies.
- Projects can commit a checked-in `deprisk.toml` for repeatable CI gates and analysis defaults without weakening security boundaries.
- Misconfigured policies or typos fail closed with exit code 4 and show up as warnings in `deprisk doctor`.

## Known limits

- Not a full TOML 1.0 implementation: inline tables, multiline strings, datetime values, and arrays of tables are rejected by design.
- `deprisk.toml` is looked up in the working directory (or via `--config`), not walked up to parent directories, to avoid silently picking up an unrelated file outside the project.
