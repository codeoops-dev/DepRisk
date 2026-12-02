# ADR 0038: Offline symbol-map drafting from fix commits (`deprisk symbols mine`)

- **Status:** Accepted
- **Date:** 2026-12-02

## Context

Writing symbol maps by hand is the bottleneck for reachability analysis (ADR 0024). Often an advisory links to a fix commit in the upstream repository, and a human analyst starts by reading that commit's diff to see which types, methods, or exported functions were changed. `deprisk symbols mine` automates that first extraction step offline from a local clone the user already checked out, while preserving the rule that **a machine never declares a symbol list complete** (D34, ADR 0024).

## Decision

### 1. Command and draft output

```text
deprisk symbols mine --repo <clone-dir> --commit <rev> --advisory <id> --package <name>
                     [--language csharp|javascript] [--format table|json] [--out <file>] [--force] [--git <path>]
```

- Reads the unified diff of `<commit>` (and, for changed source files, the file contents at `<commit>`) from the local clone at `--repo`.
- Extracts candidate C# (`Namespace.Type.Member`, `Namespace.Type.#ctor`) or JavaScript/TypeScript (`fn`, `Class.method`, `default`) symbols touched by the diff, filtering every candidate through `SymbolSyntax`.
- Writes a `symbol-map.v1` draft entry with:
  - `symbols`: the sorted, deduplicated candidate symbols;
  - `complete`: **`null`** (always `null`, never `true` or `false`);
  - `source`: **`""`** (empty).
- Just like `symbols template` (ADR 0024), `SymbolMapLoader` refuses the draft until a human reviews the candidates, edits them if needed, sets `complete` (`true` or `false`), and records `source`.
- Never overwrites an existing `--out` file without `--force`. Audited as `symbols-mine`.

### 2. Trust boundary for invoking `git` (Threat T33)

Running `git` against a local clone of an untrusted third-party repository is a real security boundary: a malicious `.git/config` or `.gitattributes` can configure external diff drivers, textconv filters, or fsmonitor helpers that execute arbitrary programs. DepRisk hardens every `git` invocation as follows:

1. **No shell:** `ProcessStartInfo` with `UseShellExecute = false` and `ArgumentList`.
2. **No network:** `GIT_ALLOW_PROTOCOL=` (empty) and `GIT_TERMINAL_PROMPT=0`; only read-only local commands (`rev-parse`, `show`) are ever run.
3. **Config isolation:** `GIT_CONFIG_NOSYSTEM=1` and `GIT_CONFIG_GLOBAL` pointed at the OS null device (`/dev/null` or `NUL`), plus explicit command-line overrides `-c core.fsmonitor=false -c core.hooksPath= -c diff.external= -c diff.textconv=` and `--no-ext-diff --no-textconv --no-pager`.
4. **Argument injection prevention:** `--commit <rev>` must match `^[A-Za-z0-9][A-Za-z0-9._/~^-]{0,127}$` (cannot start with `-` or contain whitespace/control characters), and `--` separates options from revisions/paths.
5. **Explicit bounds:** 30-second timeout (kills the process tree on expiry) and 16 MiB output cap.
6. **`git` executable lookup:** `--git <path>` if given (validated to exist), else `git` resolved by the OS (documented explicitly as a user-invoked offline helper, unlike the bundled analyzer).

## Consequences

- Completes the v0.2 code-complete roadmap (S22–S33).
- Gives analysts a fast, offline, audited starting point from fix commits without ever weakening reachability soundness (drafts cannot be loaded until a person decides `complete` and `source`).

## Known limits

- Heuristic extraction from diff hunks and enclosing declarations: it can miss callers, wrappers, or symbols modified only indirectly (e.g., via helper functions, attributes, or re-exports), and may include internal helpers that are not public entry points. Human review is mandatory.
- Does not clone repositories or access the network.
