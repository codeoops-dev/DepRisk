# ADR 0060: Offline Read-Only MCP Server (`deprisk mcp`) and Universal Agent Skill

- **Status:** Accepted
- **Date:** 2026-12-04
- **Slice:** S62 (`v1.4.0`)

## Context

Developers increasingly delegate repository audits, dependency triage, and vulnerability investigations to AI coding agents and IDE assistants (Antigravity, Claude Code, Cursor, Codex, Windsurf, and similar Model Context Protocol clients). When an agent runs arbitrary shell commands to inspect dependencies, it often guesses flags, parses human-readable tables unreliably, or risks invoking mutating commands (`apply --write`, `init`) without explicit human consent.

At the same time, DepRisk's core security invariants must remain unbroken:

1. **100% offline, zero-telemetry:** no network sockets, no HTTP server, no external downloads.
2. **Zero external NuGet dependencies** in product assemblies (`SecurityStaticBanTests`).
3. **Subprocess confinement:** no new `ProcessStartInfo` call sites outside the four audited files (`AnalyzerProcess.cs`, `ExternalOptimizer.cs`, `KernelProcess.cs`, `SymbolMineService.cs`).
4. **Deterministic, verifiable results:** AI agents receive structured JSON outputs from DepRisk's deterministic engines, never LLM-fabricated verdicts, and never mutate project manifests without human review.

## Decision

1. **Add `deprisk mcp` (Offline Stdio MCP Server):**
   - Implement a zero-dependency JSON-RPC 2.0 Model Context Protocol (MCP) server over standard input/output (`stdio`, newline-delimited JSON) in `src/DepRisk.Cli/McpCommand.cs`.
   - Support standard MCP lifecycle methods: `initialize` (negotiating `2025-03-26` / `2024-11-05`), `notifications/initialized`, `ping`, `tools/list`, and `tools/call`.
   - Dispatch every tool **in-process** through `CliApp.Run(args, capturedOut, capturedErr, context)` with `--format json` (and without exposing `--out` or any file-writing flags). No subprocesses are spawned by `McpCommand.cs` and no network sockets are opened.
   - Enforce a **strictly read-only tool surface** (`readOnlyHint: true`, `destructiveHint: false`, `openWorldHint: false`):
     - `deprisk_doctor`
     - `deprisk_scan`
     - `deprisk_graph`
     - `deprisk_match`
     - `deprisk_rank`
     - `deprisk_reach`
     - `deprisk_explain`
     - `deprisk_plan`
     - `deprisk_verify`
     - `deprisk_audit_verify`
   - Deliberately **exclude** state-mutating commands (`init`, `apply`, `bundle create/import`, `catalog build`, `symbols template --out`, `symbols mine --out`, `bench calibrate --out`). An agent may compute and verify a remediation plan (`deprisk_plan`, `deprisk_verify`), but applying changes to disk (`deprisk apply --write`) always remains an explicit human CLI action.
   - Bound stdin message length to **1 MiB** per line and reject NUL bytes in arguments to prevent memory-exhaustion or injection attacks from untrusted or compromised MCP clients.

2. **Ship a Universal AI Agent Skill (`skills/deprisk/SKILL.md`) and Guide (`docs/ai-agents.md`):**
   - Provide an open, tool-agnostic `SKILL.md` (standard YAML frontmatter + structured operational workflow) that teaches any AI agent how to use DepRisk via `deprisk mcp` or the CLI across all 7 ecosystems (`nuget`, `npm`/pnpm/Yarn, `pypi`, `cargo`, `go`, `maven`/Gradle, `composer`), how to interpret reachability verdicts (`unknown` is never safe), and how to enforce the human-in-the-loop boundary before modifying lockfiles or manifests.
   - Document one-line MCP configuration snippets in `docs/ai-agents.md` for Claude Desktop/Code, Cursor, Windsurf, Antigravity, and generic stdio MCP clients.

## Consequences

- Any MCP-compatible AI agent can inspect dependency graphs, match local OSV advisories, run reachability analysis, explain findings, and compute/verify remediation plans natively with structured JSON output and zero setup friction.
- `SecurityStaticBanTests` remains 100% green: zero network APIs, zero `ProcessStartInfo` in `McpCommand.cs`, zero NuGet dependencies.
- `deprisk mcp` is verified both by unit tests (`McpCommandTests.cs`) and inside the kernel-isolated `unshare -n` Linux `offline-proof` CI job.
