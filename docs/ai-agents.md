# Using DepRisk with AI Agents & MCP

DepRisk ships two native, 100% offline integration points for AI coding agents and IDE assistants (Antigravity, Claude Desktop, Claude Code, Cursor, Codex, Windsurf, and any Model Context Protocol client):

1. **`deprisk mcp`** — a built-in, zero-dependency, **strictly read-only** MCP server over `stdio` (JSON-RPC 2.0, ADR 0060).
2. **`skills/deprisk/SKILL.md`** — a universal Agent Skill that teaches LLMs how to triage vulnerabilities, interpret reachability (`unknown` is never safe), and respect the human-in-the-loop boundary before modifying manifests.

Everything runs **100% offline** with **zero telemetry** and **zero network sockets**.

---

## 1. Connect via MCP (`deprisk mcp`)

Add DepRisk as a local `stdio` MCP server in your client configuration:

### Claude Desktop / Cursor / Windsurf / Antigravity (`mcp_config.json` or `.cursor/mcp.json`)

```json
{
  "mcpServers": {
    "deprisk": {
      "command": "deprisk",
      "args": ["mcp"]
    }
  }
}
```

### Using Docker (air-gapped container, `--network none`)

```json
{
  "mcpServers": {
    "deprisk": {
      "command": "docker",
      "args": [
        "run", "--rm", "-i", "--network", "none",
        "-v", "${workspaceFolder}:/work",
        "-w", "/work",
        "ghcr.io/codeoops-dev/deprisk:latest",
        "mcp"
      ]
    }
  }
}
```

### Exposed Read-Only MCP Tools

All tools declare `readOnlyHint: true`, `destructiveHint: false`, and `openWorldHint: false`, execute **in-process** (zero extra subprocesses), and return structured DepRisk JSON:

| MCP Tool | Underlying DepRisk Command | Mutates Disk? |
|---|---|---|
| `deprisk_doctor` | `deprisk doctor --format json` | No |
| `deprisk_scan` | `deprisk scan [path] [--ecosystem ...] --format json` | No |
| `deprisk_graph` | `deprisk graph [path] [--ecosystem ...] --format json` | No |
| `deprisk_match` | `deprisk match [path] --advisories <...> --format json` | No |
| `deprisk_rank` | `deprisk rank [path] --advisories <...> --format json` | No |
| `deprisk_reach` | `deprisk reach [path] --advisories <...> --symbols <...> --format json` | No |
| `deprisk_explain` | `deprisk explain <id> [path] --advisories <...> --format json` | No |
| `deprisk_plan` | `deprisk plan [path] --advisories <...> --catalog <...> --format json` | No |
| `deprisk_verify` | `deprisk verify <plan> [path] --advisories <...> --catalog <...> --format json` | No |
| `deprisk_license` | `deprisk license [path] [--allow ...] [--deny ...] [--fail-on-unknown] --format json` | No |
| `deprisk_audit_verify` | `deprisk audit verify [path]` | No |

> **Security boundary:** State-mutating commands (`init`, `apply --write`, `bundle create/import`, `catalog build`) are intentionally **not** exposed over MCP. An AI agent can inspect your project, explain every finding, and compute/verify a remediation plan (`plan.v1`), while applying changes to your repository always requires explicit human execution via `deprisk apply --write`.

---

## 2. Install the Universal Agent Skill (`skills/deprisk/SKILL.md`)

Copy [`skills/deprisk/SKILL.md`](../skills/deprisk/SKILL.md) into your agent's skills directory:

- **Antigravity / Gemini:** `~/.gemini/skills/deprisk/SKILL.md` (or `.gemini/skills/deprisk/SKILL.md` in a workspace)
- **Claude Code:** `.claude/skills/deprisk/SKILL.md`
- **Cursor / Codex / Windsurf:** reference `skills/deprisk/SKILL.md` in your project rules or skills folder

Once loaded, you can simply ask your agent:

- *"Use DepRisk to scan this repo (both the .NET backend and the pnpm frontend) and show me any dependency graph constraint violations."*
- *"Match our dependencies against `./offline-data/npm.zip`, rank them, and explain the top 3 findings."*
- *"Check whether GHSA-xxxx-xxxx-xxxx is actually reachable in our TypeScript code using `./symbols/npm.json`."*
- *"Compute a verified remediation plan under a 4-hour budget using `./catalog.json` — do not edit any files yet."*

---

## 3. Manual Smoke Test (stdio JSON-RPC 2.0)

You can verify `deprisk mcp` directly from any shell:

```bash
printf '%s\n%s\n%s\n' \
  '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-03-26","capabilities":{},"clientInfo":{"name":"smoke","version":"1.0"}}}' \
  '{"jsonrpc":"2.0","id":2,"method":"tools/list"}' \
  '{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"deprisk_doctor","arguments":{}}}' \
  | deprisk mcp
```
