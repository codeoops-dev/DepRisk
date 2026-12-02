# ADR 0037: Path and symbol consistency in reachability analyzer answers

- **Status:** Accepted
- **Date:** 2026-12-02

## Context

ADR 0026 required that every reachability analyzer answer's `label` and `reason` fit together, and recorded a known limit: the CLI did not yet check whether the answer's `symbol` and `path` agreed with its `label`. A faulty or substituted analyzer could claim `reachable` with an empty path, a disconnected chain of edges, a dynamic edge on a `reachable` (`static-path`) verdict, or attach a call path and symbol to an `unreachable` or `unknown` answer.

## Decision

**`ReachProtocol.ParseResult` enforces structural consistency between `label`, `symbol`, and `path` (`ReachLabels.PathProblem`), derived directly from the analyzer's own BFS and path construction (`analyzers/reach/src/reach.rs`).**

| Label | `symbol` | `path` | Edge kinds | Chain and endpoint |
|---|---|---|---|---|
| `reachable` | required (non-empty) | non-empty (1..100 edges) | every edge must be `"static"` | `path[i].to == path[i+1].from`; if `path.len() < 100`, `path[^1].to == symbol` |
| `possibly-reachable` | required (non-empty) | non-empty (1..100 edges) | `"static"` or `"dynamic"` (see below) | `path[i].to == path[i+1].from`; if `path.len() < 100`, `path[^1].to == symbol` |
| `unreachable` | must be `null` | must be empty (`[]`) | — | — |
| `unknown` | must be `null` | must be empty (`[]`) | — | — |

Any violation invalidates the entire analyzer output (`AnalyzerException`, exit code 5, nothing printed as a verdict), matching ADR 0026's refuse-not-repair rule.

### Why two edge cases are allowed on purpose

1. **`possibly-reachable` with only `"static"` edges.** In `reach.rs`, an entrypoint marked `dynamic_only` (such as a framework-invoked entry) is excluded from `by_static` and included in `by_all`. A call chain from such an entrypoint to a target symbol can consist entirely of `"static"` edges while its verdict is `possibly-reachable` / `dynamic-path`. Requiring a `"dynamic"` edge would reject valid real-analyzer output.
2. **100-edge truncated paths.** `reach.rs` truncates paths longer than 100 edges from the tail (`edges.truncate(100)`). Therefore the final edge's `to` is required to equal `symbol` only when `path.Count < 100` (`MaxPathEdges`).

## Consequences

- Closes ADR 0026's first known limit without changing the protocol schema (`reach-result.v1`) or the Rust analyzer.
- Every edge in a reported reachability path is guaranteed to form a connected chain from an entrypoint to the matched symbol (or up to the 100-edge truncation limit), and `unreachable`/`unknown` answers can never carry contradictory path or symbol claims.
- `reach-e2e` in CI verifies the real Rust analyzer against these checks for both C# and JavaScript/TypeScript.

## Known limits

- Does not check that `path[0].from` is a real method in the user's source tree or that `unreachable` (`no-path`) is factually true; the benchmark harness (ADR 0017) measures analyzer accuracy against ground truth.
