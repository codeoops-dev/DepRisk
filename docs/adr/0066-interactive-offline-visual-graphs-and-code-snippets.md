# ADR 0066: Interactive Offline Visual Graphs, Code Snippets, and Opt-In VS Code Links

- **Status:** Accepted (S72, v1.6.0)
- **Date:** 2026-12-05
- **Extends:** ADR 0063 (Self-Contained Offline HTML and Markdown Reports)

## Context

Users viewing `deprisk graph`, `deprisk rank`, and `deprisk ci` reports in HTML or Markdown benefit from visual dependency graphs, visual reachability call chains, source-code context at the call site, and one-click navigation back to the exact line in VS Code — without violating DepRisk's strict zero-network, zero-CDN, zero-JavaScript (`Content-Security-Policy: default-src 'none'`) security model.

## Decision

1. **Zero-dependency inline SVG & Mermaid visualizers (`OfflineGraphVisualizer.cs`):**
   - `deprisk graph --format md|html` renders a fenced Mermaid `flowchart LR` dependency graph (Markdown) and a pure inline `<svg>` layered dependency graph (HTML) with clickable `<a href="#node-N">` nodes linked to the constraint table below via CSS `:target` highlighting.
   - `deprisk rank` and `deprisk ci` (`--format html|md`) render a pure inline `<svg>` reachability call graph (HTML, clickable `<a href="#finding-N">` nodes) and a fenced Mermaid `flowchart LR` call graph (Markdown) whenever call paths are present.
   - All SVG text is HTML-encoded (`OfflineReportRenderer.H`); all Mermaid labels strip quotes, brackets, braces, pipes, semicolons, backticks, backslashes, and angle brackets so Mermaid directive or HTML injection is impossible.
2. **Hardened offline source snippets (`OfflineSourceSnippetReader.cs`):**
   - Inside HTML `<details>` call paths, when `--source` (or scan root) is available, DepRisk reads `±3` lines around the call-site `file:line`, highlighting the exact call line with pure CSS.
   - Enforces strict root confinement (rejects absolute paths, `..`, NUL bytes, symlinks/reparse points on every path segment, and files > 2 MiB) and HTML-encodes every line.
3. **Opt-in `--vscode-links` flag (`rank` and `ci`):**
   - Disabled by default so CI reports never leak workstation paths.
   - When `--vscode-links` is passed and the call-site file is strictly confined inside the source root, renders a URI-encoded `vscode://file/<path>:<line>` link next to the snippet.

## Consequences

- Reports remain 100% self-contained, single-file, zero-JavaScript (`default-src 'none'`), and zero-network while providing interactive node-to-row navigation, inline code context, and optional IDE jump links.
