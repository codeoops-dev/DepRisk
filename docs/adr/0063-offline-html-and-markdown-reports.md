# ADR 0063: Self-Contained Offline HTML Reports and GitHub PR Markdown Summaries

- **Status:** Accepted (S67, `v1.5.0`)
- **Context:** Security engineers and developers reviewing DepRisk results in air-gapped environments, audit dossiers, and GitHub Pull Requests need human-readable visual reports (`--format html`) and GitHub-Flavored Markdown summaries (`--format md`) without introducing any external CDN dependencies, scripts, or network calls.

## Decision

1. **Pure Offline HTML & Markdown Renderer (`OfflineReportRenderer`):**
   - Support `--format html` and `--format md` across `rank`, `ci`, `plan`, and `explain`.
   - **Zero external resources:** HTML output is a single standalone HTML5 file with inline CSS (light/dark mode via `prefers-color-scheme`), inline SVG icon, and native `<details>` elements for expandable reachability call paths — zero external fonts, CDNs, stylesheets, or JavaScript.
   - **Defense-in-depth XSS protection:**
     - Every HTML report emits `<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; img-src data:;">`.
     - Every untrusted string (advisory ID, package ID, version, summary, call-graph edge, file path, policy expression) is stripped of control characters (`SafeText.Clean`) and strictly HTML-encoded (`&`, `<`, `>`, `"`, `'`) using pure C# (zero `System.Net` imports).
     - Markdown cells escape `|`, `` ` ``, `<`, and `>` so untrusted advisory text cannot break GFM tables or inject raw HTML.
2. **GitHub Actions Step Summary (`action.yml`):**
   - Add `step-summary` input (default `'false'`). When `'true'` and `$GITHUB_STEP_SUMMARY` is set, the composite action appends the GFM triage summary without altering the primary `deprisk ci` exit code.
3. **Offline Verification:**
   - Extend the `unshare -n` `offline-proof` CI job to generate HTML and Markdown reports and assert the CSP header and absence of external `<script>`/`<link>`/`src="http` tags.

## Consequences

- Teams can attach standalone offline HTML reports to release/audit artifacts and post Markdown triage summaries directly to GitHub Actions Step Summaries.
- Zero new dependencies and zero network calls; all XSS/injection tests run in `OfflineReportRendererTests`.
