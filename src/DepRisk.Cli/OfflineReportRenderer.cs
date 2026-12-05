using System.Globalization;
using System.Text;
using DepRisk.Core;
using DepRisk.Core.Cvss;
using DepRisk.Core.Hypergraph;
using DepRisk.Core.Model;
using DepRisk.Core.Planning;
using DepRisk.Core.Policy;
using DepRisk.Core.Reach;
using DepRisk.Data;

namespace DepRisk.Cli;

/// <summary>
/// Self-contained, 100% offline HTML and GitHub-Flavored Markdown report renderer (S67, ADR 0063).
/// Zero external CSS/JS/fonts/CDNs; enforces Content-Security-Policy <c>default-src 'none'</c> and
/// HTML-encodes every untrusted field against XSS and Markdown table/HTML injection.
/// </summary>
internal static class OfflineReportRenderer
{
    private const string HtmlHead = """
<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; img-src data:;">
<title>__TITLE__</title>
<style>
:root { --bg: #ffffff; --fg: #1f2328; --muted: #656d76; --border: #d0d7de; --card: #f6f8fa; --accent: #0969da; --red: #cf222e; --orange: #bc4c00; --yellow: #9a6700; --green: #1a7f37; --gray: #57606a; }
@media (prefers-color-scheme: dark) {
  :root { --bg: #0d1117; --fg: #e6edf3; --muted: #8b949e; --border: #30363d; --card: #161b22; --accent: #58a6ff; --red: #f85149; --orange: #f0883e; --yellow: #d29922; --green: #3fb950; --gray: #8b949e; }
}
* { box-sizing: border-box; }
body { font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Helvetica, Arial, sans-serif; background: var(--bg); color: var(--fg); margin: 0; padding: 24px; line-height: 1.5; }
main { max-width: 1180px; margin: 0 auto; }
header { display: flex; align-items: center; gap: 12px; border-bottom: 1px solid var(--border); padding-bottom: 16px; margin-bottom: 20px; }
h1 { font-size: 1.5rem; margin: 0; }
h2 { font-size: 1.15rem; margin: 24px 0 10px; }
.meta { color: var(--muted); font-size: 0.9rem; margin: 4px 0 0; }
.cards { display: grid; grid-template-columns: repeat(auto-fit, minmax(150px, 1fr)); gap: 12px; margin: 16px 0 24px; }
.card { background: var(--card); border: 1px solid var(--border); border-radius: 8px; padding: 12px 14px; }
.card .label { font-size: 0.8rem; color: var(--muted); text-transform: uppercase; letter-spacing: 0.04em; }
.card .val { font-size: 1.45rem; font-weight: 700; margin-top: 4px; }
table { width: 100%; border-collapse: collapse; margin: 12px 0 20px; font-size: 0.9rem; }
th, td { text-align: left; padding: 8px 10px; border-bottom: 1px solid var(--border); vertical-align: top; }
th { background: var(--card); font-weight: 600; }
code { font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; font-size: 0.85em; background: var(--card); padding: 1px 4px; border-radius: 4px; }
.badge { display: inline-block; padding: 2px 7px; border-radius: 999px; font-size: 0.78rem; font-weight: 600; border: 1px solid currentColor; }
.b-crit, .b-fail, .b-reach { color: var(--red); }
.b-high, .b-poss { color: var(--orange); }
.b-med, .b-unk { color: var(--yellow); }
.b-low, .b-pass, .b-unreach { color: var(--green); }
.b-gray { color: var(--gray); }
details { margin-top: 4px; }
summary { cursor: pointer; color: var(--accent); font-size: 0.85rem; }
.path { font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; font-size: 0.82rem; margin: 6px 0 0; padding: 8px; background: var(--card); border: 1px solid var(--border); border-radius: 6px; overflow-x: auto; }
.graph-wrap { margin: 12px 0 20px; padding: 10px; background: var(--card); border: 1px solid var(--border); border-radius: 8px; overflow-x: auto; }
.dep-svg a:hover rect { stroke-width: 2.5; filter: brightness(0.97); }
tr:target { background: rgba(9, 105, 218, 0.12); outline: 2px solid var(--accent); }
.snippet { font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; font-size: 0.8rem; margin: 6px 0 0; padding: 8px; background: var(--card); border: 1px solid var(--border); border-radius: 6px; overflow-x: auto; white-space: pre; }
.snippet .ln { display: inline-block; width: 3.2em; color: var(--muted); user-select: none; }
.snippet .hl { display: block; background: rgba(207, 34, 46, 0.14); border-left: 3px solid var(--red); padding-left: 4px; margin-left: -4px; }
.vsc { display: inline-block; margin-top: 6px; font-size: 0.8rem; color: var(--accent); text-decoration: none; }
.vsc:hover { text-decoration: underline; }
footer { margin-top: 28px; padding-top: 12px; border-top: 1px solid var(--border); color: var(--muted); font-size: 0.82rem; }
</style>
</head>
<body>
<main>
<header>
<svg width="28" height="28" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" aria-hidden="true"><path d="M12 2L4 5v6c0 5.55 3.84 10.74 8 12 4.16-1.26 8-6.45 8-12V5l-8-3z"/></svg>
<div><h1>__HEADER__</h1><p class="meta">__SUBHEADER__</p></div>
</header>
""";

    private const string HtmlFoot = """
<footer>Generated offline by DepRisk (zero network calls, zero telemetry). Reachability labels describe a conservative static call graph, not exploitability.</footer>
</main>
</body>
</html>
""";

    // ---- RANK / CI ---------------------------------------------------------------------------------------------------------------

    public static string RenderRankMarkdown(
        RankingOutcome outcome,
        string commandName,
        string? policyText = null,
        IReadOnlyList<RankedFinding>? tripped = null,
        ReachabilityResult? reachResult = null)
    {
        RankingResult r = outcome.Result;
        Dictionary<(string, string), IReadOnlyList<ReachPathEdge>> pathsByKey = BuildPathMap(reachResult);
        StringBuilder sb = new();
        sb.Append($"## DepRisk `{Md(commandName, 20)}` Summary\n\n");
        sb.Append($"- **Ecosystem:** `{Md(Ecosystem.FromId(r.Ecosystem).DisplayName, 40)}` | **Method:** `{Md(r.Method, 40)}` | **Findings:** `{r.Findings.Count}`\n");

        if (policyText is not null && tripped is not null)
        {
            string status = tripped.Count == 0 ? "PASS" : $"FAIL ({tripped.Count} finding(s) tripped gate)";
            sb.Append($"- **Policy Gate (`{Md(policyText, 120)}`):** **{status}**\n");
        }

        if (r.Reach is { } reach)
        {
            ReachSummary s = reach.Summary;
            sb.Append($"- **Reachability:** `{s.Reachable}` reachable, `{s.PossiblyReachable}` possibly-reachable, `{s.Unknown}` unknown, `{s.Unreachable}` unreachable\n");
        }

        sb.Append('\n');

        if (r.Findings.Count == 0)
        {
            sb.Append("_No matching advisories found._\n");
            return sb.ToString();
        }

        sb.Append("| # | Advisory | Package | Version | Severity / CVSS | KEV | EPSS | Reachability | Fixed |\n");
        sb.Append("|---:|---|---|---|---|---|---:|---|---|\n");

        foreach (RankedFinding f in r.Findings)
        {
            string sev = f.Signals.Cvss is { } cvss
                ? $"{cvss.Rating} ({CvssV3.Format(cvss.BaseScore)})"
                : (f.Severity ?? "UNKNOWN");
            string kev = f.Signals.Kev is null ? "-" : (f.Signals.Kev.KnownRansomwareUse ? "KEV (Ransomware)" : "KEV");
            string epss = f.Signals.Epss is null ? "-" : (f.Signals.Epss.Probability * 100).ToString("0.0", CultureInfo.InvariantCulture) + "%";
            string reachCol = f.Reachability is null ? "-" : f.Reachability.Label;
            string fixedCol = f.FixedVersions.Count == 0 ? "-" : string.Join(", ", f.FixedVersions.Take(2));

            sb.Append($"| {f.Rank} | `{Md(f.Id, 60)}` | `{Md(f.Package.Id, 80)}` | `{Md(f.Package.Version, 40)}` | {Md(sev, 30)} | {Md(kev, 20)} | {epss} | `{Md(reachCol, 24)}` | `{Md(fixedCol, 40)}` |\n");
        }

        List<(RankedFinding Finding, IReadOnlyList<ReachPathEdge> Path)> withPaths = r.Findings
            .Select(f => (Finding: f, Path: pathsByKey.GetValueOrDefault((f.Id, f.Package.Id)) ?? []))
            .Where(x => x.Path.Count > 0)
            .ToList();

        if (withPaths.Count > 0)
        {
            sb.Append("\n### Reachability Call Graph\n\n");
            sb.Append(OfflineGraphVisualizer.RenderReachCallGraphMermaid(withPaths));
            sb.Append("\n### Reachability Call Paths\n\n");

            foreach ((RankedFinding f, IReadOnlyList<ReachPathEdge> path) in withPaths.Take(20))
            {
                sb.Append($"- **`{Md(f.Id, 60)}`** (`{Md(f.Package.Id, 80)}`, `{Md(f.Reachability?.Label ?? "reachable", 24)}`): `{Md(FormatPath(path), 300)}`\n");
            }
        }

        return sb.ToString();
    }

    public static string RenderRankHtml(
        RankingOutcome outcome,
        string commandName,
        string? policyText = null,
        IReadOnlyList<RankedFinding>? tripped = null,
        ReachabilityResult? reachResult = null,
        string? sourceRoot = null,
        bool vsCodeLinks = false)
    {
        RankingResult r = outcome.Result;
        Dictionary<(string, string), IReadOnlyList<ReachPathEdge>> pathsByKey = BuildPathMap(reachResult);
        List<(RankedFinding Finding, IReadOnlyList<ReachPathEdge> Path)> withPaths = r.Findings
            .Select(f => (Finding: f, Path: pathsByKey.GetValueOrDefault((f.Id, f.Package.Id)) ?? []))
            .Where(x => x.Path.Count > 0)
            .ToList();
        string title = $"DepRisk {commandName} report — {Ecosystem.FromId(r.Ecosystem).DisplayName}";
        string sub = $"Ecosystem: {Ecosystem.FromId(r.Ecosystem).DisplayName} · Method: {r.Method} · Advisories: {r.Advisories.Source} ({r.Advisories.Count})";
        StringBuilder sb = new();
        sb.Append(BuildHead(title, $"DepRisk {commandName} Report", sub));

        int kevCount = r.Findings.Count(f => f.Signals.Kev is not null);
        int reachCount = r.Findings.Count(f => f.Reachability?.Label == ReachLabels.Reachable);
        int unreachCount = r.Findings.Count(f => f.Reachability?.Label == ReachLabels.Unreachable);

        sb.Append("<section class=\"cards\">");
        AppendCard(sb, "Findings", r.Findings.Count.ToString(CultureInfo.InvariantCulture));
        AppendCard(sb, "CISA KEV", kevCount.ToString(CultureInfo.InvariantCulture));
        if (r.Reach is not null)
        {
            AppendCard(sb, "Reachable", reachCount.ToString(CultureInfo.InvariantCulture));
            AppendCard(sb, "Unreachable", unreachCount.ToString(CultureInfo.InvariantCulture));
        }

        if (policyText is not null && tripped is not null)
        {
            string gateText = tripped.Count == 0 ? "PASS" : $"FAIL ({tripped.Count})";
            AppendCard(sb, "Policy Gate", gateText);
        }

        sb.Append("</section>\n");

        if (policyText is not null && tripped is not null)
        {
            string cls = tripped.Count == 0 ? "b-pass" : "b-fail";
            string status = tripped.Count == 0 ? "PASSED" : $"FAILED ({tripped.Count} finding(s))";
            sb.Append($"<p><strong>Policy Gate:</strong> <code>{H(policyText, 160)}</code> — <span class=\"badge {cls}\">{H(status, 40)}</span></p>\n");
        }

        if (withPaths.Count > 0)
        {
            sb.Append("<h2>Reachability Call Graph</h2>\n<p class=\"meta\">Click any node to jump to the finding below.</p>\n");
            sb.Append(OfflineGraphVisualizer.RenderReachCallGraphSvg(withPaths));
        }

        if (r.Findings.Count == 0)
        {
            sb.Append("<p>No matching advisories found.</p>\n");
        }
        else
        {
            sb.Append("<h2>Ranked Findings</h2>\n<table><thead><tr><th>#</th><th>Advisory</th><th>Package</th><th>Severity</th><th>KEV / EPSS</th><th>Reachability</th><th>Fixed In</th></tr></thead><tbody>\n");

            foreach (RankedFinding f in r.Findings)
            {
                string sevLabel = f.Signals.Cvss?.Rating ?? f.Severity ?? "UNKNOWN";
                string sevText = f.Signals.Cvss is { } cvss ? $"{cvss.Rating} {CvssV3.Format(cvss.BaseScore)}" : sevLabel;
                string sevBadge = $"<span class=\"badge {SeverityClass(sevLabel)}\">{H(sevText, 24)}</span>";
                string sig = (f.Signals.Kev is not null ? "<span class=\"badge b-crit\">KEV</span> " : string.Empty)
                    + (f.Signals.Epss is not null ? $"EPSS {(f.Signals.Epss.Probability * 100).ToString("0.0", CultureInfo.InvariantCulture)}%" : "-");
                IReadOnlyList<ReachPathEdge> callPath = pathsByKey.GetValueOrDefault((f.Id, f.Package.Id)) ?? [];
                string reachCell = f.Reachability is null
                    ? "<span class=\"badge b-gray\">n/a</span>"
                    : $"<span class=\"badge {ReachClass(f.Reachability.Label)}\">{H(f.Reachability.Label, 24)}</span>" + RenderHtmlPathDetails(callPath, sourceRoot, vsCodeLinks);
                string fixedCell = f.FixedVersions.Count == 0 ? "-" : $"<code>{H(string.Join(", ", f.FixedVersions.Take(3)), 80)}</code>";

                sb.Append($"<tr id=\"finding-{f.Rank}\">");
                sb.Append($"<td>{f.Rank}</td>");
                sb.Append($"<td><code>{H(f.Id, 60)}</code>{(f.Summary is null ? string.Empty : $"<br><span class=\"meta\">{H(f.Summary, 160)}</span>")}</td>");
                sb.Append($"<td><code>{H(f.Package.Id, 80)}</code><br><span class=\"meta\">{H(f.Package.Version, 40)}</span></td>");
                sb.Append($"<td>{sevBadge}</td>");
                sb.Append($"<td>{sig}</td>");
                sb.Append($"<td>{reachCell}</td>");
                sb.Append($"<td>{fixedCell}</td>");
                sb.Append("</tr>\n");
            }

            sb.Append("</tbody></table>\n");
        }

        sb.Append(HtmlFoot);
        return sb.ToString();
    }

    // ---- PLAN --------------------------------------------------------------------------------------------------------------------

    public static string RenderPlanMarkdown(RemediationPlan plan)
    {
        StringBuilder sb = new();
        sb.Append("## DepRisk Remediation Plan Summary\n\n");
        sb.Append($"- **Ecosystem:** `{Md(plan.Ecosystem, 40)}` | **Solver:** `{Md(plan.Solver.Name, 40)} {Md(plan.Solver.Version, 20)}` | **Verified:** `P1-P5 ok`\n");
        sb.Append($"- **Advisories Fixed:** `{plan.Summary.AdvisoriesFixed}/{plan.Summary.AdvisoriesBefore}` | **Packages Changed:** `{plan.Summary.PackagesChanged}`\n");
        sb.Append($"- **Effort:** `{EffortBudget.Format(plan.Summary.TotalCostMinutes)}` / `{EffortBudget.Format(plan.Summary.BudgetMinutes)}` ({Md(plan.EffortCalibration, 40)})\n\n");

        if (plan.Changes.Count == 0)
        {
            sb.Append("_No upgrades selected within the budget and policy constraints._\n");
        }
        else
        {
            sb.Append("| Package | From | To | Class | Effort |\n");
            sb.Append("|---|---|---|---|---:|\n");

            foreach (PlanPackageChange c in plan.Changes)
            {
                sb.Append($"| `{Md(c.Package, 80)}` | `{Md(c.From, 40)}` | `{Md(c.To, 40)}` | `{Md(c.ChangeClass, 24)}` | `{EffortBudget.Format(c.CostMinutes)}` |\n");
            }
        }

        if (plan.ClaimedFixed.Count > 0)
        {
            sb.Append($"\n**Claimed Fixed ({plan.ClaimedFixed.Count}):** {string.Join(", ", plan.ClaimedFixed.Select(id => $"`{Md(id, 60)}`"))}\n");
        }

        return sb.ToString();
    }

    public static string RenderPlanHtml(RemediationPlan plan)
    {
        string sub = $"Ecosystem: {plan.Ecosystem} · Solver: {plan.Solver.Name} {plan.Solver.Version} · Verified: P1-P5 ok";
        StringBuilder sb = new();
        sb.Append(BuildHead("DepRisk Remediation Plan", "DepRisk Remediation Plan", sub));

        sb.Append("<section class=\"cards\">");
        AppendCard(sb, "Packages Changed", plan.Summary.PackagesChanged.ToString(CultureInfo.InvariantCulture));
        AppendCard(sb, "Advisories Fixed", $"{plan.Summary.AdvisoriesFixed} / {plan.Summary.AdvisoriesBefore}");
        AppendCard(sb, "Effort Used", EffortBudget.Format(plan.Summary.TotalCostMinutes));
        AppendCard(sb, "Budget", EffortBudget.Format(plan.Summary.BudgetMinutes));
        sb.Append("</section>\n");

        if (plan.Changes.Count == 0)
        {
            sb.Append("<p>No upgrades selected within the budget and policy constraints.</p>\n");
        }
        else
        {
            sb.Append("<h2>Selected Package Upgrades</h2>\n<table><thead><tr><th>Package</th><th>From</th><th>To</th><th>Change Class</th><th>Effort</th></tr></thead><tbody>\n");

            foreach (PlanPackageChange c in plan.Changes)
            {
                sb.Append($"<tr><td><code>{H(c.Package, 80)}</code></td><td><code>{H(c.From, 40)}</code></td><td><code>{H(c.To, 40)}</code></td><td><span class=\"badge b-gray\">{H(c.ChangeClass, 24)}</span></td><td>{H(EffortBudget.Format(c.CostMinutes), 24)}</td></tr>\n");
            }

            sb.Append("</tbody></table>\n");
        }

        if (plan.ClaimedFixed.Count > 0)
        {
            sb.Append($"<h2>Claimed Fixed Advisories ({plan.ClaimedFixed.Count})</h2>\n<p>");
            sb.Append(string.Join(" ", plan.ClaimedFixed.Select(id => $"<code>{H(id, 60)}</code>")));
            sb.Append("</p>\n");
        }

        sb.Append(HtmlFoot);
        return sb.ToString();
    }

    // ---- EXPLAIN -----------------------------------------------------------------------------------------------------------------

    public static string RenderExplainMarkdown(ExplainResult result)
    {
        StringBuilder sb = new();
        sb.Append($"## DepRisk Explain: `{Md(result.Query, 80)}`\n\n");
        sb.Append($"- **Ecosystem:** `{Md(Ecosystem.FromId(result.Ecosystem).DisplayName, 40)}` | **Method:** `{Md(result.Method, 40)}` | **Findings:** `{result.Findings.Count}`\n\n");

        foreach (ExplainFinding item in result.Findings)
        {
            RankedFinding f = item.Finding;
            sb.Append($"### `{Md(f.Package.Id, 80)}` `{Md(f.Package.Version, 40)}` — `{Md(f.Id, 60)}`\n\n");

            if (f.Summary is not null)
            {
                sb.Append($"> {Md(f.Summary, 200)}\n\n");
            }

            AppendMdList(sb, "Where it stands", item.Position.Why);
            AppendMdList(sb, "Evidence", item.Evidence);
            AppendMdList(sb, "What would change it", item.WhatWouldChange);
        }

        return sb.ToString();
    }

    public static string RenderExplainHtml(ExplainResult result)
    {
        string sub = $"Query: {result.Query} · Ecosystem: {Ecosystem.FromId(result.Ecosystem).DisplayName} · Method: {result.Method}";
        StringBuilder sb = new();
        sb.Append(BuildHead($"DepRisk Explain — {result.Query}", $"DepRisk Explain: {result.Query}", sub));

        foreach (ExplainFinding item in result.Findings)
        {
            RankedFinding f = item.Finding;
            sb.Append($"<h2><code>{H(f.Package.Id, 80)}</code> <code>{H(f.Package.Version, 40)}</code> — <code>{H(f.Id, 60)}</code></h2>\n");
            if (f.Summary is not null)
            {
                sb.Append($"<p class=\"meta\">{H(f.Summary, 200)}</p>\n");
            }

            AppendHtmlList(sb, "Where it stands", item.Position.Why);
            AppendHtmlList(sb, "Evidence", item.Evidence);
            AppendHtmlList(sb, "What would change it", item.WhatWouldChange);
        }

        sb.Append(HtmlFoot);
        return sb.ToString();
    }

    // ---- LICENSE -----------------------------------------------------------------------------------------------------------------

    public static string RenderLicenseMarkdown(LicenseResult result)
    {
        StringBuilder sb = new();
        bool failed = LicensePolicyEvaluator.GateFailed(result);
        sb.Append("## DepRisk `license` Summary\n\n");
        sb.Append($"- **Ecosystem:** `{Md(Ecosystem.FromId(result.Ecosystem).DisplayName, 40)}` | **Status:** **{(failed ? "FAIL" : "PASS")}**\n");
        sb.Append($"- **Packages:** `{result.Summary.Total}` total (`{result.Summary.Allowed}` allowed, `{result.Summary.Denied}` denied, `{result.Summary.Unknown}` unknown)\n\n");

        if (result.Packages.Count == 0)
        {
            sb.Append("_No packages found._\n");
            return sb.ToString();
        }

        sb.Append("| Status | Package | Version | SPDX License | Source | Reason |\n");
        sb.Append("|---|---|---|---|---|---|\n");

        foreach (LicenseFinding f in result.Packages)
        {
            sb.Append($"| `{Md(f.Status, 16)}` | `{Md(f.Package, 80)}` | `{Md(f.Version, 40)}` | `{Md(f.License ?? "unknown", 60)}` | `{Md(f.Source, 24)}` | {Md(f.Reason, 100)} |\n");
        }

        return sb.ToString();
    }

    public static string RenderLicenseHtml(LicenseResult result)
    {
        bool failed = LicensePolicyEvaluator.GateFailed(result);
        string sub = $"Ecosystem: {Ecosystem.FromId(result.Ecosystem).DisplayName} · Policy: {(failed ? "FAILED" : "PASSED")}";
        StringBuilder sb = new();
        sb.Append(BuildHead("DepRisk License Policy Report", "DepRisk License Policy Report", sub));

        sb.Append("<section class=\"cards\">");
        AppendCard(sb, "Packages", result.Summary.Total.ToString(CultureInfo.InvariantCulture));
        AppendCard(sb, "Allowed", result.Summary.Allowed.ToString(CultureInfo.InvariantCulture));
        AppendCard(sb, "Denied", result.Summary.Denied.ToString(CultureInfo.InvariantCulture));
        AppendCard(sb, "Unknown", result.Summary.Unknown.ToString(CultureInfo.InvariantCulture));
        sb.Append("</section>\n");

        sb.Append("<h2>Package License Inventory</h2>\n<table><thead><tr><th>Status</th><th>Package</th><th>Version</th><th>SPDX License</th><th>Source</th><th>Reason</th></tr></thead><tbody>\n");

        foreach (LicenseFinding f in result.Packages)
        {
            string cls = f.Status switch
            {
                LicensePolicyEvaluator.StatusAllowed => "b-pass",
                LicensePolicyEvaluator.StatusDenied => "b-fail",
                _ => "b-unk",
            };
            sb.Append($"<tr><td><span class=\"badge {cls}\">{H(f.Status, 16)}</span></td><td><code>{H(f.Package, 80)}</code></td><td><code>{H(f.Version, 40)}</code></td><td><code>{H(f.License ?? "unknown", 60)}</code></td><td>{H(f.Source, 24)}</td><td>{H(f.Reason, 120)}</td></tr>\n");
        }

        sb.Append("</tbody></table>\n");
        sb.Append(HtmlFoot);
        return sb.ToString();
    }

    // ---- helpers -----------------------------------------------------------------------------------------------------------------

    private static string BuildHead(string title, string header, string subheader) =>
        HtmlHead
            .Replace("__TITLE__", H(title, 160), StringComparison.Ordinal)
            .Replace("__HEADER__", H(header, 160), StringComparison.Ordinal)
            .Replace("__SUBHEADER__", H(subheader, 240), StringComparison.Ordinal);

    private static void AppendCard(StringBuilder sb, string label, string value) =>
        sb.Append($"<div class=\"card\"><div class=\"label\">{H(label, 40)}</div><div class=\"val\">{H(value, 40)}</div></div>");

    private static Dictionary<(string, string), IReadOnlyList<ReachPathEdge>> BuildPathMap(ReachabilityResult? reachResult)
    {
        Dictionary<(string, string), IReadOnlyList<ReachPathEdge>> map = new();

        if (reachResult is null)
        {
            return map;
        }

        foreach (ReachFinding rf in reachResult.Findings)
        {
            if (rf.Reachability.Path.Count > 0)
            {
                map.TryAdd((rf.Finding.Id, rf.Finding.Package.Id), rf.Reachability.Path);
            }
        }

        return map;
    }

    // ---- GRAPH -------------------------------------------------------------------------------------------------------------------

    public static string RenderGraphMarkdown(HypergraphResult result)
    {
        StringBuilder sb = new();
        sb.Append("## DepRisk Dependency Hypergraph\n\n");
        int totalNodes = result.Projects.Sum(p => p.Targets.Sum(t => t.Stats.Nodes));
        int totalEdges = result.Projects.Sum(p => p.Targets.Sum(t => t.Stats.Hyperedges));
        int totalViolated = result.Projects.Sum(p => p.Targets.Sum(t => t.Stats.Violated));
        sb.Append($"- **Ecosystem:** `{Md(result.Ecosystem, 40)}` | **Projects:** `{result.Projects.Count}` | **Nodes:** `{totalNodes}` | **Hyperedges:** `{totalEdges}` | **Violated:** `{totalViolated}`\n\n");
        sb.Append("### Visual Graph\n\n");
        sb.Append(OfflineGraphVisualizer.RenderHypergraphMermaid(result));
        sb.Append('\n');

        foreach (ProjectHypergraph project in result.Projects)
        {
            foreach (TargetHypergraph target in project.Targets)
            {
                if (target.Hyperedges.Count == 0)
                {
                    continue;
                }

                sb.Append($"### `{Md(project.Name, 80)}` (`{Md(target.Name, 60)}`)\n\n");
                sb.Append("| Owner | Requires | Range | Resolved | Satisfied |\n");
                sb.Append("|---|---|---|---|---|\n");
                foreach (Hyperedge edge in target.Hyperedges.Take(40))
                {
                    foreach (Requirement req in edge.Requires.Take(20))
                    {
                        string sat = req.Satisfied == true ? "ok" : req.Satisfied == false ? "VIOLATED" : "undecided";
                        sb.Append($"| `{Md(edge.Owner, 80)}` | `{Md(req.Package, 80)}` | `{Md(req.Range ?? "-", 40)}` | `{Md(req.Resolved ?? "-", 40)}` | `{sat}` |\n");
                    }
                }

                sb.Append('\n');
            }
        }

        return sb.ToString();
    }

    public static string RenderGraphHtml(HypergraphResult result)
    {
        int totalNodes = result.Projects.Sum(p => p.Targets.Sum(t => t.Stats.Nodes));
        int totalDirect = result.Projects.Sum(p => p.Targets.Sum(t => t.Stats.DirectNodes));
        int totalEdges = result.Projects.Sum(p => p.Targets.Sum(t => t.Stats.Hyperedges));
        int totalViolated = result.Projects.Sum(p => p.Targets.Sum(t => t.Stats.Violated));

        Dictionary<string, int> anchors = new(StringComparer.Ordinal);
        int seq = 1;
        foreach (ProjectHypergraph project in result.Projects)
        {
            foreach (TargetHypergraph target in project.Targets)
            {
                foreach (Hyperedge edge in target.Hyperedges)
                {
                    anchors.TryAdd(edge.Owner, seq++);
                    foreach (Requirement req in edge.Requires)
                    {
                        anchors.TryAdd(req.Package, seq++);
                    }
                }
            }
        }

        string title = $"DepRisk Dependency Graph — {result.Ecosystem}";
        string sub = $"Ecosystem: {result.Ecosystem} · Projects: {result.Projects.Count} · Nodes: {totalNodes} · Hyperedges: {totalEdges}";
        StringBuilder sb = new();
        sb.Append(BuildHead(title, "DepRisk Dependency Hypergraph", sub));

        sb.Append("<section class=\"cards\">");
        AppendCard(sb, "Projects", result.Projects.Count.ToString(CultureInfo.InvariantCulture));
        AppendCard(sb, "Nodes", totalNodes.ToString(CultureInfo.InvariantCulture));
        AppendCard(sb, "Direct", totalDirect.ToString(CultureInfo.InvariantCulture));
        AppendCard(sb, "Hyperedges", totalEdges.ToString(CultureInfo.InvariantCulture));
        AppendCard(sb, "Violated", totalViolated.ToString(CultureInfo.InvariantCulture));
        sb.Append("</section>\n");

        sb.Append("<h2>Visual Dependency Graph</h2>\n<p class=\"meta\">Click any node to jump to its constraint row below.</p>\n");
        sb.Append(OfflineGraphVisualizer.RenderHypergraphSvg(result, anchors));

        sb.Append("<h2>Requirements &amp; Constraints</h2>\n<table><thead><tr><th>Owner</th><th>Requires</th><th>Range</th><th>Resolved</th><th>Status</th></tr></thead><tbody>\n");
        HashSet<int> emittedAnchors = [];
        foreach (ProjectHypergraph project in result.Projects)
        {
            foreach (TargetHypergraph target in project.Targets)
            {
                foreach (Hyperedge edge in target.Hyperedges)
                {
                    foreach (Requirement req in edge.Requires)
                    {
                        string rowIdAttr = string.Empty;
                        if (anchors.TryGetValue(req.Package, out int pkgAnchor) && emittedAnchors.Add(pkgAnchor))
                        {
                            rowIdAttr = $" id=\"node-{pkgAnchor}\"";
                        }
                        else if (anchors.TryGetValue(edge.Owner, out int ownerAnchor) && emittedAnchors.Add(ownerAnchor))
                        {
                            rowIdAttr = $" id=\"node-{ownerAnchor}\"";
                        }

                        string badge = req.Satisfied == true
                            ? "<span class=\"badge b-pass\">ok</span>"
                            : req.Satisfied == false
                                ? "<span class=\"badge b-fail\">violated</span>"
                                : "<span class=\"badge b-unk\">undecided</span>";

                        sb.Append($"<tr{rowIdAttr}><td><code>{H(edge.Owner, 100)}</code></td><td><code>{H(req.Package, 100)}</code></td><td><code>{H(req.Range ?? "-", 60)}</code></td><td><code>{H(req.Resolved ?? "-", 40)}</code></td><td>{badge}</td></tr>\n");
                    }
                }
            }
        }

        sb.Append("</tbody></table>\n");
        sb.Append(HtmlFoot);
        return sb.ToString();
    }

    private static string RenderHtmlPathDetails(IReadOnlyList<ReachPathEdge> path, string? sourceRoot, bool vsCodeLinks)
    {
        if (path.Count == 0)
        {
            return string.Empty;
        }

        StringBuilder sb = new();
        string formatted = FormatPath(path);
        sb.Append($"<details><summary>call path ({path.Count} hop{(path.Count == 1 ? string.Empty : "s")})</summary>");
        sb.Append($"<div class=\"path\">{H(formatted, 600)}</div>");

        ReachPathEdge last = path[^1];
        OfflineSourceSnippetReader.SourceSnippet? snippet = OfflineSourceSnippetReader.TryRead(sourceRoot, last.File, last.Line, vsCodeLinks);
        if (snippet is not null)
        {
            sb.Append("<div class=\"snippet\">");
            foreach (OfflineSourceSnippetReader.SnippetLine sl in snippet.Lines)
            {
                string lineHtml = $"<span class=\"ln\">{sl.Number}</span>{H(sl.Text, 240)}";
                sb.Append(sl.IsTarget ? $"<span class=\"hl\">{lineHtml}</span>" : $"{lineHtml}\n");
            }

            sb.Append("</div>");
            if (snippet.VsCodeUri is not null)
            {
                sb.Append($"<a class=\"vsc\" href=\"{H(snippet.VsCodeUri, 600)}\">Open {H(snippet.RelativePath, 120)}:{snippet.Line} in VS Code</a>");
            }
        }

        sb.Append("</details>");
        return sb.ToString();
    }

    private static string FormatPath(IReadOnlyList<ReachPathEdge> path)
    {
        List<string> nodes = path.Select(e => e.From).ToList();
        nodes.Add(path[^1].To);
        ReachPathEdge last = path[^1];
        string loc = last.File is null ? string.Empty : $" ({last.File}{(last.Line is null ? string.Empty : ":" + last.Line)})";
        return string.Join(" -> ", nodes) + loc;
    }

    private static void AppendMdList(StringBuilder sb, string heading, IReadOnlyList<string> items)
    {
        sb.Append($"**{heading}:**\n");
        foreach (string line in items)
        {
            sb.Append($"- {Md(line, 400)}\n");
        }

        sb.Append('\n');
    }

    private static void AppendHtmlList(StringBuilder sb, string heading, IReadOnlyList<string> items)
    {
        sb.Append($"<p><strong>{H(heading, 60)}</strong></p><ul>");
        foreach (string line in items)
        {
            sb.Append($"<li>{H(line, 400)}</li>");
        }

        sb.Append("</ul>\n");
    }

    private static string SeverityClass(string severity) =>
        severity.ToUpperInvariant() switch
        {
            "CRITICAL" => "b-crit",
            "HIGH" => "b-high",
            "MEDIUM" or "MODERATE" => "b-med",
            "LOW" => "b-low",
            _ => "b-gray",
        };

    private static string ReachClass(string label) =>
        label switch
        {
            ReachLabels.Reachable => "b-reach",
            ReachLabels.PossiblyReachable => "b-poss",
            ReachLabels.Unreachable => "b-unreach",
            _ => "b-unk",
        };

    /// <summary>Strict pure-C# HTML encoding after stripping control characters (prevents XSS without System.Net).</summary>
    internal static string H(string? text, int maxLength)
    {
        string clean = SafeText.Clean(text ?? string.Empty, maxLength);
        StringBuilder sb = new(clean.Length);
        foreach (char c in clean)
        {
            switch (c)
            {
                case '&': sb.Append("&amp;"); break;
                case '<': sb.Append("&lt;"); break;
                case '>': sb.Append("&gt;"); break;
                case '"': sb.Append("&quot;"); break;
                case '\'': sb.Append("&#39;"); break;
                default: sb.Append(c); break;
            }
        }

        return sb.ToString();
    }

    /// <summary>Escapes pipes, backticks, angle brackets, and control chars for safe GitHub-Flavored Markdown cells.</summary>
    internal static string Md(string? text, int maxLength)
    {
        string clean = SafeText.Clean(text ?? string.Empty, maxLength);
        return clean
            .Replace("|", "\\|", StringComparison.Ordinal)
            .Replace("`", "'", StringComparison.Ordinal)
            .Replace("<", "&lt;", StringComparison.Ordinal)
            .Replace(">", "&gt;", StringComparison.Ordinal);
    }
}
