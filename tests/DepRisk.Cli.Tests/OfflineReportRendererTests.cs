using DepRisk.Core;
using DepRisk.Core.Model;
using DepRisk.Core.Planning;
using DepRisk.Core.Reach;
using DepRisk.Data;
using Xunit;

namespace DepRisk.Cli.Tests;

public sealed class OfflineReportRendererTests
{
    [Fact]
    public void Html_and_markdown_encoders_neutralize_xss_and_table_injection()
    {
        string hostile = "<script>alert('xss')</script><img src=x onerror=\"alert(1)\"> | `cmd`\r\nline2";

        string html = OfflineReportRenderer.H(hostile, 300);
        Assert.DoesNotContain("<script>", html, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("<img", html, StringComparison.OrdinalIgnoreCase);
        Assert.Contains("&lt;script&gt;", html, StringComparison.Ordinal);
        Assert.Contains("&quot;alert(1)&quot;", html, StringComparison.Ordinal);
        Assert.Contains("&#39;xss&#39;", html, StringComparison.Ordinal);

        string md = OfflineReportRenderer.Md(hostile, 300);
        Assert.DoesNotContain("<script>", md, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("`", md, StringComparison.Ordinal);
        Assert.Contains("\\|", md, StringComparison.Ordinal);
        Assert.DoesNotContain('\n', md);
        Assert.DoesNotContain('\r', md);
    }

    [Fact]
    public void Rank_html_and_md_render_offline_with_csp_and_escaped_untrusted_fields()
    {
        string digest = new('a', 64);
        ToolInfo tool = new("deprisk", "1.5.0");
        FindingSignals signals = new(null, null, null);
        FindingReach reach = new(ReachLabels.Reachable, "static-path", "Evil.Pkg.Run");
        FindingPackage pkg = new("<script>alert(1)</script>", "1.0.0");
        FindingLocation loc = new("App.csproj", "net10.0", true);
        AdvisorySourceInfo advInfo = new("osv", digest, 1, 0, 0, 0);
        SymbolMapInfo symInfo = new("sym", digest, 1, 1);

        RankedFinding finding = new(
            1,
            "GHSA-test-0001",
            [],
            "Summary with <img src=x onerror=alert(1)> | pipe",
            "HIGH",
            pkg,
            ["2.0.0"],
            [loc],
            signals,
            reach,
            null,
            1);

        ReachabilityResult reachResult = new(
            ReachabilityResult.CurrentSchemaVersion,
            tool,
            Ecosystem.NuGet.Id,
            advInfo,
            symInfo,
            null,
            null,
            new ReachSummary(1, 0, 0, 0),
            [
                new ReachFinding(
                    new Finding("GHSA-test-0001", [], "Summary", "HIGH", [], pkg, ["2.0.0"], [loc]),
                    new ReachVerdict(
                        ReachLabels.Reachable,
                        "static-path",
                        "Evil.Pkg.Run",
                        [new ReachPathEdge("App.Main", "Evil.Pkg.Run", "static", "Program.cs", 12)],
                        ["test"]))
            ],
            []);

        RankingResult result = new(
            RankingResult.CurrentSchemaVersion,
            tool,
            Ecosystem.NuGet.Id,
            "baseline",
            ["kev", "epss", "cvss"],
            advInfo,
            new SignalSources(null, null),
            1,
            1,
            0,
            [finding],
            new RankReachInfo(null, symInfo, null, new ReachSummary(1, 0, 0, 0)),
            null);

        RankingOutcome outcome = new(result, digest, null!, null, null);

        string html = OfflineReportRenderer.RenderRankHtml(outcome, "ci", "kev|reachable", [finding], reachResult);
        Assert.Contains("<!DOCTYPE html>", html, StringComparison.Ordinal);
        Assert.Contains("default-src 'none'", html, StringComparison.Ordinal);
        Assert.DoesNotContain("<script>", html, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("<link", html, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("http://", html, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("https://", html, StringComparison.OrdinalIgnoreCase);
        Assert.Contains("&lt;script&gt;alert(1)&lt;/script&gt;", html, StringComparison.Ordinal);
        Assert.Contains("App.Main -&gt; Evil.Pkg.Run (Program.cs:12)", html, StringComparison.Ordinal);
        Assert.Contains("FAILED (1 finding(s))", html, StringComparison.Ordinal);

        string md = OfflineReportRenderer.RenderRankMarkdown(outcome, "ci", "kev|reachable", [finding], reachResult);
        Assert.Contains("## DepRisk `ci` Summary", md, StringComparison.Ordinal);
        Assert.Contains("FAIL (1 finding(s) tripped gate)", md, StringComparison.Ordinal);
        Assert.Contains("### Reachability Call Paths", md, StringComparison.Ordinal);
        Assert.DoesNotContain("<script>", md, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public void Plan_html_and_md_render_changes_and_claimed_fixed()
    {
        string d = new('c', 64);
        RemediationPlan plan = new(
            1,
            new ToolInfo("deprisk", "1.5.0"),
            Ecosystem.NuGet.Id,
            new PlanSolverInfo("milp", "1.5.0"),
            "uncalibrated-default",
            new PlanInputDigests(d, d, d, d),
            new PlanParameters(360, 1000, "42", 0.3, 0.95),
            [new PlanPackageChange("Newtonsoft.Json", "12.0.1", "13.0.1", "major", 60)],
            ["GHSA-5crp-9r3c-p9vr"],
            new PlanSummary(1, 60, 360, 2, 1));

        string html = OfflineReportRenderer.RenderPlanHtml(plan);
        Assert.Contains("default-src 'none'", html, StringComparison.Ordinal);
        Assert.Contains("Newtonsoft.Json", html, StringComparison.Ordinal);
        Assert.Contains("GHSA-5crp-9r3c-p9vr", html, StringComparison.Ordinal);

        string md = OfflineReportRenderer.RenderPlanMarkdown(plan);
        Assert.Contains("## DepRisk Remediation Plan Summary", md, StringComparison.Ordinal);
        Assert.Contains("| `Newtonsoft.Json` | `12.0.1` | `13.0.1` |", md, StringComparison.Ordinal);
    }
}
