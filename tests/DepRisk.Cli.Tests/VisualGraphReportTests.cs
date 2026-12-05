using DepRisk.Core;
using DepRisk.Core.Model;
using DepRisk.Core.Reach;
using DepRisk.Data;
using Xunit;

namespace DepRisk.Cli.Tests;

public sealed class VisualGraphReportTests
{
    [Fact]
    public void Graph_command_renders_offline_mermaid_and_clickable_inline_svg_html()
    {
        string dir = Path.Combine(Path.GetTempPath(), $"deprisk-graph-vis-{Guid.NewGuid():N}");
        Directory.CreateDirectory(dir);
        try
        {
            string lockFile = Path.Combine(dir, "package-lock.json");
            File.WriteAllText(lockFile, """
                {
                  "name": "demo-app",
                  "version": "1.0.0",
                  "lockfileVersion": 3,
                  "packages": {
                    "": { "name": "demo-app", "version": "1.0.0", "dependencies": { "alpha": "^1.0.0" } },
                    "node_modules/alpha": { "version": "1.0.0", "dependencies": { "beta": "^2.0.0" } },
                    "node_modules/beta": { "version": "2.1.0" }
                  }
                }
                """);

            StringWriter mdOut = new();
            int mdCode = CliApp.Run(["graph", lockFile, "--ecosystem", "npm", "--format", "md"], mdOut, new StringWriter());
            Assert.Equal(0, mdCode);
            string md = mdOut.ToString();
            Assert.Contains("```mermaid", md, StringComparison.Ordinal);
            Assert.Contains("flowchart LR", md, StringComparison.Ordinal);
            Assert.Contains("alpha", md, StringComparison.Ordinal);

            StringWriter htmlOut = new();
            int htmlCode = CliApp.Run(["graph", lockFile, "--ecosystem", "npm", "--format", "html"], htmlOut, new StringWriter());
            Assert.Equal(0, htmlCode);
            string html = htmlOut.ToString();
            Assert.Contains("default-src 'none'", html, StringComparison.Ordinal);
            Assert.DoesNotContain("<script", html, StringComparison.OrdinalIgnoreCase);
            Assert.Contains("<svg class=\"dep-svg\"", html, StringComparison.Ordinal);
            Assert.Contains("href=\"#node-", html, StringComparison.Ordinal);
            Assert.Contains("id=\"node-", html, StringComparison.Ordinal);
        }
        finally
        {
            Directory.Delete(dir, recursive: true);
        }
    }

    [Fact]
    public void Rank_html_and_md_render_visual_call_graph_code_snippet_and_opt_in_vscode_link()
    {
        string srcDir = Path.Combine(Path.GetTempPath(), $"deprisk-snip-{Guid.NewGuid():N}");
        Directory.CreateDirectory(srcDir);
        try
        {
            File.WriteAllText(Path.Combine(srcDir, "app.cs"), """
                using System;
                public class Program {
                    public static void Main() {
                        // call site below
                        Newtonsoft.Json.JsonConvert.DeserializeObject("<script>alert(1)</script>");
                    }
                }
                """);

            string digest = new('a', 64);
            ToolInfo tool = new("deprisk", "1.6.0");
            FindingPackage pkg = new("Newtonsoft.Json", "12.0.1");
            FindingLocation loc = new("App.csproj", "net10.0", true);
            AdvisorySourceInfo advInfo = new("osv", digest, 1, 0, 0, 0);
            SymbolMapInfo symInfo = new("sym", digest, 1, 1);

            Finding finding = new("GHSA-5crp-9r3c-p9vr", [], "DoS", "HIGH", [], pkg, ["13.0.1"], [loc]);
            ReachPathEdge edge = new("Program.Main", "Newtonsoft.Json.JsonConvert.DeserializeObject", "static", "app.cs", 5);
            ReachVerdict verdict = new(ReachLabels.Reachable, "static-call", "Newtonsoft.Json.JsonConvert.DeserializeObject", [edge], ["test"]);
            ReachFinding rf = new(finding, verdict);
            ReachabilityResult reachResult = new(
                ReachabilityResult.CurrentSchemaVersion, tool, Ecosystem.NuGet.Id, advInfo,
                symInfo, null, null,
                new ReachSummary(1, 0, 0, 0), [rf], []);

            RankedFinding ranked = new(
                1, finding.Id, finding.Aliases, finding.Summary, finding.Severity, pkg, finding.FixedVersions, [loc],
                new FindingSignals(null, null, null),
                new FindingReach(ReachLabels.Reachable, "static-call", "Newtonsoft.Json.JsonConvert.DeserializeObject"),
                null, 1);
            RankingResult result = new(
                RankingResult.CurrentSchemaVersion, tool, Ecosystem.NuGet.Id, "baseline", ["kev", "epss", "cvss"], advInfo,
                new SignalSources(null, null), 1, 1, 0, [ranked],
                new RankReachInfo(null, symInfo, null, new ReachSummary(1, 0, 0, 0)), null);
            RankingOutcome outcome = new(result, digest, null!, null, null);

            // Default (vsCodeLinks = false): SVG call graph + snippet present, NO vscode:// link
            string htmlDefault = OfflineReportRenderer.RenderRankHtml(outcome, "rank", null, null, reachResult, srcDir, vsCodeLinks: false);
            Assert.Contains("<svg class=\"dep-svg\"", htmlDefault, StringComparison.Ordinal);
            Assert.Contains("href=\"#finding-1\"", htmlDefault, StringComparison.Ordinal);
            Assert.Contains("id=\"finding-1\"", htmlDefault, StringComparison.Ordinal);
            Assert.Contains("class=\"snippet\"", htmlDefault, StringComparison.Ordinal);
            Assert.Contains("&lt;script&gt;alert(1)&lt;/script&gt;", htmlDefault, StringComparison.Ordinal);
            Assert.DoesNotContain("vscode://file/", htmlDefault, StringComparison.Ordinal);

            // Opt-in (vsCodeLinks = true): safe vscode://file/... link emitted
            string htmlVsc = OfflineReportRenderer.RenderRankHtml(outcome, "rank", null, null, reachResult, srcDir, vsCodeLinks: true);
            Assert.Contains("vscode://file/", htmlVsc, StringComparison.Ordinal);
            Assert.Contains("app.cs:5", htmlVsc, StringComparison.Ordinal);

            // Markdown emits Mermaid flowchart
            string md = OfflineReportRenderer.RenderRankMarkdown(outcome, "rank", null, null, reachResult);
            Assert.Contains("```mermaid", md, StringComparison.Ordinal);
            Assert.Contains("flowchart LR", md, StringComparison.Ordinal);
        }
        finally
        {
            Directory.Delete(srcDir, recursive: true);
        }
    }

    [Fact]
    public void Snippet_reader_blocks_path_traversal_and_absolute_paths()
    {
        string dir = Path.Combine(Path.GetTempPath(), $"deprisk-sec-{Guid.NewGuid():N}");
        Directory.CreateDirectory(dir);
        try
        {
            Assert.Null(OfflineSourceSnippetReader.TryRead(dir, "../secret.txt", 1, includeVsCodeLink: true));
            Assert.Null(OfflineSourceSnippetReader.TryRead(dir, "/etc/passwd", 1, includeVsCodeLink: true));
            Assert.Null(OfflineSourceSnippetReader.TryRead(dir, "a\0b.cs", 1, includeVsCodeLink: true));
        }
        finally
        {
            Directory.Delete(dir, recursive: true);
        }
    }
}
