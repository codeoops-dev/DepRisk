using System.Text;
using DepRisk.Core;
using DepRisk.Core.Hypergraph;
using DepRisk.Core.Model;
using DepRisk.Core.Reach;
using DepRisk.Data;
using Xunit;

namespace DepRisk.Cli.Tests;

/// <summary>
/// Deep security re-audit and red-team regression gate for v1.5.0-v1.6.0 features (S74, ADR 0068):
/// SVG/HTML XSS, Mermaid directive injection, VS Code URI injection, snippet confinement,
/// LicenseService XXE/JSON-bomb hardening, and canary secret zero-leakage across HTML/MD/license/graph.
/// </summary>
public sealed class V16SecurityAuditRedTeamTests
{
    [Fact]
    public void Svg_and_mermaid_visualizers_neutralize_xss_and_mermaid_click_injection()
    {
        string hostilePkg = "\"><svg onload=alert(1)><script>alert(2)</script>\nclick n0 \"javascript:alert(3)\"";
        ToolInfo tool = new("deprisk", "1.6.0");
        Hyperedge edge = new("e1", "app", "runtime", [], [new Requirement(hostilePkg, "^1.0.0", "1.0.0", false)], false, null);
        TargetHypergraph target = new("default", [], [edge], new HypergraphStats(2, 1, 1, 1, 1, 1, 0, 0));
        ProjectHypergraph proj = new("app", "package-lock.json", [target]);
        HypergraphResult hg = new(1, tool, "npm", [proj]);

        string html = OfflineReportRenderer.RenderGraphHtml(hg);
        Assert.Contains("default-src 'none'", html, StringComparison.Ordinal);
        Assert.DoesNotContain("<script>", html, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("<svg onload", html, StringComparison.OrdinalIgnoreCase);
        Assert.Contains("&lt;svg onload=alert(1)&gt;", html, StringComparison.Ordinal);
        Assert.DoesNotContain("</text><script", html, StringComparison.OrdinalIgnoreCase);

        string md = OfflineReportRenderer.RenderGraphMarkdown(hg);
        Assert.Contains("```mermaid", md, StringComparison.Ordinal);
        Assert.DoesNotContain("<script>", md, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("\nclick ", md, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public void VsCode_uri_builder_encodes_special_chars_and_never_allows_scheme_or_attribute_breakout()
    {
        string uri = OfflineSourceSnippetReader.BuildVsCodeUri(@"C:\repo\sub dir\a""'><?#&.cs", 42);
        Assert.StartsWith("vscode://file/C:/repo/sub%20dir/", uri, StringComparison.Ordinal);
        Assert.EndsWith(":42", uri, StringComparison.Ordinal);
        Assert.DoesNotContain("\"", uri, StringComparison.Ordinal);
        Assert.DoesNotContain("<", uri, StringComparison.Ordinal);
        Assert.DoesNotContain(">", uri, StringComparison.Ordinal);
        Assert.DoesNotContain("?", uri, StringComparison.Ordinal);
        Assert.DoesNotContain("#", uri, StringComparison.Ordinal);
        Assert.DoesNotContain("javascript:", uri, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public void Snippet_reader_rejects_oversized_files_and_backslash_traversal()
    {
        string dir = Path.Combine(Path.GetTempPath(), $"deprisk-redteam-snip-{Guid.NewGuid():N}");
        Directory.CreateDirectory(dir);
        try
        {
            Assert.Null(OfflineSourceSnippetReader.TryRead(dir, @"..\outside.cs", 1, true));
            Assert.Null(OfflineSourceSnippetReader.TryRead(dir, @"a\..\..\outside.cs", 1, true));

            string huge = Path.Combine(dir, "huge.cs");
            using (FileStream fs = File.Create(huge))
            {
                fs.SetLength(3 * 1024 * 1024); // > 2 MiB cap
            }

            Assert.Null(OfflineSourceSnippetReader.TryRead(dir, "huge.cs", 1, true));
        }
        finally
        {
            Directory.Delete(dir, recursive: true);
        }
    }

    [Fact]
    public void License_command_blocks_xxe_pom_json_depth_bomb_and_xss_in_license_expression()
    {
        string dir = Path.Combine(Path.GetTempPath(), $"deprisk-redteam-lic-{Guid.NewGuid():N}");
        Directory.CreateDirectory(dir);
        try
        {
            // 1. XXE pom.xml must never read external entity
            string xxeDir = Path.Combine(dir, "xxe");
            Directory.CreateDirectory(xxeDir);
            File.WriteAllText(Path.Combine(xxeDir, "pom.xml"), """
                <?xml version="1.0" encoding="UTF-8"?>
                <!DOCTYPE foo [ <!ENTITY xxe SYSTEM "file:///etc/passwd"> ]>
                <project>
                  <modelVersion>4.0.0</modelVersion>
                  <groupId>com.evil</groupId>
                  <artifactId>app</artifactId>
                  <version>1.0.0</version>
                  <licenses><license><name>&xxe;</name></license></licenses>
                </project>
                """);
            StringWriter xxeOut = new();
            StringWriter xxeErr = new();
            int xxeCode = CliApp.Run(["license", xxeDir, "--ecosystem", "maven"], xxeOut, xxeErr);
            Assert.NotEqual(5, xxeCode);
            Assert.DoesNotContain("root:x:0:0", xxeOut.ToString(), StringComparison.Ordinal);
            Assert.DoesNotContain("root:x:0:0", xxeErr.ToString(), StringComparison.Ordinal);

            // 2. Deeply nested JSON bomb in package-lock.json must not crash (exit != 5)
            string bombDir = Path.Combine(dir, "bomb");
            Directory.CreateDirectory(bombDir);
            StringBuilder bomb = new();
            for (int i = 0; i < 140; i++)
            {
                bomb.Append("{\"a\":");
            }

            bomb.Append('1');
            for (int i = 0; i < 140; i++)
            {
                bomb.Append('}');
            }

            File.WriteAllText(Path.Combine(bombDir, "package-lock.json"), bomb.ToString());
            int bombCode = CliApp.Run(["license", bombDir, "--ecosystem", "npm"], new StringWriter(), new StringWriter());
            Assert.Equal(4, bombCode);

            // 3. XSS payload inside license field in package-lock.json is HTML-encoded
            string xssDir = Path.Combine(dir, "xss");
            Directory.CreateDirectory(xssDir);
            File.WriteAllText(Path.Combine(xssDir, "package-lock.json"), """
                {
                  "name": "app",
                  "version": "1.0.0",
                  "lockfileVersion": 3,
                  "packages": {
                    "": { "name": "app", "version": "1.0.0", "dependencies": { "evil": "1.0.0" } },
                    "node_modules/evil": { "version": "1.0.0", "license": "<script>alert(1)</script>" }
                  }
                }
                """);
            StringWriter htmlOut = new();
            int xssCode = CliApp.Run(["license", xssDir, "--ecosystem", "npm", "--format", "html"], htmlOut, new StringWriter());
            Assert.Equal(0, xssCode);
            string html = htmlOut.ToString();
            Assert.Contains("default-src 'none'", html, StringComparison.Ordinal);
            Assert.DoesNotContain("<script>", html, StringComparison.OrdinalIgnoreCase);
            Assert.Contains("&lt;script&gt;alert(1)&lt;/script&gt;", html, StringComparison.Ordinal);
        }
        finally
        {
            Directory.Delete(dir, recursive: true);
        }
    }

    [Fact]
    public void Canary_secrets_never_leak_into_html_md_graph_license_or_doctor_outputs()
    {
        const string canary = "DEPRISK_CANARY_V16_AUDIT_SECRET_948271";
        string? prevPass = Environment.GetEnvironmentVariable("DEPRISK_KEY_PASSPHRASE");
        string? prevGh = Environment.GetEnvironmentVariable("GITHUB_TOKEN");

        string dir = Path.Combine(Path.GetTempPath(), $"deprisk-redteam-canary-{Guid.NewGuid():N}");
        Directory.CreateDirectory(dir);

        try
        {
            Environment.SetEnvironmentVariable("DEPRISK_KEY_PASSPHRASE", canary);
            Environment.SetEnvironmentVariable("GITHUB_TOKEN", canary);

            string lockFile = Path.Combine(dir, "package-lock.json");
            File.WriteAllText(lockFile, """
                {
                  "name": "app",
                  "version": "1.0.0",
                  "lockfileVersion": 3,
                  "packages": {
                    "": { "name": "app", "version": "1.0.0", "dependencies": { "demo": "1.0.0" } },
                    "node_modules/demo": { "version": "1.0.0", "license": "MIT" }
                  }
                }
                """);

            string[][] invocations =
            [
                ["doctor", "--format", "json"],
                ["graph", lockFile, "--ecosystem", "npm", "--format", "html"],
                ["graph", lockFile, "--ecosystem", "npm", "--format", "md"],
                ["license", lockFile, "--ecosystem", "npm", "--format", "html"],
                ["license", lockFile, "--ecosystem", "npm", "--format", "md"],
            ];

            foreach (string[] argv in invocations)
            {
                StringWriter stdout = new();
                StringWriter stderr = new();
                int code = CliApp.Run(argv, stdout, stderr);
                Assert.Equal(0, code);
                Assert.DoesNotContain(canary, stdout.ToString(), StringComparison.Ordinal);
                Assert.DoesNotContain(canary, stderr.ToString(), StringComparison.Ordinal);
            }
        }
        finally
        {
            Environment.SetEnvironmentVariable("DEPRISK_KEY_PASSPHRASE", prevPass);
            Environment.SetEnvironmentVariable("GITHUB_TOKEN", prevGh);
            Directory.Delete(dir, recursive: true);
        }
    }
}
