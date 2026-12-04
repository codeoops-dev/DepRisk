using System.Text.Json;
using DepRisk.Core.Config;
using DepRisk.Core.Model;
using DepRisk.Core.Policy;
using Xunit;

namespace DepRisk.Cli.Tests;

public sealed class LicenseCommandTests
{
    [Fact]
    public void Evaluator_handles_allow_deny_compound_spdx_and_unknown()
    {
        ToolInfo tool = new("deprisk", "1.5.0");
        var items = new (string, string, string?, string)[]
        {
            ("pkg-mit", "1.0.0", "MIT", "package-lock.json"),
            ("pkg-dual", "1.0.0", "(GPL-3.0-only OR MIT)", "package-lock.json"),
            ("pkg-gpl", "1.0.0", "GPL-3.0-only", "package-lock.json"),
            ("pkg-unk", "1.0.0", "NOASSERTION", "spdx"),
        };

        LicenseResult res = LicensePolicyEvaluator.Evaluate(
            tool,
            "npm",
            items,
            ["MIT", "Apache-2.0"],
            ["GPL-3.0-only"],
            failOnUnknown: true);

        Assert.Equal(4, res.Summary.Total);
        Assert.Equal(2, res.Summary.Allowed); // pkg-mit and pkg-dual (MIT branch allowed)
        Assert.Equal(1, res.Summary.Denied);  // pkg-gpl
        Assert.Equal(1, res.Summary.Unknown); // pkg-unk
        Assert.True(LicensePolicyEvaluator.GateFailed(res));
    }

    [Fact]
    public void Cli_license_command_reads_package_lock_and_enforces_deny_and_formats()
    {
        string dir = Path.Combine(Path.GetTempPath(), $"deprisk-lic-{Guid.NewGuid():N}");
        Directory.CreateDirectory(dir);

        try
        {
            File.WriteAllText(Path.Combine(dir, "package-lock.json"), """
            {
              "name": "app",
              "version": "1.0.0",
              "lockfileVersion": 3,
              "packages": {
                "": { "name": "app", "version": "1.0.0", "dependencies": { "good-lib": "1.0.0", "bad-lib": "2.0.0" } },
                "node_modules/good-lib": { "version": "1.0.0", "license": "MIT" },
                "node_modules/bad-lib": { "version": "2.0.0", "license": "AGPL-3.0-only" }
              }
            }
            """);

            // 1. Denied license exits 1 (PolicyGateFailed) and produces valid JSON
            using StringWriter outJson = new();
            using StringWriter errJson = new();
            int codeFail = CliApp.Run(["license", dir, "--deny", "AGPL-3.0-only", "--format", "json"], outJson, errJson, TestContext.For(dir));
            Assert.Equal(1, codeFail);
            Assert.Contains("license gate FAILED", errJson.ToString(), StringComparison.Ordinal);

            using JsonDocument doc = JsonDocument.Parse(outJson.ToString());
            Assert.Equal(1, doc.RootElement.GetProperty("summary").GetProperty("allowed").GetInt32());
            Assert.Equal(1, doc.RootElement.GetProperty("summary").GetProperty("denied").GetInt32());

            // 2. HTML and Markdown outputs render cleanly offline
            using StringWriter outHtml = new();
            using StringWriter errHtml = new();
            int codePass = CliApp.Run(["license", dir, "--allow", "MIT,AGPL-3.0-only", "--format", "html"], outHtml, errHtml, TestContext.For(dir));
            Assert.Equal(0, codePass);
            Assert.Contains("default-src 'none'", outHtml.ToString(), StringComparison.Ordinal);
            Assert.Contains("AGPL-3.0-only", outHtml.ToString(), StringComparison.Ordinal);

            using StringWriter outMd = new();
            using StringWriter errMd = new();
            Assert.Equal(0, CliApp.Run(["license", dir, "--allow", "MIT,AGPL-3.0-only", "--format", "md"], outMd, errMd, TestContext.For(dir)));
            Assert.Contains("## DepRisk `license` Summary", outMd.ToString(), StringComparison.Ordinal);
        }
        finally
        {
            Directory.Delete(dir, recursive: true);
        }
    }

    [Fact]
    public void Policy_expression_and_deprisk_toml_support_license_terms()
    {
        Assert.True(PolicyExpression.TryParse("kev,license-denied,license-unknown", out PolicyExpression? expr, out string err), err);
        Assert.NotNull(expr);
        Assert.True(expr!.UsesLicense);
        Assert.True(expr.ChecksLicenseDenied);
        Assert.True(expr.ChecksLicenseUnknown);

        DepRiskConfig cfg = DepRiskConfig.Parse("""
        [policy]
        fail_on = "kev,license-denied"
        license_allow = ["MIT", "Apache-2.0"]
        license_deny = ["GPL-3.0-only"]
        """);

        Assert.Equal(["MIT", "Apache-2.0"], cfg.Policy.LicenseAllow);
        Assert.Equal(["GPL-3.0-only"], cfg.Policy.LicenseDeny);
    }
}
