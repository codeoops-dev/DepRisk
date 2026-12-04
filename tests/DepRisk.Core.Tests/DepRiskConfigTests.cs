using DepRisk.Core;
using DepRisk.Core.Config;
using Xunit;

namespace DepRisk.Core.Tests;

/// <summary>Schema and security validation of <c>deprisk.toml</c> (ADR 0035).</summary>
public sealed class DepRiskConfigTests
{
    [Fact]
    public void Parses_all_supported_sections_and_keys()
    {
        string toml = """
            [project]
            ecosystem = "npm"
            strict = true

            [data]
            advisories = "data/osv.zip"
            epss = "data/epss.csv.gz"
            kev = "data/kev.json"
            symbols = "data/symbols"

            [reach]
            source = "src"
            entrypoints_mode = "public-api"
            entrypoints = ["src/app.js::main", "App.Program.Main"]
            timeout_seconds = 120

            [risk]
            model = "risk"
            samples = 2000
            seed = 42
            rank_by = "cvar"
            params = "data/risk-params.json"

            [policy]
            fail_on = "kev&fixable,cvss>=9"
            symbols_fail_on = "missing,incomplete"

            [vex]
            product = "pkg:npm/my-app@1.0.0"
            author = "Example Corp"
            role = "vendor"
            """;

        DepRiskConfig cfg = DepRiskConfig.Parse(toml);

        Assert.Equal(Ecosystem.Npm, cfg.Project.Ecosystem);
        Assert.True(cfg.Project.EcosystemSet);
        Assert.Equal(true, cfg.Project.Strict);
        Assert.Equal("data/osv.zip", cfg.Data.Advisories);
        Assert.Equal("data/epss.csv.gz", cfg.Data.Epss);
        Assert.Equal("data/kev.json", cfg.Data.Kev);
        Assert.Equal("data/symbols", cfg.Data.Symbols);
        Assert.Equal("src", cfg.Reach.Source);
        Assert.Equal("public-api", cfg.Reach.EntrypointsMode);
        Assert.Equal(2, cfg.Reach.Entrypoints!.Count);
        Assert.Equal(120, cfg.Reach.TimeoutSeconds);
        Assert.Equal("risk", cfg.Risk.Model);
        Assert.Equal(2000, cfg.Risk.Samples);
        Assert.Equal(42UL, cfg.Risk.Seed);
        Assert.Equal("cvar95", cfg.Risk.RankBy);
        Assert.Equal("data/risk-params.json", cfg.Risk.Params);
        Assert.Equal("kev&fixable,cvss>=9", cfg.Policy.FailOn);
        Assert.Equal("missing,incomplete", cfg.Policy.SymbolsFailOn);
        Assert.Equal("pkg:npm/my-app@1.0.0", cfg.Vex.Product);
        Assert.Equal("Example Corp", cfg.Vex.Author);
        Assert.Equal("vendor", cfg.Vex.Role);
    }

    [Theory]
    [InlineData("ecosystem = \"nuget\"\n", "top-level key")]
    [InlineData("[unknown]\nx = 1\n", "unknown section")]
    [InlineData("[project]\nfoo = 1\n", "unknown key")]
    [InlineData("[project]\necosystem = \"rubygems\"\n", "project.ecosystem")]
    [InlineData("[project]\nstrict = \"yes\"\n", "must be a boolean")]
    [InlineData("[data]\nadvisories = \"\"\n", "must not be empty")]
    [InlineData("[reach]\nanalyzer = \"./evil.sh\"\n", "security reasons")]
    [InlineData("[reach]\ntimeout_seconds = 0\n", "1 to 3600")]
    [InlineData("[reach]\nentrypoints_mode = \"all\"\n", "reach.entrypoints_mode")]
    [InlineData("[reach]\nentrypoints = [\"not valid!\"]\n", "not a valid")]
    [InlineData("[risk]\nmodel = \"magic\"\n", "risk.model")]
    [InlineData("[risk]\nsamples = 5\n", "risk.samples")]
    [InlineData("[risk]\nseed = -1\n", "risk.seed")]
    [InlineData("[risk]\nrank_by = \"median\"\n", "risk.rank_by")]
    [InlineData("[policy]\nfail_on = \"bogus_term\"\n", "policy.fail_on")]
    [InlineData("[policy]\nsymbols_fail_on = \"bogus\"\n", "policy.symbols_fail_on")]
    [InlineData("[vex]\nkey = \"./vex.key\"\n", "security reasons")]
    public void Rejects_invalid_or_security_forbidden_settings(string toml, string expectedMessagePart)
    {
        InvalidInputException ex = Assert.Throws<InvalidInputException>(() => DepRiskConfig.Parse(toml));
        Assert.Contains(expectedMessagePart, ex.Message);
    }
}
