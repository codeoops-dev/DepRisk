using DepRisk.Core;
using DepRisk.Core.Config;
using DepRisk.Core.Planning;
using DepRisk.Core.Versioning;
using Xunit;

namespace DepRisk.Core.Tests;

/// <summary>ADR 0040: integer effort model, budget parsing, and <c>[plan]</c> config parsing.</summary>
public sealed class EffortModelTests
{
    [Theory]
    [InlineData("6h", 360)]
    [InlineData("90m", 90)]
    [InlineData("1.5h", 90)]
    [InlineData("2h30m", 150)]
    [InlineData("45", 45)]
    public void Parses_valid_effort_budgets_into_minutes(string text, int expectedMinutes)
    {
        Assert.True(EffortBudget.TryParse(text, out int actual));
        Assert.Equal(expectedMinutes, actual);
    }

    [Theory]
    [InlineData("")]
    [InlineData("0h")]
    [InlineData("-2h")]
    [InlineData("2h60m")]
    [InlineData("abc")]
    public void Rejects_invalid_effort_budgets(string text)
    {
        Assert.False(EffortBudget.TryParse(text, out _));
    }

    [Theory]
    [InlineData("1.0.0", "1.0.0", "none", 0)]
    [InlineData("1.0.0", "1.0.1", "patch", 30)]
    [InlineData("1.0.0", "1.2.0", "minor", 120)]
    [InlineData("1.0.0", "2.0.0", "major", 480)]
    [InlineData("1.0.0", "1.1.0-beta.1", "prerelease", 180)]
    [InlineData("2.0.0", "1.9.0", "downgrade", 300)]
    public void Classifies_transitions_and_computes_uncalibrated_integer_costs(string from, string to, string expectedClass, int expectedCost)
    {
        Assert.True(NuGetVersion.TryParse(from, out NuGetVersion? v0));
        Assert.True(NuGetVersion.TryParse(to, out NuGetVersion? v1));

        Assert.Equal(expectedClass, SemverChangeClass.Classify(v0!, v1!));
        Assert.Equal(expectedCost, EffortModel.CostMinutes(v0!, v1!));
    }

    [Fact]
    public void Parses_plan_section_and_license_allow_in_deprisk_toml()
    {
        string toml = """
            [plan]
            budget = "6h"
            solver = "greedy"
            pin = ["lib-x"]
            no_major = ["lib-y"]
            catalog = "data/catalog.json"

            [policy]
            license_allow = ["MIT", "Apache-2.0"]
            """;

        DepRiskConfig cfg = DepRiskConfig.Parse(toml);

        Assert.Equal(360, cfg.Plan.BudgetMinutes);
        Assert.Equal("greedy", cfg.Plan.Solver);
        Assert.Equal(new[] { "lib-x" }, cfg.Plan.Pin!.ToArray());
        Assert.Equal(new[] { "lib-y" }, cfg.Plan.NoMajor!.ToArray());
        Assert.Equal("data/catalog.json", cfg.Plan.Catalog);
        Assert.Equal(new[] { "MIT", "Apache-2.0" }, cfg.Policy.LicenseAllow!.ToArray());
    }
}
