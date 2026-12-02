using System.Text;
using DepRisk.Core;
using DepRisk.Core.Model;
using DepRisk.Core.Planning;
using DepRisk.Data.Planning;
using Xunit;

namespace DepRisk.Data.Tests;

/// <summary>ADR 0040: <c>plan.v1</c> deterministic serialization and strict parsing.</summary>
public sealed class PlanJsonTests
{
    private static string Sha(char c) => new(c, 64);

    [Fact]
    public void Round_trips_plan_v1_deterministically()
    {
        RemediationPlan plan = new(
            RemediationPlan.CurrentSchemaVersion,
            new ToolInfo("deprisk", "0.2.0-alpha.2"),
            "nuget",
            new PlanSolverInfo("greedy-baseline", "0.2.0-alpha.2"),
            EffortModel.UncalibratedLabel,
            new PlanInputDigests(Sha('a'), Sha('b'), Sha('c'), Sha('d')),
            new PlanParameters(360, 5000, "42", 0.3, 0.95),
            [
                new PlanPackageChange("Newtonsoft.Json", "12.0.1", "13.0.1", SemverChangeClass.Major, 480),
            ],
            ["GHSA-1"],
            new PlanSummary(1, 480, 360, 2, 1));

        string json1 = PlanJson.Serialize(plan);
        RemediationPlan parsed = PlanJson.Parse(Encoding.UTF8.GetBytes(json1));
        string json2 = PlanJson.Serialize(parsed);

        Assert.Equal(json1, json2);
        Assert.Equal("Newtonsoft.Json", parsed.Changes[0].Package);
        Assert.Equal(480, parsed.Changes[0].CostMinutes);
    }

    [Fact]
    public void Rejects_unknown_schema_version_or_extra_property()
    {
        Assert.Throws<InvalidInputException>(() =>
            PlanJson.Parse(Encoding.UTF8.GetBytes("{\"schemaVersion\":2}")));
        Assert.Throws<InvalidInputException>(() =>
            PlanJson.Parse(Encoding.UTF8.GetBytes("{\"schemaVersion\":1,\"bogus\":true}")));
    }
}
