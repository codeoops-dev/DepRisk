using DepRisk.Core.Planning;
using Xunit;

namespace DepRisk.Core.Tests;

/// <summary>ADR 0041: solver-free greedy baseline and independent P1–P5 plan verifier.</summary>
public sealed class GreedyAndVerifierTests
{
    private static OptimizeRequest SampleRequest(int budgetMinutes = 150) =>
        new(
            OptimizeRequest.CurrentSchemaVersion,
            "nuget",
            budgetMinutes,
            0.3,
            0.95,
            [
                new OptimizePackage("PkgA", "1.0.0", [
                    new OptimizeCandidate("1.0.0", 0, "MIT", [], new Dictionary<string, string> { ["PkgB"] = "[1.0.0, 2.0.0)" }),
                    new OptimizeCandidate("1.0.1", 30, "MIT", ["ADV-A"], new Dictionary<string, string> { ["PkgB"] = "[1.0.0, 2.0.0)" }),
                ]),
                new OptimizePackage("PkgB", "1.0.0", [
                    new OptimizeCandidate("1.0.0", 0, "MIT", [], new Dictionary<string, string>()),
                    new OptimizeCandidate("1.1.0", 120, "MIT", ["ADV-B"], new Dictionary<string, string>()),
                    new OptimizeCandidate("2.0.0", 480, "MIT", ["ADV-B"], new Dictionary<string, string>()),
                ]),
            ],
            [
                new OptimizeAdvisory("ADV-A", "PkgA", 5.0),
                new OptimizeAdvisory("ADV-B", "PkgB", 8.0),
            ]);

    [Fact]
    public void Greedy_picks_highest_risk_reduction_per_minute_within_budget_and_passes_verifier()
    {
        OptimizeRequest req = SampleRequest(budgetMinutes: 150);
        OptimizeResult res = new GreedyOptimizer("0.2.0-alpha.2").Solve(req);

        Assert.Equal("feasible", res.Status);
        Assert.Equal("1.0.1", res.Selected["PkgA"]);
        Assert.Equal("1.1.0", res.Selected["PkgB"]);
        Assert.Equal(150, res.TotalCostMinutes);
        Assert.Equal(new[] { "ADV-A", "ADV-B" }, res.ClaimedFixed.ToArray());

        PlanVerificationResult check = PlanVerifier.Verify(req, res);
        Assert.True(check.Accepted, string.Join("; ", check.Violations));
    }

    [Fact]
    public void Greedy_respects_tight_budget_and_dependency_constraints()
    {
        // Tight budget (60m): only PkgA (30m) fits; PkgB (120m) does not.
        OptimizeRequest tight = SampleRequest(budgetMinutes: 60);
        OptimizeResult tightRes = new GreedyOptimizer("0.2.0-alpha.2").Solve(tight);
        Assert.Equal("1.0.1", tightRes.Selected["PkgA"]);
        Assert.Equal("1.0.0", tightRes.Selected["PkgB"]);
        Assert.Equal(30, tightRes.TotalCostMinutes);
        Assert.True(PlanVerifier.Verify(tight, tightRes).Accepted);

        // Even with huge budget, PkgB 2.0.0 violates PkgA's [1.0.0, 2.0.0) range, so greedy picks 1.1.0 instead.
        OptimizeRequest huge = SampleRequest(budgetMinutes: 1000);
        OptimizeResult hugeRes = new GreedyOptimizer("0.2.0-alpha.2").Solve(huge);
        Assert.Equal("1.1.0", hugeRes.Selected["PkgB"]);
        Assert.True(PlanVerifier.Verify(huge, hugeRes).Accepted);
    }

    [Fact]
    public void Verifier_catches_P1_P2_P3_P4_and_P5_violations()
    {
        OptimizeRequest req = SampleRequest(budgetMinutes: 150);

        // P1: unknown version not in candidate set
        OptimizeResult badP1 = new(1, new("fake", "1"), "feasible",
            new Dictionary<string, string> { ["PkgA"] = "9.9.9", ["PkgB"] = "1.0.0" }, [], 0);
        Assert.Contains(PlanVerifier.Verify(req, badP1).Violations, v => v.StartsWith("P1:"));

        // P2: PkgB 2.0.0 violates PkgA [1.0.0, 2.0.0)
        OptimizeResult badP2 = new(1, new("fake", "1"), "feasible",
            new Dictionary<string, string> { ["PkgA"] = "1.0.0", ["PkgB"] = "2.0.0" }, ["ADV-B"], 480);
        Assert.Contains(PlanVerifier.Verify(SampleRequest(600), badP2).Violations, v => v.StartsWith("P2:"));

        // P3: budget exceeded / wrong totalCostMinutes
        OptimizeResult badP3 = new(1, new("fake", "1"), "feasible",
            new Dictionary<string, string> { ["PkgA"] = "1.0.1", ["PkgB"] = "1.1.0" }, ["ADV-A", "ADV-B"], 150);
        Assert.Contains(PlanVerifier.Verify(SampleRequest(100), badP3).Violations, v => v.StartsWith("P3:"));

        // P4: pinned package changed
        PlanVerificationPolicy pinned = new(
            new HashSet<string>(StringComparer.OrdinalIgnoreCase) { "PkgA" },
            new HashSet<string>(StringComparer.OrdinalIgnoreCase),
            null);
        OptimizeResult badP4 = new(1, new("fake", "1"), "feasible",
            new Dictionary<string, string> { ["PkgA"] = "1.0.1", ["PkgB"] = "1.0.0" }, ["ADV-A"], 30);
        Assert.Contains(PlanVerifier.Verify(req, badP4, pinned).Violations, v => v.StartsWith("P4:"));

        // P5: false fix claim
        OptimizeResult badP5 = new(1, new("fake", "1"), "feasible",
            new Dictionary<string, string> { ["PkgA"] = "1.0.0", ["PkgB"] = "1.0.0" }, ["ADV-A"], 0);
        Assert.Contains(PlanVerifier.Verify(req, badP5).Violations, v => v.StartsWith("P5:"));
    }
}
