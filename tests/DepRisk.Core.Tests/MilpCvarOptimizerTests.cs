using DepRisk.Core.Planning;
using Xunit;

namespace DepRisk.Core.Tests;

/// <summary>Exact CVaR objective, CPLEX LP writer, and MilpCvarOptimizer tests (ADR 0043).</summary>
public sealed class MilpCvarOptimizerTests
{
    [Fact]
    public void CvarObjective_matches_exact_rockafellar_uryasev_empirical_tail()
    {
        // 4 scenarios: [10, 4, 2, 0], mean = 4.0
        // alpha = 0.75 => q = 1 => CVaR = 10.0
        CvarEvaluation e1 = CvarObjective.EvaluateLosses([2, 10, 0, 4], riskAversion: 0.5, cvarAlpha: 0.75);
        Assert.Equal(4.0, e1.ExpectedLoss, 6);
        Assert.Equal(10.0, e1.CvarLoss, 6);
        Assert.Equal(7.0, e1.CombinedObjective, 6);

        // alpha = 0.625 => q = 1.5 => CVaR = (10 + 0.5 * 4) / 1.5 = 8.0
        CvarEvaluation e2 = CvarObjective.EvaluateLosses([2, 10, 0, 4], riskAversion: 1.0, cvarAlpha: 0.625);
        Assert.Equal(8.0, e2.CvarLoss, 6);
        Assert.Equal(8.0, e2.CombinedObjective, 6);
    }

    [Fact]
    public void MilpCvarOptimizer_prefers_tail_risk_fix_over_greedy_mean_when_risk_aversion_is_high()
    {
        // Budget = 60m: can fix EITHER PkgA (60m) OR PkgB (60m), not both.
        // ADV-A (PkgA): 10 scenarios -> [0,0,0,0,0,0,0,0,0, 100] -> mean = 10, CVaR_0.9 = 100
        // ADV-B (PkgB): 10 scenarios -> [15,15,15,15,15,15,15,15,15, 15] -> mean = 15, CVaR_0.9 = 15
        // Greedy maximizes weight (mean): picks PkgB (saves 15 mean, leaves 100 tail!).
        // MILP+CVaR with rho = 0.9, alpha = 0.9 minimizes 0.1*E + 0.9*CVaR:
        //   Fix A -> remaining B: E = 15, CVaR = 15 => obj = 15.0
        //   Fix B -> remaining A: E = 10, CVaR = 100 => obj = 91.0
        // So MILP+CVaR MUST pick PkgA!
        OptimizeRequest req = new(
            OptimizeRequest.CurrentSchemaVersion,
            "nuget",
            BudgetMinutes: 60,
            RiskAversion: 0.9,
            CvarAlpha: 0.9,
            [
                new OptimizePackage("PkgA", "1.0.0", [
                    new OptimizeCandidate("1.0.0", 0, "MIT", [], new Dictionary<string, string>()),
                    new OptimizeCandidate("1.0.1", 60, "MIT", ["ADV-A"], new Dictionary<string, string>()),
                ]),
                new OptimizePackage("PkgB", "1.0.0", [
                    new OptimizeCandidate("1.0.0", 0, "MIT", [], new Dictionary<string, string>()),
                    new OptimizeCandidate("1.0.1", 60, "MIT", ["ADV-B"], new Dictionary<string, string>()),
                ]),
            ],
            [
                new OptimizeAdvisory("ADV-A", "PkgA", 10.0, [0, 0, 0, 0, 0, 0, 0, 0, 0, 100]),
                new OptimizeAdvisory("ADV-B", "PkgB", 15.0, [15, 15, 15, 15, 15, 15, 15, 15, 15, 15]),
            ]);

        OptimizeResult greedy = new GreedyOptimizer("0.3.0").Solve(req);
        OptimizeResult milp = new MilpCvarOptimizer("0.3.0").Solve(req);

        Assert.Equal("1.0.1", greedy.Selected["PkgB"]);
        Assert.Equal("1.0.0", greedy.Selected["PkgA"]);

        Assert.Equal("optimal", milp.Status);
        Assert.Equal("milp-cvar", milp.Solver.Name);
        Assert.Equal("1.0.1", milp.Selected["PkgA"]);
        Assert.Equal("1.0.0", milp.Selected["PkgB"]);
        Assert.True(PlanVerifier.Verify(req, milp).Accepted);
    }

    [Fact]
    public void MilpCvarOptimizer_solves_coupled_dependency_upgrade_that_single_step_greedy_misses()
    {
        // PkgA 1.0.0 -> 2.0.0 fixes ADV-A (weight 100) and requires PkgB >= 2.0.0.
        // PkgB 1.0.0 -> 2.0.0 fixes nothing itself, costs 30m.
        // Single-step greedy cannot upgrade PkgA alone (violates PkgB < 2.0.0) and won't upgrade PkgB alone (0 gain).
        // Exact MILP+CVaR finds the coupled upgrade (PkgA 2.0.0 + PkgB 2.0.0, total 90m <= 120m).
        OptimizeRequest req = new(
            OptimizeRequest.CurrentSchemaVersion,
            "nuget",
            BudgetMinutes: 120,
            RiskAversion: 0.3,
            CvarAlpha: 0.95,
            [
                new OptimizePackage("PkgA", "1.0.0", [
                    new OptimizeCandidate("1.0.0", 0, "MIT", [], new Dictionary<string, string> { ["PkgB"] = "[1.0.0, 3.0.0)" }),
                    new OptimizeCandidate("2.0.0", 60, "MIT", ["ADV-A"], new Dictionary<string, string> { ["PkgB"] = "[2.0.0, 3.0.0)" }),
                ]),
                new OptimizePackage("PkgB", "1.0.0", [
                    new OptimizeCandidate("1.0.0", 0, "MIT", [], new Dictionary<string, string>()),
                    new OptimizeCandidate("2.0.0", 30, "MIT", [], new Dictionary<string, string>()),
                ]),
            ],
            [
                new OptimizeAdvisory("ADV-A", "PkgA", 100.0),
            ]);

        OptimizeResult greedy = new GreedyOptimizer("0.3.0").Solve(req);
        OptimizeResult milp = new MilpCvarOptimizer("0.3.0").Solve(req);

        Assert.Empty(greedy.ClaimedFixed);
        Assert.Equal("optimal", milp.Status);
        Assert.Equal("2.0.0", milp.Selected["PkgA"]);
        Assert.Equal("2.0.0", milp.Selected["PkgB"]);
        Assert.Equal(90, milp.TotalCostMinutes);
        Assert.Single(milp.ClaimedFixed);
        Assert.True(PlanVerifier.Verify(req, milp).Accepted);
    }

    [Fact]
    public void MilpCvarLpWriter_emits_standard_cplex_lp_with_all_sections()
    {
        OptimizeRequest req = new(
            OptimizeRequest.CurrentSchemaVersion,
            "nuget",
            BudgetMinutes: 120,
            RiskAversion: 0.3,
            CvarAlpha: 0.95,
            [
                new OptimizePackage("PkgA", "1.0.0", [
                    new OptimizeCandidate("1.0.0", 0, "MIT", [], new Dictionary<string, string>()),
                    new OptimizeCandidate("2.0.0", 60, "MIT", ["ADV-A"], new Dictionary<string, string> { ["PkgB"] = "[2.0.0, )" }),
                ]),
                new OptimizePackage("PkgB", "1.0.0", [
                    new OptimizeCandidate("1.0.0", 0, "MIT", [], new Dictionary<string, string>()),
                    new OptimizeCandidate("2.0.0", 30, "MIT", [], new Dictionary<string, string>()),
                ]),
            ],
            [
                new OptimizeAdvisory("ADV-A", "PkgA", 10.0, [5.0, 15.0]),
            ]);

        string lp = MilpCvarLpWriter.Write(req);

        Assert.Contains("Minimize", lp);
        Assert.Contains("Subject To", lp);
        Assert.Contains("one_0:", lp);
        Assert.Contains("budget:", lp);
        Assert.Contains("dep_0:", lp);
        Assert.Contains("cvar_0:", lp);
        Assert.Contains("cvar_1:", lp);
        Assert.Contains("eta free", lp);
        Assert.Contains("Binary", lp);
        Assert.Contains("End", lp);
    }
}
