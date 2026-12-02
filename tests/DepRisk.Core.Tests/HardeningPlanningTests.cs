using DepRisk.Core.Model;
using DepRisk.Core.Planning;
using DepRisk.Core.Policy;
using Xunit;

namespace DepRisk.Core.Tests;

/// <summary>
/// Hardening &amp; stress tests for v0.3/v0.4/v1.0 planning, CVaR optimization, P1–P5 verification,
/// SPARK kernel encoding, and calibrated risk-quantile policy expressions (S46).
/// </summary>
public sealed class HardeningPlanningTests
{
    [Fact]
    public void MilpCvarOptimizer_matches_exact_brute_force_oracle_across_25_random_instances()
    {
        Random rng = new(20261203);
        double[] rhos = [0.0, 0.3, 0.7, 1.0];
        double[] alphas = [0.5, 0.75, 0.875];

        for (int trial = 0; trial < 25; trial++)
        {
            int pkgCount = 4;
            int scenarioCount = 8;
            double rho = rhos[trial % rhos.Length];
            double alpha = alphas[trial % alphas.Length];
            int budget = rng.Next(40, 180);

            List<OptimizePackage> packages = [];
            List<OptimizeAdvisory> advisories = [];

            for (int p = 0; p < pkgCount; p++)
            {
                string pkgId = $"Pkg{p}";
                string advId = $"ADV-{p}";

                // Generate a tail-heavy or uniform scenario vector
                double[] scen = new double[scenarioCount];
                double sum = 0;
                for (int s = 0; s < scenarioCount; s++)
                {
                    double val = (s == scenarioCount - 1 && (p + trial) % 2 == 0)
                        ? rng.Next(30, 100)
                        : rng.Next(0, 15);
                    scen[s] = val;
                    sum += val;
                }

                advisories.Add(new OptimizeAdvisory(advId, pkgId, sum / scenarioCount, scen));

                // Candidate 0: current version (1.0.0, cost 0)
                // Candidate 1: minor fix (1.1.0, cost 20..70, fixes advId, optionally requires Pkg(p+1) >= 1.1.0)
                // Candidate 2: major fix (2.0.0, cost 60..130, fixes advId, no extra dep restriction)
                Dictionary<string, string> dep1 = new(StringComparer.OrdinalIgnoreCase);
                if (p + 1 < pkgCount && rng.NextDouble() < 0.45)
                {
                    dep1[$"Pkg{p + 1}"] = "[1.1.0, 3.0.0)";
                }

                List<OptimizeCandidate> cands =
                [
                    new OptimizeCandidate("1.0.0", 0, "MIT", [], new Dictionary<string, string>()),
                    new OptimizeCandidate("1.1.0", rng.Next(20, 75), "MIT", [advId], dep1),
                    new OptimizeCandidate("2.0.0", rng.Next(65, 130), "MIT", [advId], new Dictionary<string, string>()),
                ];

                packages.Add(new OptimizePackage(pkgId, "1.0.0", cands));
            }

            OptimizeRequest req = new(
                OptimizeRequest.CurrentSchemaVersion,
                "nuget",
                budget,
                rho,
                alpha,
                packages,
                advisories);

            // Brute-force enumerate all 3^4 = 81 assignments to find the exact global optimum.
            double oracleBestObj = double.PositiveInfinity;
            int oracleBestCost = int.MaxValue;
            int[] idx = new int[pkgCount];

            void Enumerate(int d)
            {
                if (d == pkgCount)
                {
                    Dictionary<string, string> sel = new(StringComparer.OrdinalIgnoreCase);
                    HashSet<string> fixedSet = new(StringComparer.OrdinalIgnoreCase);
                    int cost = 0;

                    for (int i = 0; i < pkgCount; i++)
                    {
                        OptimizeCandidate c = packages[i].Candidates[idx[i]];
                        sel[packages[i].Id] = c.Version;
                        cost += c.CostMinutes;
                        foreach (string a in c.FixedAdvisories)
                        {
                            fixedSet.Add(a);
                        }
                    }

                    OptimizeResult candRes = new(
                        OptimizeResult.CurrentSchemaVersion,
                        new PlanSolverInfo("oracle", "1"),
                        "optimal",
                        sel,
                        fixedSet.OrderBy(x => x, StringComparer.Ordinal).ToList(),
                        cost);

                    if (!PlanVerifier.Verify(req, candRes).Accepted)
                    {
                        return;
                    }

                    double obj = CvarObjective.Evaluate(req, fixedSet).CombinedObjective;
                    if (obj < oracleBestObj - 1e-12 || (Math.Abs(obj - oracleBestObj) <= 1e-12 && cost < oracleBestCost))
                    {
                        oracleBestObj = obj;
                        oracleBestCost = cost;
                    }

                    return;
                }

                for (int c = 0; c < packages[d].Candidates.Count; c++)
                {
                    idx[d] = c;
                    Enumerate(d + 1);
                }
            }

            Enumerate(0);

            OptimizeResult milp = new MilpCvarOptimizer("1.0.0").Solve(req);
            OptimizeResult greedy = new GreedyOptimizer("1.0.0").Solve(req);

            Assert.Equal("optimal", milp.Status);
            Assert.True(PlanVerifier.Verify(req, milp).Accepted, $"Trial {trial}: MILP result failed PlanVerifier");
            Assert.True(PlanVerifier.Verify(req, greedy).Accepted, $"Trial {trial}: Greedy result failed PlanVerifier");

            double milpObj = CvarObjective.Evaluate(req, new HashSet<string>(milp.ClaimedFixed, StringComparer.OrdinalIgnoreCase)).CombinedObjective;
            double greedyObj = CvarObjective.Evaluate(req, new HashSet<string>(greedy.ClaimedFixed, StringComparer.OrdinalIgnoreCase)).CombinedObjective;

            Assert.Equal(oracleBestObj, milpObj, 6);
            Assert.True(milpObj <= greedyObj + 1e-9, $"Trial {trial}: MILP ({milpObj}) worse than Greedy ({greedyObj})");
        }
    }

    [Fact]
    public void MilpCvarOptimizer_and_KernelInputEncoder_are_invariant_to_input_ordering()
    {
        OptimizePackage pkgA = new("PkgA", "1.0.0", [
            new OptimizeCandidate("1.0.0", 0, "MIT", [], new Dictionary<string, string>()),
            new OptimizeCandidate("1.1.0", 30, "MIT", ["ADV-A"], new Dictionary<string, string> { ["PkgB"] = "[1.1.0, 2.0.0)" }),
        ]);
        OptimizePackage pkgB = new("PkgB", "1.0.0", [
            new OptimizeCandidate("1.0.0", 0, "MIT", [], new Dictionary<string, string>()),
            new OptimizeCandidate("1.1.0", 20, "MIT", ["ADV-B"], new Dictionary<string, string>()),
        ]);

        OptimizeRequest req1 = new(1, "nuget", 60, 0.5, 0.9, [pkgA, pkgB],
            [new OptimizeAdvisory("ADV-A", "PkgA", 20, [10, 30]), new OptimizeAdvisory("ADV-B", "PkgB", 5, [5, 5])]);
        OptimizeRequest req2 = new(1, "nuget", 60, 0.5, 0.9, [pkgB, pkgA],
            [new OptimizeAdvisory("ADV-B", "PkgB", 5, [5, 5]), new OptimizeAdvisory("ADV-A", "PkgA", 20, [10, 30])]);

        OptimizeResult r1 = new MilpCvarOptimizer("1.0.0").Solve(req1);
        OptimizeResult r2 = new MilpCvarOptimizer("1.0.0").Solve(req2);

        Assert.Equal(r1.TotalCostMinutes, r2.TotalCostMinutes);
        Assert.Equal(r1.ClaimedFixed, r2.ClaimedFixed);
        Assert.Equal(KernelInputEncoder.Encode(req1, r1), KernelInputEncoder.Encode(req2, r2));
    }

    [Fact]
    public void PlanVerifier_and_KernelInputEncoder_detect_every_P0_to_P5_violation()
    {
        OptimizeRequest req = new(1, "nuget", 100, 0.3, 0.95,
            [
                new OptimizePackage("PkgA", "1.0.0", [
                    new OptimizeCandidate("1.0.0", 0, "MIT", [], new Dictionary<string, string>()),
                    new OptimizeCandidate("2.0.0", 60, "GPL-3.0", ["ADV-1"], new Dictionary<string, string> { ["PkgB"] = "[2.0.0, 3.0.0)" }),
                ]),
                new OptimizePackage("PkgB", "1.0.0", [
                    new OptimizeCandidate("1.0.0", 0, "MIT", [], new Dictionary<string, string>()),
                    new OptimizeCandidate("2.0.0", 50, "MIT", [], new Dictionary<string, string>()),
                ]),
            ],
            [new OptimizeAdvisory("ADV-1", "PkgA", 10.0)]);

        // P0: infeasible
        OptimizeResult rP0 = new(1, new PlanSolverInfo("s", "1"), "infeasible", new Dictionary<string, string>(), [], 0);
        Assert.False(PlanVerifier.Verify(req, rP0).Accepted);
        Assert.Equal(0, KernelInputEncoder.Build(req, rP0).Packages[0].SelectedCand);

        // P1: unknown package
        OptimizeResult rP1Unknown = new(1, new PlanSolverInfo("s", "1"), "optimal",
            new Dictionary<string, string> { ["PkgA"] = "1.0.0", ["PkgB"] = "1.0.0", ["Ghost"] = "1.0.0" }, [], 0);
        Assert.Contains(PlanVerifier.Verify(req, rP1Unknown).Violations, v => v.StartsWith("P1:", StringComparison.Ordinal));
        Assert.Equal(0, KernelInputEncoder.Build(req, rP1Unknown).Packages[0].SelectedCand);

        // P2: dependency violation (PkgA 2.0.0 with PkgB 1.0.0)
        OptimizeResult rP2 = new(1, new PlanSolverInfo("s", "1"), "optimal",
            new Dictionary<string, string> { ["PkgA"] = "2.0.0", ["PkgB"] = "1.0.0" }, ["ADV-1"], 60);
        Assert.Contains(PlanVerifier.Verify(req, rP2).Violations, v => v.StartsWith("P2:", StringComparison.Ordinal));
        Assert.Single(KernelInputEncoder.Build(req, rP2).DepRules);

        // P3: budget exceeded (60 + 50 = 110 > 100) AND reported cost mismatch
        OptimizeResult rP3 = new(1, new PlanSolverInfo("s", "1"), "optimal",
            new Dictionary<string, string> { ["PkgA"] = "2.0.0", ["PkgB"] = "2.0.0" }, ["ADV-1"], 90);
        PlanVerificationResult vP3 = PlanVerifier.Verify(req, rP3);
        Assert.Contains(vP3.Violations, v => v.StartsWith("P3:", StringComparison.Ordinal));

        // P4: pin + no-major + disallowed license
        PlanVerificationPolicy strictPol = new(
            new HashSet<string>(["PkgB"], StringComparer.OrdinalIgnoreCase),
            new HashSet<string>(["PkgA"], StringComparer.OrdinalIgnoreCase),
            new HashSet<string>(["MIT"], StringComparer.OrdinalIgnoreCase));
        PlanVerificationResult vP4 = PlanVerifier.Verify(req, rP3, strictPol);
        Assert.Contains(vP4.Violations, v => v.StartsWith("P4:", StringComparison.Ordinal));
        KernelInput kiP4 = KernelInputEncoder.Build(req, rP3, strictPol);
        Assert.NotEmpty(kiP4.Forbidden);
        Assert.True(kiP4.Packages[1].PinnedCand > 0);

        // P5: bogus fix claim while staying at 1.0.0
        OptimizeResult rP5 = new(1, new PlanSolverInfo("s", "1"), "optimal",
            new Dictionary<string, string> { ["PkgA"] = "1.0.0", ["PkgB"] = "1.0.0" }, ["ADV-1"], 0);
        Assert.Contains(PlanVerifier.Verify(req, rP5).Violations, v => v.StartsWith("P5:", StringComparison.Ordinal));
    }

    [Theory]
    [InlineData("risk-mean>=0.5", true)]
    [InlineData("risk-p50>=0.25", true)]
    [InlineData("risk-p90>0.7", true)]
    [InlineData("risk-p95>=0.8", true)]
    [InlineData("risk-cvar95>=0.9", true)]
    [InlineData("kev&risk-cvar95>=0.1", true)]
    [InlineData("risk-cvar95>=-1", false)]
    [InlineData("risk-p99>=0.5", false)]
    public void PolicyExpression_parses_calibrated_risk_quantile_terms_strictly(string expr, bool expectedValid)
    {
        bool ok = PolicyExpression.TryParse(expr, out PolicyExpression? parsed, out _);
        Assert.Equal(expectedValid, ok);

        if (expectedValid)
        {
            Assert.NotNull(parsed);
            Assert.True(parsed!.UsesRiskQuantiles);
        }
    }
}
