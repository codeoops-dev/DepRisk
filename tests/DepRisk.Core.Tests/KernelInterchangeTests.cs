using DepRisk.Core.Planning;
using Xunit;

namespace DepRisk.Core.Tests;

/// <summary>Minimal integer-only kernel interchange format tests (ADR 0044).</summary>
public sealed class KernelInterchangeTests
{
    [Fact]
    public void Encode_is_deterministic_and_encodes_all_P1_to_P5_facts_as_integers()
    {
        OptimizeRequest req = new(
            OptimizeRequest.CurrentSchemaVersion,
            "nuget",
            BudgetMinutes: 120,
            RiskAversion: 0.3,
            CvarAlpha: 0.95,
            [
                new OptimizePackage("PkgB", "1.0.0", [
                    new OptimizeCandidate("1.0.0", 0, "MIT", [], new Dictionary<string, string>()),
                    new OptimizeCandidate("2.0.0", 30, "GPL-3.0", [], new Dictionary<string, string>()),
                ]),
                new OptimizePackage("PkgA", "1.0.0", [
                    new OptimizeCandidate("1.0.0", 0, "MIT", [], new Dictionary<string, string> { ["PkgB"] = "[1.0.0, 3.0.0)" }),
                    new OptimizeCandidate("2.0.0", 60, "MIT", ["ADV-1"], new Dictionary<string, string> { ["PkgB"] = "[2.0.0, 3.0.0)" }),
                ]),
            ],
            [
                new OptimizeAdvisory("ADV-1", "PkgA", 10.0),
            ]);

        OptimizeResult res = new(
            OptimizeResult.CurrentSchemaVersion,
            new PlanSolverInfo("milp-cvar", "0.3.0"),
            "optimal",
            new Dictionary<string, string> { ["PkgA"] = "2.0.0", ["PkgB"] = "2.0.0" },
            ["ADV-1"],
            90);

        PlanVerificationPolicy policy = new(
            PinnedPackages: new HashSet<string>(["PkgB"], StringComparer.OrdinalIgnoreCase),
            NoMajorPackages: new HashSet<string>(["PkgA"], StringComparer.OrdinalIgnoreCase),
            AllowedLicenses: new HashSet<string>(["MIT"], StringComparer.OrdinalIgnoreCase));

        string encoded1 = KernelInputEncoder.Encode(req, res, policy);
        string encoded2 = KernelInputEncoder.Encode(req, res, policy);

        Assert.Equal(encoded1, encoded2);
        Assert.Contains("KERNEL_INPUT 1", encoded1);
        Assert.Contains("COUNTS 2 1 1 2 1 1", encoded1);
        Assert.Contains("BUDGET 120 90", encoded1);
        // PkgA is pkg 1 (selected cand 2, not pinned); PkgB is pkg 2 (selected cand 2, pinned to cand 1)
        Assert.Contains("PKG 1 2 2 0", encoded1);
        Assert.Contains("PKG 2 2 2 1", encoded1);
        // DEP: PkgA cand 2 requires PkgB cand 2
        Assert.Contains("DEP 1 2 2 1 2", encoded1);
        // FORBID: PkgA cand 2 (no-major) and PkgB cand 2 (GPL-3.0 not in MIT allow-list)
        Assert.Contains("FORBID 1 2", encoded1);
        Assert.Contains("FORBID 2 2", encoded1);
        // FIX + CLAIM for ADV-1
        Assert.Contains("FIX 1 1 2", encoded1);
        Assert.Contains("CLAIM 1", encoded1);
        Assert.Contains("END", encoded1);
    }

    [Fact]
    public void Encode_marks_unknown_or_missing_selection_as_zero_for_P1_rejection()
    {
        OptimizeRequest req = new(
            OptimizeRequest.CurrentSchemaVersion,
            "nuget",
            BudgetMinutes: 60,
            RiskAversion: 0.3,
            CvarAlpha: 0.95,
            [
                new OptimizePackage("PkgA", "1.0.0", [
                    new OptimizeCandidate("1.0.0", 0, "MIT", [], new Dictionary<string, string>()),
                ]),
            ],
            []);

        OptimizeResult bad = new(
            OptimizeResult.CurrentSchemaVersion,
            new PlanSolverInfo("tampered", "0.1"),
            "optimal",
            new Dictionary<string, string> { ["PkgA"] = "9.9.9" },
            [],
            0);

        KernelInput input = KernelInputEncoder.Build(req, bad);
        Assert.Equal(0, input.Packages[0].SelectedCand);
    }

    [Fact]
    public void Encode_rejects_cost_exceeding_kernel_integer_bounds()
    {
        OptimizeRequest req = new(
            OptimizeRequest.CurrentSchemaVersion,
            "nuget",
            BudgetMinutes: KernelBounds.MaxCostMinutes + 1,
            RiskAversion: 0.3,
            CvarAlpha: 0.95,
            [],
            []);

        OptimizeResult res = new(
            OptimizeResult.CurrentSchemaVersion,
            new PlanSolverInfo("greedy", "0.3.0"),
            "feasible",
            new Dictionary<string, string>(),
            [],
            0);

        Assert.Throws<InvalidInputException>(() => KernelInputEncoder.Build(req, res));
    }

    [Fact]
    public void KernelOutputParser_parses_accept_reject_and_error()
    {
        PlanVerificationResult ok = KernelOutputParser.Parse("ACCEPT\n");
        Assert.True(ok.Accepted);
        Assert.Empty(ok.Violations);

        PlanVerificationResult rej = KernelOutputParser.Parse("REJECT P3 total cost 90 exceeds budget 60\nREJECT P5 claim 1 not fixed\n");
        Assert.False(rej.Accepted);
        Assert.Equal(2, rej.Violations.Count);
        Assert.Contains("P3 total cost 90 exceeds budget 60", rej.Violations[0]);

        Assert.Throws<InvalidInputException>(() => KernelOutputParser.Parse("ERROR malformed BUDGET line\n"));
        Assert.Throws<InvalidInputException>(() => KernelOutputParser.Parse("   \n"));
    }
}
