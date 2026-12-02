using DepRisk.Core;
using DepRisk.Core.Planning;
using DepRisk.Data.Planning;
using Xunit;

namespace DepRisk.Data.Tests;

/// <summary>Untrusted external optimizer adapter tests (ADR 0043).</summary>
public sealed class ExternalOptimizerTests
{
    private sealed class FakeOptimizerProcess(OptimizerRun run) : IOptimizerProcess
    {
        public string? LastRequestJson { get; private set; }

        public OptimizerRun Run(string executable, string requestJson, TimeSpan timeout)
        {
            LastRequestJson = requestJson;
            return run;
        }
    }

    private static OptimizeRequest SampleRequest() => new(
        OptimizeRequest.CurrentSchemaVersion,
        "nuget",
        BudgetMinutes: 60,
        RiskAversion: 0.3,
        CvarAlpha: 0.95,
        [
            new OptimizePackage("PkgA", "1.0.0", [
                new OptimizeCandidate("1.0.0", 0, "MIT", [], new Dictionary<string, string>()),
                new OptimizeCandidate("1.0.1", 60, "MIT", ["ADV-1"], new Dictionary<string, string>()),
            ]),
        ],
        [
            new OptimizeAdvisory("ADV-1", "PkgA", 10.0, [4.0, 16.0]),
        ]);

    [Fact]
    public void ExternalOptimizer_serializes_scenarios_and_parses_verified_result()
    {
        string validJson = """
            {
              "schemaVersion": 1,
              "solver": { "name": "highs-adapter", "version": "1.7.0" },
              "status": "optimal",
              "selected": { "PkgA": "1.0.1" },
              "claimedFixed": ["ADV-1"],
              "totalCostMinutes": 60
            }
            """;

        FakeOptimizerProcess fake = new(new OptimizerRun(0, validJson, string.Empty));
        ExternalOptimizer opt = new("fake-solver", fake, TimeSpan.FromSeconds(5));
        OptimizeRequest req = SampleRequest();

        OptimizeResult result = opt.Solve(req);

        Assert.NotNull(fake.LastRequestJson);
        Assert.Contains("\"scenarios\":[4,16]", fake.LastRequestJson);
        Assert.Equal("highs-adapter", result.Solver.Name);
        Assert.True(PlanVerifier.Verify(req, result).Accepted);
    }

    [Fact]
    public void ExternalOptimizer_tampered_result_is_caught_by_verifier()
    {
        // Untrusted solver lies about fixing ADV-1 while keeping PkgA at 1.0.0.
        string tamperedJson = """
            {
              "schemaVersion": 1,
              "solver": { "name": "tampered", "version": "0.1" },
              "status": "optimal",
              "selected": { "PkgA": "1.0.0" },
              "claimedFixed": ["ADV-1"],
              "totalCostMinutes": 0
            }
            """;

        FakeOptimizerProcess fake = new(new OptimizerRun(0, tamperedJson, string.Empty));
        ExternalOptimizer opt = new("fake-solver", fake, TimeSpan.FromSeconds(5));
        OptimizeRequest req = SampleRequest();

        OptimizeResult result = opt.Solve(req);
        PlanVerificationResult check = PlanVerifier.Verify(req, result);

        Assert.False(check.Accepted);
        Assert.Contains(check.Violations, v => v.StartsWith("P5:", StringComparison.Ordinal));
    }

    [Fact]
    public void ExternalOptimizer_nonzero_exit_throws_invalid_input()
    {
        FakeOptimizerProcess fake = new(new OptimizerRun(1, string.Empty, "solver crashed"));
        ExternalOptimizer opt = new("fake-solver", fake, TimeSpan.FromSeconds(5));

        InvalidInputException ex = Assert.Throws<InvalidInputException>(() => opt.Solve(SampleRequest()));
        Assert.Contains("exited with code 1", ex.Message);
    }
}
