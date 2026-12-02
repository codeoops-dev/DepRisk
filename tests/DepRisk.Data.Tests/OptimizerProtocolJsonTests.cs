using DepRisk.Core;
using DepRisk.Core.Planning;
using DepRisk.Data.Planning;
using Xunit;

namespace DepRisk.Data.Tests;

/// <summary>ADR 0041: strict serialization and parsing of <c>optimize-request.v1</c> and <c>optimize-result.v1</c>.</summary>
public sealed class OptimizerProtocolJsonTests
{
    [Fact]
    public void Serializes_request_and_parses_result()
    {
        OptimizeRequest req = new(
            1,
            "nuget",
            360,
            0.3,
            0.95,
            [new OptimizePackage("PkgA", "1.0.0", [new OptimizeCandidate("1.0.0", 0, "MIT", [], new Dictionary<string, string>())])],
            [new OptimizeAdvisory("ADV-1", "PkgA", 4.5)]);

        string reqJson = OptimizerProtocolJson.SerializeRequest(req);
        Assert.Contains("\"schemaVersion\":1", reqJson);
        Assert.Contains("\"budgetMinutes\":360", reqJson);

        string resJson = """
            {"schemaVersion":1,"solver":{"name":"greedy-baseline","version":"0.2.0-alpha.2"},"status":"feasible","selected":{"PkgA":"1.0.0"},"claimedFixed":[],"totalCostMinutes":0}
            """;

        OptimizeResult parsed = OptimizerProtocolJson.ParseResult(resJson);
        Assert.Equal("greedy-baseline", parsed.Solver.Name);
        Assert.Equal("feasible", parsed.Status);
        Assert.Equal("1.0.0", parsed.Selected["PkgA"]);
        Assert.Equal(0, parsed.TotalCostMinutes);
    }

    [Fact]
    public void Rejects_invalid_optimizer_results()
    {
        Assert.Throws<InvalidInputException>(() => OptimizerProtocolJson.ParseResult("{}"));
        Assert.Throws<InvalidInputException>(() => OptimizerProtocolJson.ParseResult("""{"schemaVersion":2,"solver":{"name":"a","version":"1"},"status":"feasible","selected":{},"claimedFixed":[],"totalCostMinutes":0}"""));
        Assert.Throws<InvalidInputException>(() => OptimizerProtocolJson.ParseResult("""{"schemaVersion":1,"solver":{"name":"a","version":"1"},"status":"bogus","selected":{},"claimedFixed":[],"totalCostMinutes":0}"""));
    }
}
