using DepRisk.Core.Model;
using DepRisk.Core.Planning;
using DepRisk.Data.Planning;
using Xunit;

namespace DepRisk.Data.Tests;

/// <summary>VerifyPlanService and IKernelProcess adapter tests (ADR 0046).</summary>
public sealed class VerifyPlanServiceTests : IDisposable
{
    private readonly string _root = Path.Combine(Path.GetTempPath(), "deprisk-verify-" + Guid.NewGuid().ToString("N"));

    public VerifyPlanServiceTests() => Directory.CreateDirectory(_root);

    public void Dispose() => Directory.Delete(_root, recursive: true);

    private sealed class FakeKernelProcess(KernelRun run) : IKernelProcess
    {
        public string? LastInput { get; private set; }

        public KernelRun Run(string executable, string kernelInput, TimeSpan timeout)
        {
            LastInput = kernelInput;
            return run;
        }
    }

    private (string Proj, string Osv, string Catalog, string Plan) Setup()
    {
        string proj = Path.Combine(_root, "proj");
        string osv = Path.Combine(_root, "osv");
        Directory.CreateDirectory(proj);
        Directory.CreateDirectory(osv);

        File.WriteAllText(Path.Combine(proj, "project.assets.json"), NpmFixtures.ReadReach("assets/project.assets.json"));
        File.WriteAllText(Path.Combine(osv, "DEPRISK-EXAMPLE-0001.json"), NpmFixtures.ReadReach("osv/DEPRISK-EXAMPLE-0001.json"));

        string catalog = Path.Combine(_root, "catalog.json");
        File.WriteAllText(
            catalog,
            """
            {
              "schemaVersion": 1,
              "ecosystem": "nuget",
              "source": "test",
              "packages": [
                {
                  "id": "Newtonsoft.Json",
                  "versions": [
                    { "version": "12.0.1", "license": "MIT", "dependencies": {} },
                    { "version": "13.0.1", "license": "MIT", "dependencies": {} }
                  ]
                }
              ]
            }
            """);

        string plan = Path.Combine(_root, "plan.json");
        string zeroHash = new('0', 64);
        RemediationPlan samplePlan = new(
            RemediationPlan.CurrentSchemaVersion,
            new ToolInfo("deprisk", "0.4.0"),
            "nuget",
            new PlanSolverInfo("milp-cvar", "0.4.0"),
            EffortModel.UncalibratedLabel,
            new PlanInputDigests(zeroHash, zeroHash, zeroHash, zeroHash),
            new PlanParameters(600, 0, "0", 0.3, 0.95),
            [new PlanPackageChange("Newtonsoft.Json", "12.0.1", "13.0.1", "major", 480)],
            ["DEPRISK-EXAMPLE-0001"],
            new PlanSummary(1, 480, 600, 1, 1));
        File.WriteAllText(plan, PlanJson.Serialize(samplePlan));

        return (proj, osv, catalog, plan);
    }

    [Fact]
    public void Verify_with_spark_kernel_reports_spark_kind_and_P1_to_P6()
    {
        (string proj, string osv, string catalog, string plan) = Setup();
        FakeKernelProcess fake = new(new KernelRun(0, "ACCEPT\n", string.Empty));

        VerifyPlanOutcome outcome = VerifyPlanService.Run(
            new VerifyPlanOptions(plan, proj, osv, catalog, null, false, null,
                new HashSet<string>(StringComparer.OrdinalIgnoreCase),
                new HashSet<string>(StringComparer.OrdinalIgnoreCase),
                null, KernelExecutable: "deprisk-kernel"),
            new ToolInfo("deprisk", "0.4.0"),
            fake);

        Assert.True(outcome.Verdict.Accepted);
        Assert.Equal(KernelVerdict.KindSparkKernel, outcome.Verdict.Verifier.Kind);
        Assert.Contains("P6", outcome.Verdict.PropertiesChecked);
        Assert.NotNull(fake.LastInput);
        Assert.Contains("KERNEL_INPUT 1", fake.LastInput);
        Assert.Contains("BUDGET 600 480", fake.LastInput);

        string json = KernelVerdictJson.Serialize(outcome.Verdict);
        Assert.Contains("\"kind\": \"spark-kernel\"", json);
    }

    [Fact]
    public void Verify_without_kernel_uses_csharp_reference_and_does_not_claim_P6()
    {
        (string proj, string osv, string catalog, string plan) = Setup();

        VerifyPlanOutcome outcome = VerifyPlanService.Run(
            new VerifyPlanOptions(plan, proj, osv, catalog, null, false, null,
                new HashSet<string>(StringComparer.OrdinalIgnoreCase),
                new HashSet<string>(StringComparer.OrdinalIgnoreCase),
                null),
            new ToolInfo("deprisk", "0.4.0"));

        Assert.True(outcome.Verdict.Accepted);
        Assert.Equal(KernelVerdict.KindCSharpReference, outcome.Verdict.Verifier.Kind);
        Assert.DoesNotContain("P6", outcome.Verdict.PropertiesChecked);
    }

    [Fact]
    public void Verify_with_spark_kernel_reject_returns_unaccepted_verdict()
    {
        (string proj, string osv, string catalog, string plan) = Setup();
        FakeKernelProcess fake = new(new KernelRun(2, "REJECT P3 computed cost 480 failed reported/budget check\n", string.Empty));

        VerifyPlanOutcome outcome = VerifyPlanService.Run(
            new VerifyPlanOptions(plan, proj, osv, catalog, null, false, BudgetMinutes: 60,
                new HashSet<string>(StringComparer.OrdinalIgnoreCase),
                new HashSet<string>(StringComparer.OrdinalIgnoreCase),
                null, KernelExecutable: "deprisk-kernel"),
            new ToolInfo("deprisk", "0.4.0"),
            fake);

        Assert.False(outcome.Verdict.Accepted);
        Assert.Contains(outcome.Verdict.Violations, v => v.StartsWith("P3", StringComparison.Ordinal));
    }
}
