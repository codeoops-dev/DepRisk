using System.Text.Json;
using DepRisk.Core;
using Xunit;

namespace DepRisk.Cli.Tests;

/// <summary>End-to-end <c>deprisk verify &lt;plan.json&gt;</c> tests (ADR 0046).</summary>
public sealed class VerifyCommandTests : IDisposable
{
    private readonly string _root = Path.Combine(Path.GetTempPath(), "deprisk-verify-cli-" + Guid.NewGuid().ToString("N"));

    public VerifyCommandTests() => Directory.CreateDirectory(_root);

    public void Dispose() => Directory.Delete(_root, recursive: true);

    private (int Code, string Out, string Err) Run(string cwd, params string[] args)
    {
        using StringWriter output = new();
        using StringWriter error = new();
        int code = CliApp.Run(args, output, error, TestContext.For(cwd));
        return (code, output.ToString(), error.ToString());
    }

    [Fact]
    public void Verify_accepts_valid_plan_and_rejects_tampered_plan_with_exit_code_2()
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

        string planFile = Path.Combine(_root, "plan.json");

        // 1. Generate a valid plan with deprisk plan.
        (int planCode, _, string planErr) = Run(
            proj, "plan", ".", "--advisories", osv, "--catalog", catalog, "--budget", "10h", "--format", "json", "--out", planFile);
        Assert.Equal((int)ExitCode.Success, planCode);
        Assert.Equal(string.Empty, planErr);

        // 2. Verify the valid plan -> exit 0, accepted: true.
        (int okCode, string okOut, string okErr) = Run(
            proj, "verify", planFile, ".", "--advisories", osv, "--catalog", catalog, "--format", "json");
        Assert.Equal((int)ExitCode.Success, okCode);
        Assert.Equal(string.Empty, okErr);

        using (JsonDocument doc = JsonDocument.Parse(okOut))
        {
            Assert.True(doc.RootElement.GetProperty("accepted").GetBoolean());
            Assert.Equal("csharp-reference", doc.RootElement.GetProperty("verifier").GetProperty("kind").GetString());
        }

        // 3. Tamper with the plan (underreport totalCostMinutes: 480 -> 0) -> exit 2 (PlanVerificationFailed)!
        string tampered = File.ReadAllText(planFile).Replace("\"totalCostMinutes\": 480", "\"totalCostMinutes\": 0");
        string tamperedFile = Path.Combine(_root, "tampered-plan.json");
        File.WriteAllText(tamperedFile, tampered);

        (int badCode, string badOut, _) = Run(
            proj, "verify", tamperedFile, ".", "--advisories", osv, "--catalog", catalog, "--format", "json");
        Assert.Equal((int)ExitCode.PlanVerificationFailed, badCode);

        using (JsonDocument doc = JsonDocument.Parse(badOut))
        {
            Assert.False(doc.RootElement.GetProperty("accepted").GetBoolean());
        }
    }
}
