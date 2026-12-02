using DepRisk.Core;
using Xunit;

namespace DepRisk.Cli.Tests;

/// <summary>Calibrated risk-quantile policy gate tests (ADR 0049).</summary>
public sealed class RiskQuantileGateTests : IDisposable
{
    private readonly string _root = Path.Combine(Path.GetTempPath(), "deprisk-risk-gate-" + Guid.NewGuid().ToString("N"));

    public RiskQuantileGateTests() => Directory.CreateDirectory(_root);

    public void Dispose() => Directory.Delete(_root, recursive: true);

    private (int Code, string Out, string Err) Run(string cwd, params string[] args)
    {
        using StringWriter output = new();
        using StringWriter error = new();
        int code = CliApp.Run(args, output, error, TestContext.For(cwd));
        return (code, output.ToString(), error.ToString());
    }

    [Fact]
    public void Risk_quantile_gate_requires_model_risk_and_calibrated_params_file()
    {
        string proj = Path.Combine(_root, "proj");
        string osv = Path.Combine(_root, "osv");
        Directory.CreateDirectory(proj);
        Directory.CreateDirectory(osv);
        File.WriteAllText(Path.Combine(proj, "project.assets.json"), NpmFixtures.ReadReach("assets/project.assets.json"));
        File.WriteAllText(Path.Combine(osv, "DEPRISK-EXAMPLE-0001.json"), NpmFixtures.ReadReach("osv/DEPRISK-EXAMPLE-0001.json"));

        // 1. Without --model risk -> exit 4
        (int noModelCode, _, string noModelErr) = Run(
            proj, "ci", ".", "--advisories", osv, "--fail-on", "risk-cvar95>=0.01");
        Assert.Equal((int)ExitCode.InvalidInput, noModelCode);
        Assert.Contains("--model risk", noModelErr);

        // 2. With --model risk but uncalibrated placeholder defaults -> exit 4
        (int uncalCode, _, string uncalErr) = Run(
            proj, "ci", ".", "--advisories", osv, "--model", "risk", "--seed", "42", "--samples", "200", "--fail-on", "risk-cvar95>=0.01");
        Assert.Equal((int)ExitCode.InvalidInput, uncalCode);
        Assert.Contains("uncalibrated", uncalErr);

        // 3. With a custom calibrated --risk-params file -> evaluates and fails gate (exit 1) when threshold is exceeded
        string paramsFile = Path.Combine(_root, "calibrated.json");
        File.WriteAllText(
            paramsFile,
            """
            {
              "schemaVersion": 1,
              "provenance": "calibrated on test split"
            }
            """);

        (int failCode, _, _) = Run(
            proj, "ci", ".", "--advisories", osv, "--model", "risk", "--risk-params", paramsFile,
            "--seed", "42", "--samples", "200", "--fail-on", "risk-cvar95>=0.0001");
        Assert.Equal((int)ExitCode.PolicyGateFailed, failCode);

        // 4. With threshold above max risk -> passes gate (exit 0)
        (int passCode, _, _) = Run(
            proj, "ci", ".", "--advisories", osv, "--model", "risk", "--risk-params", paramsFile,
            "--seed", "42", "--samples", "200", "--fail-on", "risk-cvar95>=9999");
        Assert.Equal((int)ExitCode.Success, passCode);
    }
}
