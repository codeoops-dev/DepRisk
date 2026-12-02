using System.Text.Json;
using DepRisk.Core;
using Xunit;

namespace DepRisk.Cli.Tests;

/// <summary>End-to-end <c>deprisk plan</c> and <c>deprisk apply --dry-run</c> (ADR 0042).</summary>
public sealed class PlanAndApplyCommandTests : IDisposable
{
    private readonly string _root = Path.Combine(Path.GetTempPath(), "deprisk-plan-" + Guid.NewGuid().ToString("N"));

    public PlanAndApplyCommandTests() => Directory.CreateDirectory(_root);

    public void Dispose() => Directory.Delete(_root, recursive: true);

    private (int Code, string Out, string Err) Run(string cwd, params string[] args)
    {
        using StringWriter output = new();
        using StringWriter error = new();
        int code = CliApp.Run(args, output, error, TestContext.For(cwd));
        return (code, output.ToString(), error.ToString());
    }

    private (string Proj, string Osv, string Catalog) Setup()
    {
        string proj = Path.Combine(_root, "proj");
        string osv = Path.Combine(_root, "osv");
        Directory.CreateDirectory(proj);
        Directory.CreateDirectory(osv);

        File.WriteAllText(Path.Combine(proj, "project.assets.json"), NpmFixtures.ReadReach("assets/project.assets.json"));
        File.WriteAllText(
            Path.Combine(proj, "App.csproj"),
            """
            <Project Sdk="Microsoft.NET.Sdk">
              <ItemGroup>
                <PackageReference Include="Newtonsoft.Json" Version="12.0.1" />
              </ItemGroup>
            </Project>
            """);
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

        return (proj, osv, catalog);
    }

    [Fact]
    public void Plan_computes_verified_upgrade_and_apply_dry_run_previews_manifest_edit()
    {
        (string proj, string osv, string catalog) = Setup();
        string planFile = Path.Combine(_root, "plan.json");

        // Major upgrade 12.0.1 -> 13.0.1 costs 480m (8h), so --budget 10h fits.
        (int planCode, string planOut, string planErr) = Run(
            proj, "plan", ".", "--advisories", osv, "--catalog", catalog, "--budget", "10h", "--format", "json", "--out", planFile);

        Assert.Equal((int)ExitCode.Success, planCode);
        Assert.Equal(string.Empty, planErr);
        Assert.Contains("1 change(s), 1/1 advisories fixed", planOut);

        using (JsonDocument doc = JsonDocument.Parse(File.ReadAllText(planFile)))
        {
            Assert.Equal(1, doc.RootElement.GetProperty("schemaVersion").GetInt32());
            Assert.Equal("greedy-baseline", doc.RootElement.GetProperty("solver").GetProperty("name").GetString());
            Assert.Equal("13.0.1", doc.RootElement.GetProperty("changes")[0].GetProperty("to").GetString());
        }

        // apply without --dry-run is refused (exit 4).
        (int noDryCode, _, string noDryErr) = Run(proj, "apply", planFile);
        Assert.Equal((int)ExitCode.InvalidInput, noDryCode);
        Assert.Contains("--dry-run", noDryErr);

        // apply --dry-run previews the App.csproj edit without modifying it.
        string csprojBefore = File.ReadAllText(Path.Combine(proj, "App.csproj"));
        (int applyCode, string applyOut, string applyErr) = Run(proj, "apply", planFile, "--dry-run", proj);
        Assert.Equal((int)ExitCode.Success, applyCode);
        Assert.Equal(string.Empty, applyErr);
        Assert.Contains("[edit] App.csproj: Newtonsoft.Json 12.0.1 -> 13.0.1", applyOut);
        Assert.Equal(csprojBefore, File.ReadAllText(Path.Combine(proj, "App.csproj")));
    }

    [Fact]
    public void Plan_respects_no_major_and_tight_budget()
    {
        (string proj, string osv, string catalog) = Setup();

        // --no-major Newtonsoft.Json blocks 12.0.1 -> 13.0.1 -> 0 changes.
        (int code, string stdout, string err) = Run(
            proj, "plan", ".", "--advisories", osv, "--catalog", catalog, "--budget", "10h", "--no-major", "Newtonsoft.Json");

        Assert.Equal((int)ExitCode.Success, code);
        Assert.Equal(string.Empty, err);
        Assert.Contains("0 package change(s)", stdout);
    }

    [Fact]
    public void Plan_supports_milp_cvar_solver_and_rejects_optimizer_without_external_solver()
    {
        (string proj, string osv, string catalog) = Setup();

        (int milpCode, string milpOut, string milpErr) = Run(
            proj, "plan", ".", "--advisories", osv, "--catalog", catalog, "--budget", "10h",
            "--solver", "milp", "--risk-aversion", "0.8", "--cvar-alpha", "0.9", "--format", "json");

        Assert.Equal((int)ExitCode.Success, milpCode);
        Assert.Equal(string.Empty, milpErr);

        using (JsonDocument doc = JsonDocument.Parse(milpOut))
        {
            Assert.Equal("milp-cvar", doc.RootElement.GetProperty("solver").GetProperty("name").GetString());
            Assert.Equal("13.0.1", doc.RootElement.GetProperty("changes")[0].GetProperty("to").GetString());
        }

        (int badCode, _, string badErr) = Run(
            proj, "plan", ".", "--advisories", osv, "--catalog", catalog, "--optimizer", "solver.exe");

        Assert.Equal((int)ExitCode.InvalidInput, badCode);
        Assert.Contains("--solver external", badErr);
    }

    [Fact]
    public void Apply_write_verifies_plan_first_updates_manifest_and_refuses_tampered_plan()
    {
        (string proj, string osv, string catalog) = Setup();
        string planFile = Path.Combine(_root, "plan.json");

        (int planCode, _, _) = Run(
            proj, "plan", ".", "--advisories", osv, "--catalog", catalog, "--budget", "10h", "--format", "json", "--out", planFile);
        Assert.Equal((int)ExitCode.Success, planCode);

        // Tampered plan -> exit 2 and App.csproj must remain completely untouched!
        string tamperedPlan = Path.Combine(_root, "tampered.json");
        File.WriteAllText(tamperedPlan, File.ReadAllText(planFile).Replace("\"totalCostMinutes\": 480", "\"totalCostMinutes\": 0"));
        string before = File.ReadAllText(Path.Combine(proj, "App.csproj"));

        (int badCode, _, _) = Run(
            proj, "apply", tamperedPlan, "--write", ".", "--advisories", osv, "--catalog", catalog);
        Assert.Equal((int)ExitCode.PlanVerificationFailed, badCode);
        Assert.Equal(before, File.ReadAllText(Path.Combine(proj, "App.csproj")));

        // Verified plan -> exit 0 and App.csproj is updated to 13.0.1!
        (int okCode, string okOut, string okErr) = Run(
            proj, "apply", planFile, "--write", ".", "--advisories", osv, "--catalog", catalog);
        Assert.Equal((int)ExitCode.Success, okCode);
        Assert.Equal(string.Empty, okErr);
        Assert.Contains("[updated] App.csproj: Newtonsoft.Json 12.0.1 -> 13.0.1", okOut);
        Assert.Contains("Version=\"13.0.1\"", File.ReadAllText(Path.Combine(proj, "App.csproj")));
    }
}
