using System.Text.Json;
using DepRisk.Core;
using Xunit;

namespace DepRisk.Cli.Tests;

/// <summary>End-to-end <c>deprisk.toml</c> loading, CLI precedence, <c>doctor</c> validation, and audit digest folding (ADR 0035).</summary>
public sealed class ConfigCommandTests : IDisposable
{
    private readonly string _root = Path.Combine(Path.GetTempPath(), "deprisk-cfg-" + Guid.NewGuid().ToString("N"));

    public ConfigCommandTests() => Directory.CreateDirectory(_root);

    public void Dispose() => Directory.Delete(_root, recursive: true);

    private (string ProjectDir, string OsvDir) SetupProject()
    {
        string proj = Path.Combine(_root, "proj");
        string osv = Path.Combine(_root, "osv");
        Directory.CreateDirectory(proj);
        Directory.CreateDirectory(osv);
        File.WriteAllText(Path.Combine(proj, "project.assets.json"), NpmFixtures.ReadReach("assets/project.assets.json"));
        File.WriteAllText(Path.Combine(osv, "DEPRISK-EXAMPLE-0001.json"), NpmFixtures.ReadReach("osv/DEPRISK-EXAMPLE-0001.json"));
        return (proj, osv);
    }

    private (int Code, string Out, string Err) Run(string cwd, params string[] args)
    {
        using StringWriter output = new();
        using StringWriter error = new();
        int code = CliApp.Run(args, output, error, TestContext.For(cwd));
        return (code, output.ToString(), error.ToString());
    }

    [Fact]
    public void Ci_reads_advisories_and_fail_on_from_default_deprisk_toml_and_cli_overrides_it()
    {
        (string proj, string osv) = SetupProject();
        string relOsv = Path.GetRelativePath(proj, osv).Replace('\\', '/');

        File.WriteAllText(
            Path.Combine(proj, "deprisk.toml"),
            $"""
            [project]
            ecosystem = "nuget"

            [data]
            advisories = "{relOsv}"

            [policy]
            fail_on = "any"
            """);

        // No --advisories or --fail-on on CLI: both come from deprisk.toml -> gate trips (exit 1).
        (int code, string _, string err) = Run(proj, "ci", ".", "--format", "json");
        Assert.Equal((int)ExitCode.PolicyGateFailed, code);
        Assert.Contains("any", err);

        // CLI --fail-on overrides deprisk.toml -> gate passes (exit 0).
        (int overrideCode, string _, string _) = Run(proj, "ci", ".", "--fail-on", "kev", "--format", "json");
        Assert.Equal((int)ExitCode.Success, overrideCode);

        // --no-config ignores deprisk.toml -> missing --advisories (exit 4).
        (int noCfgCode, string _, string noCfgErr) = Run(proj, "ci", ".", "--no-config");
        Assert.Equal((int)ExitCode.InvalidInput, noCfgCode);
        Assert.Contains("--advisories", noCfgErr);
    }

    [Fact]
    public void Config_paths_resolve_relative_to_the_config_file_directory()
    {
        (string proj, string osv) = SetupProject();
        string cfgDir = Path.Combine(_root, "cfg");
        Directory.CreateDirectory(cfgDir);
        string relOsv = Path.GetRelativePath(cfgDir, osv).Replace('\\', '/');
        string cfgPath = Path.Combine(cfgDir, "custom.toml");

        File.WriteAllText(cfgPath, $"[data]\nadvisories = \"{relOsv}\"\n");

        // Run from proj, pointing at ../cfg/custom.toml.
        (int code, string stdout, string err) = Run(proj, "match", ".", "--config", cfgPath, "--format", "json");
        Assert.Equal((int)ExitCode.Success, code);
        Assert.Equal(string.Empty, err);
        Assert.Contains("DEPRISK-EXAMPLE-0001", stdout);
    }

    [Fact]
    public void Risk_defaults_in_config_apply_with_risk_model_and_do_not_break_baseline()
    {
        (string proj, string osv) = SetupProject();
        string relOsv = Path.GetRelativePath(proj, osv).Replace('\\', '/');

        File.WriteAllText(
            Path.Combine(proj, "deprisk.toml"),
            $"""
            [data]
            advisories = "{relOsv}"

            [risk]
            samples = 200
            seed = 7
            rank_by = "p95"
            """);

        // Default model is baseline: [risk] defaults must NOT cause a "--samples only applies with --model risk" error.
        (int baseCode, string baseOut, string baseErr) = Run(proj, "rank", ".", "--format", "json");
        Assert.Equal((int)ExitCode.Success, baseCode);
        Assert.Equal(string.Empty, baseErr);
        Assert.Contains("\"baseline-kev-epss-cvss\"", baseOut);

        // With --model risk, [risk] defaults from deprisk.toml take effect.
        (int riskCode, string riskOut, string riskErr) = Run(proj, "rank", ".", "--model", "risk", "--format", "json");
        Assert.Equal((int)ExitCode.Success, riskCode);
        Assert.Equal(string.Empty, riskErr);
        using JsonDocument doc = JsonDocument.Parse(riskOut);
        JsonElement model = doc.RootElement.GetProperty("model");
        Assert.Equal(200, model.GetProperty("samples").GetInt32());
        Assert.Equal("7", model.GetProperty("seed").GetString());
        Assert.Equal("p95", model.GetProperty("rankBy").GetString());
    }

    [Fact]
    public void Doctor_validates_deprisk_toml_and_warns_when_invalid()
    {
        string dir = Path.Combine(_root, "doc");
        Directory.CreateDirectory(dir);
        string tomlPath = Path.Combine(dir, "deprisk.toml");

        File.WriteAllText(tomlPath, "[project]\necosystem = \"nuget\"\n");
        (int okCode, string okJson, string _) = Run(dir, "doctor", "--format", "json");
        Assert.Equal((int)ExitCode.Success, okCode);
        using (JsonDocument doc = JsonDocument.Parse(okJson))
        {
            JsonElement check = doc.RootElement.GetProperty("checks").EnumerateArray().First(c => c.GetProperty("name").GetString() == "config");
            Assert.Equal("ok", check.GetProperty("status").GetString());
            Assert.Contains("valid, sha256:", check.GetProperty("detail").GetString());
        }

        File.WriteAllText(tomlPath, "[reach]\nanalyzer = \"./evil.sh\"\n");
        (int warnCode, string warnJson, string _) = Run(dir, "doctor", "--format", "json");
        Assert.Equal((int)ExitCode.Success, warnCode);
        using (JsonDocument doc = JsonDocument.Parse(warnJson))
        {
            JsonElement check = doc.RootElement.GetProperty("checks").EnumerateArray().First(c => c.GetProperty("name").GetString() == "config");
            Assert.Equal("warn", check.GetProperty("status").GetString());
            Assert.Contains("security reasons", check.GetProperty("detail").GetString());
        }
    }

    [Fact]
    public void Config_and_no_config_together_is_rejected()
    {
        string dir = Path.Combine(_root, "both");
        Directory.CreateDirectory(dir);

        (int code, string _, string err) = Run(dir, "scan", ".", "--config", "deprisk.toml", "--no-config");
        Assert.Equal((int)ExitCode.InvalidInput, code);
        Assert.Contains("cannot be used together", err);
    }

    [Fact]
    public void Vex_reads_product_author_and_role_from_config()
    {
        (string proj, string osv) = SetupProject();
        string relOsv = Path.GetRelativePath(proj, osv).Replace('\\', '/');

        File.WriteAllText(
            Path.Combine(proj, "deprisk.toml"),
            $"""
            [data]
            advisories = "{relOsv}"

            [vex]
            product = "pkg:nuget/Demo@1.0.0"
            author = "Demo Team"
            role = "vendor"
            """);

        (int code, string stdout, string err) = Run(proj, "vex", ".");
        Assert.Equal((int)ExitCode.Success, code);
        Assert.Equal(string.Empty, err);
        Assert.Contains("pkg:nuget/Demo@1.0.0", stdout);
        Assert.Contains("Demo Team", stdout);
    }
}
