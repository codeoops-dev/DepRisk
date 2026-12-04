using System.Text;
using Xunit;

namespace DepRisk.Cli.Tests;

/// <summary>
/// Red-team zero-leakage canary suite (S57, ADR 0056): injects high-entropy canary secrets into environment
/// variables, runs an end-to-end encrypted-key CLI pipeline, and asserts that zero bytes of any canary secret
/// ever appear in stdout, stderr, .deprisk/audit.log, .deprisk/audit.key, or any generated artifact.
/// </summary>
public sealed class SecretZeroLeakageTests : IDisposable
{
    private readonly string _work = Path.Combine(Path.GetTempPath(), "deprisk-canary-" + Guid.NewGuid().ToString("N"));

    private static readonly Dictionary<string, string> CanarySecrets = new(StringComparer.Ordinal)
    {
        ["DEPRISK_KEY_PASSPHRASE"] = "CANARY-DEPRISK-PASSPHRASE-9f8e7d6c5b4a",
        ["GITHUB_TOKEN"] = "ghp_CANARY_GITHUB_TOKEN_1a2b3c4d5e6f7g8h",
        ["AWS_SECRET_ACCESS_KEY"] = "CANARY/AWS/SECRET/ACCESS/KEY/9988776655",
        ["NUGET_API_KEY"] = "oy2CANARY_NUGET_API_KEY_xyz1234567890",
    };

    public SecretZeroLeakageTests()
    {
        Directory.CreateDirectory(_work);
        Directory.CreateDirectory(Path.Combine(_work, "proj", "obj"));
        Directory.CreateDirectory(Path.Combine(_work, "osv"));

        File.WriteAllText(
            Path.Combine(_work, "proj", "App.csproj"),
            """
            <Project Sdk="Microsoft.NET.Sdk">
              <ItemGroup>
                <PackageReference Include="Newtonsoft.Json" Version="12.0.1" />
              </ItemGroup>
            </Project>
            """);

        File.WriteAllText(
            Path.Combine(_work, "proj", "obj", "project.assets.json"),
            """
            {
              "version": 3,
              "targets": {
                "net10.0": {
                  "Newtonsoft.Json/12.0.1": { "type": "package" }
                }
              },
              "projectFileDependencyGroups": {
                "net10.0": ["Newtonsoft.Json >= 12.0.1"]
              }
            }
            """);

        File.WriteAllText(
            Path.Combine(_work, "osv", "GHSA-canary-0001.json"),
            """
            {
              "id": "GHSA-canary-0001",
              "aliases": ["CVE-2099-7777"],
              "summary": "Synthetic advisory for canary zero-leakage test",
              "database_specific": { "severity": "HIGH" },
              "affected": [
                {
                  "package": { "ecosystem": "NuGet", "name": "Newtonsoft.Json" },
                  "ranges": [ { "type": "ECOSYSTEM", "events": [ { "introduced": "0" }, { "fixed": "13.0.1" } ] } ]
                }
              ]
            }
            """);

        File.WriteAllText(
            Path.Combine(_work, "catalog.json"),
            """
            {
              "schemaVersion": 1,
              "ecosystem": "nuget",
              "source": "canary-test",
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
    }

    public void Dispose()
    {
        if (Directory.Exists(_work))
        {
            Directory.Delete(_work, recursive: true);
        }
    }

    [Fact]
    public void Canary_secrets_never_leak_into_stdout_stderr_audit_log_keys_or_artifacts()
    {
        CliContext ctx = TestContext.For(_work, CanarySecrets);
        StringBuilder allStreams = new();

        void RunOk(params string[] args)
        {
            using StringWriter stdout = new();
            using StringWriter stderr = new();
            int code = CliApp.Run(args, stdout, stderr, ctx);
            allStreams.AppendLine(stdout.ToString());
            allStreams.AppendLine(stderr.ToString());
            Assert.Equal(0, code);
        }

        string proj = Path.Combine(_work, "proj");
        string osv = Path.Combine(_work, "osv");
        string catalog = Path.Combine(_work, "catalog.json");

        RunOk("init", "--encrypt");
        RunOk("doctor", "--format", "json");
        RunOk("scan", proj, "--format", "json", "--out", Path.Combine(_work, "scan.json"));
        RunOk("graph", proj, "--format", "json", "--out", Path.Combine(_work, "graph.json"));
        RunOk("match", proj, "--advisories", osv, "--format", "json", "--out", Path.Combine(_work, "match.json"));
        RunOk("rank", proj, "--advisories", osv, "--format", "json", "--out", Path.Combine(_work, "rank.json"));
        RunOk("ci", proj, "--advisories", osv, "--format", "sarif", "--out", Path.Combine(_work, "deprisk.sarif"));
        RunOk("vex", proj, "--advisories", osv, "--product", "pkg:nuget/App@1.0.0", "--author", "canary-ci", "--out", Path.Combine(_work, "vex.json"));
        RunOk("catalog", "check", catalog);
        RunOk("plan", proj, "--advisories", osv, "--catalog", catalog, "--budget", "10h", "--solver", "milp", "--format", "json", "--out", Path.Combine(_work, "plan.json"));
        RunOk("verify", Path.Combine(_work, "plan.json"), proj, "--advisories", osv, "--catalog", catalog, "--format", "json", "--out", Path.Combine(_work, "verdict.json"));
        RunOk("audit", "verify");

        // 1. Check all captured stdout/stderr streams
        string combinedStreams = allStreams.ToString();
        foreach ((string envName, string canary) in CanarySecrets)
        {
            Assert.DoesNotContain(canary, combinedStreams, StringComparison.Ordinal);
            Assert.False(combinedStreams.Contains(canary, StringComparison.OrdinalIgnoreCase), $"Canary {envName} leaked in stdout/stderr");
        }

        // 2. Check every single file written under _work (including .deprisk/audit.log and .deprisk/audit.key!)
        string[] producedFiles = Directory.GetFiles(_work, "*", SearchOption.AllDirectories);
        Assert.Contains(producedFiles, f => f.EndsWith("audit.log", StringComparison.OrdinalIgnoreCase));
        Assert.Contains(producedFiles, f => f.EndsWith("audit.key", StringComparison.OrdinalIgnoreCase));

        foreach (string file in producedFiles)
        {
            byte[] raw = File.ReadAllBytes(file);
            string text = Encoding.UTF8.GetString(raw);
            string rel = Path.GetRelativePath(_work, file);

            foreach ((string envName, string canary) in CanarySecrets)
            {
                Assert.False(
                    text.Contains(canary, StringComparison.OrdinalIgnoreCase),
                    $"Canary secret '{envName}' leaked into artifact '{rel}'!");
            }
        }
    }
}
