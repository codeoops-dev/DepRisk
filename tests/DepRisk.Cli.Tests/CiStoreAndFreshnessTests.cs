using System.Text.Json;
using DepRisk.Core;
using Xunit;

namespace DepRisk.Cli.Tests;

/// <summary>End-to-end tests for <c>ci --save-baseline</c>, <c>--only-new</c>, <c>--max-data-age</c>, and <c>doctor</c> store check (ADR 0036).</summary>
public sealed class CiStoreAndFreshnessTests : IDisposable
{
    private readonly string _root = Path.Combine(Path.GetTempPath(), "deprisk-s31-" + Guid.NewGuid().ToString("N"));

    public CiStoreAndFreshnessTests() => Directory.CreateDirectory(_root);

    public void Dispose() => Directory.Delete(_root, recursive: true);

    private (string Proj, string Osv, string Epss, string Kev) Setup()
    {
        string proj = Path.Combine(_root, "proj");
        string osv = Path.Combine(_root, "osv");
        Directory.CreateDirectory(proj);
        Directory.CreateDirectory(osv);

        File.WriteAllText(Path.Combine(proj, "project.assets.json"), NpmFixtures.ReadReach("assets/project.assets.json"));
        string adv1 = Path.Combine(osv, "DEPRISK-EXAMPLE-0001.json");
        File.WriteAllText(adv1, NpmFixtures.ReadReach("osv/DEPRISK-EXAMPLE-0001.json"));
        File.SetLastWriteTimeUtc(adv1, new DateTime(2026, 1, 20, 0, 0, 0, DateTimeKind.Utc));

        string epss = Path.Combine(_root, "epss.csv");
        File.WriteAllText(epss, NpmFixtures.ReadReach("epss/epss.csv")); // score_date:2026-01-15

        string kev = Path.Combine(_root, "kev.json");
        File.WriteAllText(kev, NpmFixtures.ReadReach("kev/kev.json")); // dateReleased: 2026-01-15

        return (proj, osv, epss, kev);
    }

    private (int Code, string Out, string Err) Run(string cwd, DateTimeOffset nowUtc, params string[] args)
    {
        using StringWriter output = new();
        using StringWriter error = new();
        CliContext ctx = new(cwd, () => nowUtc, "test-actor", "test-host", _ => null);
        int code = CliApp.Run(args, output, error, ctx);
        return (code, output.ToString(), error.ToString());
    }

    [Fact]
    public void Save_baseline_and_only_new_gate_passes_for_seen_findings_and_fails_when_a_new_one_arrives()
    {
        (string proj, string osv, _, _) = Setup();
        DateTimeOffset now = new(2026, 1, 25, 0, 0, 0, TimeSpan.Zero);

        // --only-new without a baseline fails closed with exit 4.
        (int noBaseCode, _, string noBaseErr) = Run(proj, now, "ci", ".", "--advisories", osv, "--fail-on", "any", "--only-new");
        Assert.Equal((int)ExitCode.InvalidInput, noBaseCode);
        Assert.Contains("--save-baseline", noBaseErr);

        // Save baseline (without --fail-on -> exit 0).
        (int saveCode, _, _) = Run(proj, now, "ci", ".", "--advisories", osv, "--save-baseline", "--format", "json");
        Assert.Equal((int)ExitCode.Success, saveCode);

        // Doctor reports the saved baseline as ok.
        (int docCode, string docJson, _) = Run(proj, now, "doctor", "--format", "json");
        Assert.Equal((int)ExitCode.Success, docCode);
        using (JsonDocument doc = JsonDocument.Parse(docJson))
        {
            JsonElement storeCheck = doc.RootElement.GetProperty("checks").EnumerateArray().First(c => c.GetProperty("name").GetString() == "store");
            Assert.Equal("ok", storeCheck.GetProperty("status").GetString());
            Assert.Contains("1 finding(s)", storeCheck.GetProperty("detail").GetString());
        }

        // Same findings with --only-new -> gate PASSES (exit 0), yet JSON still reports the finding.
        (int passCode, string passOut, string passErr) = Run(proj, now, "ci", ".", "--advisories", osv, "--fail-on", "any", "--only-new", "--format", "json");
        Assert.Equal((int)ExitCode.Success, passCode);
        Assert.Contains("DEPRISK-EXAMPLE-0001", passOut);
        Assert.Contains("new findings only: 0 new, 1 in baseline", passErr);

        // Add a second advisory -> new finding trips the gate (exit 1).
        File.WriteAllText(Path.Combine(osv, "DEPRISK-EXAMPLE-0002.json"), NpmFixtures.ReadReach("osv/DEPRISK-EXAMPLE-0002.json"));
        (int failCode, _, string failErr) = Run(proj, now, "ci", ".", "--advisories", osv, "--fail-on", "any", "--only-new", "--format", "json");
        Assert.Equal((int)ExitCode.PolicyGateFailed, failCode);
        Assert.Contains("1 of new findings only: 1 new, 1 in baseline", failErr);
        Assert.Contains("DEPRISK-EXAMPLE-0002", failErr);
    }

    [Fact]
    public void Max_data_age_passes_for_fresh_data_and_fails_with_exit_1_when_stale()
    {
        (string proj, string osv, string epss, string kev) = Setup();

        // 2026-01-25: advisories (Jan 20, 5d), epss (Jan 15, 10d), kev (Jan 15, 10d) -> within 14 days -> PASS.
        DateTimeOffset freshNow = new(2026, 1, 25, 0, 0, 0, TimeSpan.Zero);
        (int freshCode, _, string freshErr) = Run(proj, freshNow, "ci", ".", "--advisories", osv, "--epss", epss, "--kev", kev, "--max-data-age", "14", "--format", "json");
        Assert.Equal((int)ExitCode.Success, freshCode);
        Assert.Contains("data freshness PASSED", freshErr);

        // 2026-02-15: all three are > 14 days old -> FAIL (exit 1).
        DateTimeOffset staleNow = new(2026, 2, 15, 0, 0, 0, TimeSpan.Zero);
        (int staleCode, _, string staleErr) = Run(proj, staleNow, "ci", ".", "--advisories", osv, "--epss", epss, "--kev", kev, "--max-data-age", "14", "--format", "json");
        Assert.Equal((int)ExitCode.PolicyGateFailed, staleCode);
        Assert.Contains("data freshness FAILED", staleErr);
        Assert.Contains("advisories", staleErr);
        Assert.Contains("epss", staleErr);
        Assert.Contains("kev", staleErr);
    }

    [Fact]
    public void Freshness_and_only_new_can_be_configured_via_deprisk_toml()
    {
        (string proj, string osv, string epss, _) = Setup();
        string relOsv = Path.GetRelativePath(proj, osv).Replace('\\', '/');
        string relEpss = Path.GetRelativePath(proj, epss).Replace('\\', '/');

        File.WriteAllText(
            Path.Combine(proj, "deprisk.toml"),
            $"""
            [data]
            advisories = "{relOsv}"
            epss = "{relEpss}"

            [policy]
            data_freshness_days = 7
            """);

        // 2026-01-25: epss is Jan 15 (10d > 7d) -> fails freshness from deprisk.toml!
        (int code, _, string err) = Run(proj, new DateTimeOffset(2026, 1, 25, 0, 0, 0, TimeSpan.Zero), "ci", ".", "--format", "json");
        Assert.Equal((int)ExitCode.PolicyGateFailed, code);
        Assert.Contains("data freshness FAILED (max age 7 day(s))", err);
    }
}
