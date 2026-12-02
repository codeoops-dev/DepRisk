using System.Security.Cryptography;
using System.Text;
using DepRisk.Core;
using DepRisk.Core.Model;
using DepRisk.Data.Reach;
using Xunit;

namespace DepRisk.Data.Tests;

/// <summary>Run-time SHA-256 verification of the bundled reachability analyzer (ADR 0034).</summary>
public sealed class BundledAnalyzerChecksumsTests : IDisposable
{
    private readonly string _root = Path.Combine(Path.GetTempPath(), "deprisk-checksum-" + Guid.NewGuid().ToString("N"));

    public BundledAnalyzerChecksumsTests() => Directory.CreateDirectory(_root);

    public void Dispose() => Directory.Delete(_root, recursive: true);

    private string Base => Path.Combine(_root, "tool");

    private static string Sha256(string content) =>
        Convert.ToHexStringLower(SHA256.HashData(Encoding.UTF8.GetBytes(content)));

    private string WriteBundled(string platform, string content, UnixFileMode? mode = null)
    {
        string dir = Path.Combine(Base, "analyzers", platform);
        Directory.CreateDirectory(dir);
        string path = Path.Combine(dir, AnalyzerLocator.ExecutableName);
        File.WriteAllBytes(path, Encoding.UTF8.GetBytes(content));

        if (mode is { } m && !OperatingSystem.IsWindows())
        {
            File.SetUnixFileMode(path, m);
        }

        return path;
    }

    private static string? NoEnvironment(string name) => null;

    [Fact]
    public void Valid_table_parses_with_lf_or_crlf_and_matches_file()
    {
        string content = "analyzer-bytes-v1";
        string digest = Sha256(content);
        string table = $"{BundledAnalyzerChecksums.Header}\r\nlinux-x64 {digest}\r\nwin-x64 {digest}\r\n";

        BundledAnalyzerChecksums parsed = BundledAnalyzerChecksums.Parse(table);

        Assert.Equal(2, parsed.Checksums.Count);
        Assert.Equal(digest, parsed.ExpectedFor("linux-x64"));
        Assert.Null(parsed.ExpectedFor("osx-arm64"));

        string path = WriteBundled("linux-x64", content);
        Assert.Equal(digest, parsed.VerifyFile(path, "linux-x64"));
    }

    [Theory]
    [InlineData("")]
    [InlineData("wrong header\nlinux-x64 0000000000000000000000000000000000000000000000000000000000000000\n")]
    [InlineData("# deprisk-bundled-analyzers-sha256 v1\n")]
    [InlineData("# deprisk-bundled-analyzers-sha256 v1\nlinux-x64\n")]
    [InlineData("# deprisk-bundled-analyzers-sha256 v1\nlinux-x64 0000000000000000000000000000000000000000000000000000000000000000 extra\n")]
    [InlineData("# deprisk-bundled-analyzers-sha256 v1\nfreebsd-x64 0000000000000000000000000000000000000000000000000000000000000000\n")]
    [InlineData("# deprisk-bundled-analyzers-sha256 v1\nlinux-x64 0000\n")]
    [InlineData("# deprisk-bundled-analyzers-sha256 v1\nlinux-x64 AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA\n")]
    [InlineData("# deprisk-bundled-analyzers-sha256 v1\nlinux-x64 gggggggggggggggggggggggggggggggggggggggggggggggggggggggggggggggg\n")]
    [InlineData("# deprisk-bundled-analyzers-sha256 v1\nlinux-x64 0000000000000000000000000000000000000000000000000000000000000000\nlinux-x64 1111111111111111111111111111111111111111111111111111111111111111\n")]
    public void Malformed_tables_fail_closed(string table)
    {
        Assert.Throws<AnalyzerIntegrityException>(() => BundledAnalyzerChecksums.Parse(table));
    }

    [Fact]
    public void Locator_accepts_a_bundled_analyzer_whose_checksum_matches()
    {
        string path = WriteBundled("linux-x64", "good-binary");
        BundledAnalyzerChecksums checksums = BundledAnalyzerChecksums.FromMap(new Dictionary<string, string>
        {
            ["linux-x64"] = Sha256("good-binary"),
        });

        string? found = AnalyzerLocator.Find(null, _root, NoEnvironment, Base, "linux-x64", checksums);

        Assert.Equal(path, found);
    }

    [Fact]
    public void Locator_refuses_a_tampered_bundled_analyzer_before_setting_execute_permission()
    {
        UnixFileMode readOnly = UnixFileMode.UserRead | UnixFileMode.UserWrite;
        string path = WriteBundled("linux-x64", "tampered-binary", readOnly);
        BundledAnalyzerChecksums checksums = BundledAnalyzerChecksums.FromMap(new Dictionary<string, string>
        {
            ["linux-x64"] = Sha256("original-binary"),
        });

        AnalyzerIntegrityException ex = Assert.Throws<AnalyzerIntegrityException>(() =>
            AnalyzerLocator.Find(null, _root, NoEnvironment, Base, "linux-x64", checksums));

        Assert.Contains("checksum mismatch", ex.Message);
        Assert.Contains("linux-x64", ex.Message);
        Assert.Contains(Sha256("original-binary"), ex.Message);
        Assert.Contains(Sha256("tampered-binary"), ex.Message);

        if (!OperatingSystem.IsWindows())
        {
            Assert.Equal(readOnly, File.GetUnixFileMode(path));
        }
    }

    [Fact]
    public void Locator_refuses_a_bundled_analyzer_missing_from_the_embedded_table()
    {
        WriteBundled("win-arm64", "some-binary");
        BundledAnalyzerChecksums checksums = BundledAnalyzerChecksums.FromMap(new Dictionary<string, string>
        {
            ["linux-x64"] = Sha256("other-binary"),
        });

        AnalyzerIntegrityException ex = Assert.Throws<AnalyzerIntegrityException>(() =>
            AnalyzerLocator.Find(null, _root, NoEnvironment, Base, "win-arm64", checksums));

        Assert.Contains("no embedded checksum", ex.Message);
        Assert.Contains("win-arm64", ex.Message);
    }

    [Fact]
    public void Explicit_analyzer_environment_variable_and_sibling_are_not_checked_against_bundled_checksums()
    {
        WriteBundled("linux-x64", "tampered-bundled");
        BundledAnalyzerChecksums checksums = BundledAnalyzerChecksums.FromMap(new Dictionary<string, string>
        {
            ["linux-x64"] = Sha256("original-bundled"),
        });

        string explicitPath = Path.Combine(_root, "custom-analyzer");
        File.WriteAllText(explicitPath, "anything");
        Assert.Equal(explicitPath, AnalyzerLocator.Find(explicitPath, _root, NoEnvironment, Base, "linux-x64", checksums));

        string envPath = Path.Combine(_root, "env-analyzer");
        File.WriteAllText(envPath, "anything");
        Assert.Equal(envPath, AnalyzerLocator.Find(null, _root, name => name == AnalyzerLocator.EnvironmentVariable ? envPath : null, Base, "linux-x64", checksums));

        string siblingPath = Path.Combine(Base, AnalyzerLocator.ExecutableName);
        File.WriteAllText(siblingPath, "anything");
        Assert.Equal(siblingPath, AnalyzerLocator.Find(null, _root, NoEnvironment, Base, "linux-x64", checksums));
    }

    [Fact]
    public void VerifyFile_fails_closed_when_the_file_cannot_be_read()
    {
        BundledAnalyzerChecksums checksums = BundledAnalyzerChecksums.FromMap(new Dictionary<string, string>
        {
            ["linux-x64"] = Sha256("original"),
        });

        string missing = Path.Combine(_root, "does-not-exist");
        AnalyzerIntegrityException ex = Assert.Throws<AnalyzerIntegrityException>(() => checksums.VerifyFile(missing, "linux-x64"));

        Assert.Contains("cannot read bundled analyzer", ex.Message);
    }

    [Fact]
    public void ReachService_never_starts_a_tampered_bundled_analyzer()
    {
        string? current = AnalyzerLocator.CurrentPlatform();

        if (current is null)
        {
            return;
        }

        string assetsDir = Path.Combine(_root, "assets");
        string osvDir = Path.Combine(_root, "osv");
        string symbolsDir = Path.Combine(_root, "symbols");
        string sourceDir = Path.Combine(_root, "csharp");
        Directory.CreateDirectory(assetsDir);
        Directory.CreateDirectory(osvDir);
        Directory.CreateDirectory(symbolsDir);
        Directory.CreateDirectory(sourceDir);
        File.WriteAllText(Path.Combine(assetsDir, "project.assets.json"), NpmFixtures.ReadReach("assets/project.assets.json"));
        File.WriteAllText(Path.Combine(osvDir, "advisory.json"), NpmFixtures.ReadReach("osv/DEPRISK-EXAMPLE-0001.json"));
        File.WriteAllText(Path.Combine(symbolsDir, "example.json"), NpmFixtures.ReadReach("symbols/example.json"));
        File.WriteAllText(Path.Combine(sourceDir, "Program.cs"), "class Program { static void Main() {} }");

        WriteBundled(current, "tampered-bytes");
        BundledAnalyzerChecksums checksums = BundledAnalyzerChecksums.FromMap(new Dictionary<string, string>
        {
            [current] = Sha256("expected-bytes"),
        });

        TrackingProcess process = new();
        ReachOptions options = new(assetsDir, osvDir, symbolsDir, sourceDir, Ecosystem.NuGet, false, "auto", [], null, TimeSpan.FromSeconds(10), _root);

        Assert.Throws<AnalyzerIntegrityException>(() =>
            ReachService.Run(options, new ToolInfo("deprisk", "0.2.0-test"), process, NoEnvironment, Base, checksums));

        Assert.Equal(0, process.Calls);
    }

    private sealed class TrackingProcess : IAnalyzerProcess
    {
        public int Calls { get; private set; }

        public AnalyzerRun Run(string executable, string requestJson, TimeSpan timeout)
        {
            Calls++;
            return new AnalyzerRun(0, "{}", "");
        }
    }
}
