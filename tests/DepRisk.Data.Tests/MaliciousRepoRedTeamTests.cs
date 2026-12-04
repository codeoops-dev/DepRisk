using System.IO.Compression;
using System.Text;
using DepRisk.Core;
using DepRisk.Data.Npm;
using DepRisk.Data.NuGet;
using DepRisk.Data.Osv;
using DepRisk.Data.Planning;
using DepRisk.Data.Sbom;
using Xunit;

namespace DepRisk.Data.Tests;

/// <summary>
/// Malicious-repository red-team tests: deeply nested JSON bombs, zip-slip traversal archives, and
/// symlink escape rejection across parsers (S57, ADR 0056).
/// </summary>
public sealed class MaliciousRepoRedTeamTests : IDisposable
{
    private readonly string _work = Path.Combine(Path.GetTempPath(), "deprisk-redteam-" + Guid.NewGuid().ToString("N"));

    public MaliciousRepoRedTeamTests() => Directory.CreateDirectory(_work);

    public void Dispose()
    {
        if (Directory.Exists(_work))
        {
            Directory.Delete(_work, recursive: true);
        }
    }

    private static string DeeplyNestedJson(int depth)
    {
        StringBuilder sb = new(depth * 6 + 4);
        for (int i = 0; i < depth; i++)
        {
            sb.Append("{\"a\":");
        }

        sb.Append('1');
        for (int i = 0; i < depth; i++)
        {
            sb.Append('}');
        }

        return sb.ToString();
    }

    [Fact]
    public void Deeply_nested_json_bombs_are_rejected_cleanly_by_all_json_parsers()
    {
        string bomb = DeeplyNestedJson(128);
        byte[] bombBytes = Encoding.UTF8.GetBytes(bomb);

        Assert.Throws<InvalidInputException>(() => NuGetAssetsParser.Parse(bomb, "project.assets.json", "app"));
        Assert.Throws<InvalidInputException>(() => NpmLockParser.Parse(bomb, "package-lock.json", "app"));
        Assert.Throws<InvalidInputException>(() => SbomParser.Parse(bomb, "bom.json", "app", requested: null));
        Assert.Throws<InvalidInputException>(() => CandidateCatalogLoader.Parse(bombBytes, "catalog.json"));

        OsvParseResult osv = OsvParser.Parse(bombBytes, Ecosystem.NuGet);
        Assert.NotNull(osv.Error);
    }

    [Fact]
    public void Zip_slip_advisory_archive_never_writes_outside_working_directory()
    {
        string zipPath = Path.Combine(_work, "evil-osv.zip");
        string escapedTarget = Path.Combine(_work, "escaped.json");

        using (ZipArchive archive = ZipFile.Open(zipPath, ZipArchiveMode.Create))
        {
            ZipArchiveEntry entry = archive.CreateEntry("../../escaped.json");
            using StreamWriter writer = new(entry.Open(), Encoding.UTF8);
            writer.Write("""{"id":"GHSA-evil-0001","affected":[]}""");
        }

        // AdvisorySnapshotLoader reads zip entries in memory and never extracts to disk.
        _ = AdvisorySnapshotLoader.Load(zipPath, Ecosystem.NuGet);
        Assert.False(File.Exists(escapedTarget));
    }

    [Fact]
    public void Symlinked_pyproject_beside_poetry_lock_is_rejected_without_reading_target()
    {
        string outsideSecret = Path.Combine(_work, "outside-secret.toml");
        File.WriteAllText(outsideSecret, "[tool.poetry]\nname = \"LEAKED-OUTSIDE-SECRET\"\n");

        string repoDir = Path.Combine(_work, "repo");
        Directory.CreateDirectory(repoDir);
        File.WriteAllText(
            Path.Combine(repoDir, "poetry.lock"),
            "[[package]]\nname = \"requests\"\nversion = \"2.31.0\"\n");

        string linkPath = Path.Combine(repoDir, "pyproject.toml");
        try
        {
            File.CreateSymbolicLink(linkPath, outsideSecret);
        }
        catch (Exception ex) when (ex is UnauthorizedAccessException or IOException)
        {
            // Unprivileged Windows hosts without Developer Mode cannot create symlinks; always executes on Linux CI.
            return;
        }

        InvalidInputException error = Assert.Throws<InvalidInputException>(
            () => ScanService.Scan(repoDir, new DepRisk.Core.Model.ToolInfo("deprisk", "1.2.0"), Ecosystem.PyPI));

        Assert.Contains("link", error.Message, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("LEAKED-OUTSIDE-SECRET", error.Message, StringComparison.Ordinal);
    }
}
