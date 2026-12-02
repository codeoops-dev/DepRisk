using DepRisk.Core;
using Xunit;

namespace DepRisk.Cli.Tests;

/// <summary>End-to-end <c>deprisk catalog build</c> and <c>catalog check</c> (ADR 0039).</summary>
public sealed class CatalogCommandTests : IDisposable
{
    private readonly string _root = Path.Combine(Path.GetTempPath(), "deprisk-cat-cli-" + Guid.NewGuid().ToString("N"));

    public CatalogCommandTests() => Directory.CreateDirectory(_root);

    public void Dispose() => Directory.Delete(_root, recursive: true);

    private (int Code, string Out, string Err) Run(string cwd, params string[] args)
    {
        using StringWriter output = new();
        using StringWriter error = new();
        int code = CliApp.Run(args, output, error, TestContext.For(cwd));
        return (code, output.ToString(), error.ToString());
    }

    [Fact]
    public void Catalog_build_and_check_work_offline_on_a_local_cache()
    {
        string cache = Path.Combine(_root, "cache");
        string verDir = Path.Combine(cache, "newtonsoft.json", "13.0.1");
        Directory.CreateDirectory(verDir);
        File.WriteAllText(
            Path.Combine(verDir, "newtonsoft.json.nuspec"),
            "<package><metadata><id>Newtonsoft.Json</id><version>13.0.1</version><license type=\"expression\">MIT</license></metadata></package>");

        string outFile = Path.Combine(_root, "catalog.json");
        (int buildCode, string buildOut, string buildErr) = Run(_root, "catalog", "build", "--cache", cache, "--all", "--out", outFile);
        Assert.Equal((int)ExitCode.Success, buildCode);
        Assert.Equal(string.Empty, buildErr);
        Assert.Contains("1 package(s), 1 version(s)", buildOut);

        (int checkCode, string checkOut, string checkErr) = Run(_root, "catalog", "check", outFile);
        Assert.Equal((int)ExitCode.Success, checkCode);
        Assert.Equal(string.Empty, checkErr);
        Assert.Contains("catalog OK: nuget, 1 package(s), 1 version(s)", checkOut);
    }
}
