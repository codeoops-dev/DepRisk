using DepRisk.Core;
using DepRisk.Core.Reach;
using DepRisk.Data.Reach;
using Xunit;

namespace DepRisk.Cli.Tests;

/// <summary>Validates that the starter real-world symbol maps in <c>data/symbols/</c> parse cleanly and stay conservative (S47).</summary>
public sealed class StarterSymbolMapsTests
{
    private static string RepoRoot()
    {
        if (Environment.GetEnvironmentVariable("DEPRISK_REPO_ROOT") is { Length: > 0 } envRoot)
        {
            return envRoot;
        }

        string dir = AppContext.BaseDirectory;

        while (!string.IsNullOrEmpty(dir))
        {
            if (File.Exists(Path.Combine(dir, "Directory.Build.props")))
            {
                return dir;
            }

            dir = Path.GetDirectoryName(dir) ?? string.Empty;
        }

        throw new InvalidOperationException("Cannot locate repository root containing Directory.Build.props.");
    }

    [Fact]
    public void Starter_nuget_and_npm_symbol_maps_load_cleanly_and_keep_complete_false()
    {
        string root = RepoRoot();
        string nugetPath = Path.Combine(root, "data", "symbols", "nuget-starter.json");
        string npmPath = Path.Combine(root, "data", "symbols", "npm-starter.json");

        Assert.True(File.Exists(nugetPath), $"Missing {nugetPath}");
        Assert.True(File.Exists(npmPath), $"Missing {npmPath}");

        LoadedSymbolMaps nuget = SymbolMapLoader.Load(nugetPath);
        Assert.True(nuget.Map.Count >= 4);

        foreach (SymbolSet entry in nuget.Map.Sets)
        {
            Assert.False(entry.Complete);
            Assert.NotEmpty(entry.Sources);
            Assert.NotEmpty(entry.Symbols);
        }

        LoadedSymbolMaps npm = SymbolMapLoader.Load(npmPath);
        Assert.True(npm.Map.Count >= 4);

        foreach (SymbolSet entry in npm.Map.Sets)
        {
            Assert.False(entry.Complete);
            Assert.NotEmpty(entry.Sources);
            Assert.NotEmpty(entry.Symbols);
        }
    }
}
