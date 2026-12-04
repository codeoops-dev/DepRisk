using DepRisk.Core.Reach;
using DepRisk.Data.Reach;
using Xunit;

namespace DepRisk.Data.Tests;

public sealed class CuratedSymbolPackTests
{
    private static string RepoRoot()
    {
        string? env = Environment.GetEnvironmentVariable("DEPRISK_REPO_ROOT");

        if (!string.IsNullOrEmpty(env) && File.Exists(Path.Combine(env, "DepRisk.slnx")))
        {
            return env;
        }

        for (DirectoryInfo? dir = new(AppContext.BaseDirectory); dir is not null; dir = dir.Parent)
        {
            if (File.Exists(Path.Combine(dir.FullName, "DepRisk.slnx")))
            {
                return dir.FullName;
            }
        }

        throw new InvalidOperationException("Repository root not found.");
    }

    [Fact]
    public void Curated_symbol_pack_loads_all_four_languages_cleanly()
    {
        string curatedDir = Path.Combine(RepoRoot(), "data", "symbols", "curated");
        LoadedSymbolMaps loaded = SymbolMapLoader.Load(curatedDir);

        Assert.Equal(4, loaded.Info.Files);
        Assert.Equal(32, loaded.Map.Count);
        Assert.Equal(12, loaded.Map.CountFor(SymbolLanguages.CSharp));
        Assert.Equal(12, loaded.Map.CountFor(SymbolLanguages.JavaScript));
        Assert.Equal(4, loaded.Map.CountFor(SymbolLanguages.Python));
        Assert.Equal(4, loaded.Map.CountFor(SymbolLanguages.Java));
    }

    [Fact]
    public void Starter_symbol_maps_keep_complete_false_invariant()
    {
        string symbolsDir = Path.Combine(RepoRoot(), "data", "symbols");

        foreach (string starter in new[] { "nuget-starter.json", "npm-starter.json" })
        {
            LoadedSymbolMaps loaded = SymbolMapLoader.Load(Path.Combine(symbolsDir, starter));
            Assert.NotEmpty(loaded.Map.Sets);
            Assert.All(loaded.Map.Sets, s => Assert.False(s.Complete));
        }
    }
}
