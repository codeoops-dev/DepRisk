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
    public void Curated_symbol_pack_loads_all_seven_languages_cleanly()
    {
        string curatedDir = Path.Combine(RepoRoot(), "data", "symbols", "curated");
        LoadedSymbolMaps loaded = SymbolMapLoader.Load(curatedDir);

        Assert.Equal(7, loaded.Info.Files);
        Assert.Equal(44, loaded.Map.Count);
        Assert.Equal(12, loaded.Map.CountFor(SymbolLanguages.CSharp));
        Assert.Equal(12, loaded.Map.CountFor(SymbolLanguages.JavaScript));
        Assert.Equal(4, loaded.Map.CountFor(SymbolLanguages.Python));
        Assert.Equal(4, loaded.Map.CountFor(SymbolLanguages.Java));
        Assert.Equal(4, loaded.Map.CountFor(SymbolLanguages.Rust));
        Assert.Equal(4, loaded.Map.CountFor(SymbolLanguages.Go));
        Assert.Equal(4, loaded.Map.CountFor(SymbolLanguages.Php));
    }

    [Fact]
    public void ReachService_maps_all_seven_ecosystems_to_analyzer_languages()
    {
        Assert.Equal(SymbolLanguages.CSharp, ReachService.LanguageOf("nuget"));
        Assert.Equal(SymbolLanguages.JavaScript, ReachService.LanguageOf("npm"));
        Assert.Equal(SymbolLanguages.Python, ReachService.LanguageOf("pypi"));
        Assert.Equal(SymbolLanguages.Java, ReachService.LanguageOf("maven"));
        Assert.Equal(SymbolLanguages.Rust, ReachService.LanguageOf("cargo"));
        Assert.Equal(SymbolLanguages.Go, ReachService.LanguageOf("go"));
        Assert.Equal(SymbolLanguages.Php, ReachService.LanguageOf("composer"));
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
