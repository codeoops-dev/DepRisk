using System.Text;
using DepRisk.Core;
using DepRisk.Core.Planning;
using DepRisk.Data.Planning;
using Xunit;

namespace DepRisk.Data.Tests;

/// <summary>ADR 0039: <c>catalog.v1</c> strict loader, serializer, and local NuGet cache builder.</summary>
public sealed class CandidateCatalogLoaderTests : IDisposable
{
    private readonly string _root = Path.Combine(Path.GetTempPath(), "deprisk-cat-" + Guid.NewGuid().ToString("N"));

    public CandidateCatalogLoaderTests() => Directory.CreateDirectory(_root);

    public void Dispose() => Directory.Delete(_root, recursive: true);

    [Fact]
    public void Builds_catalog_from_local_nuget_cache_and_round_trips_deterministically()
    {
        string pkgDir = Path.Combine(_root, "cache", "newtonsoft.json", "13.0.1");
        Directory.CreateDirectory(pkgDir);
        File.WriteAllText(
            Path.Combine(pkgDir, "newtonsoft.json.nuspec"),
            """
            <?xml version="1.0" encoding="utf-8"?>
            <package xmlns="http://schemas.microsoft.com/packaging/2013/05/nuspec.xsd">
              <metadata>
                <id>Newtonsoft.Json</id>
                <version>13.0.1</version>
                <license type="expression">MIT</license>
                <dependencies>
                  <group targetFramework="net6.0">
                    <dependency id="Microsoft.CSharp" version="4.3.0" />
                  </group>
                </dependencies>
              </metadata>
            </package>
            """);

        CandidateCatalog built = NuGetCacheCatalogBuilder.Build(Path.Combine(_root, "cache"));

        Assert.Equal("nuget", built.Ecosystem);
        Assert.Equal(1, built.Packages.Count);
        Assert.Equal("Newtonsoft.Json", built.Packages[0].Id);
        Assert.Equal("13.0.1", built.Packages[0].Versions[0].Version);
        Assert.Equal("MIT", built.Packages[0].Versions[0].License);
        Assert.Equal("4.3.0", built.Packages[0].Versions[0].Dependencies["Microsoft.CSharp"]);

        string json1 = CandidateCatalogLoader.Serialize(built);
        CandidateCatalog parsed = CandidateCatalogLoader.Parse(Encoding.UTF8.GetBytes(json1));
        string json2 = CandidateCatalogLoader.Serialize(parsed);

        Assert.Equal(json1, json2);
    }

    [Theory]
    [InlineData("{\"schemaVersion\":2,\"ecosystem\":\"nuget\",\"source\":\"x\",\"packages\":[]}", "unsupported schemaVersion")]
    [InlineData("{\"schemaVersion\":1,\"ecosystem\":\"maven\",\"source\":\"x\",\"packages\":[]}", "ecosystem must be")]
    [InlineData("{\"schemaVersion\":1,\"ecosystem\":\"nuget\",\"source\":\"x\",\"packages\":[],\"extra\":1}", "unknown property")]
    [InlineData("{\"schemaVersion\":1,\"ecosystem\":\"nuget\",\"source\":\"x\",\"packages\":[{\"id\":\"A\",\"versions\":[{\"version\":\"not-a-ver\",\"dependencies\":{}}]}]}", "not a valid NuGet version")]
    public void Rejects_invalid_catalog_files(string json, string expectedMessage)
    {
        InvalidInputException ex = Assert.Throws<InvalidInputException>(() =>
            CandidateCatalogLoader.Parse(Encoding.UTF8.GetBytes(json)));
        Assert.Contains(expectedMessage, ex.Message);
    }
}
