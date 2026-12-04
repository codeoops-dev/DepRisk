using DepRisk.Core;
using DepRisk.Core.Model;
using DepRisk.Data.Cargo;
using DepRisk.Data.Go;
using DepRisk.Data.OpenVex;
using DepRisk.Data.Sbom;
using Xunit;

namespace DepRisk.Data.Tests;

public sealed class CargoAndGoIngestTests
{
    [Fact]
    public void CargoLockParser_extracts_direct_and_transitive_crates()
    {
        const string cargoLock = """
            version = 3

            [[package]]
            name = "my-app"
            version = "0.1.0"
            dependencies = [
             "serde",
            ]

            [[package]]
            name = "serde"
            version = "1.0.210"
            source = "registry+https://github.com/rust-lang/crates.io-index"
            dependencies = [
             "serde_derive 1.0.210",
            ]

            [[package]]
            name = "serde_derive"
            version = "1.0.210"
            source = "registry+https://github.com/rust-lang/crates.io-index"
            """;

        ProjectGraph graph = CargoLockParser.Parse(cargoLock, "Cargo.lock", "fallback");
        Assert.Equal("my-app", graph.Name);
        TargetGraph target = Assert.Single(graph.Targets);
        Assert.Equal(2, target.Packages.Count);

        ResolvedPackage serde = Assert.Single(target.Packages, p => p.Id == "serde");
        Assert.True(serde.IsDirect);
        Assert.Single(serde.Dependencies, d => d.Id == "serde_derive" && d.Range == "1.0.210");

        ResolvedPackage derive = Assert.Single(target.Packages, p => p.Id == "serde_derive");
        Assert.False(derive.IsDirect);
    }

    [Fact]
    public void GoModParser_distinguishes_direct_and_indirect_modules()
    {
        const string goMod = """
            module github.com/example/service

            go 1.22

            require github.com/gin-gonic/gin v1.9.1

            require (
                golang.org/x/net v0.17.0
                golang.org/x/sys v0.13.0 // indirect
            )
            """;

        ProjectGraph graph = GoModParser.Parse(goMod, "go.mod", "fallback");
        Assert.Equal("github.com/example/service", graph.Name);
        TargetGraph target = Assert.Single(graph.Targets);
        Assert.Equal(3, target.Packages.Count);

        Assert.True(Assert.Single(target.Packages, p => p.Id == "github.com/gin-gonic/gin").IsDirect);
        Assert.True(Assert.Single(target.Packages, p => p.Id == "golang.org/x/net").IsDirect);
        Assert.False(Assert.Single(target.Packages, p => p.Id == "golang.org/x/sys").IsDirect);
    }

    [Fact]
    public void SbomParser_and_OpenVexWriter_support_cargo_and_golang_purls()
    {
        const string cargoCdx = """
            {
              "bomFormat": "CycloneDX",
              "specVersion": "1.5",
              "metadata": { "component": { "bom-ref": "app", "name": "rust-app", "type": "application" } },
              "components": [
                { "bom-ref": "s", "name": "serde", "version": "1.0.210", "type": "library", "purl": "pkg:cargo/serde@1.0.210" }
              ],
              "dependencies": [ { "ref": "app", "dependsOn": ["s"] } ]
            }
            """;

        (Ecosystem cargoEco, ProjectGraph cargoGraph) = SbomParser.Parse(cargoCdx, "bom.json", "fallback", requested: null);
        Assert.Equal(Ecosystem.Cargo, cargoEco);
        Assert.Equal("serde", Assert.Single(Assert.Single(cargoGraph.Targets).Packages).Id);
        Assert.Equal("pkg:cargo/serde@1.0.210", OpenVexWriter.PackageUrl("cargo", "serde", "1.0.210"));

        const string goCdx = """
            {
              "bomFormat": "CycloneDX",
              "specVersion": "1.5",
              "metadata": { "component": { "bom-ref": "app", "name": "go-app", "type": "application" } },
              "components": [
                { "bom-ref": "n", "name": "net", "version": "v0.17.0", "type": "library", "purl": "pkg:golang/golang.org/x/net@v0.17.0" }
              ],
              "dependencies": [ { "ref": "app", "dependsOn": ["n"] } ]
            }
            """;

        (Ecosystem goEco, ProjectGraph goGraph) = SbomParser.Parse(goCdx, "bom.json", "fallback", requested: null);
        Assert.Equal(Ecosystem.Go, goEco);
        Assert.Equal("golang.org/x/net", Assert.Single(Assert.Single(goGraph.Targets).Packages).Id);
        Assert.Equal("pkg:golang/golang.org/x/net@v0.17.0", OpenVexWriter.PackageUrl("go", "golang.org/x/net", "v0.17.0"));
    }
}
