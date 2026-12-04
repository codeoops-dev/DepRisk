using DepRisk.Core.Advisories;
using DepRisk.Core.Config;
using DepRisk.Core.Hypergraph;
using DepRisk.Core.Model;
using DepRisk.Core.Versioning;
using Xunit;

namespace DepRisk.Core.Tests;

public sealed class CargoAndGoTests
{
    [Fact]
    public void Cargo_and_Go_ecosystems_are_registered_and_parse_versions()
    {
        Assert.True(Ecosystem.TryFromId("cargo", out Ecosystem? cargo));
        Assert.Equal("crates.io", cargo!.OsvName);
        Assert.True(cargo.TryParseVersion("1.0.210", out NuGetVersion? cargoVer));
        Assert.Equal("1.0.210", cargoVer!.ToString());
        Assert.False(cargo.TryParseVersion("v1.0.210", out _));

        Assert.True(Ecosystem.TryFromId("go", out Ecosystem? go));
        Assert.Equal("Go", go!.OsvName);
        Assert.True(go.TryParseVersion("v0.17.0", out NuGetVersion? goV));
        Assert.True(go.TryParseVersion("0.17.0", out NuGetVersion? goBare));
        Assert.Equal(goV, goBare);
        Assert.True(go.TryParseVersion("v0.0.0-20240101120000-abcdef123456", out _));
        Assert.True(go.TryParseVersion("v2.1.0+incompatible", out _));
    }

    [Fact]
    public void AdvisoryIndex_matches_Cargo_and_Go_osv_records()
    {
        Advisory cargoAdv = new(
            "RUSTSEC-2099-0001",
            ["CVE-2099-9101"],
            "Synthetic Cargo flaw",
            Withdrawn: false,
            [],
            "HIGH",
            [new AffectedPackage("crates.io", "serde", [new AffectedRange("SEMVER", [new RangeEvent("introduced", "1.0.0"), new RangeEvent("fixed", "1.0.200")])], [])]);

        Advisory goAdv = new(
            "GO-2099-0001",
            ["CVE-2099-9102"],
            "Synthetic Go flaw",
            Withdrawn: false,
            [],
            "HIGH",
            [new AffectedPackage("Go", "golang.org/x/net", [new AffectedRange("SEMVER", [new RangeEvent("introduced", "0"), new RangeEvent("fixed", "0.23.0")])], [])]);

        AdvisoryIndex cargoIndex = AdvisoryIndex.Build([cargoAdv], Ecosystem.Cargo);
        Assert.True(Ecosystem.Cargo.TryParseVersion("1.0.150", out NuGetVersion? vCargo));
        Assert.Single(cargoIndex.Find("serde", vCargo!));

        AdvisoryIndex goIndex = AdvisoryIndex.Build([goAdv], Ecosystem.Go);
        Assert.True(Ecosystem.Go.TryParseVersion("v0.17.0", out NuGetVersion? vGo));
        Assert.Single(goIndex.Find("golang.org/x/net", vGo!));
    }

    [Fact]
    public void HypergraphBuilder_and_DepRiskConfig_support_cargo_and_go()
    {
        TargetGraph cargoTarget = new(
            "cargo",
            [
                new ResolvedPackage("serde", "1.0.210", IsDirect: true, [new DependencyRef("serde_derive", "1.0.210")], "1.0.210"),
                new ResolvedPackage("serde_derive", "1.0.210", IsDirect: false, []),
            ]);

        ScanResult scan = new(1, new ToolInfo("deprisk", "1.1.0"), Ecosystem.Cargo.Id, [new ProjectGraph("crate", "Cargo.lock", [cargoTarget])]);
        HypergraphResult graph = HypergraphBuilder.Build(scan);
        TargetHypergraph tg = Assert.Single(Assert.Single(graph.Projects).Targets);
        Assert.Equal(0, tg.Stats.Violated);
        Assert.Equal(0, tg.Stats.Unresolved);

        Assert.Equal(Ecosystem.Cargo, DepRiskConfig.Parse("[project]\necosystem = \"cargo\"\n").Project.Ecosystem);
        Assert.Equal(Ecosystem.Go, DepRiskConfig.Parse("[project]\necosystem = \"go\"\n").Project.Ecosystem);
    }
}
