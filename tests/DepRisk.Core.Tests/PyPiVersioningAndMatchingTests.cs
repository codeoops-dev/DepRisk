using DepRisk.Core.Advisories;
using DepRisk.Core.Config;
using DepRisk.Core.Hypergraph;
using DepRisk.Core.Model;
using DepRisk.Core.Versioning;
using Xunit;

namespace DepRisk.Core.Tests;

public sealed class PyPiVersioningAndMatchingTests
{
    [Fact]
    public void Pep440_orders_dev_pre_final_post_and_epochs_correctly()
    {
        string[] ordered =
        [
            "1.0.dev0",
            "1.0.dev1",
            "1.0a0",
            "1.0a1.dev0",
            "1.0a1",
            "1.0a1.post0",
            "1.0b1",
            "1.0rc1",
            "1.0",
            "1.0.post1",
            "1.0.1",
            "1!0.1",
        ];

        List<Pep440Version> parsed = ordered.Select(Pep440Version.Parse).ToList();

        for (int i = 0; i < parsed.Count - 1; i++)
        {
            Assert.True(parsed[i].CompareTo(parsed[i + 1]) < 0, $"Expected {ordered[i]} < {ordered[i + 1]}");
        }

        Assert.Equal(Pep440Version.Parse("1.0"), Pep440Version.Parse("1.0.0"));
        Assert.Equal(Pep440Version.Parse("2.31.0"), Pep440Version.Parse("2.31.0+local.1"));
    }

    [Theory]
    [InlineData(">=2.28,<3.0", "2.31.0", true)]
    [InlineData(">=2.28,<3.0", "3.0.0", false)]
    [InlineData("~=2.2.1", "2.2.9", true)]
    [InlineData("~=2.2.1", "2.3.0", false)]
    [InlineData("==1.4.*", "1.4.2", true)]
    [InlineData("==1.4.*", "1.5.0", false)]
    [InlineData("!=2.0.1,>=2.0.0", "2.0.1", false)]
    [InlineData("!=2.0.1,>=2.0.0", "2.0.4", true)]
    [InlineData("*", "2024.2.2", true)]
    public void Pep440_version_range_evaluates_specifiers(string spec, string version, bool expected)
    {
        Assert.True(Pep440VersionRange.TryParse(spec, out Pep440VersionRange? range));
        Assert.NotNull(range);
        Assert.Equal(expected, range!.Contains(Pep440Version.Parse(version)));
    }

    [Fact]
    public void Pep503_normalizes_package_names()
    {
        Assert.Equal("django-rest-framework", Ecosystem.NormalizePep503("Django_REST.Framework"));
        Assert.Equal("charset-normalizer", Ecosystem.NormalizePep503("charset_normalizer"));
        Assert.Equal("pyyaml", Ecosystem.NormalizePep503("PyYAML"));
    }

    [Fact]
    public void AdvisoryIndex_matches_PyPI_with_Pep503_normalization()
    {
        Advisory advisory = new(
            "GHSA-test-pypi-0001",
            ["CVE-2099-9001"],
            "Test PyPI vulnerability",
            Withdrawn: false,
            [],
            "HIGH",
            [
                new AffectedPackage(
                    "PyPI",
                    "Django_REST_Framework",
                    [new AffectedRange("ECOSYSTEM", [new RangeEvent("introduced", "3.14.0"), new RangeEvent("fixed", "3.15.2")])],
                    []),
            ]);

        AdvisoryIndex index = AdvisoryIndex.Build([advisory], Ecosystem.PyPI);

        Assert.True(Ecosystem.PyPI.TryParseVersion("3.14.0", out NuGetVersion? vulnerable));
        Assert.Single(index.Find("django-rest-framework", vulnerable!));

        Assert.True(Ecosystem.PyPI.TryParseVersion("3.15.2", out NuGetVersion? patched));
        Assert.Empty(index.Find("django.rest.framework", patched!));
    }

    [Fact]
    public void HypergraphBuilder_checks_PyPI_Pep440_constraints()
    {
        TargetGraph target = new(
            "python",
            [
                new ResolvedPackage("requests", "2.31.0", IsDirect: true, [new DependencyRef("urllib3", ">=1.21.1,<3")], "==2.31.0"),
                new ResolvedPackage("urllib3", "2.0.4", IsDirect: false, []),
            ]);

        ScanResult scan = new(1, new ToolInfo("deprisk", "1.1.0"), Ecosystem.PyPI.Id, [new ProjectGraph("app", "poetry.lock", [target])]);
        HypergraphResult graph = HypergraphBuilder.Build(scan);

        Assert.Equal("pypi", graph.Ecosystem);
        TargetHypergraph tg = Assert.Single(Assert.Single(graph.Projects).Targets);
        Assert.Equal(0, tg.Stats.Violated);
        Assert.Equal(0, tg.Stats.Unresolved);
    }

    [Fact]
    public void DepRiskConfig_accepts_pypi_ecosystem()
    {
        DepRiskConfig config = DepRiskConfig.Parse("[project]\necosystem = \"pypi\"\n");
        Assert.Equal(Ecosystem.PyPI, config.Project.Ecosystem);
    }
}
