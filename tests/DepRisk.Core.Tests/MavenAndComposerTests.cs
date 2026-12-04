using DepRisk.Core.Advisories;
using DepRisk.Core.Config;
using DepRisk.Core.Versioning;
using Xunit;

namespace DepRisk.Core.Tests;

public sealed class MavenAndComposerTests
{
    [Fact]
    public void Maven_and_Composer_ecosystems_parse_versions_and_match_osv()
    {
        Assert.True(Ecosystem.TryFromId("maven", out Ecosystem? maven));
        Assert.Equal("Maven", maven!.OsvName);
        Assert.True(maven.TryParseVersion("2.14.1", out NuGetVersion? log4j));
        Assert.True(maven.TryParseVersion("5.3.30.RELEASE", out NuGetVersion? springRel));
        Assert.True(maven.TryParseVersion("5.3.30", out NuGetVersion? springPlain));
        Assert.Equal(springPlain, springRel);

        Assert.True(Ecosystem.TryFromId("composer", out Ecosystem? composer));
        Assert.Equal("Packagist", composer!.OsvName);
        Assert.True(composer.TryParseVersion("v6.2.10", out NuGetVersion? symV));
        Assert.True(composer.TryParseVersion("6.2.10", out NuGetVersion? symBare));
        Assert.Equal(symBare, symV);

        Advisory log4jAdv = new(
            "GHSA-jfh8-c2jp-5v3q",
            ["CVE-2021-44228"],
            "Log4Shell synthetic test",
            Withdrawn: false,
            [],
            "CRITICAL",
            [new AffectedPackage("Maven", "org.apache.logging.log4j:log4j-core", [new AffectedRange("ECOSYSTEM", [new RangeEvent("introduced", "2.0"), new RangeEvent("fixed", "2.15.0")])], [])]);

        AdvisoryIndex mavenIdx = AdvisoryIndex.Build([log4jAdv], Ecosystem.Maven);
        Assert.Single(mavenIdx.Find("org.apache.logging.log4j:log4j-core", log4j!));

        Assert.Equal(Ecosystem.Maven, DepRiskConfig.Parse("[project]\necosystem = \"maven\"\n").Project.Ecosystem);
        Assert.Equal(Ecosystem.Composer, DepRiskConfig.Parse("[project]\necosystem = \"composer\"\n").Project.Ecosystem);
    }
}
