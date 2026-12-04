using DepRisk.Core;
using DepRisk.Core.Model;
using DepRisk.Data.Composer;
using DepRisk.Data.Maven;
using DepRisk.Data.OpenVex;
using DepRisk.Data.Sbom;
using Xunit;

namespace DepRisk.Data.Tests;

public sealed class MavenAndComposerIngestTests
{
    [Fact]
    public void PomXmlParser_resolves_properties_and_rejects_xxe_dtd()
    {
        const string pom = """
            <project xmlns="http://maven.apache.org/POM/4.0.0">
              <groupId>com.example</groupId>
              <artifactId>billing-api</artifactId>
              <version>1.0.0</version>
              <properties>
                <log4j.version>2.14.1</log4j.version>
              </properties>
              <dependencies>
                <dependency>
                  <groupId>org.apache.logging.log4j</groupId>
                  <artifactId>log4j-core</artifactId>
                  <version>${log4j.version}</version>
                </dependency>
              </dependencies>
            </project>
            """;

        ProjectGraph graph = PomXmlParser.Parse(pom, "pom.xml", "fallback");
        Assert.Equal("com.example:billing-api", graph.Name);
        ResolvedPackage pkg = Assert.Single(Assert.Single(graph.Targets).Packages);
        Assert.Equal("org.apache.logging.log4j:log4j-core", pkg.Id);
        Assert.Equal("2.14.1", pkg.Version);
        Assert.True(pkg.IsDirect);

        const string xxePom = """
            <?xml version="1.0"?>
            <!DOCTYPE foo [ <!ENTITY xxe SYSTEM "file:///etc/passwd"> ]>
            <project><artifactId>&xxe;</artifactId></project>
            """;

        Assert.Throws<InvalidInputException>(() => PomXmlParser.Parse(xxePom, "pom.xml", "fallback"));
    }

    [Fact]
    public void GradleLockParser_and_ComposerLockParser_extract_packages()
    {
        const string gradle = """
            # Gradle lockfile
            org.apache.logging.log4j:log4j-core:2.14.1=compileClasspath,runtimeClasspath
            empty=testRuntimeClasspath
            """;

        ProjectGraph g = GradleLockParser.Parse(gradle, "gradle.lockfile", "app");
        ResolvedPackage m = Assert.Single(Assert.Single(g.Targets).Packages);
        Assert.Equal("org.apache.logging.log4j:log4j-core", m.Id);
        Assert.Equal("2.14.1", m.Version);

        const string composerLock = """
            {
              "packages": [
                { "name": "laravel/framework", "version": "v10.10.0", "require": { "php": "^8.1", "symfony/http-foundation": "^6.2" } },
                { "name": "symfony/http-foundation", "version": "v6.2.10", "require": { "php": ">=8.1" } }
              ]
            }
            """;

        ProjectGraph c = ComposerLockParser.Parse(composerLock, "composer.lock", "php-app");
        TargetGraph ct = Assert.Single(c.Targets);
        Assert.Equal(2, ct.Packages.Count);
        Assert.True(Assert.Single(ct.Packages, p => p.Id == "laravel/framework").IsDirect);
        Assert.False(Assert.Single(ct.Packages, p => p.Id == "symfony/http-foundation").IsDirect);
    }

    [Fact]
    public void SbomParser_and_OpenVexWriter_support_maven_and_composer_purls()
    {
        const string mavenCdx = """
            {
              "bomFormat": "CycloneDX",
              "specVersion": "1.5",
              "metadata": { "component": { "bom-ref": "app", "name": "java-app", "type": "application" } },
              "components": [
                { "bom-ref": "l", "name": "log4j-core", "version": "2.14.1", "type": "library", "purl": "pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1" }
              ],
              "dependencies": [ { "ref": "app", "dependsOn": ["l"] } ]
            }
            """;

        (Ecosystem mEco, ProjectGraph mGraph) = SbomParser.Parse(mavenCdx, "bom.json", "fallback", requested: null);
        Assert.Equal(Ecosystem.Maven, mEco);
        Assert.Equal("org.apache.logging.log4j:log4j-core", Assert.Single(Assert.Single(mGraph.Targets).Packages).Id);
        Assert.Equal("pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1", OpenVexWriter.PackageUrl("maven", "org.apache.logging.log4j:log4j-core", "2.14.1"));

        const string compCdx = """
            {
              "bomFormat": "CycloneDX",
              "specVersion": "1.5",
              "metadata": { "component": { "bom-ref": "app", "name": "php-app", "type": "application" } },
              "components": [
                { "bom-ref": "s", "name": "http-foundation", "version": "v6.2.10", "type": "library", "purl": "pkg:composer/symfony/http-foundation@v6.2.10" }
              ],
              "dependencies": [ { "ref": "app", "dependsOn": ["s"] } ]
            }
            """;

        (Ecosystem cEco, ProjectGraph cGraph) = SbomParser.Parse(compCdx, "bom.json", "fallback", requested: null);
        Assert.Equal(Ecosystem.Composer, cEco);
        Assert.Equal("symfony/http-foundation", Assert.Single(Assert.Single(cGraph.Targets).Packages).Id);
        Assert.Equal("pkg:composer/symfony/http-foundation@v6.2.10", OpenVexWriter.PackageUrl("composer", "symfony/http-foundation", "v6.2.10"));
    }
}
