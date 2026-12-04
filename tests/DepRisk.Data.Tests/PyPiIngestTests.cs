using DepRisk.Core;
using DepRisk.Core.Model;
using DepRisk.Data.OpenVex;
using DepRisk.Data.PyPi;
using DepRisk.Data.Sbom;
using Xunit;

namespace DepRisk.Data.Tests;

public sealed class PyPiIngestTests
{
    [Fact]
    public void UvLockParser_extracts_direct_and_transitive_packages()
    {
        const string uvLock = """
            version = 1

            [[package]]
            name = "demo-app"
            version = "0.1.0"
            source = { virtual = "." }
            dependencies = [
                { name = "requests" },
            ]

            [[package]]
            name = "requests"
            version = "2.31.0"
            source = { registry = "https://pypi.org/simple" }
            dependencies = [
                { name = "urllib3" },
            ]

            [[package]]
            name = "urllib3"
            version = "2.0.4"
            source = { registry = "https://pypi.org/simple" }
            """;

        ProjectGraph graph = UvLockParser.Parse(uvLock, "uv.lock", "fallback");
        Assert.Equal("demo-app", graph.Name);
        TargetGraph target = Assert.Single(graph.Targets);
        Assert.Equal(2, target.Packages.Count);

        ResolvedPackage requests = Assert.Single(target.Packages, p => p.Id == "requests");
        Assert.True(requests.IsDirect);
        Assert.Single(requests.Dependencies, d => d.Id == "urllib3");

        ResolvedPackage urllib3 = Assert.Single(target.Packages, p => p.Id == "urllib3");
        Assert.False(urllib3.IsDirect);
    }

    [Fact]
    public void PoetryLockParser_reads_dependencies_and_optional_pyproject()
    {
        const string poetryLock = """
            [[package]]
            name = "requests"
            version = "2.31.0"

            [package.dependencies]
            urllib3 = "^2.0.0"

            [[package]]
            name = "urllib3"
            version = "2.0.4"
            """;

        const string pyProject = """
            [tool.poetry]
            name = "my-poetry-app"

            [tool.poetry.dependencies]
            python = "^3.11"
            requests = "^2.31.0"
            """;

        ProjectGraph graph = PoetryLockParser.Parse(poetryLock, "poetry.lock", "fallback", () => pyProject);
        Assert.Equal("my-poetry-app", graph.Name);
        TargetGraph target = Assert.Single(graph.Targets);
        ResolvedPackage requests = Assert.Single(target.Packages, p => p.Id == "requests");
        Assert.True(requests.IsDirect);
        Assert.Equal(">=2.31.0,<3.0.0", requests.Requested);
        Assert.Single(requests.Dependencies, d => d.Id == "urllib3" && d.Range == ">=2.0.0,<3.0.0");
    }

    [Fact]
    public void RequirementsTxtParser_parses_pinned_entries_with_extras_markers_and_hashes()
    {
        const string reqs = """
            # Pinned production dependencies
            Django==4.2.7
            requests[security]==2.31.0 ; python_version >= "3.8"
            urllib3==2.0.4 \
                --hash=sha256:abcdef
            unpinned>=1.0
            """;

        ProjectGraph graph = RequirementsTxtParser.Parse(reqs, "requirements.txt", "my-app");
        TargetGraph target = Assert.Single(graph.Targets);
        Assert.Equal(3, target.Packages.Count);
        Assert.Contains(target.Packages, p => p.Id == "django" && p.Version == "4.2.7" && p.IsDirect);
        Assert.Contains(target.Packages, p => p.Id == "requests" && p.Version == "2.31.0" && p.IsDirect);
        Assert.Contains(target.Packages, p => p.Id == "urllib3" && p.Version == "2.0.4" && p.IsDirect);
    }

    [Fact]
    public void SbomParser_and_OpenVexWriter_support_pypi_purls()
    {
        const string cdx = """
            {
              "bomFormat": "CycloneDX",
              "specVersion": "1.5",
              "metadata": {
                "component": { "bom-ref": "app", "name": "py-service", "type": "application" }
              },
              "components": [
                { "bom-ref": "req", "name": "Requests", "version": "2.31.0", "type": "library", "purl": "pkg:pypi/Requests@2.31.0" }
              ],
              "dependencies": [
                { "ref": "app", "dependsOn": ["req"] }
              ]
            }
            """;

        (Ecosystem eco, ProjectGraph graph) = SbomParser.Parse(cdx, "bom.json", "fallback", requested: null);
        Assert.Equal(Ecosystem.PyPI, eco);
        ResolvedPackage pkg = Assert.Single(Assert.Single(graph.Targets).Packages);
        Assert.Equal("requests", pkg.Id);
        Assert.Equal("2.31.0", pkg.Version);
        Assert.True(pkg.IsDirect);

        Assert.Equal("pkg:pypi/requests@2.31.0", OpenVexWriter.PackageUrl("pypi", "requests", "2.31.0"));
    }
}
