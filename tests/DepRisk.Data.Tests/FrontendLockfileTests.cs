using DepRisk.Core;
using DepRisk.Core.Hypergraph;
using DepRisk.Core.Model;
using DepRisk.Data.Npm;
using Xunit;

namespace DepRisk.Data.Tests;

public sealed class FrontendLockfileTests : IDisposable
{
    private readonly string _work = Path.Combine(Path.GetTempPath(), "deprisk-frontend-" + Guid.NewGuid().ToString("N"));

    public FrontendLockfileTests() => Directory.CreateDirectory(_work);

    public void Dispose()
    {
        if (Directory.Exists(_work))
        {
            Directory.Delete(_work, recursive: true);
        }
    }

    [Fact]
    public void PnpmLockParser_reads_v9_importers_snapshots_and_scoped_packages()
    {
        const string yaml = """
            lockfileVersion: '9.0'

            importers:
              .:
                dependencies:
                  axios:
                    specifier: ^1.6.0
                    version: 1.6.8
                  '@scope/ui':
                    specifier: ^2.0.0
                    version: 2.1.0(react@18.3.1)

            packages:
              '@scope/ui@2.1.0':
                resolution: {integrity: sha512-x}
              axios@1.6.8:
                resolution: {integrity: sha512-x}
              follow-redirects@1.15.6:
                resolution: {integrity: sha512-x}

            snapshots:
              '@scope/ui@2.1.0(react@18.3.1)': {}
              axios@1.6.8:
                dependencies:
                  follow-redirects: 1.15.6
              follow-redirects@1.15.6: {}
            """;

        ProjectGraph graph = PnpmLockParser.Parse(yaml, "pnpm-lock.yaml", "frontend-app");
        TargetGraph target = Assert.Single(graph.Targets);
        Assert.Equal(3, target.Packages.Count);

        ResolvedPackage axios = Assert.Single(target.Packages, p => p.Id == "axios");
        Assert.True(axios.IsDirect);
        Assert.Equal("^1.6.0", axios.Requested);
        Assert.Single(axios.Dependencies, d => d.Id == "follow-redirects" && d.Range == "1.15.6");

        ResolvedPackage ui = Assert.Single(target.Packages, p => p.Id == "@scope/ui");
        Assert.True(ui.IsDirect);
        Assert.Equal("2.1.0", ui.Version);

        ResolvedPackage fr = Assert.Single(target.Packages, p => p.Id == "follow-redirects");
        Assert.False(fr.IsDirect);
    }

    [Fact]
    public void YarnLockParser_reads_classic_v1_and_berry_yaml_with_package_json()
    {
        const string yarnV1 = """
            # yarn lockfile v1

            axios@^1.6.0:
              version "1.6.8"
              dependencies:
                follow-redirects "^1.15.4"

            follow-redirects@^1.15.4:
              version "1.15.6"
            """;

        const string pkgJson = """
            {
              "name": "my-react-web",
              "dependencies": {
                "axios": "^1.6.0"
              }
            }
            """;

        ProjectGraph g1 = YarnLockParser.Parse(yarnV1, "yarn.lock", "fallback", () => pkgJson);
        Assert.Equal("my-react-web", g1.Name);
        TargetGraph t1 = Assert.Single(g1.Targets);
        Assert.True(Assert.Single(t1.Packages, p => p.Id == "axios").IsDirect);
        Assert.False(Assert.Single(t1.Packages, p => p.Id == "follow-redirects").IsDirect);

        const string yarnBerry = """
            __metadata:
              version: 8

            "axios@npm:^1.6.0":
              version: 1.6.8
              dependencies:
                follow-redirects: "npm:^1.15.4"

            "follow-redirects@npm:^1.15.4":
              version: 1.15.6
            """;

        ProjectGraph g2 = YarnLockParser.Parse(yarnBerry, "yarn.lock", "fallback", () => pkgJson);
        TargetGraph t2 = Assert.Single(g2.Targets);
        Assert.Equal(2, t2.Packages.Count);
        Assert.Single(Assert.Single(t2.Packages, p => p.Id == "axios").Dependencies, d => d.Id == "follow-redirects" && d.Range == "^1.15.4");

        // Hypergraph validation works cleanly for Yarn/pnpm too
        ScanResult scan = new(1, new ToolInfo("deprisk", "1.3.0"), Ecosystem.Npm.Id, [g2]);
        HypergraphResult hyper = HypergraphBuilder.Build(scan);
        Assert.Equal(0, Assert.Single(Assert.Single(hyper.Projects).Targets).Stats.Violated);
    }

    [Fact]
    public void ScanService_auto_detects_pnpm_and_yarn_and_respects_directory_precedence()
    {
        string pnpmDir = Path.Combine(_work, "pnpm-app");
        Directory.CreateDirectory(pnpmDir);
        File.WriteAllText(
            Path.Combine(pnpmDir, "pnpm-lock.yaml"),
            "lockfileVersion: '9.0'\npackages:\n  lodash@4.17.21:\n    resolution: {integrity: sha512-x}\n");

        ScanResult pnpmScan = ScanService.Scan(pnpmDir, new ToolInfo("deprisk", "1.3.0"));
        Assert.Equal("npm", pnpmScan.Ecosystem);
        Assert.Equal("lodash", Assert.Single(Assert.Single(Assert.Single(pnpmScan.Projects).Targets).Packages).Id);

        // If yarn.lock is ALSO added in the same directory, pnpm-lock.yaml wins (no double-counting).
        File.WriteAllText(
            Path.Combine(pnpmDir, "yarn.lock"),
            "# yarn lockfile v1\n\nms@^2.0.0:\n  version \"2.1.3\"\n");

        ScanResult dedup = ScanService.Scan(pnpmDir, new ToolInfo("deprisk", "1.3.0"));
        Assert.Single(dedup.Projects);
        Assert.Equal("pnpm-lock.yaml", dedup.Projects[0].AssetsFile);
    }
}
