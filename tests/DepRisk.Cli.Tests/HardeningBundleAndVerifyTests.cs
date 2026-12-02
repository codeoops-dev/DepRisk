using System.IO.Compression;
using System.Text;
using DepRisk.Audit;
using DepRisk.Core;
using Xunit;

namespace DepRisk.Cli.Tests;

/// <summary>Adversarial security &amp; edge-case hardening tests for offline bundles and verified apply (S46).</summary>
public sealed class HardeningBundleAndVerifyTests : IDisposable
{
    private readonly string _root = Path.Combine(Path.GetTempPath(), "deprisk-harden-" + Guid.NewGuid().ToString("N"));

    public HardeningBundleAndVerifyTests() => Directory.CreateDirectory(_root);

    public void Dispose() => Directory.Delete(_root, recursive: true);

    private (int Code, string Out, string Err) Run(string cwd, params string[] args)
    {
        using StringWriter output = new();
        using StringWriter error = new();
        int code = CliApp.Run(args, output, error, TestContext.For(cwd));
        return (code, output.ToString(), error.ToString());
    }

    [Fact]
    public void Bundle_rejects_zip_slip_traversal_missing_manifest_and_dsse_type_replay()
    {
        string priv = Path.Combine(_root, "k.key");
        string pub = Path.Combine(_root, "k.pub");
        using AuditSigner signer = AuditSigner.Generate();
        File.WriteAllText(priv, signer.ExportPrivatePem());
        File.WriteAllText(pub, signer.ExportPublicPem());

        // 1. Zip-slip crafted manifest signed by the real key -> MUST be rejected with exit 3 and write zero files!
        string slipZip = Path.Combine(_root, "zipslip.zip");
        byte[] evilManifest = Encoding.UTF8.GetBytes("""
            {"schemaVersion":1,"tool":{"name":"deprisk","version":"1.0"},"createdAt":"2026-12-02T00:00:00Z",
             "files":[{"role":"kev","path":"files/kev/../../escaped.txt","sha256":"e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855","bytes":0}]}
            """);
        string slipEnv = Dsse.Sign(signer, OfflineBundle.PayloadType, evilManifest);

        using (ZipArchive z = ZipFile.Open(slipZip, ZipArchiveMode.Create))
        {
            using (StreamWriter sw = new(z.CreateEntry(OfflineBundle.ManifestEntryName).Open()))
            {
                sw.Write(slipEnv);
            }

            z.CreateEntry("files/kev/../../escaped.txt").Open().Dispose();
        }

        string dest = Path.Combine(_root, "out-slip");
        (int slipCode, _, string slipErr) = Run(_root, "bundle", "import", slipZip, "--pubkey", pub, "--dest", dest);
        Assert.Equal((int)ExitCode.AuditIntegrityFailure, slipCode);
        Assert.Contains("unsafe bundle path", slipErr);
        Assert.False(Directory.Exists(dest));
        Assert.False(File.Exists(Path.Combine(_root, "escaped.txt")));

        // 2. DSSE payloadType replay (valid signature, wrong payloadType) -> exit 3
        string replayZip = Path.Combine(_root, "replay.zip");
        string wrongTypeEnv = Dsse.Sign(signer, "application/vnd.in-toto+json", evilManifest);
        using (ZipArchive z = ZipFile.Open(replayZip, ZipArchiveMode.Create))
        {
            using StreamWriter sw = new(z.CreateEntry(OfflineBundle.ManifestEntryName).Open());
            sw.Write(wrongTypeEnv);
        }

        (int replayCode, _, string replayErr) = Run(_root, "bundle", "verify", replayZip, "--pubkey", pub);
        Assert.Equal((int)ExitCode.AuditIntegrityFailure, replayCode);
        Assert.Contains("unexpected DSSE payloadType", replayErr);

        // 3. Missing manifest.dsse.json -> exit 3
        string noManifestZip = Path.Combine(_root, "nomanifest.zip");
        using (ZipArchive z = ZipFile.Open(noManifestZip, ZipArchiveMode.Create))
        {
            using StreamWriter sw = new(z.CreateEntry("files/kev/kev.json").Open());
            sw.Write("{}");
        }

        (int noManCode, _, _) = Run(_root, "bundle", "verify", noManifestZip, "--pubkey", pub);
        Assert.Equal((int)ExitCode.AuditIntegrityFailure, noManCode);

        // 4. Corrupted non-ZIP file -> exit 3
        string corruptZip = Path.Combine(_root, "corrupt.zip");
        File.WriteAllText(corruptZip, "not-a-zip");
        (int corruptCode, _, _) = Run(_root, "bundle", "verify", corruptZip, "--pubkey", pub);
        Assert.Equal((int)ExitCode.AuditIntegrityFailure, corruptCode);
    }

    [Fact]
    public void Apply_rejects_ambiguous_modes_and_policy_violating_plan_without_touching_manifest()
    {
        string proj = Path.Combine(_root, "proj");
        string osv = Path.Combine(_root, "osv");
        Directory.CreateDirectory(proj);
        Directory.CreateDirectory(osv);

        File.WriteAllText(Path.Combine(proj, "project.assets.json"), NpmFixtures.ReadReach("assets/project.assets.json"));
        string csprojPath = Path.Combine(proj, "App.csproj");
        string csprojOriginal = """
            <Project Sdk="Microsoft.NET.Sdk">
              <ItemGroup>
                <PackageReference Include="Newtonsoft.Json" Version="12.0.1" />
              </ItemGroup>
            </Project>
            """;
        File.WriteAllText(csprojPath, csprojOriginal);
        File.WriteAllText(Path.Combine(osv, "DEPRISK-EXAMPLE-0001.json"), NpmFixtures.ReadReach("osv/DEPRISK-EXAMPLE-0001.json"));

        string catalog = Path.Combine(_root, "catalog.json");
        File.WriteAllText(catalog, """
            {
              "schemaVersion": 1, "ecosystem": "nuget", "source": "test",
              "packages": [{ "id": "Newtonsoft.Json", "versions": [
                { "version": "12.0.1", "license": "MIT", "dependencies": {} },
                { "version": "13.0.1", "license": "MIT", "dependencies": {} }
              ]}]
            }
            """);

        string planFile = Path.Combine(_root, "plan.json");
        (int pCode, _, _) = Run(proj, "plan", ".", "--advisories", osv, "--catalog", catalog, "--budget", "10h", "--format", "json", "--out", planFile);
        Assert.Equal((int)ExitCode.Success, pCode);

        // Both --dry-run and --write -> exit 4
        (int bothCode, _, _) = Run(proj, "apply", planFile, "--dry-run", "--write", ".");
        Assert.Equal((int)ExitCode.InvalidInput, bothCode);

        // --write without --advisories/--catalog -> exit 4
        (int noFeedCode, _, _) = Run(proj, "apply", planFile, "--write", ".");
        Assert.Equal((int)ExitCode.InvalidInput, noFeedCode);

        // --write with --no-major Newtonsoft.Json rejects the major-upgrade plan (exit 2) and leaves App.csproj untouched!
        (int polCode, _, _) = Run(proj, "apply", planFile, "--write", ".", "--advisories", osv, "--catalog", catalog, "--no-major", "Newtonsoft.Json");
        Assert.Equal((int)ExitCode.PlanVerificationFailed, polCode);
        Assert.Equal(csprojOriginal, File.ReadAllText(csprojPath));
    }
}
