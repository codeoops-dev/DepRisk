using System.IO.Compression;
using System.Text;
using System.Text.Json;
using DepRisk.Audit;
using DepRisk.Core;
using Xunit;

namespace DepRisk.Cli.Tests;

/// <summary>End-to-end and tamper-resistance tests for <c>deprisk bundle create|verify|import</c> (ADR 0047).</summary>
public sealed class BundleCommandTests : IDisposable
{
    private readonly string _root = Path.Combine(Path.GetTempPath(), "deprisk-bundle-" + Guid.NewGuid().ToString("N"));

    public BundleCommandTests() => Directory.CreateDirectory(_root);

    public void Dispose() => Directory.Delete(_root, recursive: true);

    private (int Code, string Out, string Err) Run(string cwd, params string[] args)
    {
        using StringWriter output = new();
        using StringWriter error = new();
        int code = CliApp.Run(args, output, error, TestContext.For(cwd));
        return (code, output.ToString(), error.ToString());
    }

    private (string PrivKey, string PubKey, string OtherPubKey, string AdvFile, string KevFile) SetupKeysAndInputs()
    {
        string priv = Path.Combine(_root, "bundle.key");
        string pub = Path.Combine(_root, "bundle.pub");
        string otherPub = Path.Combine(_root, "other.pub");

        using (AuditSigner s = AuditSigner.Generate())
        {
            File.WriteAllText(priv, s.ExportPrivatePem());
            File.WriteAllText(pub, s.ExportPublicPem());
        }

        using (AuditSigner other = AuditSigner.Generate())
        {
            File.WriteAllText(otherPub, other.ExportPublicPem());
        }

        string adv = Path.Combine(_root, "osv.json");
        string kev = Path.Combine(_root, "kev.json");
        File.WriteAllText(adv, NpmFixtures.ReadReach("osv/DEPRISK-EXAMPLE-0001.json"));
        File.WriteAllText(kev, """{"vulnerabilities":[]}""");

        return (priv, pub, otherPub, adv, kev);
    }

    [Fact]
    public void Bundle_create_verify_and_import_round_trip_succeeds()
    {
        (string priv, string pub, _, string adv, string kev) = SetupKeysAndInputs();
        string bundleZip = Path.Combine(_root, "offline.zip");
        string destDir = Path.Combine(_root, "unpacked");

        // 1. Create signed bundle
        (int cCode, string cOut, string cErr) = Run(
            _root, "bundle", "create", "--key", priv, "--out", bundleZip,
            "--advisories", adv, "--kev", kev, "--timestamp", "2026-12-02T00:00:00Z");
        Assert.Equal((int)ExitCode.Success, cCode);
        Assert.Equal(string.Empty, cErr);
        Assert.Contains("2 file(s)", cOut);
        Assert.True(File.Exists(bundleZip));

        // 2. Verify signed bundle (JSON)
        (int vCode, string vOut, string vErr) = Run(
            _root, "bundle", "verify", bundleZip, "--pubkey", pub, "--format", "json");
        Assert.Equal((int)ExitCode.Success, vCode);
        Assert.Equal(string.Empty, vErr);

        using (JsonDocument doc = JsonDocument.Parse(vOut))
        {
            Assert.True(doc.RootElement.GetProperty("verified").GetBoolean());
            Assert.Equal(2, doc.RootElement.GetProperty("files").GetArrayLength());
        }

        // 3. Import verified bundle
        (int iCode, string iOut, string iErr) = Run(
            _root, "bundle", "import", bundleZip, "--pubkey", pub, "--dest", destDir);
        Assert.Equal((int)ExitCode.Success, iCode);
        Assert.Equal(string.Empty, iErr);
        Assert.Contains("imported into", iOut);
        Assert.True(File.Exists(Path.Combine(destDir, "files", "advisories", "osv.json")));
        Assert.True(File.Exists(Path.Combine(destDir, "files", "kev", "kev.json")));

        // 4. Re-importing into non-empty destination without --force is refused (exit 4)
        (int noForceCode, _, string noForceErr) = Run(
            _root, "bundle", "import", bundleZip, "--pubkey", pub, "--dest", destDir);
        Assert.Equal((int)ExitCode.InvalidInput, noForceCode);
        Assert.Contains("--force", noForceErr);

        // 5. Re-importing with --force succeeds
        (int forceCode, _, _) = Run(
            _root, "bundle", "import", bundleZip, "--pubkey", pub, "--dest", destDir, "--force");
        Assert.Equal((int)ExitCode.Success, forceCode);
    }

    [Fact]
    public void Bundle_verify_and_import_reject_wrong_key_tampered_payload_and_extra_unsigned_file()
    {
        (string priv, string pub, string otherPub, string adv, string kev) = SetupKeysAndInputs();
        string bundleZip = Path.Combine(_root, "offline.zip");

        (int cCode, _, _) = Run(_root, "bundle", "create", "--key", priv, "--out", bundleZip, "--advisories", adv, "--kev", kev);
        Assert.Equal((int)ExitCode.Success, cCode);

        // Wrong public key -> exit 3 (AuditIntegrityFailure)
        (int wrongKeyCode, _, _) = Run(_root, "bundle", "verify", bundleZip, "--pubkey", otherPub);
        Assert.Equal((int)ExitCode.AuditIntegrityFailure, wrongKeyCode);

        // Tamper with payload file inside ZIP -> exit 3 AND import writes zero files!
        string tamperedZip = Path.Combine(_root, "tampered.zip");
        File.Copy(bundleZip, tamperedZip);
        using (ZipArchive zip = ZipFile.Open(tamperedZip, ZipArchiveMode.Update))
        {
            ZipArchiveEntry entry = zip.GetEntry("files/kev/kev.json")!;
            entry.Delete();
            ZipArchiveEntry replaced = zip.CreateEntry("files/kev/kev.json");
            using StreamWriter sw = new(replaced.Open(), Encoding.UTF8);
            sw.Write("""{"vulnerabilities":["TAMPERED"]}""");
        }

        string untouchedDest = Path.Combine(_root, "should-not-exist");
        (int tamperCode, _, string tamperErr) = Run(
            _root, "bundle", "import", tamperedZip, "--pubkey", pub, "--dest", untouchedDest);
        Assert.Equal((int)ExitCode.AuditIntegrityFailure, tamperCode);
        Assert.Contains("failed integrity check", tamperErr);
        Assert.False(Directory.Exists(untouchedDest));

        // Add an extra unsigned file into ZIP -> exit 3
        string extraZip = Path.Combine(_root, "extra.zip");
        File.Copy(bundleZip, extraZip);
        using (ZipArchive zip = ZipFile.Open(extraZip, ZipArchiveMode.Update))
        {
            ZipArchiveEntry extra = zip.CreateEntry("files/kev/injected.json");
            using StreamWriter sw = new(extra.Open(), Encoding.UTF8);
            sw.Write("{}");
        }

        (int extraCode, _, string extraErr) = Run(_root, "bundle", "verify", extraZip, "--pubkey", pub);
        Assert.Equal((int)ExitCode.AuditIntegrityFailure, extraCode);
        Assert.Contains("unsigned extra file", extraErr);
    }
}
