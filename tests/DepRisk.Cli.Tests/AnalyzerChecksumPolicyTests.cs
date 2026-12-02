using System.Text;
using DepRisk.Data.Reach;
using Xunit;

namespace DepRisk.Cli.Tests;

/// <summary>
/// Keeps the pack-time checksum embedding, the package verifier, and the package workflow's tamper check aligned with the CLI's
/// run-time verifier (ADR 0034).
/// </summary>
public sealed class AnalyzerChecksumPolicyTests
{
    private static string Read(string relative) =>
        File.ReadAllText(Path.Combine(DocsConsistencyTests.Root(), relative.Replace('/', Path.DirectorySeparatorChar)), Encoding.UTF8).Replace("\r\n", "\n");

    [Fact]
    public void Project_file_embeds_the_checksum_resource_under_the_name_the_cli_reads()
    {
        string csproj = Read("src/DepRisk.Cli/DepRisk.Cli.csproj");

        Assert.Contains("GenerateBundledAnalyzerChecksums", csproj);
        Assert.Contains(BundledAnalyzerChecksums.ResourceName, csproj);
        Assert.Contains(BundledAnalyzerChecksums.Header, csproj);
        Assert.Contains("GetFileHash", csproj);
    }

    [Fact]
    public void Package_verifier_checks_the_same_embedded_header_as_the_cli()
    {
        string script = Read("build/verify-package.py");

        Assert.Contains("read_embedded_checksums", script);
        Assert.Contains(BundledAnalyzerChecksums.Header, script);
    }

    [Fact]
    public void Package_workflow_tests_that_a_tampered_bundled_analyzer_exits_3()
    {
        string workflow = Read(".github/workflows/package.yml");

        Assert.Contains("Tampered bundled analyzer", workflow);
        Assert.Contains("-ne 3", workflow);
        Assert.Contains("checksum mismatch", workflow);
    }
}
