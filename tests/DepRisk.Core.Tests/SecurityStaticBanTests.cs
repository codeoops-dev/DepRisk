using System.Text;
using Xunit;

namespace DepRisk.Core.Tests;

/// <summary>
/// Machine-enforces DepRisk's zero-network, zero-dependency, and subprocess-confinement invariants across all
/// product source files under <c>src/</c> (S56, ADR 0055).
/// </summary>
public sealed class SecurityStaticBanTests
{
    private static readonly string[] BannedTokens =
    [
        // Networking / exfiltration APIs
        "System.Net.Http",
        "HttpClient",
        "HttpMessageHandler",
        "WebClient",
        "WebRequest",
        "HttpWebRequest",
        "System.Net.Sockets",
        "TcpClient",
        "UdpClient",
        "System.Net.Dns",
        "SmtpClient",
        "ClientWebSocket",

        // Unsafe shell execution, dynamic assembly loading, and unsafe XML/binary deserialization
        "UseShellExecute = true",
        "UseShellExecute=true",
        "BinaryFormatter",
        "Assembly.LoadFrom",
        "Assembly.LoadFile",
        "Assembly.UnsafeLoadFrom",
        "DtdProcessing.Parse",
    ];

    private static readonly HashSet<string> AllowedProcessStartInfoFiles = new(StringComparer.OrdinalIgnoreCase)
    {
        "AnalyzerProcess.cs",
        "ExternalOptimizer.cs",
        "KernelProcess.cs",
        "SymbolMineService.cs",
    };

    private static string FindRepoRoot()
    {
        string? fromEnv = Environment.GetEnvironmentVariable("DEPRISK_REPO_ROOT");
        if (!string.IsNullOrEmpty(fromEnv) && Directory.Exists(Path.Combine(fromEnv, "src")))
        {
            return fromEnv;
        }

        for (DirectoryInfo? dir = new(AppContext.BaseDirectory); dir is not null; dir = dir.Parent)
        {
            if (File.Exists(Path.Combine(dir.FullName, "DepRisk.slnx")) && Directory.Exists(Path.Combine(dir.FullName, "src")))
            {
                return dir.FullName;
            }
        }

        throw new InvalidOperationException("Repository root not found (DepRisk.slnx next to src/). Set DEPRISK_REPO_ROOT.");
    }

    private static IEnumerable<string> ProductSourceFiles(string srcDir) =>
        Directory.EnumerateFiles(srcDir, "*.cs", SearchOption.AllDirectories)
            .Where(path =>
            {
                string rel = Path.GetRelativePath(srcDir, path);
                string[] segments = rel.Split(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar);
                return !segments.Contains("obj", StringComparer.OrdinalIgnoreCase)
                    && !segments.Contains("bin", StringComparer.OrdinalIgnoreCase);
            });

    [Fact]
    public void Product_source_files_contain_zero_banned_network_or_unsafe_execution_apis()
    {
        string srcDir = Path.Combine(FindRepoRoot(), "src");
        List<string> files = ProductSourceFiles(srcDir).ToList();
        Assert.True(files.Count >= 50, $"Expected at least 50 product C# files under {srcDir}, found {files.Count}");

        List<string> violations = [];

        foreach (string file in files)
        {
            string text = File.ReadAllText(file, Encoding.UTF8);
            string rel = Path.GetRelativePath(srcDir, file).Replace('\\', '/');

            foreach (string token in BannedTokens)
            {
                if (text.Contains(token, StringComparison.Ordinal))
                {
                    violations.Add($"{rel}: contains banned token '{token}'");
                }
            }
        }

        Assert.True(violations.Count == 0, "Banned API usage detected in product code:\n" + string.Join('\n', violations));
    }

    [Fact]
    public void Only_audited_files_may_spawn_subprocesses_and_all_must_disable_shell_execute()
    {
        string srcDir = Path.Combine(FindRepoRoot(), "src");
        List<string> violations = [];
        int foundAllowed = 0;

        foreach (string file in ProductSourceFiles(srcDir))
        {
            string text = File.ReadAllText(file, Encoding.UTF8);
            if (!text.Contains("ProcessStartInfo", StringComparison.Ordinal))
            {
                continue;
            }

            string fileName = Path.GetFileName(file);
            string rel = Path.GetRelativePath(srcDir, file).Replace('\\', '/');

            if (!AllowedProcessStartInfoFiles.Contains(fileName))
            {
                violations.Add($"{rel}: uses ProcessStartInfo outside the audited allowlist");
                continue;
            }

            foundAllowed++;
            if (!text.Contains("UseShellExecute = false", StringComparison.Ordinal))
            {
                violations.Add($"{rel}: uses ProcessStartInfo without explicitly setting 'UseShellExecute = false'");
            }
        }

        Assert.Equal(AllowedProcessStartInfoFiles.Count, foundAllowed);
        Assert.True(violations.Count == 0, string.Join('\n', violations));
    }

    [Fact]
    public void Product_projects_have_zero_nuget_package_references()
    {
        string srcDir = Path.Combine(FindRepoRoot(), "src");
        string[] projects = Directory.GetFiles(srcDir, "*.csproj", SearchOption.AllDirectories);
        Assert.True(projects.Length >= 4, $"Expected at least 4 product .csproj files under {srcDir}, found {projects.Length}");

        List<string> violations = [];

        foreach (string proj in projects)
        {
            string text = File.ReadAllText(proj, Encoding.UTF8);
            if (text.Contains("<PackageReference", StringComparison.OrdinalIgnoreCase))
            {
                violations.Add(Path.GetRelativePath(srcDir, proj).Replace('\\', '/'));
            }
        }

        Assert.True(violations.Count == 0, "Product .csproj files must have zero PackageReference entries:\n" + string.Join('\n', violations));
    }
}
