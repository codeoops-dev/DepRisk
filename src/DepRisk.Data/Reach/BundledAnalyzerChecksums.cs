using System.Reflection;
using System.Security.Cryptography;
using System.Text;
using DepRisk.Core;

namespace DepRisk.Data.Reach;

/// <summary>
/// SHA-256 checksums of the bundled reachability analyzers, embedded into <c>deprisk.dll</c> at pack time (ADR 0034) and checked before
/// running a bundled binary. A development build without <c>-p:BundleAnalyzers=true</c> has no embedded table.
/// </summary>
public sealed class BundledAnalyzerChecksums
{
    public const string ResourceName = "DepRisk.Cli.BundledAnalyzerChecksums.txt";

    public const string Header = "# deprisk-bundled-analyzers-sha256 v1";

    private readonly IReadOnlyDictionary<string, string> _checksums;

    private BundledAnalyzerChecksums(IReadOnlyDictionary<string, string> checksums) => _checksums = checksums;

    public IReadOnlyDictionary<string, string> Checksums => _checksums;

    /// <summary>
    /// Reads the embedded checksum table from <paramref name="assembly"/>, or returns null when the assembly was built without bundled
    /// analyzers. A present but malformed table fails closed with <see cref="AnalyzerIntegrityException"/>.
    /// </summary>
    public static BundledAnalyzerChecksums? FromAssembly(Assembly? assembly)
    {
        if (assembly is null)
        {
            return null;
        }

        using Stream? stream = assembly.GetManifestResourceStream(ResourceName);

        if (stream is null)
        {
            return null;
        }

        using StreamReader reader = new(stream, Encoding.UTF8, detectEncodingFromByteOrderMarks: true);
        return Parse(reader.ReadToEnd());
    }

    /// <summary>Parses the embedded checksum table strictly; any format error throws <see cref="AnalyzerIntegrityException"/>.</summary>
    public static BundledAnalyzerChecksums Parse(string content)
    {
        ArgumentNullException.ThrowIfNull(content);

        string[] lines = content.Replace("\r\n", "\n", StringComparison.Ordinal).Split('\n');

        if (lines.Length == 0 || lines[0] != Header)
        {
            throw new AnalyzerIntegrityException("the embedded analyzer checksum table has an unexpected header.");
        }

        Dictionary<string, string> map = new(StringComparer.Ordinal);
        HashSet<string> knownPlatforms = new(AnalyzerLocator.BundledPlatforms, StringComparer.Ordinal);

        for (int i = 1; i < lines.Length; i++)
        {
            string line = lines[i];

            if (line.Length == 0)
            {
                continue;
            }

            string[] parts = line.Split(' ');

            if (parts.Length != 2)
            {
                throw new AnalyzerIntegrityException($"the embedded analyzer checksum table is malformed on line {i + 1}.");
            }

            string platform = parts[0];
            string hash = parts[1];

            if (!knownPlatforms.Contains(platform))
            {
                throw new AnalyzerIntegrityException($"the embedded analyzer checksum table names an unknown platform '{SafeText.Clean(platform, 40)}' on line {i + 1}.");
            }

            if (!IsLowerSha256Hex(hash))
            {
                throw new AnalyzerIntegrityException($"the embedded analyzer checksum table has an invalid SHA-256 digest for '{platform}' on line {i + 1}.");
            }

            if (!map.TryAdd(platform, hash))
            {
                throw new AnalyzerIntegrityException($"the embedded analyzer checksum table lists '{platform}' more than once.");
            }
        }

        if (map.Count == 0)
        {
            throw new AnalyzerIntegrityException("the embedded analyzer checksum table is empty.");
        }

        return new BundledAnalyzerChecksums(map);
    }

    /// <summary>Builds a checksum table directly from a platform-to-SHA256 map (validating every entry).</summary>
    public static BundledAnalyzerChecksums FromMap(IReadOnlyDictionary<string, string> checksums)
    {
        ArgumentNullException.ThrowIfNull(checksums);

        StringBuilder builder = new();
        builder.Append(Header).Append('\n');

        foreach (KeyValuePair<string, string> pair in checksums.OrderBy(p => p.Key, StringComparer.Ordinal))
        {
            builder.Append(pair.Key).Append(' ').Append(pair.Value).Append('\n');
        }

        return Parse(builder.ToString());
    }

    public string? ExpectedFor(string platform) =>
        _checksums.TryGetValue(platform, out string? hash) ? hash : null;

    /// <summary>
    /// Verifies that the file at <paramref name="path"/> matches the embedded SHA-256 for <paramref name="platform"/>.
    /// Returns the verified lowercase SHA-256 hex digest, or throws <see cref="AnalyzerIntegrityException"/> on any mismatch or read error.
    /// </summary>
    public string VerifyFile(string path, string platform)
    {
        string? expected = ExpectedFor(platform);

        if (expected is null)
        {
            throw new AnalyzerIntegrityException(
                $"bundled analyzer for '{SafeText.Clean(platform, 40)}' has no embedded checksum; refusing to run {SafeText.Clean(path, 200)}.");
        }

        string actual;

        try
        {
            using FileStream stream = File.OpenRead(path);
            actual = Convert.ToHexStringLower(SHA256.HashData(stream));
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            throw new AnalyzerIntegrityException(
                $"cannot read bundled analyzer for '{SafeText.Clean(platform, 40)}' at {SafeText.Clean(path, 200)} to verify its checksum ({ex.Message}).",
                ex);
        }

        if (!string.Equals(actual, expected, StringComparison.Ordinal))
        {
            throw new AnalyzerIntegrityException(
                $"bundled analyzer checksum mismatch for '{SafeText.Clean(platform, 40)}' at {SafeText.Clean(path, 200)}: "
                + $"expected sha256:{expected}, got sha256:{actual}. "
                + "The file may have been modified after installation; reinstall DepRisk.Cli or pass an explicit --analyzer.");
        }

        return actual;
    }

    private static bool IsLowerSha256Hex(string value)
    {
        if (value.Length != 64)
        {
            return false;
        }

        foreach (char c in value)
        {
            if (c is not ((>= '0' and <= '9') or (>= 'a' and <= 'f')))
            {
                return false;
            }
        }

        return true;
    }
}
