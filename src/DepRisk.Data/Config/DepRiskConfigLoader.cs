using System.Text;
using DepRisk.Core;
using DepRisk.Core.Config;

namespace DepRisk.Data.Config;

/// <summary>A loaded and validated <c>deprisk.toml</c>, together with its location and SHA-256 digest (ADR 0035).</summary>
public sealed record LoadedConfig(string Path, string Directory, string Sha256, DepRiskConfig Config)
{
    /// <summary>Resolves a path written in the config file relative to the directory that holds <c>deprisk.toml</c>.</summary>
    public string? ResolvePath(string? value) =>
        value is null ? null : System.IO.Path.GetFullPath(value, Directory);

    /// <summary>Folds this config's SHA-256 into a command's <c>inputsDigest</c> for the audit log (Threat T13).</summary>
    public string FoldInputsDigest(string inputsDigest) =>
        Digest.Sha256Hex($"inputs:{inputsDigest}\nconfig:{Sha256}\n");
}

/// <summary>Loads <c>deprisk.toml</c> from disk with size bounds and no symlink traversal (ADR 0035).</summary>
public static class DepRiskConfigLoader
{
    public const string DefaultFileName = "deprisk.toml";

    private static readonly UTF8Encoding StrictUtf8 = new(encoderShouldEmitUTF8Identifier: false, throwOnInvalidBytes: true);

    /// <summary>Loads the default <c>deprisk.toml</c> in <paramref name="workingDirectory"/> if it exists, else returns null.</summary>
    public static LoadedConfig? TryLoadDefault(string workingDirectory)
    {
        string candidate = Path.Combine(workingDirectory, DefaultFileName);
        return File.Exists(candidate) ? Load(candidate) : null;
    }

    /// <summary>Loads and validates the config file at <paramref name="path"/>; fails closed on missing files, symlinks, or errors.</summary>
    public static LoadedConfig Load(string path)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(path);

        string full = Path.GetFullPath(path);

        if (!File.Exists(full))
        {
            throw new InvalidInputException($"configuration file not found: {SafeText.Clean(full, 200)}");
        }

        FileInfo info = new(full);

        if (info.LinkTarget is not null)
        {
            throw new InvalidInputException($"configuration file must not be a symbolic link: {SafeText.Clean(full, 200)}");
        }

        if (info.Length > StrictToml.MaxBytes)
        {
            throw new InvalidInputException($"configuration file exceeds the {StrictToml.MaxBytes / 1024} KiB limit: {SafeText.Clean(full, 200)}");
        }

        byte[] bytes;

        try
        {
            bytes = File.ReadAllBytes(full);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            throw new InvalidInputException($"cannot read configuration file '{SafeText.Clean(full, 200)}': {ex.Message}");
        }

        if (bytes.Length > StrictToml.MaxBytes)
        {
            throw new InvalidInputException($"configuration file exceeds the {StrictToml.MaxBytes / 1024} KiB limit: {SafeText.Clean(full, 200)}");
        }

        string text;

        try
        {
            ReadOnlySpan<byte> span = bytes;

            if (span.Length >= 3 && span[0] == 0xEF && span[1] == 0xBB && span[2] == 0xBF)
            {
                span = span[3..];
            }

            text = StrictUtf8.GetString(span);
        }
        catch (DecoderFallbackException)
        {
            throw new InvalidInputException($"configuration file is not valid UTF-8: {SafeText.Clean(full, 200)}");
        }

        string sha256 = Digest.Sha256Hex(bytes);
        DepRiskConfig parsed = DepRiskConfig.Parse(text, Path.GetFileName(full));
        string directory = Path.GetDirectoryName(full) ?? Environment.CurrentDirectory;

        return new LoadedConfig(full, directory, sha256, parsed);
    }
}
