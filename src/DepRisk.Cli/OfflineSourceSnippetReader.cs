using System.Text;

namespace DepRisk.Cli;

/// <summary>
/// Safely reads a small bounded source-code snippet (±3 lines) around a call site for offline HTML reports (S72, ADR 0066).
/// Enforces strict root confinement, rejects symlinks and path traversal, and builds safe <c>vscode://file/...</c> URIs.
/// </summary>
internal static class OfflineSourceSnippetReader
{
    private const long MaxSourceFileBytes = 2 * 1024 * 1024;
    private const int ContextLines = 3;
    private const int MaxLineLength = 240;

    internal sealed record SnippetLine(int Number, string Text, bool IsTarget);

    internal sealed record SourceSnippet(string RelativePath, int Line, IReadOnlyList<SnippetLine> Lines, string? VsCodeUri);

    public static SourceSnippet? TryRead(string? sourceRoot, string? relativeFile, int? targetLine, bool includeVsCodeLink)
    {
        if (string.IsNullOrWhiteSpace(sourceRoot) || string.IsNullOrWhiteSpace(relativeFile) || targetLine is not > 0)
        {
            return null;
        }

        string? fullPath = ResolveConfinedFile(sourceRoot, relativeFile);
        if (fullPath is null)
        {
            return null;
        }

        try
        {
            FileInfo info = new(fullPath);
            if (!info.Exists || info.Length > MaxSourceFileBytes || IsReparsePoint(info))
            {
                return null;
            }

            int startLine = Math.Max(1, targetLine.Value - ContextLines);
            int endLine = targetLine.Value + ContextLines;
            List<SnippetLine> lines = [];

            using StreamReader reader = new(fullPath, Encoding.UTF8, detectEncodingFromByteOrderMarks: true);
            int current = 0;
            while (reader.ReadLine() is { } line)
            {
                current++;
                if (current < startLine)
                {
                    continue;
                }

                if (current > endLine)
                {
                    break;
                }

                string bounded = line.Length > MaxLineLength ? line[..MaxLineLength] + "..." : line;
                lines.Add(new SnippetLine(current, bounded, current == targetLine.Value));
            }

            if (lines.Count == 0)
            {
                return null;
            }

            string? vscodeUri = includeVsCodeLink ? BuildVsCodeUri(fullPath, targetLine.Value) : null;
            return new SourceSnippet(relativeFile.Replace('\\', '/'), targetLine.Value, lines, vscodeUri);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            return null;
        }
    }

    public static string? ResolveConfinedFile(string sourceRoot, string relativeFile)
    {
        if (relativeFile.Contains('\0', StringComparison.Ordinal)
            || Path.IsPathRooted(relativeFile)
            || relativeFile.StartsWith('/')
            || relativeFile.StartsWith('\\'))
        {
            return null;
        }

        string[] segments = relativeFile.Replace('\\', '/').Split('/', StringSplitOptions.RemoveEmptyEntries);
        if (segments.Length == 0 || segments.Any(s => s is "." or ".."))
        {
            return null;
        }

        try
        {
            string rootFull = Path.GetFullPath(sourceRoot);
            if (!Directory.Exists(rootFull))
            {
                return null;
            }

            string rootWithSep = rootFull.EndsWith(Path.DirectorySeparatorChar)
                ? rootFull
                : rootFull + Path.DirectorySeparatorChar;

            string candidate = Path.GetFullPath(Path.Combine(rootFull, Path.Combine(segments)));
            StringComparison cmp = OperatingSystem.IsWindows() ? StringComparison.OrdinalIgnoreCase : StringComparison.Ordinal;
            if (!candidate.StartsWith(rootWithSep, cmp))
            {
                return null;
            }

            // Walk every directory component below rootFull to ensure no symlinked directory escape.
            string walk = rootFull;
            foreach (string seg in segments)
            {
                walk = Path.Combine(walk, seg);
                if (File.Exists(walk))
                {
                    if (IsReparsePoint(new FileInfo(walk)))
                    {
                        return null;
                    }
                }
                else if (Directory.Exists(walk))
                {
                    if (IsReparsePoint(new DirectoryInfo(walk)))
                    {
                        return null;
                    }
                }
                else
                {
                    return null;
                }
            }

            return candidate;
        }
        catch (Exception ex) when (ex is ArgumentException or NotSupportedException or PathTooLongException or IOException or UnauthorizedAccessException)
        {
            return null;
        }
    }

    internal static string BuildVsCodeUri(string fullPath, int line)
    {
        string normalized = fullPath.Replace('\\', '/');
        string[] parts = normalized.Split('/');
        StringBuilder sb = new("vscode://file/");

        for (int i = 0; i < parts.Length; i++)
        {
            if (i == 0 && parts[i].Length == 0)
            {
                continue;
            }

            if (sb.Length > "vscode://file/".Length)
            {
                sb.Append('/');
            }

            // Keep Windows drive colon intact (e.g. C:), URI-escape all other segments.
            if (i == 0 && parts[i].Length == 2 && char.IsAsciiLetter(parts[i][0]) && parts[i][1] == ':')
            {
                sb.Append(parts[i]);
            }
            else
            {
                sb.Append(Uri.EscapeDataString(parts[i]));
            }
        }

        sb.Append(':');
        sb.Append(line);
        return sb.ToString();
    }

    private static bool IsReparsePoint(FileSystemInfo info) =>
        info.LinkTarget is not null || (info.Attributes & FileAttributes.ReparsePoint) != 0;
}
