namespace DepRisk.Data.Npm;

/// <summary>
/// Finds npm-ecosystem lockfiles (<c>package-lock.json</c>, <c>pnpm-lock.yaml</c>, <c>yarn.lock</c>) under a path
/// with the same bounded, symlink-skipping traversal as assets files (<see cref="FileFinder"/>; ADR 0010, ADR 0058).
/// Per-directory precedence: <c>package-lock.json</c> &gt; <c>pnpm-lock.yaml</c> &gt; <c>yarn.lock</c>.
/// </summary>
public static class NpmLockFileLocator
{
    public const string FileName = "package-lock.json";
    public const string PnpmFileName = "pnpm-lock.yaml";
    public const string YarnFileName = "yarn.lock";

    public static bool IsRecognizedFileName(string fileName) =>
        fileName.Equals(FileName, StringComparison.OrdinalIgnoreCase)
        || fileName.Equals(PnpmFileName, StringComparison.OrdinalIgnoreCase)
        || fileName.Equals(YarnFileName, StringComparison.OrdinalIgnoreCase);

    /// <returns>Full paths, sorted, so results never depend on file-system enumeration order.</returns>
    public static IReadOnlyList<string> Find(string path)
    {
        if (File.Exists(path))
        {
            return [Path.GetFullPath(path)];
        }

        if (!Directory.Exists(path))
        {
            return FileFinder.Find(path, FileName); // throws consistent path-not-found InvalidInputException
        }

        return FindIn(Path.GetFullPath(path));
    }

    /// <summary>The lock files below a directory (none if there are none); never treats the argument as a file.</summary>
    internal static IReadOnlyList<string> FindIn(string directory)
    {
        IReadOnlyList<string> npm = FileFinder.FindInDirectory(directory, FileName);
        IReadOnlyList<string> pnpm = FileFinder.FindInDirectory(directory, PnpmFileName);
        IReadOnlyList<string> yarn = FileFinder.FindInDirectory(directory, YarnFileName);

        HashSet<string> covered = new(StringComparer.OrdinalIgnoreCase);
        List<string> result = [];

        foreach (string file in npm)
        {
            result.Add(file);
            if (Path.GetDirectoryName(file) is { } dir)
            {
                covered.Add(dir);
            }
        }

        foreach (string file in pnpm)
        {
            string dir = Path.GetDirectoryName(file) ?? string.Empty;
            if (covered.Add(dir))
            {
                result.Add(file);
            }
        }

        foreach (string file in yarn)
        {
            string dir = Path.GetDirectoryName(file) ?? string.Empty;
            if (covered.Add(dir))
            {
                result.Add(file);
            }
        }

        result.Sort(StringComparer.OrdinalIgnoreCase);
        return result;
    }
}
