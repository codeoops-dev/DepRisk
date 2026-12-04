namespace DepRisk.Data.Maven;

/// <summary>
/// Finds Java / Maven dependency files (<c>gradle.lockfile</c>, <c>pom.xml</c>) under a path via bounded,
/// symlink-skipping traversal (<see cref="FileFinder"/>; ADR 0059).
/// Per-directory precedence: <c>gradle.lockfile</c> &gt; <c>pom.xml</c>.
/// </summary>
public static class MavenFileLocator
{
    public const string GradleLockFileName = "gradle.lockfile";
    public const string PomFileName = "pom.xml";

    public static bool IsRecognizedFileName(string fileName) =>
        fileName.Equals(GradleLockFileName, StringComparison.OrdinalIgnoreCase)
        || fileName.Equals(PomFileName, StringComparison.OrdinalIgnoreCase);

    public static IReadOnlyList<string> Find(string path)
    {
        if (File.Exists(path))
        {
            return [Path.GetFullPath(path)];
        }

        if (!Directory.Exists(path))
        {
            return FileFinder.Find(path, PomFileName);
        }

        return FindIn(Path.GetFullPath(path));
    }

    internal static IReadOnlyList<string> FindIn(string directory)
    {
        IReadOnlyList<string> gradle = FileFinder.FindInDirectory(directory, GradleLockFileName);
        IReadOnlyList<string> poms = FileFinder.FindInDirectory(directory, PomFileName);

        HashSet<string> covered = new(StringComparer.OrdinalIgnoreCase);
        List<string> result = [];

        foreach (string file in gradle)
        {
            result.Add(file);
            if (Path.GetDirectoryName(file) is { } dir)
            {
                covered.Add(dir);
            }
        }

        foreach (string file in poms)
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
