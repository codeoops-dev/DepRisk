namespace DepRisk.Data.PyPi;

/// <summary>
/// Finds Python / PyPI dependency files (<c>uv.lock</c>, <c>poetry.lock</c>, <c>requirements.txt</c>) under a path
/// using the same bounded, symlink-skipping traversal as NuGet and npm (<see cref="FileFinder"/>; ADR 0053).
/// Per-directory precedence: <c>uv.lock</c> &gt; <c>poetry.lock</c> &gt; <c>requirements.txt</c>, so one project
/// is never counted twice.
/// </summary>
public static class PyPiLockFileLocator
{
    public const string UvLockFileName = "uv.lock";
    public const string PoetryLockFileName = "poetry.lock";
    public const string RequirementsFileName = "requirements.txt";

    public static bool IsRecognizedFileName(string fileName) =>
        fileName.Equals(UvLockFileName, StringComparison.OrdinalIgnoreCase)
        || fileName.Equals(PoetryLockFileName, StringComparison.OrdinalIgnoreCase)
        || fileName.Equals(RequirementsFileName, StringComparison.OrdinalIgnoreCase);

    /// <returns>Full paths, sorted deterministically.</returns>
    public static IReadOnlyList<string> Find(string path)
    {
        if (File.Exists(path))
        {
            return [Path.GetFullPath(path)];
        }

        if (!Directory.Exists(path))
        {
            return FileFinder.Find(path, UvLockFileName); // throws consistent path-not-found InvalidInputException
        }

        return FindIn(Path.GetFullPath(path));
    }

    internal static IReadOnlyList<string> FindIn(string directory)
    {
        IReadOnlyList<string> uv = FileFinder.FindInDirectory(directory, UvLockFileName);
        IReadOnlyList<string> poetry = FileFinder.FindInDirectory(directory, PoetryLockFileName);
        IReadOnlyList<string> reqs = FileFinder.FindInDirectory(directory, RequirementsFileName);

        HashSet<string> covered = new(StringComparer.OrdinalIgnoreCase);
        List<string> result = [];

        foreach (string file in uv)
        {
            result.Add(file);
            if (Path.GetDirectoryName(file) is { } dir)
            {
                covered.Add(dir);
            }
        }

        foreach (string file in poetry)
        {
            string dir = Path.GetDirectoryName(file) ?? string.Empty;
            if (covered.Add(dir))
            {
                result.Add(file);
            }
        }

        foreach (string file in reqs)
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
