namespace DepRisk.Data.Composer;

/// <summary>Finds PHP <c>composer.lock</c> files under a path via bounded, symlink-skipping traversal (<see cref="FileFinder"/>; ADR 0059).</summary>
public static class ComposerLockFileLocator
{
    public const string FileName = "composer.lock";

    public static IReadOnlyList<string> Find(string path) => FileFinder.Find(path, FileName);

    internal static IReadOnlyList<string> FindIn(string directory) => FileFinder.FindInDirectory(directory, FileName);
}
