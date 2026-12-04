namespace DepRisk.Data.Cargo;

/// <summary>Finds <c>Cargo.lock</c> files under a directory using bounded, symlink-skipping traversal (<see cref="FileFinder"/>; ADR 0054).</summary>
public static class CargoLockFileLocator
{
    public const string FileName = "Cargo.lock";

    public static IReadOnlyList<string> Find(string path) => FileFinder.Find(path, FileName);

    internal static IReadOnlyList<string> FindIn(string directory) => FileFinder.FindInDirectory(directory, FileName);
}
