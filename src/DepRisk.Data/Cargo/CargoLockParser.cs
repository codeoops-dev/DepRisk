using DepRisk.Core;
using DepRisk.Core.Model;
using DepRisk.Data.PyPi;

namespace DepRisk.Data.Cargo;

/// <summary>
/// Parses a Rust <c>Cargo.lock</c> (TOML v1–v4) into a <see cref="ProjectGraph"/> offline with zero external dependencies (ADR 0054).
/// Local workspace/root crates (entries without a <c>source</c> field) define the project name and direct dependencies;
/// external crates (with a <c>source</c> field) become resolved packages.
/// </summary>
public static class CargoLockParser
{
    public const int MaxPackages = 50_000;

    public static ProjectGraph Parse(string text, string displayPath, string fallbackProjectName)
    {
        ArgumentNullException.ThrowIfNull(text);
        ArgumentNullException.ThrowIfNull(displayPath);
        ArgumentNullException.ThrowIfNull(fallbackProjectName);

        List<CargoPackage> packages = [];
        CargoPackage? current = null;
        bool inDepsArray = false;

        string[] lines = text.Replace("\r\n", "\n", StringComparison.Ordinal).Split('\n');

        foreach (string rawLine in lines)
        {
            string line = UvLockParser.StripTomlComment(rawLine).Trim();

            if (line.Length == 0)
            {
                continue;
            }

            if (line == "[[package]]")
            {
                if (packages.Count >= MaxPackages)
                {
                    throw new InvalidInputException($"{displayPath}: too many [[package]] entries (limit {MaxPackages}).");
                }

                current = new CargoPackage();
                packages.Add(current);
                inDepsArray = false;
                continue;
            }

            if (line.StartsWith('[') && line.EndsWith(']'))
            {
                inDepsArray = false;
                continue;
            }

            if (current is null)
            {
                continue;
            }

            if (inDepsArray)
            {
                ExtractQuotedDependencies(line, current.Dependencies);
                if (line.Contains(']', StringComparison.Ordinal))
                {
                    inDepsArray = false;
                }

                continue;
            }

            if (UvLockParser.TryParseTomlStringValue(line, "name", out string? name))
            {
                current.Name = name;
            }
            else if (UvLockParser.TryParseTomlStringValue(line, "version", out string? version))
            {
                current.Version = version;
            }
            else if (UvLockParser.TryParseTomlStringValue(line, "source", out string? source))
            {
                current.Source = source;
            }
            else if (line.StartsWith("dependencies", StringComparison.Ordinal) && line.Contains('=', StringComparison.Ordinal))
            {
                int eq = line.IndexOf('=', StringComparison.Ordinal);
                string rhs = line[(eq + 1)..].Trim();

                if (rhs.StartsWith('['))
                {
                    ExtractQuotedDependencies(rhs, current.Dependencies);
                    if (!rhs.Contains(']', StringComparison.Ordinal))
                    {
                        inDepsArray = true;
                    }
                }
            }
        }

        if (packages.Count == 0)
        {
            throw new InvalidInputException($"{displayPath}: no [[package]] entries found in Cargo.lock.");
        }

        string projectName = fallbackProjectName;
        HashSet<string> directNames = new(StringComparer.OrdinalIgnoreCase);
        List<CargoPackage> external = [];

        foreach (CargoPackage pkg in packages)
        {
            if (string.IsNullOrWhiteSpace(pkg.Name) || string.IsNullOrWhiteSpace(pkg.Version))
            {
                continue;
            }

            if (string.IsNullOrWhiteSpace(pkg.Source))
            {
                // Local workspace / root crate
                if (projectName == fallbackProjectName)
                {
                    projectName = pkg.Name;
                }

                foreach ((string depId, _) in pkg.Dependencies)
                {
                    directNames.Add(depId);
                }
            }
            else
            {
                external.Add(pkg);
            }
        }

        // If every entry has a source (no local root), mark packages with no incoming edges as direct.
        if (directNames.Count == 0)
        {
            HashSet<string> referenced = new(StringComparer.OrdinalIgnoreCase);
            foreach (CargoPackage pkg in external)
            {
                foreach ((string depId, _) in pkg.Dependencies)
                {
                    referenced.Add(depId);
                }
            }

            foreach (CargoPackage pkg in external)
            {
                if (!referenced.Contains(pkg.Name!))
                {
                    directNames.Add(pkg.Name!);
                }
            }
        }

        List<ResolvedPackage> resolved = [];
        HashSet<string> seen = new(StringComparer.OrdinalIgnoreCase);

        foreach (CargoPackage pkg in external
                     .OrderBy(p => p.Name, StringComparer.OrdinalIgnoreCase)
                     .ThenBy(p => p.Version, StringComparer.Ordinal))
        {
            string key = pkg.Name! + "@" + pkg.Version;
            if (!seen.Add(key))
            {
                continue;
            }

            bool isDirect = directNames.Contains(pkg.Name!);
            List<DependencyRef> deps = pkg.Dependencies
                .GroupBy(d => d.Id, StringComparer.OrdinalIgnoreCase)
                .OrderBy(g => g.Key, StringComparer.OrdinalIgnoreCase)
                .Select(g => new DependencyRef(g.Key, g.First().Range))
                .ToList();

            resolved.Add(new ResolvedPackage(pkg.Name!, pkg.Version!, isDirect, deps, isDirect ? pkg.Version : null));
        }

        TargetGraph target = new("cargo", resolved);
        return new ProjectGraph(projectName, displayPath, [target]);
    }

    public static bool IsValidCrateName(string name) =>
        !string.IsNullOrWhiteSpace(name)
        && name.Length <= 256
        && name.All(c => char.IsAsciiLetterOrDigit(c) || c is '-' or '_');

    private static void ExtractQuotedDependencies(string line, List<(string Id, string Range)> deps)
    {
        // Entries look like "serde", "syn 2.0.79", or "foo 1.0.0 (registry+https://...)"
        int pos = 0;
        while (pos < line.Length)
        {
            int start = line.IndexOf('"', pos);
            if (start < 0)
            {
                break;
            }

            int end = line.IndexOf('"', start + 1);
            if (end < 0)
            {
                break;
            }

            string entry = line[(start + 1)..end].Trim();
            if (entry.Length > 0)
            {
                string[] parts = entry.Split(' ', StringSplitOptions.RemoveEmptyEntries);
                string depName = parts[0];
                string range = parts.Length >= 2 && !parts[1].StartsWith('(') ? parts[1] : "*";
                deps.Add((depName, range));
            }

            pos = end + 1;
        }
    }

    private sealed class CargoPackage
    {
        public string? Name { get; set; }
        public string? Version { get; set; }
        public string? Source { get; set; }
        public List<(string Id, string Range)> Dependencies { get; } = [];
    }
}
