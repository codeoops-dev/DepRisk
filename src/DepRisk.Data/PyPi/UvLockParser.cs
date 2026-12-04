using DepRisk.Core;
using DepRisk.Core.Model;

namespace DepRisk.Data.PyPi;

/// <summary>
/// Parses a <c>uv.lock</c> (TOML) lockfile into a <see cref="ProjectGraph"/> offline with zero external dependencies (ADR 0053).
/// Reads <c>[[package]]</c> blocks (<c>name</c>, <c>version</c>, <c>source</c>, <c>dependencies</c>).
/// A package whose <c>source</c> is local (<c>virtual = "."</c> or <c>editable = "."</c>) is treated as the project root,
/// and its dependencies are marked direct.
/// </summary>
public static class UvLockParser
{
    public const int MaxPackages = 50_000;

    public static ProjectGraph Parse(string text, string displayPath, string fallbackProjectName)
    {
        ArgumentNullException.ThrowIfNull(text);
        ArgumentNullException.ThrowIfNull(displayPath);
        ArgumentNullException.ThrowIfNull(fallbackProjectName);

        List<UvPackage> packages = [];
        UvPackage? current = null;
        bool inDependenciesArray = false;
        bool inDevDependenciesArray = false;
        string? currentDepName = null;

        string[] lines = text.Replace("\r\n", "\n", StringComparison.Ordinal).Split('\n');

        for (int i = 0; i < lines.Length; i++)
        {
            string line = StripTomlComment(lines[i]).Trim();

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

                current = new UvPackage();
                packages.Add(current);
                inDependenciesArray = false;
                inDevDependenciesArray = false;
                currentDepName = null;
                continue;
            }

            if (line.StartsWith('[') && line.EndsWith(']'))
            {
                inDependenciesArray = false;
                inDevDependenciesArray = false;
                currentDepName = null;

                if (current is not null && line == "[[package.dependencies]]")
                {
                    inDependenciesArray = true;
                }
                else if (current is not null && line.StartsWith("[package.dev-dependencies", StringComparison.Ordinal))
                {
                    inDevDependenciesArray = true;
                }

                continue;
            }

            if (current is null)
            {
                continue;
            }

            if (inDependenciesArray)
            {
                if (TryParseTomlStringValue(line, "name", out string? depName) && !string.IsNullOrWhiteSpace(depName))
                {
                    currentDepName = depName;
                    current.Dependencies.Add((depName, "*"));
                }
                else if (currentDepName is not null && TryParseTomlStringValue(line, "specifier", out string? spec) && !string.IsNullOrWhiteSpace(spec))
                {
                    current.Dependencies[^1] = (currentDepName, spec);
                }
                else if (line.Contains(']', StringComparison.Ordinal))
                {
                    ExtractInlineDependencyNames(line, current.Dependencies);
                    inDependenciesArray = false;
                }
                else
                {
                    ExtractInlineDependencyNames(line, current.Dependencies);
                }

                continue;
            }

            if (inDevDependenciesArray)
            {
                continue;
            }

            if (TryParseTomlStringValue(line, "name", out string? name))
            {
                current.Name = name;
            }
            else if (TryParseTomlStringValue(line, "version", out string? version))
            {
                current.Version = version;
            }
            else if (line.StartsWith("source", StringComparison.Ordinal) && line.Contains('=', StringComparison.Ordinal))
            {
                if (line.Contains("virtual", StringComparison.Ordinal) || line.Contains("editable", StringComparison.Ordinal))
                {
                    current.IsLocalRoot = true;
                }
            }
            else if (line.StartsWith("dependencies", StringComparison.Ordinal) && line.Contains('=', StringComparison.Ordinal))
            {
                int eq = line.IndexOf('=', StringComparison.Ordinal);
                string rhs = line[(eq + 1)..].Trim();

                if (rhs.StartsWith('['))
                {
                    ExtractInlineDependencyNames(rhs, current.Dependencies);
                    if (!rhs.Contains(']', StringComparison.Ordinal))
                    {
                        inDependenciesArray = true;
                    }
                }
            }
        }

        if (packages.Count == 0)
        {
            throw new InvalidInputException($"{displayPath}: no [[package]] entries found in uv.lock.");
        }

        string projectName = fallbackProjectName;
        HashSet<string> directNames = new(StringComparer.OrdinalIgnoreCase);
        List<UvPackage> external = [];

        foreach (UvPackage pkg in packages)
        {
            if (string.IsNullOrWhiteSpace(pkg.Name) || string.IsNullOrWhiteSpace(pkg.Version))
            {
                continue;
            }

            if (pkg.IsLocalRoot)
            {
                projectName = pkg.Name;
                foreach ((string depId, _) in pkg.Dependencies)
                {
                    directNames.Add(Ecosystem.NormalizePep503(depId));
                }
            }
            else
            {
                external.Add(pkg);
            }
        }

        // Fallback if uv.lock has no virtual/editable root: treat packages with no incoming edges as direct.
        if (directNames.Count == 0)
        {
            HashSet<string> referenced = new(StringComparer.OrdinalIgnoreCase);
            foreach (UvPackage pkg in external)
            {
                foreach ((string depId, _) in pkg.Dependencies)
                {
                    referenced.Add(Ecosystem.NormalizePep503(depId));
                }
            }

            foreach (UvPackage pkg in external)
            {
                string norm = Ecosystem.NormalizePep503(pkg.Name!);
                if (!referenced.Contains(norm))
                {
                    directNames.Add(norm);
                }
            }
        }

        List<ResolvedPackage> resolved = [];
        HashSet<string> seen = new(StringComparer.OrdinalIgnoreCase);

        foreach (UvPackage pkg in external
                     .OrderBy(p => p.Name, StringComparer.OrdinalIgnoreCase)
                     .ThenBy(p => p.Version, StringComparer.Ordinal))
        {
            string normId = Ecosystem.NormalizePep503(pkg.Name!);
            string key = normId + "@" + pkg.Version;
            if (!seen.Add(key))
            {
                continue;
            }

            bool isDirect = directNames.Contains(normId);
            List<DependencyRef> deps = pkg.Dependencies
                .GroupBy(d => Ecosystem.NormalizePep503(d.Id), StringComparer.OrdinalIgnoreCase)
                .OrderBy(g => g.Key, StringComparer.OrdinalIgnoreCase)
                .Select(g => new DependencyRef(g.Key, g.First().Range))
                .ToList();

            resolved.Add(new ResolvedPackage(normId, pkg.Version!, isDirect, deps, isDirect ? $"=={pkg.Version}" : null));
        }

        TargetGraph target = new("python", resolved);
        return new ProjectGraph(projectName, displayPath, [target]);
    }

    internal static string StripTomlComment(string line)
    {
        bool inDouble = false;
        bool inSingle = false;
        bool escaped = false;

        for (int i = 0; i < line.Length; i++)
        {
            char c = line[i];

            if (escaped)
            {
                escaped = false;
                continue;
            }

            if (inDouble && c == '\\')
            {
                escaped = true;
                continue;
            }

            if (!inSingle && c == '"')
            {
                inDouble = !inDouble;
                continue;
            }

            if (!inDouble && c == '\'')
            {
                inSingle = !inSingle;
                continue;
            }

            if (!inDouble && !inSingle && c == '#')
            {
                return line[..i];
            }
        }

        return line;
    }

    internal static bool TryParseTomlStringValue(string line, string key, out string? value)
    {
        value = null;
        int eq = line.IndexOf('=', StringComparison.Ordinal);

        if (eq <= 0)
        {
            return false;
        }

        string lhs = line[..eq].Trim();

        if (!lhs.Equals(key, StringComparison.Ordinal))
        {
            return false;
        }

        string rhs = line[(eq + 1)..].Trim();
        return TryUnquoteTomlString(rhs, out value);
    }

    internal static bool TryUnquoteTomlString(string rhs, out string? value)
    {
        value = null;

        if (rhs.Length >= 2 && rhs[0] == '"' && rhs[^1] == '"')
        {
            value = rhs[1..^1].Replace("\\\"", "\"", StringComparison.Ordinal).Replace("\\\\", "\\", StringComparison.Ordinal);
            return true;
        }

        if (rhs.Length >= 2 && rhs[0] == '\'' && rhs[^1] == '\'')
        {
            value = rhs[1..^1];
            return true;
        }

        return false;
    }

    private static void ExtractInlineDependencyNames(string text, List<(string Id, string Range)> deps)
    {
        // Matches inline tables like { name = "urllib3" } or { name = "urllib3", version = "2.2.1" }
        int idx = 0;
        while ((idx = text.IndexOf("name", idx, StringComparison.Ordinal)) >= 0)
        {
            idx += 4;
            int eq = text.IndexOf('=', idx);
            if (eq < 0)
            {
                break;
            }

            int pos = eq + 1;
            while (pos < text.Length && char.IsWhiteSpace(text[pos]))
            {
                pos++;
            }

            if (pos >= text.Length || text[pos] is not ('"' or '\''))
            {
                continue;
            }

            char quote = text[pos];
            int end = text.IndexOf(quote, pos + 1);
            if (end < 0)
            {
                break;
            }

            string depName = text[(pos + 1)..end];
            if (!string.IsNullOrWhiteSpace(depName))
            {
                deps.Add((depName, "*"));
            }

            idx = end + 1;
        }
    }

    private sealed class UvPackage
    {
        public string? Name { get; set; }
        public string? Version { get; set; }
        public bool IsLocalRoot { get; set; }
        public List<(string Id, string Range)> Dependencies { get; } = [];
    }
}
