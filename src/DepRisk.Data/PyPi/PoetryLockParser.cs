using DepRisk.Core;
using DepRisk.Core.Model;

namespace DepRisk.Data.PyPi;

/// <summary>
/// Parses a Poetry <c>poetry.lock</c> (TOML) lockfile into a <see cref="ProjectGraph"/> offline (ADR 0053).
/// Optionally reads direct dependencies from an adjacent <c>pyproject.toml</c> (<c>[tool.poetry.dependencies]</c>
/// or <c>[project] dependencies</c>); when absent, treats root packages with no incoming edges as direct.
/// </summary>
public static class PoetryLockParser
{
    public const int MaxPackages = 50_000;

    public static ProjectGraph Parse(string text, string displayPath, string fallbackProjectName, Func<string?>? readPyProject = null)
    {
        ArgumentNullException.ThrowIfNull(text);
        ArgumentNullException.ThrowIfNull(displayPath);
        ArgumentNullException.ThrowIfNull(fallbackProjectName);

        List<PoetryPackage> packages = [];
        PoetryPackage? current = null;
        bool inDepsTable = false;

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

                current = new PoetryPackage();
                packages.Add(current);
                inDepsTable = false;
                continue;
            }

            if (line.StartsWith('[') && line.EndsWith(']'))
            {
                inDepsTable = current is not null && line == "[package.dependencies]";
                continue;
            }

            if (current is null)
            {
                continue;
            }

            if (inDepsTable)
            {
                int eq = line.IndexOf('=', StringComparison.Ordinal);
                if (eq <= 0)
                {
                    continue;
                }

                string depKey = line[..eq].Trim().Trim('"', '\'');
                string rhs = line[(eq + 1)..].Trim();

                if (depKey.Equals("python", StringComparison.OrdinalIgnoreCase) || string.IsNullOrWhiteSpace(depKey))
                {
                    continue;
                }

                string range = "*";
                if (UvLockParser.TryUnquoteTomlString(rhs, out string? simpleRange) && !string.IsNullOrWhiteSpace(simpleRange))
                {
                    range = NormalizePoetryRange(simpleRange);
                }
                else if (rhs.StartsWith('{'))
                {
                    int vIdx = rhs.IndexOf("version", StringComparison.Ordinal);
                    if (vIdx >= 0)
                    {
                        int vEq = rhs.IndexOf('=', vIdx);
                        if (vEq > 0)
                        {
                            int qStart = rhs.IndexOfAny(['"', '\''], vEq + 1);
                            if (qStart > 0)
                            {
                                char q = rhs[qStart];
                                int qEnd = rhs.IndexOf(q, qStart + 1);
                                if (qEnd > qStart)
                                {
                                    range = NormalizePoetryRange(rhs[(qStart + 1)..qEnd]);
                                }
                            }
                        }
                    }
                }

                current.Dependencies.Add((depKey, range));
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
        }

        if (packages.Count == 0)
        {
            throw new InvalidInputException($"{displayPath}: no [[package]] entries found in poetry.lock.");
        }

        string projectName = fallbackProjectName;
        Dictionary<string, string> directSpecs = new(StringComparer.OrdinalIgnoreCase);

        string? pyProjectText = readPyProject?.Invoke();
        if (!string.IsNullOrWhiteSpace(pyProjectText))
        {
            ReadDirectFromPyProject(pyProjectText, ref projectName, directSpecs);
        }

        if (directSpecs.Count == 0)
        {
            HashSet<string> referenced = new(StringComparer.OrdinalIgnoreCase);
            foreach (PoetryPackage pkg in packages)
            {
                foreach ((string depId, _) in pkg.Dependencies)
                {
                    referenced.Add(Ecosystem.NormalizePep503(depId));
                }
            }

            foreach (PoetryPackage pkg in packages)
            {
                if (string.IsNullOrWhiteSpace(pkg.Name) || string.IsNullOrWhiteSpace(pkg.Version))
                {
                    continue;
                }

                string norm = Ecosystem.NormalizePep503(pkg.Name);
                if (!referenced.Contains(norm))
                {
                    directSpecs[norm] = $"=={pkg.Version}";
                }
            }
        }

        List<ResolvedPackage> resolved = [];
        HashSet<string> seen = new(StringComparer.OrdinalIgnoreCase);

        foreach (PoetryPackage pkg in packages
                     .Where(p => !string.IsNullOrWhiteSpace(p.Name) && !string.IsNullOrWhiteSpace(p.Version))
                     .OrderBy(p => p.Name, StringComparer.OrdinalIgnoreCase)
                     .ThenBy(p => p.Version, StringComparer.Ordinal))
        {
            string normId = Ecosystem.NormalizePep503(pkg.Name!);
            string key = normId + "@" + pkg.Version;
            if (!seen.Add(key))
            {
                continue;
            }

            bool isDirect = directSpecs.TryGetValue(normId, out string? requested);
            List<DependencyRef> deps = pkg.Dependencies
                .GroupBy(d => Ecosystem.NormalizePep503(d.Id), StringComparer.OrdinalIgnoreCase)
                .OrderBy(g => g.Key, StringComparer.OrdinalIgnoreCase)
                .Select(g => new DependencyRef(g.Key, g.First().Range))
                .ToList();

            resolved.Add(new ResolvedPackage(normId, pkg.Version!, isDirect, deps, isDirect ? requested : null));
        }

        TargetGraph target = new("python", resolved);
        return new ProjectGraph(projectName, displayPath, [target]);
    }

    private static void ReadDirectFromPyProject(string text, ref string projectName, Dictionary<string, string> directSpecs)
    {
        string section = string.Empty;
        string[] lines = text.Replace("\r\n", "\n", StringComparison.Ordinal).Split('\n');

        foreach (string raw in lines)
        {
            string line = UvLockParser.StripTomlComment(raw).Trim();
            if (line.Length == 0)
            {
                continue;
            }

            if (line.StartsWith('[') && line.EndsWith(']'))
            {
                section = line[1..^1].Trim();
                continue;
            }

            if (section is "tool.poetry" or "project"
                && UvLockParser.TryParseTomlStringValue(line, "name", out string? parsedName)
                && !string.IsNullOrWhiteSpace(parsedName))
            {
                projectName = parsedName;
            }
            else if (section == "tool.poetry.dependencies")
            {
                int eq = line.IndexOf('=', StringComparison.Ordinal);
                if (eq <= 0)
                {
                    continue;
                }

                string depKey = line[..eq].Trim().Trim('"', '\'');
                if (depKey.Equals("python", StringComparison.OrdinalIgnoreCase) || string.IsNullOrWhiteSpace(depKey))
                {
                    continue;
                }

                string rhs = line[(eq + 1)..].Trim();
                string range = UvLockParser.TryUnquoteTomlString(rhs, out string? r) && !string.IsNullOrWhiteSpace(r)
                    ? NormalizePoetryRange(r)
                    : "*";

                directSpecs[Ecosystem.NormalizePep503(depKey)] = range;
            }
        }
    }

    /// <summary>Converts simple Poetry caret/tilde syntax (^2.28.0, ~2.28.0) into PEP 440 specifiers when possible.</summary>
    private static string NormalizePoetryRange(string raw)
    {
        string s = raw.Trim();
        if (s.StartsWith('^') && s.Length > 1)
        {
            string ver = s[1..].Trim();
            string[] parts = ver.Split('.');
            if (parts.Length >= 1 && int.TryParse(parts[0], out int major))
            {
                return major > 0
                    ? $">={ver},<{major + 1}.0.0"
                    : parts.Length >= 2 && int.TryParse(parts[1], out int minor)
                        ? $">={ver},<0.{minor + 1}.0"
                        : $">={ver}";
            }
        }

        if (s.StartsWith('~') && !s.StartsWith("~=", StringComparison.Ordinal) && s.Length > 1)
        {
            return "~=" + s[1..].Trim();
        }

        return s;
    }

    private sealed class PoetryPackage
    {
        public string? Name { get; set; }
        public string? Version { get; set; }
        public List<(string Id, string Range)> Dependencies { get; } = [];
    }
}
