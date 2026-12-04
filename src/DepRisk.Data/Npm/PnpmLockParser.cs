using DepRisk.Core;
using DepRisk.Core.Model;

namespace DepRisk.Data.Npm;

/// <summary>
/// Parses a <c>pnpm-lock.yaml</c> (v6 and v9) lockfile into a <see cref="ProjectGraph"/> offline with zero external
/// dependencies (ADR 0058). Supports scoped packages (<c>@scope/pkg</c>), peer-dependency suffixes
/// (<c>pkg@1.2.3(react@18.2.0)</c>), workspace <c>importers:</c>, <c>packages:</c>, and v9 <c>snapshots:</c>.
/// </summary>
public static class PnpmLockParser
{
    public const int MaxPackages = 50_000;

    public static ProjectGraph Parse(string text, string displayPath, string fallbackProjectName)
    {
        ArgumentNullException.ThrowIfNull(text);
        ArgumentNullException.ThrowIfNull(displayPath);
        ArgumentNullException.ThrowIfNull(fallbackProjectName);

        Dictionary<string, string> directSpecs = new(StringComparer.Ordinal);
        Dictionary<string, PnpmPackage> packages = new(StringComparer.Ordinal);

        string topSection = string.Empty;
        string currentSubSection = string.Empty;
        string? currentDirectDepName = null;
        PnpmPackage? currentPkg = null;
        bool inPkgDependencies = false;

        string[] lines = text.Replace("\r\n", "\n", StringComparison.Ordinal).Split('\n');

        foreach (string rawLine in lines)
        {
            string stripped = StripYamlComment(rawLine);
            if (string.IsNullOrWhiteSpace(stripped))
            {
                continue;
            }

            int indent = CountLeadingSpaces(stripped);
            string trimmed = stripped.Trim();

            // Top-level section (indent 0)
            if (indent == 0 && trimmed.EndsWith(':'))
            {
                topSection = Unquote(trimmed[..^1].Trim());
                currentSubSection = string.Empty;
                currentDirectDepName = null;
                currentPkg = null;
                inPkgDependencies = false;
                continue;
            }

            if (indent == 0)
            {
                continue;
            }

            // Direct dependencies: top-level dependencies/devDependencies/optionalDependencies (pnpm v6)
            // or importers -> '.' -> dependencies/devDependencies/optionalDependencies (pnpm v9 / workspaces)
            if (topSection is "dependencies" or "devDependencies" or "optionalDependencies")
            {
                ParseDirectEntry(indent, trimmed, baseIndent: 2, ref currentDirectDepName, directSpecs);
                continue;
            }

            if (topSection == "importers")
            {
                if (indent == 2 && trimmed.EndsWith(':'))
                {
                    currentSubSection = string.Empty;
                    currentDirectDepName = null;
                    continue;
                }

                if (indent == 4 && trimmed.EndsWith(':'))
                {
                    string sub = Unquote(trimmed[..^1].Trim());
                    currentSubSection = sub is "dependencies" or "devDependencies" or "optionalDependencies" ? sub : string.Empty;
                    currentDirectDepName = null;
                    continue;
                }

                if (currentSubSection.Length > 0)
                {
                    ParseDirectEntry(indent, trimmed, baseIndent: 6, ref currentDirectDepName, directSpecs);
                }

                continue;
            }

            // Package entries under packages: (v6 & v9) or snapshots: (v9 transitive deps)
            if (topSection is "packages" or "snapshots")
            {
                if (indent == 2 && trimmed.EndsWith(':'))
                {
                    inPkgDependencies = false;
                    string key = Unquote(trimmed[..^1].Trim());
                    if (TryParsePackageKey(key, out string name, out string version))
                    {
                        string mapKey = name + "@" + version;
                        if (!packages.TryGetValue(mapKey, out currentPkg))
                        {
                            if (packages.Count >= MaxPackages)
                            {
                                throw new InvalidInputException($"{displayPath}: too many packages in pnpm-lock.yaml (limit {MaxPackages}).");
                            }

                            currentPkg = new PnpmPackage(name, version);
                            packages[mapKey] = currentPkg;
                        }
                    }
                    else
                    {
                        currentPkg = null;
                    }

                    continue;
                }

                if (currentPkg is null)
                {
                    continue;
                }

                if (indent == 4 && trimmed.EndsWith(':'))
                {
                    string sub = Unquote(trimmed[..^1].Trim());
                    inPkgDependencies = sub is "dependencies" or "optionalDependencies";
                    continue;
                }

                if (indent == 4)
                {
                    inPkgDependencies = false;
                    continue;
                }

                if (inPkgDependencies && indent == 6)
                {
                    if (TrySplitKeyValue(trimmed, out string depKey, out string depVal))
                    {
                        string depName = Unquote(depKey);
                        string depRange = StripPeerSuffix(Unquote(depVal));
                        if (NpmLockParser.IsValidPackageName(depName))
                        {
                            currentPkg.Dependencies[depName] = string.IsNullOrWhiteSpace(depRange) ? "*" : depRange;
                        }
                    }
                }
            }
        }

        if (packages.Count == 0)
        {
            throw new InvalidInputException($"{displayPath}: no packages found in pnpm-lock.yaml.");
        }

        // Fallback if no importers/dependencies section was present: treat packages with no incoming edges as direct.
        if (directSpecs.Count == 0)
        {
            HashSet<string> referenced = new(StringComparer.Ordinal);
            foreach (PnpmPackage pkg in packages.Values)
            {
                foreach (string depName in pkg.Dependencies.Keys)
                {
                    referenced.Add(depName);
                }
            }

            foreach (PnpmPackage pkg in packages.Values)
            {
                if (!referenced.Contains(pkg.Name))
                {
                    directSpecs[pkg.Name] = pkg.Version;
                }
            }
        }

        List<ResolvedPackage> resolved = [];

        foreach (PnpmPackage pkg in packages.Values
                     .OrderBy(p => p.Name, StringComparer.OrdinalIgnoreCase)
                     .ThenBy(p => p.Version, StringComparer.Ordinal))
        {
            bool isDirect = directSpecs.TryGetValue(pkg.Name, out string? requested);
            List<DependencyRef> deps = pkg.Dependencies
                .OrderBy(kv => kv.Key, StringComparer.OrdinalIgnoreCase)
                .Select(kv => new DependencyRef(kv.Key, kv.Value))
                .ToList();

            resolved.Add(new ResolvedPackage(
                pkg.Name,
                pkg.Version,
                isDirect,
                deps,
                isDirect ? requested : null,
                Path: $"node_modules/{pkg.Name}"));
        }

        TargetGraph target = new("npm", resolved);
        return new ProjectGraph(fallbackProjectName, displayPath, [target]);
    }

    private static void ParseDirectEntry(
        int indent,
        string trimmed,
        int baseIndent,
        ref string? currentDepName,
        Dictionary<string, string> directSpecs)
    {
        if (indent == baseIndent)
        {
            if (trimmed.EndsWith(':'))
            {
                string depName = Unquote(trimmed[..^1].Trim());
                currentDepName = NpmLockParser.IsValidPackageName(depName) ? depName : null;
                if (currentDepName is not null)
                {
                    directSpecs.TryAdd(currentDepName, "*");
                }
            }
            else if (TrySplitKeyValue(trimmed, out string key, out string val))
            {
                string depName = Unquote(key);
                if (NpmLockParser.IsValidPackageName(depName))
                {
                    directSpecs[depName] = Unquote(val);
                }

                currentDepName = null;
            }
        }
        else if (indent == baseIndent + 2 && currentDepName is not null)
        {
            if (TrySplitKeyValue(trimmed, out string key, out string val) && Unquote(key) == "specifier")
            {
                directSpecs[currentDepName] = Unquote(val);
            }
        }
    }

    /// <summary>
    /// Parses pnpm package keys such as <c>/lodash@4.17.21</c>, <c>/@scope/pkg@1.2.3(react@18.2.0)</c>,
    /// <c>lodash@4.17.21</c>, or <c>@scope/pkg@1.2.3</c>.
    /// </summary>
    internal static bool TryParsePackageKey(string key, out string name, out string version)
    {
        name = string.Empty;
        version = string.Empty;

        string s = key.Trim();
        if (s.StartsWith('/'))
        {
            s = s[1..];
        }

        s = StripPeerSuffix(s);

        // Find the '@' separating name and version (skipping index 0 for scoped '@scope/pkg@1.2.3').
        int searchStart = s.StartsWith('@') ? 1 : 0;
        int at = s.IndexOf('@', searchStart);
        if (at <= 0 || at >= s.Length - 1)
        {
            return false;
        }

        string candidateName = s[..at];
        string candidateVersion = s[(at + 1)..];

        if (!NpmLockParser.IsValidPackageName(candidateName))
        {
            return false;
        }

        if (!Ecosystem.Npm.TryParseVersion(candidateVersion, out _))
        {
            return false;
        }

        name = candidateName;
        version = candidateVersion;
        return true;
    }

    private static string StripPeerSuffix(string value)
    {
        int paren = value.IndexOf('(', StringComparison.Ordinal);
        return paren > 0 ? value[..paren] : value;
    }

    private static bool TrySplitKeyValue(string trimmed, out string key, out string value)
    {
        key = string.Empty;
        value = string.Empty;

        int colon = FindUnquotedColon(trimmed);
        if (colon <= 0)
        {
            return false;
        }

        key = trimmed[..colon].Trim();
        value = trimmed[(colon + 1)..].Trim();
        return key.Length > 0 && value.Length > 0;
    }

    private static int FindUnquotedColon(string text)
    {
        bool inSingle = false;
        bool inDouble = false;

        for (int i = 0; i < text.Length; i++)
        {
            char c = text[i];
            if (!inDouble && c == '\'')
            {
                inSingle = !inSingle;
            }
            else if (!inSingle && c == '"')
            {
                inDouble = !inDouble;
            }
            else if (!inSingle && !inDouble && c == ':')
            {
                return i;
            }
        }

        return -1;
    }

    private static string StripYamlComment(string line)
    {
        bool inSingle = false;
        bool inDouble = false;

        for (int i = 0; i < line.Length; i++)
        {
            char c = line[i];
            if (!inDouble && c == '\'')
            {
                inSingle = !inSingle;
            }
            else if (!inSingle && c == '"')
            {
                inDouble = !inDouble;
            }
            else if (!inSingle && !inDouble && c == '#' && (i == 0 || char.IsWhiteSpace(line[i - 1])))
            {
                return line[..i];
            }
        }

        return line;
    }

    private static int CountLeadingSpaces(string line)
    {
        int n = 0;
        while (n < line.Length && line[n] == ' ')
        {
            n++;
        }

        return n;
    }

    private static string Unquote(string s)
    {
        if (s.Length >= 2 && ((s[0] == '\'' && s[^1] == '\'') || (s[0] == '"' && s[^1] == '"')))
        {
            return s[1..^1];
        }

        return s;
    }

    private sealed class PnpmPackage(string name, string version)
    {
        public string Name { get; } = name;
        public string Version { get; } = version;
        public Dictionary<string, string> Dependencies { get; } = new(StringComparer.Ordinal);
    }
}
