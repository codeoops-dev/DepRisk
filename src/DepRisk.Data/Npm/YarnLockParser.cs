using System.Text.Json;
using DepRisk.Core;
using DepRisk.Core.Model;

namespace DepRisk.Data.Npm;

/// <summary>
/// Parses Yarn lockfiles — both Yarn Classic (v1) and Yarn Berry (v2/v3/v4 YAML) — into a <see cref="ProjectGraph"/>
/// offline with zero external dependencies (ADR 0058). Optionally reads an adjacent <c>package.json</c> to identify
/// direct dependencies and project name.
/// </summary>
public static class YarnLockParser
{
    public const int MaxPackages = 50_000;

    private static readonly JsonDocumentOptions PackageJsonOptions = new()
    {
        MaxDepth = 32,
        CommentHandling = JsonCommentHandling.Disallow,
        AllowTrailingCommas = false,
    };

    public static ProjectGraph Parse(string text, string displayPath, string fallbackProjectName, Func<string?>? readPackageJson = null)
    {
        ArgumentNullException.ThrowIfNull(text);
        ArgumentNullException.ThrowIfNull(displayPath);
        ArgumentNullException.ThrowIfNull(fallbackProjectName);

        List<YarnEntry> entries = [];
        YarnEntry? current = null;
        bool inDeps = false;

        string[] lines = text.Replace("\r\n", "\n", StringComparison.Ordinal).Split('\n');

        foreach (string rawLine in lines)
        {
            string trimmed = rawLine.Trim();
            if (trimmed.Length == 0 || trimmed.StartsWith('#'))
            {
                continue;
            }

            int indent = CountLeadingSpaces(rawLine);

            if (indent == 0 && trimmed.EndsWith(':'))
            {
                inDeps = false;
                string header = trimmed[..^1].Trim();

                if (header is "__metadata")
                {
                    current = null;
                    continue;
                }

                if (TryExtractPackageNameFromHeader(header, out string pkgName))
                {
                    if (entries.Count >= MaxPackages)
                    {
                        throw new InvalidInputException($"{displayPath}: too many entries in yarn.lock (limit {MaxPackages}).");
                    }

                    current = new YarnEntry(pkgName);
                    entries.Add(current);
                }
                else
                {
                    current = null;
                }

                continue;
            }

            if (current is null)
            {
                continue;
            }

            if (indent == 2)
            {
                inDeps = false;

                if (trimmed is "dependencies:" or "optionalDependencies:")
                {
                    inDeps = true;
                    continue;
                }

                // Classic v1: version "4.17.21"
                if (trimmed.StartsWith("version ", StringComparison.Ordinal))
                {
                    current.Version = Unquote(trimmed["version ".Length..].Trim());
                    continue;
                }

                // Berry v2+: version: 4.17.21  or  version: "4.17.21"
                if (trimmed.StartsWith("version:", StringComparison.Ordinal))
                {
                    current.Version = Unquote(trimmed["version:".Length..].Trim());
                    continue;
                }
            }
            else if (inDeps && indent >= 4)
            {
                if (TryParseDependencyLine(trimmed, out string depName, out string depRange)
                    && NpmLockParser.IsValidPackageName(depName))
                {
                    current.Dependencies[depName] = depRange;
                }
            }
        }

        // Deduplicate by (name, version) and merge dependency edges
        Dictionary<string, YarnEntry> merged = new(StringComparer.Ordinal);
        foreach (YarnEntry entry in entries)
        {
            if (string.IsNullOrWhiteSpace(entry.Version) || !Ecosystem.Npm.TryParseVersion(entry.Version, out _))
            {
                continue;
            }

            string key = entry.Name + "@" + entry.Version;
            if (!merged.TryGetValue(key, out YarnEntry? existing))
            {
                merged[key] = entry;
            }
            else
            {
                foreach ((string depName, string depRange) in entry.Dependencies)
                {
                    existing.Dependencies.TryAdd(depName, depRange);
                }
            }
        }

        if (merged.Count == 0)
        {
            throw new InvalidInputException($"{displayPath}: no valid npm packages found in yarn.lock.");
        }

        string projectName = fallbackProjectName;
        Dictionary<string, string> directSpecs = new(StringComparer.Ordinal);

        string? pkgJsonText = readPackageJson?.Invoke();
        if (!string.IsNullOrWhiteSpace(pkgJsonText))
        {
            ReadDirectFromPackageJson(pkgJsonText, ref projectName, directSpecs);
        }

        // Fallback if no package.json or no deps found in it: mark packages with no incoming edges as direct.
        if (directSpecs.Count == 0)
        {
            HashSet<string> referenced = new(StringComparer.Ordinal);
            foreach (YarnEntry entry in merged.Values)
            {
                foreach (string dep in entry.Dependencies.Keys)
                {
                    referenced.Add(dep);
                }
            }

            foreach (YarnEntry entry in merged.Values)
            {
                if (!referenced.Contains(entry.Name))
                {
                    directSpecs[entry.Name] = entry.Version!;
                }
            }
        }

        List<ResolvedPackage> resolved = [];

        foreach (YarnEntry entry in merged.Values
                     .OrderBy(e => e.Name, StringComparer.OrdinalIgnoreCase)
                     .ThenBy(e => e.Version, StringComparer.Ordinal))
        {
            bool isDirect = directSpecs.TryGetValue(entry.Name, out string? requested);
            List<DependencyRef> deps = entry.Dependencies
                .OrderBy(kv => kv.Key, StringComparer.OrdinalIgnoreCase)
                .Select(kv => new DependencyRef(kv.Key, kv.Value))
                .ToList();

            resolved.Add(new ResolvedPackage(
                entry.Name,
                entry.Version!,
                isDirect,
                deps,
                isDirect ? requested : null,
                Path: $"node_modules/{entry.Name}"));
        }

        TargetGraph target = new("npm", resolved);
        return new ProjectGraph(projectName, displayPath, [target]);
    }

    private static bool TryExtractPackageNameFromHeader(string header, out string name)
    {
        name = string.Empty;

        // Take the first descriptor before any comma: e.g. `"@babel/core@^7.0.0", "@babel/core@^7.20.0"` or `"lodash@npm:^4.17.20"`
        string first = Unquote(header.Split(',', 2)[0].Trim());
        int searchStart = first.StartsWith('@') ? 1 : 0;
        int at = first.IndexOf('@', searchStart);

        if (at <= 0)
        {
            return false;
        }

        string candidate = first[..at].Trim();
        if (!NpmLockParser.IsValidPackageName(candidate))
        {
            return false;
        }

        name = candidate;
        return true;
    }

    private static bool TryParseDependencyLine(string trimmed, out string name, out string range)
    {
        name = string.Empty;
        range = "*";

        // Yarn Berry: `"foo": ^1.0.0` or `foo: "npm:^1.0.0"`
        int colon = trimmed.IndexOf(':', StringComparison.Ordinal);
        int space = trimmed.IndexOf(' ', StringComparison.Ordinal);

        if (colon > 0 && (space < 0 || colon < space || trimmed.StartsWith('"')))
        {
            int splitAt = trimmed.StartsWith('"')
                ? trimmed.IndexOf("\":", StringComparison.Ordinal) is int q && q > 0 ? q + 1 : -1
                : colon;

            if (splitAt > 0)
            {
                name = Unquote(trimmed[..splitAt].Trim());
                string rawVal = Unquote(trimmed[(splitAt + 1)..].Trim());
                range = StripNpmProtocol(rawVal);
                return name.Length > 0;
            }
        }

        // Yarn Classic v1: `foo "^1.0.0"` or `"@scope/foo" "^1.0.0"`
        if (space > 0)
        {
            if (trimmed.StartsWith('"'))
            {
                int closeQuote = trimmed.IndexOf('"', 1);
                if (closeQuote > 1)
                {
                    name = trimmed[1..closeQuote];
                    range = Unquote(trimmed[(closeQuote + 1)..].Trim());
                    return name.Length > 0;
                }
            }
            else
            {
                name = Unquote(trimmed[..space].Trim());
                range = Unquote(trimmed[(space + 1)..].Trim());
                return name.Length > 0;
            }
        }

        return false;
    }

    private static string StripNpmProtocol(string raw) =>
        raw.StartsWith("npm:", StringComparison.Ordinal) ? raw[4..] : raw;

    private static void ReadDirectFromPackageJson(string json, ref string projectName, Dictionary<string, string> directSpecs)
    {
        try
        {
            using JsonDocument doc = JsonDocument.Parse(json, PackageJsonOptions);
            JsonElement root = doc.RootElement;
            if (root.ValueKind != JsonValueKind.Object)
            {
                return;
            }

            if (root.TryGetProperty("name", out JsonElement nameEl) && nameEl.ValueKind == JsonValueKind.String)
            {
                string? parsedName = nameEl.GetString();
                if (!string.IsNullOrWhiteSpace(parsedName))
                {
                    projectName = parsedName;
                }
            }

            foreach (string section in new[] { "dependencies", "devDependencies", "optionalDependencies", "peerDependencies" })
            {
                if (!root.TryGetProperty(section, out JsonElement obj) || obj.ValueKind != JsonValueKind.Object)
                {
                    continue;
                }

                foreach (JsonProperty prop in obj.EnumerateObject())
                {
                    if (prop.Value.ValueKind == JsonValueKind.String && NpmLockParser.IsValidPackageName(prop.Name))
                    {
                        directSpecs.TryAdd(prop.Name, prop.Value.GetString() ?? "*");
                    }
                }
            }
        }
        catch (JsonException)
        {
            // Malformed package.json falls back cleanly to graph-root direct detection.
        }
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
        if (s.Length >= 2 && ((s[0] == '"' && s[^1] == '"') || (s[0] == '\'' && s[^1] == '\'')))
        {
            return s[1..^1];
        }

        return s;
    }

    private sealed class YarnEntry(string name)
    {
        public string Name { get; } = name;
        public string? Version { get; set; }
        public Dictionary<string, string> Dependencies { get; } = new(StringComparer.Ordinal);
    }
}
