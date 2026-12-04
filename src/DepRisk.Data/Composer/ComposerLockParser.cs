using System.Text.Json;
using DepRisk.Core;
using DepRisk.Core.Model;

namespace DepRisk.Data.Composer;

/// <summary>
/// Parses a PHP <c>composer.lock</c> (JSON) into a <see cref="ProjectGraph"/> offline with zero external dependencies (ADR 0059).
/// Reads <c>packages</c> and <c>packages-dev</c>, skips PHP platform constraints (<c>php</c>, <c>ext-*</c>, <c>lib-*</c>),
/// and optionally reads an adjacent <c>composer.json</c> to mark direct dependencies and project name.
/// </summary>
public static class ComposerLockParser
{
    public const int MaxPackages = 50_000;

    private static readonly JsonDocumentOptions DocumentOptions = new()
    {
        MaxDepth = 64,
        CommentHandling = JsonCommentHandling.Disallow,
        AllowTrailingCommas = false,
    };

    public static ProjectGraph Parse(string json, string displayPath, string fallbackProjectName, Func<string?>? readComposerJson = null)
    {
        ArgumentNullException.ThrowIfNull(json);
        ArgumentNullException.ThrowIfNull(displayPath);
        ArgumentNullException.ThrowIfNull(fallbackProjectName);

        JsonDocument doc;
        try
        {
            doc = JsonDocument.Parse(json, DocumentOptions);
        }
        catch (JsonException ex)
        {
            throw new InvalidInputException($"{displayPath}: invalid JSON in composer.lock ({ex.Message})", ex);
        }

        List<ComposerPkg> rawPackages = [];

        using (doc)
        {
            JsonElement root = doc.RootElement;
            if (root.ValueKind != JsonValueKind.Object)
            {
                throw new InvalidInputException($"{displayPath}: composer.lock root must be a JSON object.");
            }

            foreach (string section in new[] { "packages", "packages-dev" })
            {
                if (!root.TryGetProperty(section, out JsonElement arr) || arr.ValueKind != JsonValueKind.Array)
                {
                    continue;
                }

                foreach (JsonElement item in arr.EnumerateArray())
                {
                    if (item.ValueKind != JsonValueKind.Object)
                    {
                        continue;
                    }

                    string? name = item.TryGetProperty("name", out JsonElement n) && n.ValueKind == JsonValueKind.String ? n.GetString()?.Trim() : null;
                    string? version = item.TryGetProperty("version", out JsonElement v) && v.ValueKind == JsonValueKind.String ? v.GetString()?.Trim() : null;

                    if (string.IsNullOrWhiteSpace(name) || string.IsNullOrWhiteSpace(version) || !IsValidComposerName(name))
                    {
                        continue;
                    }

                    if (!Ecosystem.Composer.TryParseVersion(version, out _))
                    {
                        continue;
                    }

                    if (rawPackages.Count >= MaxPackages)
                    {
                        throw new InvalidInputException($"{displayPath}: too many packages in composer.lock (limit {MaxPackages}).");
                    }

                    ComposerPkg pkg = new(name, version);
                    if (item.TryGetProperty("require", out JsonElement req) && req.ValueKind == JsonValueKind.Object)
                    {
                        foreach (JsonProperty prop in req.EnumerateObject())
                        {
                            if (IsValidComposerName(prop.Name) && prop.Value.ValueKind == JsonValueKind.String)
                            {
                                pkg.Dependencies[prop.Name] = prop.Value.GetString() ?? "*";
                            }
                        }
                    }

                    rawPackages.Add(pkg);
                }
            }
        }

        if (rawPackages.Count == 0)
        {
            throw new InvalidInputException($"{displayPath}: no valid packages found in composer.lock.");
        }

        string projectName = fallbackProjectName;
        Dictionary<string, string> directSpecs = new(StringComparer.OrdinalIgnoreCase);

        string? composerJson = readComposerJson?.Invoke();
        if (!string.IsNullOrWhiteSpace(composerJson))
        {
            ReadDirectFromComposerJson(composerJson, ref projectName, directSpecs);
        }

        if (directSpecs.Count == 0)
        {
            HashSet<string> referenced = new(StringComparer.OrdinalIgnoreCase);
            foreach (ComposerPkg pkg in rawPackages)
            {
                foreach (string dep in pkg.Dependencies.Keys)
                {
                    referenced.Add(dep);
                }
            }

            foreach (ComposerPkg pkg in rawPackages)
            {
                if (!referenced.Contains(pkg.Name))
                {
                    directSpecs[pkg.Name] = pkg.Version;
                }
            }
        }

        List<ResolvedPackage> resolved = [];
        HashSet<string> seen = new(StringComparer.OrdinalIgnoreCase);

        foreach (ComposerPkg pkg in rawPackages
                     .OrderBy(p => p.Name, StringComparer.OrdinalIgnoreCase)
                     .ThenBy(p => p.Version, StringComparer.Ordinal))
        {
            if (!seen.Add(pkg.Name + "@" + pkg.Version))
            {
                continue;
            }

            bool isDirect = directSpecs.TryGetValue(pkg.Name, out string? requested);
            List<DependencyRef> deps = pkg.Dependencies
                .OrderBy(kv => kv.Key, StringComparer.OrdinalIgnoreCase)
                .Select(kv => new DependencyRef(kv.Key, kv.Value))
                .ToList();

            resolved.Add(new ResolvedPackage(pkg.Name, pkg.Version, isDirect, deps, isDirect ? requested : null));
        }

        return new ProjectGraph(projectName, displayPath, [new TargetGraph("composer", resolved)]);
    }

    /// <summary>Valid Packagist package name (<c>vendor/package</c>); excludes platform pseudo-packages like <c>php</c> or <c>ext-json</c>.</summary>
    public static bool IsValidComposerName(string name)
    {
        if (string.IsNullOrWhiteSpace(name) || name.Length > 256)
        {
            return false;
        }

        int slash = name.IndexOf('/', StringComparison.Ordinal);
        if (slash <= 0 || slash >= name.Length - 1 || name.IndexOf('/', slash + 1) >= 0)
        {
            return false;
        }

        return name.All(c => char.IsAsciiLetterOrDigit(c) || c is '/' or '-' or '_' or '.');
    }

    private static void ReadDirectFromComposerJson(string json, ref string projectName, Dictionary<string, string> directSpecs)
    {
        try
        {
            using JsonDocument doc = JsonDocument.Parse(json, DocumentOptions);
            JsonElement root = doc.RootElement;
            if (root.ValueKind != JsonValueKind.Object)
            {
                return;
            }

            if (root.TryGetProperty("name", out JsonElement n) && n.ValueKind == JsonValueKind.String && !string.IsNullOrWhiteSpace(n.GetString()))
            {
                projectName = n.GetString()!.Trim();
            }

            foreach (string section in new[] { "require", "require-dev" })
            {
                if (!root.TryGetProperty(section, out JsonElement obj) || obj.ValueKind != JsonValueKind.Object)
                {
                    continue;
                }

                foreach (JsonProperty prop in obj.EnumerateObject())
                {
                    if (IsValidComposerName(prop.Name) && prop.Value.ValueKind == JsonValueKind.String)
                    {
                        directSpecs.TryAdd(prop.Name, prop.Value.GetString() ?? "*");
                    }
                }
            }
        }
        catch (JsonException)
        {
            // Ignore malformed composer.json and fall back to graph-root direct detection.
        }
    }

    private sealed class ComposerPkg(string name, string version)
    {
        public string Name { get; } = name;
        public string Version { get; } = version;
        public Dictionary<string, string> Dependencies { get; } = new(StringComparer.OrdinalIgnoreCase);
    }
}
