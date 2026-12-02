using System.Text;
using System.Text.Encodings.Web;
using System.Text.Json;
using DepRisk.Core;
using DepRisk.Core.Planning;
using DepRisk.Core.Versioning;

namespace DepRisk.Data.Planning;

public sealed record LoadedCatalog(CandidateCatalog Catalog, string Path, string Digest);

/// <summary>
/// Strict, bounded reader and deterministic serializer for <c>schemas/catalog.v1.schema.json</c> (ADR 0039).
/// </summary>
public static class CandidateCatalogLoader
{
    public const int MaxBytes = 64 * 1024 * 1024;
    public const int MaxPackages = 50_000;
    private static readonly UTF8Encoding Utf8NoBom = new(encoderShouldEmitUTF8Identifier: false);

    public static LoadedCatalog Load(string path)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(path);
        string full = Path.GetFullPath(path);

        if (!File.Exists(full))
        {
            throw new InvalidInputException($"catalog file not found: {SafeText.Clean(full, 200)}");
        }

        FileInfo info = new(full);

        if (info.LinkTarget is not null)
        {
            throw new InvalidInputException($"catalog file must not be a symbolic link: {SafeText.Clean(full, 200)}");
        }

        if (info.Length > MaxBytes)
        {
            throw new InvalidInputException($"catalog file exceeds the {MaxBytes / (1024 * 1024)} MiB limit: {SafeText.Clean(full, 200)}");
        }

        byte[] bytes;

        try
        {
            bytes = File.ReadAllBytes(full);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            throw new InvalidInputException($"cannot read catalog file '{SafeText.Clean(full, 200)}' ({ex.Message})", ex);
        }

        CandidateCatalog catalog = Parse(bytes, Path.GetFileName(full));
        return new LoadedCatalog(catalog, full, Digest.Sha256Hex(bytes));
    }

    public static CandidateCatalog Parse(byte[] bytes, string sourceName = "catalog.json")
    {
        JsonDocument doc;

        try
        {
            doc = JsonDocument.Parse(bytes, new JsonDocumentOptions { MaxDepth = 16, CommentHandling = JsonCommentHandling.Disallow });
        }
        catch (JsonException ex)
        {
            throw new InvalidInputException($"catalog '{SafeText.Clean(sourceName, 120)}' is not valid JSON ({ex.Message})", ex);
        }

        using (doc)
        {
            JsonElement root = doc.RootElement;

            if (root.ValueKind != JsonValueKind.Object)
            {
                throw new InvalidInputException($"catalog '{SafeText.Clean(sourceName, 120)}' must be a JSON object.");
            }

            int? schemaVersion = null;
            string? ecosystemId = null;
            string? source = null;
            string? generatedAt = null;
            JsonElement? packagesElement = null;

            foreach (JsonProperty prop in root.EnumerateObject())
            {
                switch (prop.Name)
                {
                    case "schemaVersion":
                        if (prop.Value.ValueKind != JsonValueKind.Number || !prop.Value.TryGetInt32(out int sv))
                        {
                            throw new InvalidInputException($"catalog '{sourceName}': schemaVersion must be an integer.");
                        }

                        schemaVersion = sv;
                        break;

                    case "ecosystem":
                        ecosystemId = RequireNonEmptyString(prop.Value, "ecosystem", sourceName, 32);
                        break;

                    case "source":
                        source = RequireNonEmptyString(prop.Value, "source", sourceName, 200);
                        break;

                    case "generatedAt":
                        generatedAt = prop.Value.ValueKind == JsonValueKind.Null
                            ? null
                            : RequireNonEmptyString(prop.Value, "generatedAt", sourceName, 64);
                        break;

                    case "packages":
                        if (prop.Value.ValueKind != JsonValueKind.Array)
                        {
                            throw new InvalidInputException($"catalog '{sourceName}': packages must be an array.");
                        }

                        packagesElement = prop.Value;
                        break;

                    default:
                        throw new InvalidInputException($"catalog '{sourceName}': unknown property '{SafeText.Clean(prop.Name, 40)}'.");
                }
            }

            if (schemaVersion != CandidateCatalog.CurrentSchemaVersion)
            {
                throw new InvalidInputException(
                    $"catalog '{sourceName}': unsupported schemaVersion '{schemaVersion?.ToString() ?? "missing"}' (expected {CandidateCatalog.CurrentSchemaVersion}).");
            }

            if (ecosystemId is not ("nuget" or "npm"))
            {
                throw new InvalidInputException($"catalog '{sourceName}': ecosystem must be 'nuget' or 'npm', not '{SafeText.Clean(ecosystemId ?? "missing", 40)}'.");
            }

            if (source is null || packagesElement is null)
            {
                throw new InvalidInputException($"catalog '{sourceName}' is missing required fields (source, packages).");
            }

            Ecosystem ecosystem = Ecosystem.FromId(ecosystemId);
            List<CatalogPackage> packages = [];
            HashSet<string> seenIds = new(StringComparer.OrdinalIgnoreCase);

            foreach (JsonElement pkgEl in packagesElement.Value.EnumerateArray())
            {
                if (packages.Count >= MaxPackages)
                {
                    throw new InvalidInputException($"catalog '{sourceName}' exceeds the {MaxPackages} package limit.");
                }

                CatalogPackage pkg = ParsePackage(pkgEl, ecosystem, sourceName);

                if (!seenIds.Add(pkg.Id))
                {
                    throw new InvalidInputException($"catalog '{sourceName}': duplicate package '{SafeText.Clean(pkg.Id, 80)}'.");
                }

                packages.Add(pkg);
            }

            return new CandidateCatalog(ecosystemId, source, generatedAt, packages);
        }
    }

    public static string Serialize(CandidateCatalog catalog)
    {
        ArgumentNullException.ThrowIfNull(catalog);
        Ecosystem ecosystem = Ecosystem.FromId(catalog.Ecosystem);

        using MemoryStream stream = new();

        using (Utf8JsonWriter writer = new(stream, new JsonWriterOptions { Indented = true, NewLine = "\n", Encoder = JavaScriptEncoder.UnsafeRelaxedJsonEscaping }))
        {
            writer.WriteStartObject();
            writer.WriteNumber("schemaVersion", catalog.SchemaVersion);
            writer.WriteString("ecosystem", catalog.Ecosystem);

            if (catalog.GeneratedAt is not null)
            {
                writer.WriteString("generatedAt", catalog.GeneratedAt);
            }

            writer.WriteString("source", catalog.Source);
            writer.WriteStartArray("packages");

            foreach (CatalogPackage pkg in catalog.Packages.OrderBy(p => p.Id, StringComparer.OrdinalIgnoreCase))
            {
                writer.WriteStartObject();
                writer.WriteString("id", pkg.Id);
                writer.WriteStartArray("versions");

                IEnumerable<CatalogVersion> sortedVersions = pkg.Versions
                    .Select(v => (Entry: v, Parsed: ecosystem.TryParseVersion(v.Version, out NuGetVersion? p) ? p : null))
                    .OrderBy(x => x.Parsed)
                    .ThenBy(x => x.Entry.Version, StringComparer.Ordinal)
                    .Select(x => x.Entry);

                foreach (CatalogVersion ver in sortedVersions)
                {
                    writer.WriteStartObject();
                    writer.WriteString("version", ver.Version);

                    if (ver.License is not null)
                    {
                        writer.WriteString("license", ver.License);
                    }

                    writer.WriteStartObject("dependencies");

                    foreach (KeyValuePair<string, string> dep in ver.Dependencies.OrderBy(d => d.Key, StringComparer.Ordinal))
                    {
                        writer.WriteString(dep.Key, dep.Value);
                    }

                    writer.WriteEndObject();
                    writer.WriteEndObject();
                }

                writer.WriteEndArray();
                writer.WriteEndObject();
            }

            writer.WriteEndArray();
            writer.WriteEndObject();
        }

        return Utf8NoBom.GetString(stream.ToArray()) + "\n";
    }

    private static CatalogPackage ParsePackage(JsonElement el, Ecosystem ecosystem, string sourceName)
    {
        if (el.ValueKind != JsonValueKind.Object)
        {
            throw new InvalidInputException($"catalog '{sourceName}': each package entry must be an object.");
        }

        string? id = null;
        List<CatalogVersion>? versions = null;

        foreach (JsonProperty prop in el.EnumerateObject())
        {
            switch (prop.Name)
            {
                case "id":
                    id = RequireNonEmptyString(prop.Value, "packages[].id", sourceName, 200);
                    break;

                case "versions":
                    if (prop.Value.ValueKind != JsonValueKind.Array)
                    {
                        throw new InvalidInputException($"catalog '{sourceName}': packages[].versions must be an array.");
                    }

                    versions = [];
                    HashSet<string> seenVers = new(StringComparer.OrdinalIgnoreCase);

                    foreach (JsonElement verEl in prop.Value.EnumerateArray())
                    {
                        CatalogVersion ver = ParseVersion(verEl, ecosystem, sourceName);

                        if (!seenVers.Add(ver.Version))
                        {
                            throw new InvalidInputException($"catalog '{sourceName}': duplicate version '{SafeText.Clean(ver.Version, 60)}'.");
                        }

                        versions.Add(ver);
                    }

                    break;

                default:
                    throw new InvalidInputException($"catalog '{sourceName}': unknown package property '{SafeText.Clean(prop.Name, 40)}'.");
            }
        }

        if (id is null || versions is null)
        {
            throw new InvalidInputException($"catalog '{sourceName}': package entry is missing id or versions.");
        }

        return new CatalogPackage(id, versions);
    }

    private static CatalogVersion ParseVersion(JsonElement el, Ecosystem ecosystem, string sourceName)
    {
        if (el.ValueKind != JsonValueKind.Object)
        {
            throw new InvalidInputException($"catalog '{sourceName}': each version entry must be an object.");
        }

        string? version = null;
        string? license = null;
        Dictionary<string, string>? deps = null;

        foreach (JsonProperty prop in el.EnumerateObject())
        {
            switch (prop.Name)
            {
                case "version":
                    version = RequireNonEmptyString(prop.Value, "versions[].version", sourceName, 128);

                    if (!ecosystem.TryParseVersion(version, out _))
                    {
                        throw new InvalidInputException($"catalog '{sourceName}': '{SafeText.Clean(version, 60)}' is not a valid {ecosystem.DisplayName} version.");
                    }

                    break;

                case "license":
                    license = prop.Value.ValueKind == JsonValueKind.Null
                        ? null
                        : RequireNonEmptyString(prop.Value, "versions[].license", sourceName, 200);
                    break;

                case "dependencies":
                    if (prop.Value.ValueKind != JsonValueKind.Object)
                    {
                        throw new InvalidInputException($"catalog '{sourceName}': versions[].dependencies must be an object.");
                    }

                    deps = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);

                    foreach (JsonProperty dep in prop.Value.EnumerateObject())
                    {
                        string range = RequireNonEmptyString(dep.Value, $"dependencies[{dep.Name}]", sourceName, 256);
                        deps[dep.Name] = UrlCredentials.Mask(range);
                    }

                    break;

                default:
                    throw new InvalidInputException($"catalog '{sourceName}': unknown version property '{SafeText.Clean(prop.Name, 40)}'.");
            }
        }

        if (version is null || deps is null)
        {
            throw new InvalidInputException($"catalog '{sourceName}': version entry is missing version or dependencies.");
        }

        return new CatalogVersion(version, license, deps);
    }

    private static string RequireNonEmptyString(JsonElement value, string field, string sourceName, int maxLength)
    {
        if (value.ValueKind != JsonValueKind.String || value.GetString() is not { } s || string.IsNullOrWhiteSpace(s) || s.Length > maxLength || s.Any(char.IsControl))
        {
            throw new InvalidInputException($"catalog '{sourceName}': '{field}' must be a non-empty string without control characters (max {maxLength} chars).");
        }

        return s;
    }
}
