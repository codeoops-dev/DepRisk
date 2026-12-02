using System.Text;
using System.Text.Json;
using DepRisk.Core;
using DepRisk.Core.Store;

namespace DepRisk.Data.Store;

/// <summary>
/// Plain-file implementation of <see cref="ILocalStore"/> under <c>.deprisk/store/</c> (ADR 0036).
/// Uses atomic write-and-move, rejects symlinks and unknown properties, and caps file size at 16 MiB.
/// </summary>
public sealed class FileLocalStore : ILocalStore
{
    public const string SubdirectoryName = "store";
    public const string BaselineFileName = "baseline.json";
    public const int MaxBytes = 16 * 1024 * 1024;
    private static readonly UTF8Encoding Utf8NoBom = new(encoderShouldEmitUTF8Identifier: false);

    public FileLocalStore(string dotDepRiskDirectory)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(dotDepRiskDirectory);
        RootDirectory = Path.GetFullPath(dotDepRiskDirectory);
        StoreDirectory = Path.Combine(RootDirectory, SubdirectoryName);
        BaselinePath = Path.Combine(StoreDirectory, BaselineFileName);
    }

    public string RootDirectory { get; }

    public string StoreDirectory { get; }

    public string BaselinePath { get; }

    public BaselineSnapshot? ReadBaseline()
    {
        if (!File.Exists(BaselinePath))
        {
            return null;
        }

        FileInfo info = new(BaselinePath);

        if (info.LinkTarget is not null)
        {
            throw new InvalidInputException($"baseline file must not be a symbolic link: {SafeText.Clean(BaselinePath, 200)}");
        }

        if (info.Length > MaxBytes)
        {
            throw new InvalidInputException($"baseline file exceeds the {MaxBytes / (1024 * 1024)} MiB limit: {SafeText.Clean(BaselinePath, 200)}");
        }

        byte[] bytes;

        try
        {
            bytes = File.ReadAllBytes(BaselinePath);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            throw new InvalidInputException($"cannot read baseline file '{SafeText.Clean(BaselinePath, 200)}' ({ex.Message})", ex);
        }

        return ParseBaseline(bytes, BaselinePath);
    }

    public void WriteBaseline(BaselineSnapshot snapshot)
    {
        ArgumentNullException.ThrowIfNull(snapshot);

        string json = SerializeBaseline(snapshot);

        try
        {
            Directory.CreateDirectory(StoreDirectory);

            if (File.Exists(BaselinePath) && new FileInfo(BaselinePath).LinkTarget is not null)
            {
                throw new InvalidInputException($"baseline file must not be a symbolic link: {SafeText.Clean(BaselinePath, 200)}");
            }

            string temp = Path.Combine(StoreDirectory, $".baseline.{Guid.NewGuid():N}.tmp");
            File.WriteAllText(temp, json, Utf8NoBom);
            File.Move(temp, BaselinePath, overwrite: true);
        }
        catch (InvalidInputException)
        {
            throw;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            throw new InvalidInputException($"cannot write baseline file '{SafeText.Clean(BaselinePath, 200)}' ({ex.Message})", ex);
        }
    }

    public static string SerializeBaseline(BaselineSnapshot snapshot)
    {
        using MemoryStream stream = new();

        using (Utf8JsonWriter writer = new(stream, new JsonWriterOptions { Indented = true }))
        {
            writer.WriteStartObject();
            writer.WriteNumber("schemaVersion", snapshot.SchemaVersion);
            writer.WriteString("recordedAt", snapshot.RecordedAt);
            writer.WriteString("ecosystem", snapshot.Ecosystem);
            writer.WriteStartArray("findings");

            foreach (BaselineFindingKey key in snapshot.Findings)
            {
                writer.WriteStartObject();
                writer.WriteString("id", key.Id);
                writer.WriteString("package", key.Package);
                writer.WriteString("version", key.Version);
                writer.WriteEndObject();
            }

            writer.WriteEndArray();
            writer.WriteEndObject();
        }

        return Utf8NoBom.GetString(stream.ToArray()).Replace("\r\n", "\n", StringComparison.Ordinal) + "\n";
    }

    public static BaselineSnapshot ParseBaseline(byte[] bytes, string source)
    {
        JsonDocument doc;

        try
        {
            doc = JsonDocument.Parse(bytes, new JsonDocumentOptions { MaxDepth = 16 });
        }
        catch (JsonException ex)
        {
            throw new InvalidInputException($"baseline file '{SafeText.Clean(source, 200)}' is not valid JSON ({ex.Message})", ex);
        }

        using (doc)
        {
            JsonElement root = doc.RootElement;

            if (root.ValueKind != JsonValueKind.Object)
            {
                throw new InvalidInputException($"baseline file '{SafeText.Clean(source, 200)}' must be a JSON object.");
            }

            int? schemaVersion = null;
            string? recordedAt = null;
            string? ecosystem = null;
            List<BaselineFindingKey>? findings = null;

            foreach (JsonProperty prop in root.EnumerateObject())
            {
                switch (prop.Name)
                {
                    case "schemaVersion":
                        if (prop.Value.ValueKind != JsonValueKind.Number || !prop.Value.TryGetInt32(out int sv))
                        {
                            throw new InvalidInputException($"baseline '{SafeText.Clean(source, 200)}': schemaVersion must be an integer.");
                        }

                        schemaVersion = sv;
                        break;

                    case "recordedAt":
                        recordedAt = RequireNonEmptyString(prop.Value, "recordedAt", source);
                        break;

                    case "ecosystem":
                        ecosystem = RequireNonEmptyString(prop.Value, "ecosystem", source);
                        if (ecosystem is not ("nuget" or "npm"))
                        {
                            throw new InvalidInputException($"baseline '{SafeText.Clean(source, 200)}': unsupported ecosystem '{SafeText.Clean(ecosystem, 40)}'.");
                        }

                        break;

                    case "findings":
                        if (prop.Value.ValueKind != JsonValueKind.Array)
                        {
                            throw new InvalidInputException($"baseline '{SafeText.Clean(source, 200)}': findings must be an array.");
                        }

                        findings = [];

                        foreach (JsonElement item in prop.Value.EnumerateArray())
                        {
                            findings.Add(ParseFindingKey(item, source));
                        }

                        break;

                    default:
                        throw new InvalidInputException($"baseline '{SafeText.Clean(source, 200)}': unknown property '{SafeText.Clean(prop.Name, 40)}'.");
                }
            }

            if (schemaVersion != BaselineSnapshot.CurrentSchemaVersion)
            {
                throw new InvalidInputException(
                    $"baseline '{SafeText.Clean(source, 200)}': unsupported schemaVersion '{schemaVersion?.ToString() ?? "missing"}' (expected {BaselineSnapshot.CurrentSchemaVersion}).");
            }

            if (recordedAt is null || ecosystem is null || findings is null)
            {
                throw new InvalidInputException($"baseline '{SafeText.Clean(source, 200)}' is missing required fields (recordedAt, ecosystem, findings).");
            }

            return new BaselineSnapshot(schemaVersion.Value, recordedAt, ecosystem, findings);
        }
    }

    /// <summary>
    /// Returns the UTC calendar date of the advisory file's last modification (or newest <c>.json</c> file in a directory).
    /// Used by the data freshness policy until signed offline bundles carry a published timestamp (ADR 0036).
    /// </summary>
    public static DateOnly? GetAdvisoryModifiedDate(string advisoriesPath)
    {
        if (File.Exists(advisoriesPath))
        {
            return DateOnly.FromDateTime(File.GetLastWriteTimeUtc(advisoriesPath));
        }

        if (Directory.Exists(advisoriesPath))
        {
            DateTime? newest = null;

            foreach (string file in Directory.EnumerateFiles(advisoriesPath, "*.json", SearchOption.AllDirectories))
            {
                DateTime mtime = File.GetLastWriteTimeUtc(file);

                if (newest is null || mtime > newest.Value)
                {
                    newest = mtime;
                }
            }

            return newest is { } dt ? DateOnly.FromDateTime(dt) : null;
        }

        return null;
    }

    private static BaselineFindingKey ParseFindingKey(JsonElement item, string source)
    {
        if (item.ValueKind != JsonValueKind.Object)
        {
            throw new InvalidInputException($"baseline '{SafeText.Clean(source, 200)}': each finding entry must be an object.");
        }

        string? id = null;
        string? pkg = null;
        string? ver = null;

        foreach (JsonProperty prop in item.EnumerateObject())
        {
            switch (prop.Name)
            {
                case "id":
                    id = RequireNonEmptyString(prop.Value, "findings[].id", source);
                    break;
                case "package":
                    pkg = RequireNonEmptyString(prop.Value, "findings[].package", source);
                    break;
                case "version":
                    ver = RequireNonEmptyString(prop.Value, "findings[].version", source);
                    break;
                default:
                    throw new InvalidInputException($"baseline '{SafeText.Clean(source, 200)}': unknown finding property '{SafeText.Clean(prop.Name, 40)}'.");
            }
        }

        if (id is null || pkg is null || ver is null)
        {
            throw new InvalidInputException($"baseline '{SafeText.Clean(source, 200)}': finding entry is missing id, package, or version.");
        }

        return new BaselineFindingKey(id, pkg, ver);
    }

    private static string RequireNonEmptyString(JsonElement value, string field, string source)
    {
        if (value.ValueKind != JsonValueKind.String || string.IsNullOrWhiteSpace(value.GetString()))
        {
            throw new InvalidInputException($"baseline '{SafeText.Clean(source, 200)}': '{field}' must be a non-empty string.");
        }

        return value.GetString()!;
    }
}
