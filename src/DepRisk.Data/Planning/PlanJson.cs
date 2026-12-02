using System.Text;
using System.Text.Encodings.Web;
using System.Text.Json;
using DepRisk.Core;
using DepRisk.Core.Model;
using DepRisk.Core.Planning;

namespace DepRisk.Data.Planning;

/// <summary>
/// Strict, bounded reader and deterministic serializer for <c>schemas/plan.v1.schema.json</c> (ADR 0040).
/// </summary>
public static class PlanJson
{
    public const int MaxBytes = 16 * 1024 * 1024;
    private static readonly UTF8Encoding Utf8NoBom = new(encoderShouldEmitUTF8Identifier: false);

    public static RemediationPlan Load(string path)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(path);
        string full = Path.GetFullPath(path);

        if (!File.Exists(full))
        {
            throw new InvalidInputException($"plan file not found: {SafeText.Clean(full, 200)}");
        }

        FileInfo info = new(full);

        if (info.LinkTarget is not null)
        {
            throw new InvalidInputException($"plan file must not be a symbolic link: {SafeText.Clean(full, 200)}");
        }

        if (info.Length > MaxBytes)
        {
            throw new InvalidInputException($"plan file exceeds the {MaxBytes / (1024 * 1024)} MiB limit: {SafeText.Clean(full, 200)}");
        }

        byte[] bytes;

        try
        {
            bytes = File.ReadAllBytes(full);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            throw new InvalidInputException($"cannot read plan file '{SafeText.Clean(full, 200)}' ({ex.Message})", ex);
        }

        return Parse(bytes, Path.GetFileName(full));
    }

    public static string Serialize(RemediationPlan plan)
    {
        ArgumentNullException.ThrowIfNull(plan);

        using MemoryStream stream = new();

        using (Utf8JsonWriter writer = new(stream, new JsonWriterOptions { Indented = true, NewLine = "\n", Encoder = JavaScriptEncoder.UnsafeRelaxedJsonEscaping }))
        {
            writer.WriteStartObject();
            writer.WriteNumber("schemaVersion", plan.SchemaVersion);

            writer.WriteStartObject("tool");
            writer.WriteString("name", plan.Tool.Name);
            writer.WriteString("version", plan.Tool.Version);
            writer.WriteEndObject();

            writer.WriteString("ecosystem", plan.Ecosystem);

            writer.WriteStartObject("solver");
            writer.WriteString("name", plan.Solver.Name);
            writer.WriteString("version", plan.Solver.Version);
            writer.WriteEndObject();

            writer.WriteString("effortCalibration", plan.EffortCalibration);

            writer.WriteStartObject("inputs");
            writer.WriteString("scanDigest", plan.Inputs.ScanDigest);
            writer.WriteString("advisoriesDigest", plan.Inputs.AdvisoriesDigest);
            writer.WriteString("catalogDigest", plan.Inputs.CatalogDigest);
            writer.WriteString("policyDigest", plan.Inputs.PolicyDigest);
            writer.WriteEndObject();

            writer.WriteStartObject("parameters");
            writer.WriteNumber("budgetMinutes", plan.Parameters.BudgetMinutes);
            writer.WriteNumber("samples", plan.Parameters.Samples);
            writer.WriteString("seed", plan.Parameters.Seed);
            writer.WriteNumber("riskAversion", plan.Parameters.RiskAversion);
            writer.WriteNumber("cvarAlpha", plan.Parameters.CvarAlpha);
            writer.WriteEndObject();

            writer.WriteStartArray("changes");

            foreach (PlanPackageChange change in plan.Changes.OrderBy(c => c.Package, StringComparer.OrdinalIgnoreCase))
            {
                writer.WriteStartObject();
                writer.WriteString("package", change.Package);
                writer.WriteString("from", change.From);
                writer.WriteString("to", change.To);
                writer.WriteString("changeClass", change.ChangeClass);
                writer.WriteNumber("costMinutes", change.CostMinutes);
                writer.WriteEndObject();
            }

            writer.WriteEndArray();

            writer.WriteStartArray("claimedFixed");

            foreach (string id in plan.ClaimedFixed.Distinct(StringComparer.Ordinal).OrderBy(x => x, StringComparer.Ordinal))
            {
                writer.WriteStringValue(id);
            }

            writer.WriteEndArray();

            writer.WriteStartObject("summary");
            writer.WriteNumber("packagesChanged", plan.Summary.PackagesChanged);
            writer.WriteNumber("totalCostMinutes", plan.Summary.TotalCostMinutes);
            writer.WriteNumber("budgetMinutes", plan.Summary.BudgetMinutes);
            writer.WriteNumber("advisoriesBefore", plan.Summary.AdvisoriesBefore);
            writer.WriteNumber("advisoriesFixed", plan.Summary.AdvisoriesFixed);
            writer.WriteEndObject();

            writer.WriteEndObject();
        }

        return Utf8NoBom.GetString(stream.ToArray()) + "\n";
    }

    public static RemediationPlan Parse(byte[] bytes, string sourceName = "plan.json")
    {
        JsonDocument doc;

        try
        {
            doc = JsonDocument.Parse(bytes, new JsonDocumentOptions { MaxDepth = 16, CommentHandling = JsonCommentHandling.Disallow });
        }
        catch (JsonException ex)
        {
            throw new InvalidInputException($"plan '{SafeText.Clean(sourceName, 120)}' is not valid JSON ({ex.Message})", ex);
        }

        using (doc)
        {
            JsonElement root = doc.RootElement;

            if (root.ValueKind != JsonValueKind.Object)
            {
                throw new InvalidInputException($"plan '{sourceName}' must be a JSON object.");
            }

            HashSet<string> allowedRoot =
            [
                "schemaVersion", "tool", "ecosystem", "solver", "effortCalibration",
                "inputs", "parameters", "changes", "claimedFixed", "summary",
            ];

            foreach (JsonProperty p in root.EnumerateObject())
            {
                if (!allowedRoot.Contains(p.Name))
                {
                    throw new InvalidInputException($"plan '{sourceName}': unknown property '{SafeText.Clean(p.Name, 40)}'.");
                }
            }

            int schemaVersion = ReqInt(root, "schemaVersion", sourceName);

            if (schemaVersion != RemediationPlan.CurrentSchemaVersion)
            {
                throw new InvalidInputException($"plan '{sourceName}': unsupported schemaVersion '{schemaVersion}' (expected {RemediationPlan.CurrentSchemaVersion}).");
            }

            JsonElement toolEl = ReqObj(root, "tool", sourceName);
            ToolInfo tool = new(ReqStr(toolEl, "name", sourceName), ReqStr(toolEl, "version", sourceName));

            string ecosystem = ReqStr(root, "ecosystem", sourceName);

            if (ecosystem is not ("nuget" or "npm"))
            {
                throw new InvalidInputException($"plan '{sourceName}': unsupported ecosystem '{SafeText.Clean(ecosystem, 40)}'.");
            }

            JsonElement solverEl = ReqObj(root, "solver", sourceName);
            PlanSolverInfo solver = new(ReqStr(solverEl, "name", sourceName), ReqStr(solverEl, "version", sourceName));
            string effortCalibration = ReqStr(root, "effortCalibration", sourceName);

            JsonElement inputsEl = ReqObj(root, "inputs", sourceName);
            PlanInputDigests inputs = new(
                ReqSha(inputsEl, "scanDigest", sourceName),
                ReqSha(inputsEl, "advisoriesDigest", sourceName),
                ReqSha(inputsEl, "catalogDigest", sourceName),
                ReqSha(inputsEl, "policyDigest", sourceName));

            JsonElement paramsEl = ReqObj(root, "parameters", sourceName);
            PlanParameters parameters = new(
                ReqInt(paramsEl, "budgetMinutes", sourceName),
                ReqInt(paramsEl, "samples", sourceName),
                ReqStr(paramsEl, "seed", sourceName),
                ReqDouble(paramsEl, "riskAversion", sourceName),
                ReqDouble(paramsEl, "cvarAlpha", sourceName));

            if (parameters.BudgetMinutes < 1)
            {
                throw new InvalidInputException($"plan '{sourceName}': parameters.budgetMinutes must be >= 1.");
            }

            List<PlanPackageChange> changes = [];

            foreach (JsonElement item in ReqArr(root, "changes", sourceName).EnumerateArray())
            {
                if (item.ValueKind != JsonValueKind.Object)
                {
                    throw new InvalidInputException($"plan '{sourceName}': changes[] entry must be an object.");
                }

                string cls = ReqStr(item, "changeClass", sourceName);

                if (!SemverChangeClass.ChangeClasses.Contains(cls))
                {
                    throw new InvalidInputException($"plan '{sourceName}': invalid changeClass '{SafeText.Clean(cls, 40)}'.");
                }

                int cost = ReqInt(item, "costMinutes", sourceName);

                if (cost < 0)
                {
                    throw new InvalidInputException($"plan '{sourceName}': costMinutes must be >= 0.");
                }

                changes.Add(new PlanPackageChange(
                    ReqStr(item, "package", sourceName),
                    ReqStr(item, "from", sourceName),
                    ReqStr(item, "to", sourceName),
                    cls,
                    cost));
            }

            List<string> claimedFixed = [];

            foreach (JsonElement item in ReqArr(root, "claimedFixed", sourceName).EnumerateArray())
            {
                if (item.ValueKind != JsonValueKind.String || string.IsNullOrWhiteSpace(item.GetString()))
                {
                    throw new InvalidInputException($"plan '{sourceName}': claimedFixed[] must contain non-empty strings.");
                }

                claimedFixed.Add(item.GetString()!);
            }

            JsonElement sumEl = ReqObj(root, "summary", sourceName);
            PlanSummary summary = new(
                ReqInt(sumEl, "packagesChanged", sourceName),
                ReqInt(sumEl, "totalCostMinutes", sourceName),
                ReqInt(sumEl, "budgetMinutes", sourceName),
                ReqInt(sumEl, "advisoriesBefore", sourceName),
                ReqInt(sumEl, "advisoriesFixed", sourceName));

            return new RemediationPlan(schemaVersion, tool, ecosystem, solver, effortCalibration, inputs, parameters, changes, claimedFixed, summary);
        }
    }

    private static JsonElement ReqObj(JsonElement parent, string name, string source) =>
        parent.TryGetProperty(name, out JsonElement e) && e.ValueKind == JsonValueKind.Object
            ? e
            : throw new InvalidInputException($"plan '{source}': '{name}' must be an object.");

    private static JsonElement ReqArr(JsonElement parent, string name, string source) =>
        parent.TryGetProperty(name, out JsonElement e) && e.ValueKind == JsonValueKind.Array
            ? e
            : throw new InvalidInputException($"plan '{source}': '{name}' must be an array.");

    private static string ReqStr(JsonElement parent, string name, string source) =>
        parent.TryGetProperty(name, out JsonElement e) && e.ValueKind == JsonValueKind.String && !string.IsNullOrWhiteSpace(e.GetString())
            ? e.GetString()!
            : throw new InvalidInputException($"plan '{source}': '{name}' must be a non-empty string.");

    private static string ReqSha(JsonElement parent, string name, string source)
    {
        string val = ReqStr(parent, name, source);
        return Digest.IsSha256Hex(val) ? val : throw new InvalidInputException($"plan '{source}': '{name}' must be a 64-character lowercase SHA-256 hex string.");
    }

    private static int ReqInt(JsonElement parent, string name, string source) =>
        parent.TryGetProperty(name, out JsonElement e) && e.ValueKind == JsonValueKind.Number && e.TryGetInt32(out int n)
            ? n
            : throw new InvalidInputException($"plan '{source}': '{name}' must be an integer.");

    private static double ReqDouble(JsonElement parent, string name, string source) =>
        parent.TryGetProperty(name, out JsonElement e) && e.ValueKind == JsonValueKind.Number && e.TryGetDouble(out double d) && double.IsFinite(d)
            ? d
            : throw new InvalidInputException($"plan '{source}': '{name}' must be a finite number.");
}
