using System.Text;
using System.Text.Encodings.Web;
using System.Text.Json;
using DepRisk.Core;
using DepRisk.Core.Planning;

namespace DepRisk.Data.Planning;

/// <summary>
/// Strict JSON serializer/parser for the optimizer process protocol (<c>optimize-request.v1</c> and <c>optimize-result.v1</c>, ADR 0041).
/// </summary>
public static class OptimizerProtocolJson
{
    private static readonly UTF8Encoding Utf8NoBom = new(encoderShouldEmitUTF8Identifier: false);

    public static string SerializeRequest(OptimizeRequest request)
    {
        ArgumentNullException.ThrowIfNull(request);

        using MemoryStream stream = new();

        using (Utf8JsonWriter writer = new(stream, new JsonWriterOptions { Indented = false, Encoder = JavaScriptEncoder.UnsafeRelaxedJsonEscaping }))
        {
            writer.WriteStartObject();
            writer.WriteNumber("schemaVersion", request.SchemaVersion);
            writer.WriteString("ecosystem", request.Ecosystem);
            writer.WriteNumber("budgetMinutes", request.BudgetMinutes);
            writer.WriteNumber("riskAversion", request.RiskAversion);
            writer.WriteNumber("cvarAlpha", request.CvarAlpha);

            writer.WriteStartArray("packages");

            foreach (OptimizePackage pkg in request.Packages)
            {
                writer.WriteStartObject();
                writer.WriteString("id", pkg.Id);
                writer.WriteString("currentVersion", pkg.CurrentVersion);
                writer.WriteStartArray("candidates");

                foreach (OptimizeCandidate cand in pkg.Candidates)
                {
                    writer.WriteStartObject();
                    writer.WriteString("version", cand.Version);
                    writer.WriteNumber("costMinutes", cand.CostMinutes);

                    if (cand.License is not null)
                    {
                        writer.WriteString("license", cand.License);
                    }

                    writer.WriteStartArray("fixedAdvisories");

                    foreach (string adv in cand.FixedAdvisories)
                    {
                        writer.WriteStringValue(adv);
                    }

                    writer.WriteEndArray();
                    writer.WriteStartObject("dependencies");

                    foreach (KeyValuePair<string, string> dep in cand.Dependencies.OrderBy(d => d.Key, StringComparer.Ordinal))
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
            writer.WriteStartArray("advisories");

            foreach (OptimizeAdvisory adv in request.Advisories)
            {
                writer.WriteStartObject();
                writer.WriteString("id", adv.Id);
                writer.WriteString("package", adv.Package);
                writer.WriteNumber("weight", adv.Weight);

                if (adv.Scenarios is { Count: > 0 } scenarios)
                {
                    writer.WriteStartArray("scenarios");

                    foreach (double s in scenarios)
                    {
                        writer.WriteNumberValue(s);
                    }

                    writer.WriteEndArray();
                }

                writer.WriteEndObject();
            }

            writer.WriteEndArray();
            writer.WriteEndObject();
        }

        return Utf8NoBom.GetString(stream.ToArray());
    }

    public static OptimizeResult ParseResult(string json)
    {
        JsonDocument doc;

        try
        {
            doc = JsonDocument.Parse(json, new JsonDocumentOptions { MaxDepth = 16, CommentHandling = JsonCommentHandling.Disallow });
        }
        catch (JsonException ex)
        {
            throw new InvalidInputException($"optimizer returned invalid JSON ({ex.Message})", ex);
        }

        using (doc)
        {
            JsonElement root = doc.RootElement;

            if (root.ValueKind != JsonValueKind.Object)
            {
                throw new InvalidInputException("optimizer result must be a JSON object.");
            }

            if (!root.TryGetProperty("schemaVersion", out JsonElement sv) || sv.ValueKind != JsonValueKind.Number || !sv.TryGetInt32(out int version) || version != OptimizeResult.CurrentSchemaVersion)
            {
                throw new InvalidInputException("optimizer result has unsupported schemaVersion.");
            }

            if (!root.TryGetProperty("solver", out JsonElement solverEl) || solverEl.ValueKind != JsonValueKind.Object)
            {
                throw new InvalidInputException("optimizer result is missing 'solver'.");
            }

            string solverName = ReqStr(solverEl, "name");
            string solverVersion = ReqStr(solverEl, "version");
            string status = ReqStr(root, "status");

            if (status is not ("optimal" or "feasible" or "infeasible"))
            {
                throw new InvalidInputException($"optimizer result has invalid status '{SafeText.Clean(status, 40)}'.");
            }

            if (!root.TryGetProperty("selected", out JsonElement selEl) || selEl.ValueKind != JsonValueKind.Object)
            {
                throw new InvalidInputException("optimizer result is missing 'selected'.");
            }

            Dictionary<string, string> selected = new(StringComparer.OrdinalIgnoreCase);

            foreach (JsonProperty p in selEl.EnumerateObject())
            {
                if (p.Value.ValueKind != JsonValueKind.String || string.IsNullOrWhiteSpace(p.Value.GetString()))
                {
                    throw new InvalidInputException($"optimizer result has invalid version for '{SafeText.Clean(p.Name, 60)}'.");
                }

                selected[p.Name] = p.Value.GetString()!;
            }

            if (!root.TryGetProperty("claimedFixed", out JsonElement fixedEl) || fixedEl.ValueKind != JsonValueKind.Array)
            {
                throw new InvalidInputException("optimizer result is missing 'claimedFixed'.");
            }

            List<string> claimedFixed = [];

            foreach (JsonElement item in fixedEl.EnumerateArray())
            {
                if (item.ValueKind != JsonValueKind.String || string.IsNullOrWhiteSpace(item.GetString()))
                {
                    throw new InvalidInputException("optimizer result has invalid entry in 'claimedFixed'.");
                }

                claimedFixed.Add(item.GetString()!);
            }

            if (!root.TryGetProperty("totalCostMinutes", out JsonElement costEl) || costEl.ValueKind != JsonValueKind.Number || !costEl.TryGetInt32(out int totalCost) || totalCost < 0)
            {
                throw new InvalidInputException("optimizer result is missing valid 'totalCostMinutes'.");
            }

            return new OptimizeResult(version, new PlanSolverInfo(solverName, solverVersion), status, selected, claimedFixed, totalCost);
        }
    }

    private static string ReqStr(JsonElement parent, string name) =>
        parent.TryGetProperty(name, out JsonElement e) && e.ValueKind == JsonValueKind.String && !string.IsNullOrWhiteSpace(e.GetString())
            ? e.GetString()!
            : throw new InvalidInputException($"optimizer result is missing '{name}'.");
}
