using System.Text;
using System.Text.Encodings.Web;
using System.Text.Json;
using DepRisk.Core.Planning;

namespace DepRisk.Data.Planning;

/// <summary>Deterministic JSON serializer for <c>schemas/kernel-verdict.v1.schema.json</c> (ADR 0044, ADR 0046).</summary>
public static class KernelVerdictJson
{
    private static readonly UTF8Encoding Utf8NoBom = new(encoderShouldEmitUTF8Identifier: false);

    public static string Serialize(KernelVerdict verdict)
    {
        ArgumentNullException.ThrowIfNull(verdict);

        using MemoryStream stream = new();

        using (Utf8JsonWriter writer = new(stream, new JsonWriterOptions { Indented = true, Encoder = JavaScriptEncoder.UnsafeRelaxedJsonEscaping }))
        {
            writer.WriteStartObject();
            writer.WriteNumber("schemaVersion", verdict.SchemaVersion);

            writer.WriteStartObject("tool");
            writer.WriteString("name", verdict.Tool.Name);
            writer.WriteString("version", verdict.Tool.Version);
            writer.WriteEndObject();

            writer.WriteStartObject("verifier");
            writer.WriteString("kind", verdict.Verifier.Kind);
            writer.WriteString("name", verdict.Verifier.Name);
            writer.WriteString("version", verdict.Verifier.Version);
            writer.WriteEndObject();

            writer.WriteBoolean("accepted", verdict.Accepted);

            writer.WriteStartArray("propertiesChecked");

            foreach (string prop in verdict.PropertiesChecked)
            {
                writer.WriteStringValue(prop);
            }

            writer.WriteEndArray();
            writer.WriteString("planDigest", verdict.PlanDigest);

            writer.WriteStartArray("violations");

            foreach (string v in verdict.Violations)
            {
                writer.WriteStringValue(v);
            }

            writer.WriteEndArray();
            writer.WriteEndObject();
        }

        return Utf8NoBom.GetString(stream.ToArray()) + "\n";
    }
}
