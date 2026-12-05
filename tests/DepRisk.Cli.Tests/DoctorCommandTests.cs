using System.Text.Json;
using Xunit;

namespace DepRisk.Cli.Tests;

public sealed class DoctorCommandTests
{
    [Fact]
    public void Doctor_table_and_json_do_not_report_stale_planned_kernel_string()
    {
        StringWriter tableOut = new();
        StringWriter tableErr = new();
        int tableCode = CliApp.Run(["doctor"], tableOut, tableErr);

        Assert.Equal(0, tableCode);
        string table = tableOut.ToString();
        Assert.Contains("deprisk-kernel", table, StringComparison.Ordinal);
        Assert.DoesNotContain("planned, v0.4", table, StringComparison.OrdinalIgnoreCase);

        StringWriter jsonOut = new();
        StringWriter jsonErr = new();
        int jsonCode = CliApp.Run(["doctor", "--format", "json"], jsonOut, jsonErr);

        Assert.Equal(0, jsonCode);
        string json = jsonOut.ToString();
        Assert.DoesNotContain("planned, v0.4", json, StringComparison.OrdinalIgnoreCase);
        using JsonDocument doc = JsonDocument.Parse(json);
        Assert.True(doc.RootElement.TryGetProperty("checks", out JsonElement checks));
        Assert.Contains(checks.EnumerateArray(), c =>
            c.TryGetProperty("name", out JsonElement n) && n.GetString() == "deprisk-kernel");
    }
}
