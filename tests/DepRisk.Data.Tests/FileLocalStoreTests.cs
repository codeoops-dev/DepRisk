using System.Text;
using DepRisk.Core;
using DepRisk.Core.Store;
using DepRisk.Data.Store;
using Xunit;

namespace DepRisk.Data.Tests;

/// <summary>File-based local store under <c>.deprisk/store/</c> (ADR 0036).</summary>
public sealed class FileLocalStoreTests : IDisposable
{
    private readonly string _root = Path.Combine(Path.GetTempPath(), "deprisk-store-" + Guid.NewGuid().ToString("N"));

    public FileLocalStoreTests() => Directory.CreateDirectory(_root);

    public void Dispose() => Directory.Delete(_root, recursive: true);

    [Fact]
    public void Round_trips_baseline_snapshot_deterministically()
    {
        FileLocalStore store = new(Path.Combine(_root, ".deprisk"));
        Assert.Null(store.ReadBaseline());

        BaselineSnapshot snapshot = new(
            BaselineSnapshot.CurrentSchemaVersion,
            "2026-02-01T10:00:00Z",
            "nuget",
            [
                new BaselineFindingKey("GHSA-1", "Newtonsoft.Json", "12.0.1"),
                new BaselineFindingKey("GHSA-2", "System.Text.Json", "8.0.0"),
            ]);

        store.WriteBaseline(snapshot);
        BaselineSnapshot? loaded = store.ReadBaseline();

        Assert.NotNull(loaded);
        Assert.Equal(1, loaded!.SchemaVersion);
        Assert.Equal("2026-02-01T10:00:00Z", loaded.RecordedAt);
        Assert.Equal("nuget", loaded.Ecosystem);
        Assert.Equal(2, loaded.Findings.Count);
        Assert.Equal("GHSA-1", loaded.Findings[0].Id);
        Assert.Equal("Newtonsoft.Json", loaded.Findings[0].Package);
        Assert.Equal("12.0.1", loaded.Findings[0].Version);
    }

    [Theory]
    [InlineData("not json", "not valid JSON")]
    [InlineData("{\"schemaVersion\":2,\"recordedAt\":\"2026-01-01T00:00:00Z\",\"ecosystem\":\"nuget\",\"findings\":[]}", "unsupported schemaVersion")]
    [InlineData("{\"schemaVersion\":1,\"recordedAt\":\"2026-01-01T00:00:00Z\",\"ecosystem\":\"maven\",\"findings\":[]}", "unsupported ecosystem")]
    [InlineData("{\"schemaVersion\":1,\"recordedAt\":\"2026-01-01T00:00:00Z\",\"ecosystem\":\"nuget\",\"findings\":[],\"extra\":1}", "unknown property")]
    [InlineData("{\"schemaVersion\":1,\"recordedAt\":\"2026-01-01T00:00:00Z\",\"ecosystem\":\"nuget\"}", "missing required fields")]
    public void Rejects_malformed_or_unknown_version_baseline_files(string json, string expectedMessage)
    {
        InvalidInputException ex = Assert.Throws<InvalidInputException>(() =>
            FileLocalStore.ParseBaseline(Encoding.UTF8.GetBytes(json), "baseline.json"));
        Assert.Contains(expectedMessage, ex.Message);
    }
}
