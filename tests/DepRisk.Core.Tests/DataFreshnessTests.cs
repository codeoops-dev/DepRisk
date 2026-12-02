using DepRisk.Core;
using DepRisk.Core.Policy;
using Xunit;

namespace DepRisk.Core.Tests;

/// <summary>Data freshness policy evaluation (ADR 0036).</summary>
public sealed class DataFreshnessTests
{
    [Theory]
    [InlineData("2026-01-15", 2026, 1, 15)]
    [InlineData("2026-01-15T12:30:00Z", 2026, 1, 15)]
    [InlineData("  2026-11-30  ", 2026, 11, 30)]
    public void Parses_published_dates(string text, int year, int month, int day)
    {
        DateOnly? parsed = DataFreshness.TryParsePublishedDate(text);
        Assert.Equal(new DateOnly(year, month, day), parsed);
    }

    [Theory]
    [InlineData(null)]
    [InlineData("")]
    [InlineData("not-a-date")]
    public void Returns_null_for_missing_or_unparseable_dates(string? text)
    {
        Assert.Null(DataFreshness.TryParsePublishedDate(text));
    }

    [Fact]
    public void Passes_when_all_sources_are_within_max_age_and_fails_on_stale_or_missing_dates()
    {
        DateTimeOffset now = new(2026, 2, 10, 0, 0, 0, TimeSpan.Zero);

        IReadOnlyList<FreshnessViolation> ok = DataFreshness.Evaluate(
            now,
            14,
            [
                new DataSourceDate("advisories", "osv.zip", new DateOnly(2026, 2, 1), "file modified"),
                new DataSourceDate("epss", "epss.csv", new DateOnly(2026, 1, 27), "score date"), // exactly 14 days
            ]);
        Assert.Empty(ok);

        IReadOnlyList<FreshnessViolation> stale = DataFreshness.Evaluate(
            now,
            14,
            [
                new DataSourceDate("epss", "epss.csv", new DateOnly(2026, 1, 26), "score date"), // 15 days
                new DataSourceDate("kev", "kev.json", null, "release date"),
            ]);
        Assert.Equal(2, stale.Count);
        Assert.Contains("15 day(s) old", stale[0].Reason);
        Assert.Contains("no readable release date", stale[1].Reason);
    }

    [Theory]
    [InlineData(0)]
    [InlineData(-5)]
    [InlineData(4000)]
    public void Rejects_out_of_range_max_age(int days)
    {
        Assert.Throws<InvalidInputException>(() => DataFreshness.Evaluate(DateTimeOffset.UtcNow, days, []));
    }
}
