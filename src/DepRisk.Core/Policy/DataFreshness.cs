using System.Globalization;

namespace DepRisk.Core.Policy;

/// <summary>One offline data source whose age is checked by the freshness policy (ADR 0036).</summary>
public sealed record DataSourceDate(string Kind, string Source, DateOnly? Date, string DateOrigin);

/// <summary>A data source that exceeded the configured maximum age or had no readable date.</summary>
public sealed record FreshnessViolation(string Kind, string Source, DateOnly? Date, string DateOrigin, int? AgeDays, int MaxAgeDays, string Reason);

/// <summary>
/// Evaluates the data freshness policy (<c>--max-data-age</c> / <c>[policy] data_freshness_days</c>, ADR 0036, Threats T16/T17).
/// </summary>
public static class DataFreshness
{
    public const int MinDays = 1;
    public const int MaxDays = 3650;

    /// <summary>Parses a published date string (YYYY-MM-DD or RFC 3339 timestamp) into a UTC calendar date.</summary>
    public static DateOnly? TryParsePublishedDate(string? text)
    {
        if (string.IsNullOrWhiteSpace(text))
        {
            return null;
        }

        string trimmed = text.Trim();

        if (trimmed.Length >= 10
            && DateOnly.TryParseExact(trimmed[..10], "yyyy-MM-dd", CultureInfo.InvariantCulture, DateTimeStyles.None, out DateOnly date))
        {
            return date;
        }

        if (DateTimeOffset.TryParse(trimmed, CultureInfo.InvariantCulture, DateTimeStyles.AssumeUniversal | DateTimeStyles.AdjustToUniversal, out DateTimeOffset dto))
        {
            return DateOnly.FromDateTime(dto.UtcDateTime);
        }

        return null;
    }

    public static IReadOnlyList<FreshnessViolation> Evaluate(DateTimeOffset nowUtc, int maxAgeDays, IEnumerable<DataSourceDate> sources)
    {
        if (maxAgeDays < MinDays || maxAgeDays > MaxDays)
        {
            throw new InvalidInputException($"--max-data-age must be a whole number of days from {MinDays} to {MaxDays}.");
        }

        DateOnly today = DateOnly.FromDateTime(nowUtc.UtcDateTime);
        List<FreshnessViolation> violations = [];

        foreach (DataSourceDate source in sources)
        {
            if (source.Date is null)
            {
                violations.Add(new FreshnessViolation(
                    source.Kind,
                    source.Source,
                    null,
                    source.DateOrigin,
                    null,
                    maxAgeDays,
                    $"{source.Kind} ({SafeText.Clean(source.Source, 80)}) has no readable {source.DateOrigin}; cannot verify it is within {maxAgeDays} day(s)"));
                continue;
            }

            int ageDays = today.DayNumber - source.Date.Value.DayNumber;

            if (ageDays > maxAgeDays)
            {
                violations.Add(new FreshnessViolation(
                    source.Kind,
                    source.Source,
                    source.Date,
                    source.DateOrigin,
                    ageDays,
                    maxAgeDays,
                    $"{source.Kind} ({SafeText.Clean(source.Source, 80)}) is {ageDays} day(s) old ({source.DateOrigin} {source.Date.Value:yyyy-MM-dd}; max {maxAgeDays} day(s))"));
            }
        }

        return violations;
    }
}
