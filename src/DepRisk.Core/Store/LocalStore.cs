using DepRisk.Core.Model;

namespace DepRisk.Core.Store;

/// <summary>
/// Storage contract for local project state under <c>.deprisk/</c> (ADR 0036).
/// Plain files implement this first; SQLite and PostgreSQL backends implement the same interface later.
/// </summary>
public interface ILocalStore
{
    BaselineSnapshot? ReadBaseline();

    void WriteBaseline(BaselineSnapshot snapshot);
}

/// <summary>A finding's identity for baseline comparison: advisory id, package id (case-insensitive), and installed version.</summary>
public sealed record BaselineFindingKey(string Id, string Package, string Version) : IComparable<BaselineFindingKey>
{
    public bool Equals(BaselineFindingKey? other) =>
        other is not null
        && string.Equals(Id, other.Id, StringComparison.Ordinal)
        && string.Equals(Package, other.Package, StringComparison.OrdinalIgnoreCase)
        && string.Equals(Version, other.Version, StringComparison.Ordinal);

    public override int GetHashCode()
    {
        HashCode hash = new();
        hash.Add(Id, StringComparer.Ordinal);
        hash.Add(Package, StringComparer.OrdinalIgnoreCase);
        hash.Add(Version, StringComparer.Ordinal);
        return hash.ToHashCode();
    }

    public int CompareTo(BaselineFindingKey? other)
    {
        if (other is null)
        {
            return 1;
        }

        int c = string.CompareOrdinal(Id, other.Id);
        if (c != 0) return c;
        c = string.Compare(Package, other.Package, StringComparison.OrdinalIgnoreCase);
        if (c != 0) return c;
        return string.CompareOrdinal(Version, other.Version);
    }

    public static BaselineFindingKey Of(RankedFinding finding) =>
        new(finding.Id, finding.Package.Id, finding.Package.Version);
}

/// <summary>The saved set of known findings for a project (schema <c>store-baseline.v1</c>, ADR 0036).</summary>
public sealed record BaselineSnapshot(
    int SchemaVersion,
    string RecordedAt,
    string Ecosystem,
    IReadOnlyList<BaselineFindingKey> Findings)
{
    public const int CurrentSchemaVersion = 1;

    public static BaselineSnapshot FromFindings(DateTimeOffset recordedAtUtc, string ecosystem, IEnumerable<RankedFinding> findings)
    {
        List<BaselineFindingKey> keys = findings
            .Select(BaselineFindingKey.Of)
            .Distinct()
            .OrderBy(k => k)
            .ToList();

        return new BaselineSnapshot(
            CurrentSchemaVersion,
            recordedAtUtc.ToUniversalTime().ToString("yyyy-MM-dd'T'HH:mm:ss'Z'"),
            ecosystem,
            keys);
    }

    /// <summary>Returns only findings that are not present in this baseline.</summary>
    public IReadOnlyList<RankedFinding> FilterNew(IReadOnlyList<RankedFinding> findings)
    {
        HashSet<BaselineFindingKey> known = [.. Findings];
        return findings.Where(f => !known.Contains(BaselineFindingKey.Of(f))).ToList();
    }
}
