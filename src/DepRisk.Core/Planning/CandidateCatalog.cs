using DepRisk.Core.Advisories;
using DepRisk.Core.Versioning;

namespace DepRisk.Core.Planning;

/// <summary>One candidate version of a package in an offline <c>catalog.v1</c> file (ADR 0039).</summary>
public sealed record CatalogVersion(
    string Version,
    string? License,
    IReadOnlyDictionary<string, string> Dependencies);

/// <summary>All known candidate versions of one package in <c>catalog.v1</c>.</summary>
public sealed record CatalogPackage(
    string Id,
    IReadOnlyList<CatalogVersion> Versions);

/// <summary>Offline catalog of candidate package versions and their dependency ranges (ADR 0039).</summary>
public sealed class CandidateCatalog
{
    public const int CurrentSchemaVersion = 1;

    private readonly Dictionary<string, CatalogPackage> _byId;

    public CandidateCatalog(string ecosystem, string source, string? generatedAt, IReadOnlyList<CatalogPackage> packages)
    {
        Ecosystem = ecosystem;
        Source = source;
        GeneratedAt = generatedAt;
        Packages = packages;
        _byId = new Dictionary<string, CatalogPackage>(StringComparer.OrdinalIgnoreCase);

        foreach (CatalogPackage pkg in packages)
        {
            _byId[pkg.Id] = pkg;
        }
    }

    public int SchemaVersion => CurrentSchemaVersion;

    public string Ecosystem { get; }

    public string Source { get; }

    public string? GeneratedAt { get; }

    public IReadOnlyList<CatalogPackage> Packages { get; }

    public int TotalVersionCount => Packages.Sum(p => p.Versions.Count);

    public IReadOnlyList<CatalogVersion> FindVersions(string packageId) =>
        _byId.TryGetValue(packageId, out CatalogPackage? pkg) ? pkg.Versions : [];
}

/// <summary>Policy restrictions applied when pruning candidate versions for a package.</summary>
public sealed record CandidatePolicy(
    bool Pinned = false,
    bool NoMajor = false,
    IReadOnlySet<string>? AllowedLicenses = null);

/// <summary>
/// Deterministic candidate-version pruner (ADR 0039, <c>docs/method.md</c> section 6).
/// Keeps the current version, minimal fixes per advisory, minimal fix for all advisories,
/// latest compatible version in the same major line, and latest overall version allowed by policy.
/// </summary>
public static class CandidatePruner
{
    public static IReadOnlyList<CatalogVersion> Prune(
        Ecosystem ecosystem,
        string packageId,
        CatalogVersion current,
        IReadOnlyList<CatalogVersion> available,
        AdvisoryIndex advisoryIndex,
        IReadOnlyCollection<string> affectingAdvisoryIds,
        CandidatePolicy? policy = null)
    {
        ArgumentNullException.ThrowIfNull(ecosystem);
        ArgumentNullException.ThrowIfNull(current);
        ArgumentNullException.ThrowIfNull(available);
        ArgumentNullException.ThrowIfNull(advisoryIndex);
        ArgumentNullException.ThrowIfNull(affectingAdvisoryIds);

        CandidatePolicy effective = policy ?? new CandidatePolicy();

        if (effective.Pinned || !ecosystem.TryParseVersion(current.Version, out NuGetVersion? currentParsed) || currentParsed is null)
        {
            return [current];
        }

        // Deduplicate and parse available versions, keeping only those permitted by policy.
        List<(CatalogVersion Entry, NuGetVersion Parsed)> candidates = [];
        HashSet<string> seenVersions = new(StringComparer.OrdinalIgnoreCase);

        foreach (CatalogVersion candidate in available)
        {
            if (!seenVersions.Add(candidate.Version))
            {
                continue;
            }

            if (!ecosystem.TryParseVersion(candidate.Version, out NuGetVersion? parsed) || parsed is null)
            {
                continue;
            }

            if (parsed.CompareTo(currentParsed) == 0)
            {
                continue; // current is always included separately
            }

            if (effective.NoMajor && parsed.Major > currentParsed.Major)
            {
                continue;
            }

            if (effective.AllowedLicenses is { Count: > 0 } allowed)
            {
                if (string.IsNullOrWhiteSpace(candidate.License) || !allowed.Contains(candidate.License))
                {
                    continue;
                }
            }

            candidates.Add((candidate, parsed));
        }

        candidates.Sort((a, b) => a.Parsed.CompareTo(b.Parsed));

        List<(CatalogVersion Entry, NuGetVersion Parsed)> stable = candidates.Where(c => !c.Parsed.IsPrerelease).ToList();
        List<(CatalogVersion Entry, NuGetVersion Parsed)> pool = stable.Count > 0 ? stable : candidates;

        Dictionary<string, (CatalogVersion Entry, NuGetVersion Parsed)> kept = new(StringComparer.OrdinalIgnoreCase)
        {
            [current.Version] = (current, currentParsed),
        };

        void Keep((CatalogVersion Entry, NuGetVersion Parsed) item) => kept.TryAdd(item.Entry.Version, item);

        // Cache advisory matches per candidate version in the pool.
        Dictionary<string, HashSet<string>> affectedByVersion = new(StringComparer.OrdinalIgnoreCase);

        HashSet<string> MatchedIds((CatalogVersion Entry, NuGetVersion Parsed) c)
        {
            if (!affectedByVersion.TryGetValue(c.Entry.Version, out HashSet<string>? ids))
            {
                ids = advisoryIndex.Find(packageId, c.Parsed).Select(m => m.Advisory.Id).ToHashSet(StringComparer.OrdinalIgnoreCase);
                affectedByVersion[c.Entry.Version] = ids;
            }

            return ids;
        }

        // 1. Minimal version >= current that fixes each advisory affecting this package.
        foreach (string advisoryId in affectingAdvisoryIds)
        {
            foreach ((CatalogVersion Entry, NuGetVersion Parsed) c in pool)
            {
                if (c.Parsed.CompareTo(currentParsed) >= 0 && !MatchedIds(c).Contains(advisoryId))
                {
                    Keep(c);
                    break;
                }
            }
        }

        // 2. Minimal version >= current that fixes ALL advisories affecting this package.
        if (affectingAdvisoryIds.Count > 1)
        {
            foreach ((CatalogVersion Entry, NuGetVersion Parsed) c in pool)
            {
                if (c.Parsed.CompareTo(currentParsed) >= 0 && affectingAdvisoryIds.All(id => !MatchedIds(c).Contains(id)))
                {
                    Keep(c);
                    break;
                }
            }
        }

        // 3. Latest compatible version in the same major line.
        (CatalogVersion Entry, NuGetVersion Parsed)? latestSameMajor = pool
            .Where(c => c.Parsed.Major == currentParsed.Major && c.Parsed.CompareTo(currentParsed) > 0)
            .LastOrDefault();

        if (latestSameMajor is { Entry: not null } sm)
        {
            Keep(sm);
        }

        // 4. Latest overall allowed version.
        if (pool.Count > 0 && pool[^1].Parsed.CompareTo(currentParsed) > 0)
        {
            Keep(pool[^1]);
        }

        return kept.Values
            .OrderBy(v => v.Parsed)
            .Select(v => v.Entry)
            .ToList();
    }
}
