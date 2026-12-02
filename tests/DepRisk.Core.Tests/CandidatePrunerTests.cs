using DepRisk.Core;
using DepRisk.Core.Advisories;
using DepRisk.Core.Planning;
using Xunit;

namespace DepRisk.Core.Tests;

/// <summary>Deterministic candidate-version pruning (ADR 0039, docs/method.md section 6).</summary>
public sealed class CandidatePrunerTests
{
    private static CatalogVersion Ver(string v, string? license = "MIT") =>
        new(v, license, new Dictionary<string, string>());

    private static Advisory Adv(string id, string pkg, string fixedVersion) =>
        new(
            id,
            [],
            "test",
            false,
            [],
            null,
            [new AffectedPackage("NuGet", pkg, [new AffectedRange("ECOSYSTEM", [new RangeEvent("introduced", "0"), new RangeEvent("fixed", fixedVersion)])], [])]);

    [Fact]
    public void Keeps_current_minimal_fixes_latest_same_major_and_latest_overall()
    {
        AdvisoryIndex index = AdvisoryIndex.Build(
            [Adv("ADV-1", "Demo.Pkg", "1.2.0"), Adv("ADV-2", "Demo.Pkg", "1.4.0")],
            Ecosystem.NuGet);

        List<CatalogVersion> available =
        [
            Ver("1.0.0"),
            Ver("1.1.0"),
            Ver("1.2.0"), // minimal fix for ADV-1
            Ver("1.3.0"), // redundant
            Ver("1.4.0"), // minimal fix for ADV-2 and all
            Ver("1.5.0"), // redundant
            Ver("1.9.0"), // latest same major
            Ver("2.0.0"), // redundant
            Ver("2.3.0"), // latest overall
        ];

        IReadOnlyList<CatalogVersion> pruned = CandidatePruner.Prune(
            Ecosystem.NuGet,
            "Demo.Pkg",
            Ver("1.1.0"),
            available,
            index,
            ["ADV-1", "ADV-2"]);

        Assert.Equal(new[] { "1.1.0", "1.2.0", "1.4.0", "1.9.0", "2.3.0" }, pruned.Select(v => v.Version).ToArray());
    }

    [Fact]
    public void Respects_pinned_no_major_and_license_allow_list()
    {
        AdvisoryIndex index = AdvisoryIndex.Build([Adv("ADV-1", "Demo.Pkg", "1.2.0")], Ecosystem.NuGet);
        List<CatalogVersion> available =
        [
            Ver("1.2.0", "GPL-3.0"),
            Ver("1.3.0", "MIT"),
            Ver("2.0.0", "MIT"),
        ];

        // Pinned keeps only current.
        IReadOnlyList<CatalogVersion> pinned = CandidatePruner.Prune(
            Ecosystem.NuGet, "Demo.Pkg", Ver("1.0.0"), available, index, ["ADV-1"], new CandidatePolicy(Pinned: true));
        Assert.Equal(new[] { "1.0.0" }, pinned.Select(v => v.Version).ToArray());

        // NoMajor + MIT allow-list skips 1.2.0 (GPL) and 2.0.0 (major).
        IReadOnlyList<CatalogVersion> restricted = CandidatePruner.Prune(
            Ecosystem.NuGet,
            "Demo.Pkg",
            Ver("1.0.0"),
            available,
            index,
            ["ADV-1"],
            new CandidatePolicy(NoMajor: true, AllowedLicenses: new HashSet<string>(StringComparer.OrdinalIgnoreCase) { "MIT" }));

        Assert.Equal(new[] { "1.0.0", "1.3.0" }, restricted.Select(v => v.Version).ToArray());
    }
}
