using DepRisk.Core.Versioning;

namespace DepRisk.Core.Planning;

public sealed record OptimizeCandidate(
    string Version,
    int CostMinutes,
    string? License,
    IReadOnlyList<string> FixedAdvisories,
    IReadOnlyDictionary<string, string> Dependencies);

public sealed record OptimizePackage(
    string Id,
    string CurrentVersion,
    IReadOnlyList<OptimizeCandidate> Candidates);

public sealed record OptimizeAdvisory(string Id, string Package, double Weight, IReadOnlyList<double>? Scenarios = null);

/// <summary>Input to any remediation optimizer (<c>schemas/optimize-request.v1.schema.json</c>, ADR 0041).</summary>
public sealed record OptimizeRequest(
    int SchemaVersion,
    string Ecosystem,
    int BudgetMinutes,
    double RiskAversion,
    double CvarAlpha,
    IReadOnlyList<OptimizePackage> Packages,
    IReadOnlyList<OptimizeAdvisory> Advisories)
{
    public const int CurrentSchemaVersion = 1;
}

/// <summary>Output of an untrusted remediation optimizer (<c>schemas/optimize-result.v1.schema.json</c>, ADR 0041).</summary>
public sealed record OptimizeResult(
    int SchemaVersion,
    PlanSolverInfo Solver,
    string Status,
    IReadOnlyDictionary<string, string> Selected,
    IReadOnlyList<string> ClaimedFixed,
    int TotalCostMinutes)
{
    public const int CurrentSchemaVersion = 1;
}

public interface IPlanOptimizer
{
    OptimizeResult Solve(OptimizeRequest request);
}

/// <summary>
/// Deterministic, solver-free greedy baseline optimizer (ADR 0041, D35).
/// Picks feasible upgrades with the highest risk-reduction per minute of effort without violating budget or dependency ranges.
/// </summary>
public sealed class GreedyOptimizer(string toolVersion) : IPlanOptimizer
{
    public const string SolverName = "greedy-baseline";

    public OptimizeResult Solve(OptimizeRequest request)
    {
        ArgumentNullException.ThrowIfNull(request);

        Ecosystem ecosystem = Ecosystem.FromId(request.Ecosystem);
        Dictionary<string, OptimizePackage> packages = new(StringComparer.OrdinalIgnoreCase);
        Dictionary<string, OptimizeCandidate> selected = new(StringComparer.OrdinalIgnoreCase);

        foreach (OptimizePackage pkg in request.Packages)
        {
            packages[pkg.Id] = pkg;
            OptimizeCandidate current = pkg.Candidates.FirstOrDefault(c => string.Equals(c.Version, pkg.CurrentVersion, StringComparison.OrdinalIgnoreCase))
                ?? throw new InvalidInputException($"package '{pkg.Id}' is missing its current version '{pkg.CurrentVersion}' in its candidate list.");
            selected[pkg.Id] = current;
        }

        Dictionary<string, double> advisoryWeight = new(StringComparer.OrdinalIgnoreCase);

        foreach (OptimizeAdvisory adv in request.Advisories)
        {
            advisoryWeight[adv.Id] = advisoryWeight.TryGetValue(adv.Id, out double existing) ? existing + adv.Weight : adv.Weight;
        }

        HashSet<string> fixedSet = new(StringComparer.OrdinalIgnoreCase);
        int remainingBudget = request.BudgetMinutes;
        int totalCost = 0;

        while (true)
        {
            OptimizePackage? bestPkg = null;
            OptimizeCandidate? bestCand = null;
            double bestGain = 0;
            double bestRatio = -1;

            foreach (OptimizePackage pkg in request.Packages.OrderBy(p => p.Id, StringComparer.OrdinalIgnoreCase))
            {
                OptimizeCandidate currentChoice = selected[pkg.Id];

                foreach (OptimizeCandidate cand in pkg.Candidates)
                {
                    if (string.Equals(cand.Version, currentChoice.Version, StringComparison.OrdinalIgnoreCase))
                    {
                        continue;
                    }

                    int deltaCost = cand.CostMinutes - currentChoice.CostMinutes;

                    if (deltaCost > remainingBudget)
                    {
                        continue;
                    }

                    double gain = 0;

                    foreach (string advId in cand.FixedAdvisories)
                    {
                        if (!fixedSet.Contains(advId) && advisoryWeight.TryGetValue(advId, out double w))
                        {
                            gain += w;
                        }
                    }

                    if (gain <= 0)
                    {
                        continue;
                    }

                    // Check dependency consistency (P2) if we switch pkg to cand.
                    selected[pkg.Id] = cand;
                    bool consistent = PlanVerifier.AreDependenciesConsistent(ecosystem, selected);
                    selected[pkg.Id] = currentChoice;

                    if (!consistent)
                    {
                        continue;
                    }

                    double ratio = gain / Math.Max(1, deltaCost);
                    bool better = ratio > bestRatio + 1e-12
                        || (Math.Abs(ratio - bestRatio) <= 1e-12 && gain > bestGain + 1e-12)
                        || (Math.Abs(ratio - bestRatio) <= 1e-12 && Math.Abs(gain - bestGain) <= 1e-12
                            && bestCand is not null && deltaCost < (bestCand.CostMinutes - selected[bestPkg!.Id].CostMinutes));

                    if (better)
                    {
                        bestPkg = pkg;
                        bestCand = cand;
                        bestGain = gain;
                        bestRatio = ratio;
                    }
                }
            }

            if (bestPkg is null || bestCand is null)
            {
                break;
            }

            int delta = bestCand.CostMinutes - selected[bestPkg.Id].CostMinutes;
            selected[bestPkg.Id] = bestCand;
            remainingBudget -= delta;
            totalCost += delta;

            foreach (string advId in bestCand.FixedAdvisories)
            {
                fixedSet.Add(advId);
            }
        }

        Dictionary<string, string> finalSelected = selected
            .OrderBy(p => p.Key, StringComparer.OrdinalIgnoreCase)
            .ToDictionary(p => p.Key, p => p.Value.Version, StringComparer.OrdinalIgnoreCase);

        List<string> claimedFixed = fixedSet.OrderBy(id => id, StringComparer.Ordinal).ToList();

        return new OptimizeResult(
            OptimizeResult.CurrentSchemaVersion,
            new PlanSolverInfo(SolverName, toolVersion),
            "feasible",
            finalSelected,
            claimedFixed,
            totalCost);
    }
}

public sealed record PlanVerificationPolicy(
    IReadOnlySet<string> PinnedPackages,
    IReadOnlySet<string> NoMajorPackages,
    IReadOnlySet<string>? AllowedLicenses);

public sealed record PlanVerificationResult(bool Accepted, IReadOnlyList<string> Violations);

/// <summary>
/// Independent verifier of properties P1–P5 for any untrusted optimizer result (ADR 0003, ADR 0041).
/// Rejects plans with uniqueness, dependency-consistency, budget, policy, or fix-claim violations.
/// </summary>
public static class PlanVerifier
{
    public static PlanVerificationResult Verify(
        OptimizeRequest request,
        OptimizeResult result,
        PlanVerificationPolicy? policy = null)
    {
        ArgumentNullException.ThrowIfNull(request);
        ArgumentNullException.ThrowIfNull(result);

        List<string> violations = [];
        Ecosystem ecosystem = Ecosystem.FromId(request.Ecosystem);
        PlanVerificationPolicy effPolicy = policy ?? new PlanVerificationPolicy(
            new HashSet<string>(StringComparer.OrdinalIgnoreCase),
            new HashSet<string>(StringComparer.OrdinalIgnoreCase),
            null);

        if (result.Status == "infeasible")
        {
            violations.Add("P0: solver reported infeasible");
            return new PlanVerificationResult(false, violations);
        }

        // P1: Uniqueness — every package has exactly one chosen version in its candidate set, and no unknown packages.
        Dictionary<string, OptimizePackage> pkgById = request.Packages.ToDictionary(p => p.Id, StringComparer.OrdinalIgnoreCase);
        Dictionary<string, OptimizeCandidate> chosen = new(StringComparer.OrdinalIgnoreCase);

        foreach (string extra in result.Selected.Keys)
        {
            if (!pkgById.ContainsKey(extra))
            {
                violations.Add($"P1: selected unknown package '{SafeText.Clean(extra, 80)}'");
            }
        }

        long computedCost = 0;

        foreach (OptimizePackage pkg in request.Packages)
        {
            if (!result.Selected.TryGetValue(pkg.Id, out string? version))
            {
                violations.Add($"P1: missing selection for package '{SafeText.Clean(pkg.Id, 80)}'");
                continue;
            }

            OptimizeCandidate? cand = pkg.Candidates.FirstOrDefault(c => string.Equals(c.Version, version, StringComparison.OrdinalIgnoreCase));

            if (cand is null)
            {
                violations.Add($"P1: selected version '{SafeText.Clean(version, 60)}' for '{SafeText.Clean(pkg.Id, 80)}' is not in its candidate set");
                continue;
            }

            chosen[pkg.Id] = cand;
            computedCost += cand.CostMinutes;

            bool changed = !string.Equals(cand.Version, pkg.CurrentVersion, StringComparison.OrdinalIgnoreCase);

            // P4: Policy constraints (pins, no-major, license allow-list).
            if (changed && effPolicy.PinnedPackages.Contains(pkg.Id))
            {
                violations.Add($"P4: pinned package '{SafeText.Clean(pkg.Id, 80)}' was changed from {pkg.CurrentVersion} to {cand.Version}");
            }

            if (changed && effPolicy.NoMajorPackages.Contains(pkg.Id)
                && ecosystem.TryParseVersion(pkg.CurrentVersion, out NuGetVersion? v0) && v0 is not null
                && ecosystem.TryParseVersion(cand.Version, out NuGetVersion? v1) && v1 is not null
                && v1.Major > v0.Major)
            {
                violations.Add($"P4: no-major package '{SafeText.Clean(pkg.Id, 80)}' jumped major version ({pkg.CurrentVersion} -> {cand.Version})");
            }

            if (changed && effPolicy.AllowedLicenses is { Count: > 0 } allowed
                && (string.IsNullOrWhiteSpace(cand.License) || !allowed.Contains(cand.License)))
            {
                violations.Add($"P4: changed package '{SafeText.Clean(pkg.Id, 80)}' {cand.Version} license '{cand.License ?? "unknown"}' is not in license_allow");
            }
        }

        // P2: Consistency — every declared dependency requirement of chosen versions is satisfied.
        foreach ((string reqPkg, OptimizeCandidate cand) in chosen)
        {
            foreach ((string depId, string rangeText) in cand.Dependencies)
            {
                if (!chosen.TryGetValue(depId, out OptimizeCandidate? target))
                {
                    continue;
                }

                if (!Satisfies(ecosystem, rangeText, target.Version))
                {
                    violations.Add($"P2: '{SafeText.Clean(reqPkg, 60)}' {cand.Version} requires '{SafeText.Clean(depId, 60)}' {SafeText.Clean(rangeText, 40)}, but selected {target.Version}");
                }
            }
        }

        // P3: Budget — exact integer sum <= budget and equals reported totalCostMinutes.
        if (computedCost != result.TotalCostMinutes)
        {
            violations.Add($"P3: reported totalCostMinutes ({result.TotalCostMinutes}) does not match computed sum ({computedCost})");
        }

        if (computedCost > request.BudgetMinutes)
        {
            violations.Add($"P3: total cost {computedCost}m exceeds budget {request.BudgetMinutes}m");
        }

        // P5: Fix claims — every claimed fixed advisory must actually be in the chosen candidate's FixedAdvisories.
        HashSet<string> actuallyFixed = new(StringComparer.OrdinalIgnoreCase);

        foreach (OptimizeCandidate cand in chosen.Values)
        {
            foreach (string advId in cand.FixedAdvisories)
            {
                actuallyFixed.Add(advId);
            }
        }

        foreach (string claimed in result.ClaimedFixed)
        {
            if (!actuallyFixed.Contains(claimed))
            {
                violations.Add($"P5: advisory '{SafeText.Clean(claimed, 60)}' is claimed fixed, but the chosen versions do not fix it");
            }
        }

        return new PlanVerificationResult(violations.Count == 0, violations);
    }

    internal static bool AreDependenciesConsistent(Ecosystem ecosystem, IReadOnlyDictionary<string, OptimizeCandidate> selected)
    {
        foreach (OptimizeCandidate cand in selected.Values)
        {
            foreach ((string depId, string rangeText) in cand.Dependencies)
            {
                if (!selected.TryGetValue(depId, out OptimizeCandidate? target))
                {
                    continue;
                }

                if (!Satisfies(ecosystem, rangeText, target.Version))
                {
                    return false;
                }
            }
        }

        return true;
    }

    internal static bool Satisfies(Ecosystem ecosystem, string rangeText, string versionText)
    {
        if (!ecosystem.TryParseVersion(versionText, out NuGetVersion? version) || version is null)
        {
            return true;
        }

        if (ecosystem == Ecosystem.NuGet)
        {
            return !NuGetVersionRange.TryParse(rangeText, out NuGetVersionRange? range) || range is null || range.Contains(version);
        }

        return !NpmVersionRange.TryParse(rangeText, out NpmVersionRange? npmRange) || npmRange is null || npmRange.Contains(version);
    }
}
