using DepRisk.Core;
using DepRisk.Core.Advisories;
using DepRisk.Core.Model;
using DepRisk.Core.Planning;
using DepRisk.Core.Risk;
using DepRisk.Core.Versioning;
using DepRisk.Data.Osv;
using DepRisk.Data.Reach;

namespace DepRisk.Data.Planning;

public sealed record PlanOptions(
    RankPipelineOptions Analysis,
    string CatalogPath,
    int BudgetMinutes,
    double RiskAversion,
    double CvarAlpha,
    IReadOnlySet<string> PinnedPackages,
    IReadOnlySet<string> NoMajorPackages,
    IReadOnlySet<string>? AllowedLicenses,
    string Solver = "greedy",
    string? ExternalOptimizerPath = null,
    TimeSpan? OptimizerTimeout = null);

public sealed record PlanOutcome(
    RemediationPlan Plan,
    string InputsDigest);

/// <summary>
/// End-to-end offline remediation planning pipeline (ADR 0042, ADR 0043):
/// rank -> load catalog -> prune candidates -> optimize -> verify P1–P5 -> emit <c>plan.v1</c>.
/// </summary>
public static class PlanService
{
    public const int MaxOptimizationScenarios = 200;

    public static PlanOutcome Run(
        PlanOptions options,
        ToolInfo tool,
        IAnalyzerProcess analyzerProcess,
        Func<string, string?> getEnvironmentVariable,
        string baseDirectory,
        IPlanOptimizer? optimizer = null,
        IOptimizerProcess? optimizerProcess = null)
    {
        ArgumentNullException.ThrowIfNull(options);
        ArgumentNullException.ThrowIfNull(tool);

        RankPipelineOutcome ranked = RankPipeline.Run(options.Analysis, tool, analyzerProcess, getEnvironmentVariable, baseDirectory);
        RankingResult ranking = ranked.Ranking.Result;
        Ecosystem ecosystem = Ecosystem.FromId(ranking.Ecosystem);

        LoadedCatalog loadedCatalog = CandidateCatalogLoader.Load(options.CatalogPath);

        if (!string.Equals(loadedCatalog.Catalog.Ecosystem, ranking.Ecosystem, StringComparison.Ordinal))
        {
            throw new InvalidInputException(
                $"catalog ecosystem '{loadedCatalog.Catalog.Ecosystem}' does not match scanned project ecosystem '{ranking.Ecosystem}'.");
        }

        AdvisorySnapshot snapshot = AdvisorySnapshotLoader.Load(options.Analysis.AdvisoriesPath, ecosystem);
        AdvisoryIndex advisoryIndex = AdvisoryIndex.Build(snapshot.Advisories, ecosystem);

        // Collect unique packages (with their installed version and current dependencies) from the scan.
        ScanOutcome scanned = ScanService.ScanDetailed(options.Analysis.ScanPath, tool, ecosystem);
        Dictionary<string, (string Version, Dictionary<string, string> Deps)> installed = new(StringComparer.OrdinalIgnoreCase);

        foreach (ProjectGraph project in scanned.Result.Projects)
        {
            foreach (TargetGraph target in project.Targets)
            {
                foreach (ResolvedPackage pkg in target.Packages)
                {
                    if (!installed.TryGetValue(pkg.Id, out (string Version, Dictionary<string, string> Deps) entry))
                    {
                        entry = (pkg.Version, new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase));
                        installed[pkg.Id] = entry;
                    }

                    foreach (DependencyRef dep in pkg.Dependencies)
                    {
                        entry.Deps.TryAdd(dep.Id, dep.Range);
                    }
                }
            }
        }

        // Group findings by package.
        Dictionary<string, List<RankedFinding>> findingsByPackage = new(StringComparer.OrdinalIgnoreCase);

        foreach (RankedFinding finding in ranking.Findings)
        {
            if (!findingsByPackage.TryGetValue(finding.Package.Id, out List<RankedFinding>? list))
            {
                list = [];
                findingsByPackage[finding.Package.Id] = list;
            }

            list.Add(finding);
        }

        List<OptimizePackage> optPackages = [];
        Dictionary<string, string> changeClassByPkgVer = new(StringComparer.OrdinalIgnoreCase);

        foreach (KeyValuePair<string, (string Version, Dictionary<string, string> Deps)> pair in installed.OrderBy(p => p.Key, StringComparer.OrdinalIgnoreCase))
        {
            string pkgId = pair.Key;
            string currentVerText = pair.Value.Version;
            Dictionary<string, string> currentDeps = pair.Value.Deps;

            IReadOnlyList<CatalogVersion> fromCatalog = loadedCatalog.Catalog.FindVersions(pkgId);
            CatalogVersion? catalogCurrent = fromCatalog.FirstOrDefault(v => string.Equals(v.Version, currentVerText, StringComparison.OrdinalIgnoreCase));
            CatalogVersion currentEntry = catalogCurrent ?? new CatalogVersion(currentVerText, null, currentDeps);

            List<string> affectingIds = findingsByPackage.TryGetValue(pkgId, out List<RankedFinding>? pkgFindings)
                ? pkgFindings.Select(f => f.Id).Distinct(StringComparer.OrdinalIgnoreCase).ToList()
                : [];

            CandidatePolicy candPolicy = new(
                Pinned: options.PinnedPackages.Contains(pkgId),
                NoMajor: options.NoMajorPackages.Contains(pkgId),
                AllowedLicenses: options.AllowedLicenses);

            IReadOnlyList<CatalogVersion> pruned = CandidatePruner.Prune(
                ecosystem,
                pkgId,
                currentEntry,
                fromCatalog,
                advisoryIndex,
                affectingIds,
                candPolicy);

            ecosystem.TryParseVersion(currentVerText, out NuGetVersion? v0);

            List<OptimizeCandidate> optCandidates = [];

            foreach (CatalogVersion cand in pruned)
            {
                int cost = 0;
                string cls = SemverChangeClass.None;

                if (v0 is not null && ecosystem.TryParseVersion(cand.Version, out NuGetVersion? v1) && v1 is not null)
                {
                    cls = SemverChangeClass.Classify(v0, v1);
                    cost = EffortModel.CostMinutes(v0, v1);
                }

                changeClassByPkgVer[$"{pkgId}|{cand.Version}"] = cls;

                List<string> fixedIds = [];

                if (affectingIds.Count > 0 && ecosystem.TryParseVersion(cand.Version, out NuGetVersion? parsedCand) && parsedCand is not null)
                {
                    HashSet<string> stillAffected = advisoryIndex.Find(pkgId, parsedCand)
                        .Select(m => m.Advisory.Id)
                        .ToHashSet(StringComparer.OrdinalIgnoreCase);

                    foreach (string advId in affectingIds)
                    {
                        if (!stillAffected.Contains(advId))
                        {
                            fixedIds.Add(advId);
                        }
                    }
                }

                optCandidates.Add(new OptimizeCandidate(cand.Version, cost, cand.License, fixedIds, cand.Dependencies));
            }

            optPackages.Add(new OptimizePackage(pkgId, currentVerText, optCandidates));
        }

        List<OptimizeAdvisory> optAdvisories = BuildOptimizeAdvisories(ranking, options.Analysis.Risk);

        OptimizeRequest request = new(
            OptimizeRequest.CurrentSchemaVersion,
            ranking.Ecosystem,
            options.BudgetMinutes,
            options.RiskAversion,
            options.CvarAlpha,
            optPackages,
            optAdvisories);

        IPlanOptimizer solver = optimizer ?? CreateSolver(options, tool.Version, optimizerProcess);
        OptimizeResult result = solver.Solve(request);

        PlanVerificationPolicy verificationPolicy = new(options.PinnedPackages, options.NoMajorPackages, options.AllowedLicenses);
        PlanVerificationResult verification = PlanVerifier.Verify(request, result, verificationPolicy);

        if (!verification.Accepted)
        {
            throw new PlanVerificationException(verification.Violations);
        }

        List<PlanPackageChange> changes = [];

        foreach (OptimizePackage pkg in optPackages)
        {
            string chosenVer = result.Selected[pkg.Id];

            if (string.Equals(chosenVer, pkg.CurrentVersion, StringComparison.OrdinalIgnoreCase))
            {
                continue;
            }

            OptimizeCandidate cand = pkg.Candidates.First(c => string.Equals(c.Version, chosenVer, StringComparison.OrdinalIgnoreCase));
            string cls = changeClassByPkgVer.TryGetValue($"{pkg.Id}|{chosenVer}", out string? c) && c != SemverChangeClass.None ? c : SemverChangeClass.Minor;
            changes.Add(new PlanPackageChange(pkg.Id, pkg.CurrentVersion, chosenVer, cls, cand.CostMinutes));
        }

        string policyDigest = ComputePolicyDigest(options);
        int distinctAdvisories = ranking.Findings.Select(f => f.Id).Distinct(StringComparer.OrdinalIgnoreCase).Count();

        RemediationPlan plan = new(
            RemediationPlan.CurrentSchemaVersion,
            tool,
            ranking.Ecosystem,
            result.Solver,
            EffortModel.UncalibratedLabel,
            new PlanInputDigests(scanned.InputsDigest, ranking.Advisories.Digest, loadedCatalog.Digest, policyDigest),
            new PlanParameters(
                options.BudgetMinutes,
                ranking.Model?.Samples ?? 0,
                ranking.Model?.Seed ?? "0",
                options.RiskAversion,
                options.CvarAlpha),
            changes,
            result.ClaimedFixed,
            new PlanSummary(changes.Count, result.TotalCostMinutes, options.BudgetMinutes, distinctAdvisories, result.ClaimedFixed.Count));

        string inputsDigest = Digest.Sha256Hex($"rank:{ranked.Ranking.InputsDigest}\ncatalog:{loadedCatalog.Digest}\npolicy:{policyDigest}\n");
        return new PlanOutcome(plan, inputsDigest);
    }

    private static IPlanOptimizer CreateSolver(PlanOptions options, string toolVersion, IOptimizerProcess? optimizerProcess)
    {
        return options.Solver.ToLowerInvariant() switch
        {
            "greedy" or "greedy-baseline" => new GreedyOptimizer(toolVersion),
            "milp" or "milp-cvar" => new MilpCvarOptimizer(toolVersion),
            "external" => !string.IsNullOrWhiteSpace(options.ExternalOptimizerPath)
                ? new ExternalOptimizer(options.ExternalOptimizerPath, optimizerProcess ?? new OptimizerProcess(), options.OptimizerTimeout ?? ExternalOptimizer.DefaultTimeout)
                : throw new InvalidInputException("--solver external requires --optimizer <executable>."),
            _ => throw new InvalidInputException($"unknown solver '{SafeText.Clean(options.Solver, 40)}' (supported: greedy, milp, external)."),
        };
    }

    private static List<OptimizeAdvisory> BuildOptimizeAdvisories(RankingResult ranking, RiskRequest? riskRequest)
    {
        bool useRiskScenarios = riskRequest is not null
            && ranking.Model is { Samples: > 0 }
            && string.Equals(ranking.Method, RankingResult.RiskMethod, StringComparison.OrdinalIgnoreCase);

        if (!useRiskScenarios)
        {
            return ranking.Findings
                .Select(f => new OptimizeAdvisory(f.Id, f.Package.Id, WeightOf(f)))
                .ToList();
        }

        RiskParameters parameters = ranking.Model!.Parameters;
        ulong seed = ulong.TryParse(ranking.Model.Seed, out ulong parsedSeed) ? parsedSeed : 0UL;
        int scenarioCount = Math.Min(MaxOptimizationScenarios, ranking.Model.Samples);
        List<OptimizeAdvisory> list = new(ranking.Findings.Count);

        foreach (RankedFinding f in ranking.Findings)
        {
            string key = $"{f.Id}|{f.Package.Id}|{f.Package.Version}";
            RiskInput input = new(
                key,
                f.Reachability?.Label,
                f.Signals.Epss?.Probability,
                f.Signals.Kev is not null,
                f.Signals.Kev?.KnownRansomwareUse ?? false,
                f.Signals.Cvss?.BaseScore,
                f.Severity);

            double[] scenarios = RiskModel.SampleScenarios(input, parameters, seed, scenarioCount);
            list.Add(new OptimizeAdvisory(f.Id, f.Package.Id, WeightOf(f), scenarios));
        }

        return list;
    }

    private static double WeightOf(RankedFinding finding)
    {
        if (finding.Risk is { } r)
        {
            return Math.Max(0.0001, r.Mean);
        }

        double score = 0;

        if (finding.Signals.Kev is not null)
        {
            score += 100.0;
        }

        if (finding.Signals.Epss is { } epss)
        {
            score += epss.Probability * 50.0;
        }

        if (finding.Signals.Cvss is { } cvss)
        {
            score += cvss.BaseScore;
        }
        else
        {
            score += finding.Severity?.ToUpperInvariant() switch
            {
                "CRITICAL" => 9.0,
                "HIGH" => 7.0,
                "MEDIUM" or "MODERATE" => 5.0,
                "LOW" => 2.0,
                _ => 1.0,
            };
        }

        return Math.Max(0.1, score);
    }

    private static string ComputePolicyDigest(PlanOptions options)
    {
        string pins = string.Join(",", options.PinnedPackages.OrderBy(x => x, StringComparer.OrdinalIgnoreCase));
        string noMajor = string.Join(",", options.NoMajorPackages.OrderBy(x => x, StringComparer.OrdinalIgnoreCase));
        string licenses = options.AllowedLicenses is null ? string.Empty : string.Join(",", options.AllowedLicenses.OrderBy(x => x, StringComparer.OrdinalIgnoreCase));
        return Digest.Sha256Hex($"budget:{options.BudgetMinutes}\npin:{pins}\nnoMajor:{noMajor}\nlicenses:{licenses}\n");
    }
}
