using DepRisk.Core;
using DepRisk.Core.Advisories;
using DepRisk.Core.Model;
using DepRisk.Core.Planning;
using DepRisk.Core.Versioning;
using DepRisk.Data.Osv;

namespace DepRisk.Data.Planning;

public sealed record VerifyPlanOptions(
    string PlanPath,
    string ScanPath,
    string AdvisoriesPath,
    string CatalogPath,
    Ecosystem? Ecosystem,
    bool Strict,
    int? BudgetMinutes,
    IReadOnlySet<string> PinnedPackages,
    IReadOnlySet<string> NoMajorPackages,
    IReadOnlySet<string>? AllowedLicenses,
    string? KernelExecutable = null,
    TimeSpan? KernelTimeout = null);

public sealed record VerifyPlanOutcome(KernelVerdict Verdict, string InputsDigest);

/// <summary>
/// Independently reconstructs the remediation problem from the live project scan, advisories, and catalog,
/// and verifies a <c>plan.v1</c> artifact using either the Ada/SPARK kernel (<c>--kernel</c>, P1–P6) or
/// the C# reference <see cref="PlanVerifier"/> (P1–P5) (ADR 0046).
/// </summary>
public static class VerifyPlanService
{
    private static readonly string[] SparkProperties = ["P1", "P2", "P3", "P4", "P5", "P6"];
    private static readonly string[] CSharpProperties = ["P1", "P2", "P3", "P4", "P5"];

    public static VerifyPlanOutcome Run(
        VerifyPlanOptions options,
        ToolInfo tool,
        IKernelProcess? kernelProcess = null)
    {
        ArgumentNullException.ThrowIfNull(options);
        ArgumentNullException.ThrowIfNull(tool);

        string fullPlanPath = Path.GetFullPath(options.PlanPath);

        if (!File.Exists(fullPlanPath))
        {
            throw new InvalidInputException($"plan file not found: {SafeText.Clean(fullPlanPath, 200)}");
        }

        byte[] planBytes = File.ReadAllBytes(fullPlanPath);
        string planDigest = Digest.Sha256Hex(planBytes);
        RemediationPlan plan = PlanJson.Load(fullPlanPath);

        Ecosystem ecosystem = options.Ecosystem ?? Ecosystem.FromId(plan.Ecosystem);
        LoadedCatalog loadedCatalog = CandidateCatalogLoader.Load(options.CatalogPath);

        if (!string.Equals(loadedCatalog.Catalog.Ecosystem, ecosystem.Id, StringComparison.Ordinal))
        {
            throw new InvalidInputException(
                $"catalog ecosystem '{loadedCatalog.Catalog.Ecosystem}' does not match plan ecosystem '{ecosystem.Id}'.");
        }

        ScanOutcome scanned = ScanService.ScanDetailed(options.ScanPath, tool, ecosystem);
        AdvisorySnapshot snapshot = AdvisorySnapshotLoader.Load(options.AdvisoriesPath, ecosystem);

        if (options.Strict && snapshot.SkippedInvalid > 0)
        {
            throw new InvalidInputException(
                $"{snapshot.SkippedInvalid} advisory record(s) are invalid and --strict was given. First problem: {snapshot.InvalidSamples[0]}");
        }

        AdvisoryIndex advisoryIndex = AdvisoryIndex.Build(snapshot.Advisories, ecosystem);

        // Collect installed packages and their current dependencies.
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

        Dictionary<string, CatalogPackage> catalogByPkg = loadedCatalog.Catalog.Packages
            .ToDictionary(p => p.Id, StringComparer.OrdinalIgnoreCase);

        // Map plan changes (from -> to) onto selected versions.
        Dictionary<string, string> selected = new(StringComparer.OrdinalIgnoreCase);

        foreach ((string pkgId, (string currentVer, _)) in installed)
        {
            selected[pkgId] = currentVer;
        }

        foreach (PlanPackageChange change in plan.Changes)
        {
            selected[change.Package] = change.To;
        }

        List<OptimizePackage> optPackages = [];
        List<OptimizeAdvisory> optAdvisories = [];

        foreach ((string pkgId, (string currentVer, Dictionary<string, string> currentDeps)) in installed.OrderBy(p => p.Key, StringComparer.OrdinalIgnoreCase))
        {
            List<string> currentAdvIds = [];
            ecosystem.TryParseVersion(currentVer, out NuGetVersion? curParsed);

            if (curParsed is not null)
            {
                foreach (AdvisoryMatch match in advisoryIndex.Find(pkgId, curParsed))
                {
                    currentAdvIds.Add(match.Advisory.Id);
                    optAdvisories.Add(new OptimizeAdvisory(match.Advisory.Id, pkgId, 1.0));
                }
            }

            List<CatalogVersion> candidates = catalogByPkg.TryGetValue(pkgId, out CatalogPackage? catPkg)
                ? catPkg.Versions.ToList()
                : [new CatalogVersion(currentVer, null, currentDeps)];

            if (!candidates.Any(c => string.Equals(c.Version, currentVer, StringComparison.OrdinalIgnoreCase)))
            {
                candidates.Insert(0, new CatalogVersion(currentVer, null, currentDeps));
            }

            List<OptimizeCandidate> optCandidates = [];

            foreach (CatalogVersion cand in candidates)
            {
                bool isCurrent = string.Equals(cand.Version, currentVer, StringComparison.OrdinalIgnoreCase);
                int cost = 0;

                if (!isCurrent && curParsed is not null
                    && ecosystem.TryParseVersion(cand.Version, out NuGetVersion? candVer) && candVer is not null)
                {
                    cost = EffortModel.CostMinutes(curParsed, candVer);
                }

                List<string> fixedIds = [];

                if (!isCurrent && currentAdvIds.Count > 0
                    && ecosystem.TryParseVersion(cand.Version, out NuGetVersion? candParsed) && candParsed is not null)
                {
                    HashSet<string> stillAffected = advisoryIndex.Find(pkgId, candParsed)
                        .Select(m => m.Advisory.Id)
                        .ToHashSet(StringComparer.OrdinalIgnoreCase);

                    foreach (string advId in currentAdvIds)
                    {
                        if (!stillAffected.Contains(advId))
                        {
                            fixedIds.Add(advId);
                        }
                    }
                }

                optCandidates.Add(new OptimizeCandidate(cand.Version, cost, cand.License, fixedIds, cand.Dependencies));
            }

            optPackages.Add(new OptimizePackage(pkgId, currentVer, optCandidates));
        }

        int budgetMinutes = options.BudgetMinutes ?? plan.Parameters.BudgetMinutes;

        OptimizeRequest request = new(
            OptimizeRequest.CurrentSchemaVersion,
            ecosystem.Id,
            budgetMinutes,
            plan.Parameters.RiskAversion,
            plan.Parameters.CvarAlpha,
            optPackages,
            optAdvisories);

        OptimizeResult result = new(
            OptimizeResult.CurrentSchemaVersion,
            plan.Solver,
            "feasible",
            selected,
            plan.ClaimedFixed,
            plan.Summary.TotalCostMinutes);

        PlanVerificationPolicy policy = new(options.PinnedPackages, options.NoMajorPackages, options.AllowedLicenses);

        PlanVerificationResult check;
        KernelVerifierInfo verifierInfo;
        string[] props;

        if (!string.IsNullOrWhiteSpace(options.KernelExecutable))
        {
            string kernelInput = KernelInputEncoder.Encode(request, result, policy);
            IKernelProcess runner = kernelProcess ?? new KernelProcess();
            KernelRun run = runner.Run(options.KernelExecutable, kernelInput, options.KernelTimeout ?? KernelProcess.DefaultTimeout);

            if (run.ExitCode is not (0 or 2))
            {
                string detail = SafeText.Clean(string.IsNullOrWhiteSpace(run.StdOut) ? run.StdErr : run.StdOut, 200);
                throw new InvalidInputException($"verification kernel exited with code {run.ExitCode}: {detail}");
            }

            check = KernelOutputParser.Parse(run.StdOut);

            if (check.Accepted && run.ExitCode != 0)
            {
                throw new InvalidInputException($"verification kernel printed ACCEPT but exited with code {run.ExitCode}.");
            }

            if (!check.Accepted && run.ExitCode != 2)
            {
                throw new InvalidInputException($"verification kernel printed REJECT but exited with code {run.ExitCode}.");
            }

            verifierInfo = new KernelVerifierInfo(KernelVerdict.KindSparkKernel, "deprisk-kernel", tool.Version);
            props = SparkProperties;
        }
        else
        {
            check = PlanVerifier.Verify(request, result, policy);
            verifierInfo = new KernelVerifierInfo(KernelVerdict.KindCSharpReference, "PlanVerifier", tool.Version);
            props = CSharpProperties;
        }

        KernelVerdict verdict = new(
            KernelVerdict.CurrentSchemaVersion,
            tool,
            verifierInfo,
            check.Accepted,
            props,
            planDigest,
            check.Violations);

        string inputsDigest = Digest.Sha256Hex($"plan:{planDigest}\nscan:{scanned.InputsDigest}\nadv:{snapshot.Digest}\ncatalog:{loadedCatalog.Digest}\n");
        return new VerifyPlanOutcome(verdict, inputsDigest);
    }
}
