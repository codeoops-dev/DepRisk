using System.Globalization;
using System.Text;
using DepRisk.Core.Model;
using DepRisk.Core.Versioning;

namespace DepRisk.Core.Planning;

/// <summary>Hard static bounds shared between the .NET encoder and the Ada/SPARK verification kernel (ADR 0044).</summary>
public static class KernelBounds
{
    public const int FormatVersion = 1;
    public const int MaxPackages = 1024;
    public const int MaxCandidatesPerPackage = 64;
    public const int MaxAdvisories = 4096;
    public const int MaxDepRules = 16384;
    public const int MaxForbidden = 4096;
    public const int MaxFixes = 16384;
    public const int MaxCostMinutes = 1_000_000_000;
}

public sealed record KernelPackageRecord(int PkgId, int CandCount, int SelectedCand, int PinnedCand);

public sealed record KernelCandidateRecord(int PkgId, int CandId, int CostMinutes);

public sealed record KernelDepRuleRecord(int ReqPkg, int ReqCand, int DepPkg, IReadOnlyList<int> AllowedCands);

public sealed record KernelForbiddenRecord(int PkgId, int CandId);

public sealed record KernelFixRecord(int AdvId, int PkgId, int CandId);

/// <summary>Structured integer-only verification problem (<c>kernel-input.v1</c>, ADR 0044).</summary>
public sealed record KernelInput(
    int BudgetMinutes,
    int ReportedTotalCostMinutes,
    IReadOnlyList<KernelPackageRecord> Packages,
    IReadOnlyList<KernelCandidateRecord> Candidates,
    IReadOnlyList<KernelDepRuleRecord> DepRules,
    IReadOnlyList<KernelForbiddenRecord> Forbidden,
    IReadOnlyList<KernelFixRecord> Fixes,
    IReadOnlyList<int> Claims,
    int AdvisoryCount);

public sealed record KernelVerifierInfo(string Kind, string Name, string Version);

/// <summary>Structured verification verdict (<c>schemas/kernel-verdict.v1.schema.json</c>, ADR 0044).</summary>
public sealed record KernelVerdict(
    int SchemaVersion,
    ToolInfo Tool,
    KernelVerifierInfo Verifier,
    bool Accepted,
    IReadOnlyList<string> PropertiesChecked,
    string PlanDigest,
    IReadOnlyList<string> Violations)
{
    public const int CurrentSchemaVersion = 1;
    public const string KindSparkKernel = "spark-kernel";
    public const string KindCSharpReference = "csharp-reference";
}

/// <summary>
/// Deterministically encodes <c>(OptimizeRequest, OptimizeResult, PlanVerificationPolicy)</c> into the
/// integer-only <c>kernel-input.v1</c> format consumed by the Ada/SPARK verification kernel (ADR 0044).
/// </summary>
public static class KernelInputEncoder
{
    public static KernelInput Build(
        OptimizeRequest request,
        OptimizeResult result,
        PlanVerificationPolicy? policy = null)
    {
        ArgumentNullException.ThrowIfNull(request);
        ArgumentNullException.ThrowIfNull(result);

        if (request.Packages.Count > KernelBounds.MaxPackages)
        {
            throw new InvalidInputException($"kernel input exceeds MaxPackages ({KernelBounds.MaxPackages}).");
        }

        if (request.BudgetMinutes < 0 || request.BudgetMinutes > KernelBounds.MaxCostMinutes)
        {
            throw new InvalidInputException($"budget {request.BudgetMinutes} is outside kernel integer bounds [0, {KernelBounds.MaxCostMinutes}].");
        }

        if (result.TotalCostMinutes < 0 || result.TotalCostMinutes > KernelBounds.MaxCostMinutes)
        {
            throw new InvalidInputException($"reported total cost {result.TotalCostMinutes} is outside kernel integer bounds [0, {KernelBounds.MaxCostMinutes}].");
        }

        Ecosystem ecosystem = Ecosystem.FromId(request.Ecosystem);
        PlanVerificationPolicy effPolicy = policy ?? new PlanVerificationPolicy(
            new HashSet<string>(StringComparer.OrdinalIgnoreCase),
            new HashSet<string>(StringComparer.OrdinalIgnoreCase),
            null);

        // Deterministic 1-based package IDs sorted ordinally.
        OptimizePackage[] sortedPackages = request.Packages
            .OrderBy(p => p.Id, StringComparer.OrdinalIgnoreCase)
            .ThenBy(p => p.Id, StringComparer.Ordinal)
            .ToArray();

        Dictionary<string, int> pkgIdMap = new(StringComparer.OrdinalIgnoreCase);

        for (int i = 0; i < sortedPackages.Length; i++)
        {
            pkgIdMap[sortedPackages[i].Id] = i + 1;
        }

        // Check if result.Selected contains any unknown package -> mark P1 invalid by forcing selectedCand = 0 on pkg 1 (if any).
        bool hasUnknownSelected = result.Selected.Keys.Any(k => !pkgIdMap.ContainsKey(k));
        bool isInfeasible = string.Equals(result.Status, "infeasible", StringComparison.OrdinalIgnoreCase);

        // Deterministic 1-based advisory IDs across all advisories in request, candidate fixes, and claimed fixes.
        HashSet<string> allAdvSet = new(StringComparer.OrdinalIgnoreCase);

        foreach (OptimizeAdvisory adv in request.Advisories)
        {
            allAdvSet.Add(adv.Id);
        }

        foreach (OptimizePackage pkg in sortedPackages)
        {
            foreach (OptimizeCandidate cand in pkg.Candidates)
            {
                foreach (string advId in cand.FixedAdvisories)
                {
                    allAdvSet.Add(advId);
                }
            }
        }

        foreach (string claimed in result.ClaimedFixed)
        {
            allAdvSet.Add(claimed);
        }

        string[] sortedAdvs = allAdvSet.OrderBy(a => a, StringComparer.Ordinal).ToArray();

        if (sortedAdvs.Length > KernelBounds.MaxAdvisories)
        {
            throw new InvalidInputException($"kernel input exceeds MaxAdvisories ({KernelBounds.MaxAdvisories}).");
        }

        Dictionary<string, int> advIdMap = new(StringComparer.OrdinalIgnoreCase);

        for (int i = 0; i < sortedAdvs.Length; i++)
        {
            advIdMap[sortedAdvs[i]] = i + 1;
        }

        List<KernelPackageRecord> pkgRecords = new(sortedPackages.Length);
        List<KernelCandidateRecord> candRecords = [];
        List<KernelForbiddenRecord> forbidden = [];
        List<KernelFixRecord> fixes = [];

        // Keep sorted candidates per package so DEP rules map cleanly.
        OptimizeCandidate[][] sortedCandsByPkg = new OptimizeCandidate[sortedPackages.Length][];

        for (int pIdx = 0; pIdx < sortedPackages.Length; pIdx++)
        {
            OptimizePackage pkg = sortedPackages[pIdx];
            int pkgId = pIdx + 1;

            if (pkg.Candidates.Count == 0 || pkg.Candidates.Count > KernelBounds.MaxCandidatesPerPackage)
            {
                throw new InvalidInputException(
                    $"package '{SafeText.Clean(pkg.Id, 60)}' has {pkg.Candidates.Count} candidates (kernel limit: 1..{KernelBounds.MaxCandidatesPerPackage}).");
            }

            OptimizeCandidate[] cands = pkg.Candidates
                .OrderBy(c => c.Version, StringComparer.Ordinal)
                .ToArray();
            sortedCandsByPkg[pIdx] = cands;

            int selectedCand = 0;
            int pinnedCand = 0;

            if (!hasUnknownSelected && !isInfeasible && result.Selected.TryGetValue(pkg.Id, out string? selVer))
            {
                for (int cIdx = 0; cIdx < cands.Length; cIdx++)
                {
                    if (string.Equals(cands[cIdx].Version, selVer, StringComparison.OrdinalIgnoreCase))
                    {
                        selectedCand = cIdx + 1;
                        break;
                    }
                }
            }

            bool isPinned = effPolicy.PinnedPackages.Contains(pkg.Id);
            bool isNoMajor = effPolicy.NoMajorPackages.Contains(pkg.Id);
            ecosystem.TryParseVersion(pkg.CurrentVersion, out NuGetVersion? currentParsed);

            for (int cIdx = 0; cIdx < cands.Length; cIdx++)
            {
                OptimizeCandidate cand = cands[cIdx];
                int candId = cIdx + 1;

                if (cand.CostMinutes < 0 || cand.CostMinutes > KernelBounds.MaxCostMinutes)
                {
                    throw new InvalidInputException($"candidate cost {cand.CostMinutes} is outside kernel integer bounds.");
                }

                candRecords.Add(new KernelCandidateRecord(pkgId, candId, cand.CostMinutes));

                bool isCurrent = string.Equals(cand.Version, pkg.CurrentVersion, StringComparison.OrdinalIgnoreCase);

                if (isCurrent && isPinned)
                {
                    pinnedCand = candId;
                }

                if (!isCurrent)
                {
                    bool forbid = false;

                    if (isNoMajor && currentParsed is not null
                        && ecosystem.TryParseVersion(cand.Version, out NuGetVersion? candParsed) && candParsed is not null
                        && candParsed.Major > currentParsed.Major)
                    {
                        forbid = true;
                    }

                    if (!forbid && effPolicy.AllowedLicenses is { Count: > 0 } allowed
                        && (string.IsNullOrWhiteSpace(cand.License) || !allowed.Contains(cand.License)))
                    {
                        forbid = true;
                    }

                    if (forbid)
                    {
                        forbidden.Add(new KernelForbiddenRecord(pkgId, candId));
                    }
                }

                foreach (string advId in cand.FixedAdvisories.OrderBy(a => a, StringComparer.Ordinal))
                {
                    fixes.Add(new KernelFixRecord(advIdMap[advId], pkgId, candId));
                }
            }

            pkgRecords.Add(new KernelPackageRecord(pkgId, cands.Length, selectedCand, pinnedCand));
        }

        // Encode P2 dependency compatibility rules.
        List<KernelDepRuleRecord> depRules = [];

        for (int pIdx = 0; pIdx < sortedPackages.Length; pIdx++)
        {
            int reqPkgId = pIdx + 1;
            OptimizeCandidate[] cands = sortedCandsByPkg[pIdx];

            for (int cIdx = 0; cIdx < cands.Length; cIdx++)
            {
                int reqCandId = cIdx + 1;

                foreach ((string depId, string rangeText) in cands[cIdx].Dependencies.OrderBy(d => d.Key, StringComparer.Ordinal))
                {
                    if (!pkgIdMap.TryGetValue(depId, out int depPkgId))
                    {
                        continue;
                    }

                    OptimizeCandidate[] depCands = sortedCandsByPkg[depPkgId - 1];
                    List<int> allowedCands = [];

                    for (int w = 0; w < depCands.Length; w++)
                    {
                        if (PlanVerifier.Satisfies(ecosystem, rangeText, depCands[w].Version))
                        {
                            allowedCands.Add(w + 1);
                        }
                    }

                    if (allowedCands.Count == depCands.Length)
                    {
                        continue; // Always satisfied for all candidates of depPkg.
                    }

                    depRules.Add(new KernelDepRuleRecord(reqPkgId, reqCandId, depPkgId, allowedCands));
                }
            }
        }

        if (depRules.Count > KernelBounds.MaxDepRules)
        {
            throw new InvalidInputException($"kernel input exceeds MaxDepRules ({KernelBounds.MaxDepRules}).");
        }

        if (forbidden.Count > KernelBounds.MaxForbidden)
        {
            throw new InvalidInputException($"kernel input exceeds MaxForbidden ({KernelBounds.MaxForbidden}).");
        }

        if (fixes.Count > KernelBounds.MaxFixes)
        {
            throw new InvalidInputException($"kernel input exceeds MaxFixes ({KernelBounds.MaxFixes}).");
        }

        List<int> claims = result.ClaimedFixed
            .OrderBy(c => c, StringComparer.Ordinal)
            .Select(c => advIdMap[c])
            .Distinct()
            .ToList();

        return new KernelInput(
            request.BudgetMinutes,
            result.TotalCostMinutes,
            pkgRecords,
            candRecords,
            depRules,
            forbidden,
            fixes,
            claims,
            sortedAdvs.Length);
    }

    public static string Serialize(KernelInput input)
    {
        ArgumentNullException.ThrowIfNull(input);

        StringBuilder sb = new();
        sb.AppendLine($"KERNEL_INPUT {KernelBounds.FormatVersion}");
        sb.AppendLine(string.Format(
            CultureInfo.InvariantCulture,
            "COUNTS {0} {1} {2} {3} {4} {5}",
            input.Packages.Count,
            input.AdvisoryCount,
            input.DepRules.Count,
            input.Forbidden.Count,
            input.Fixes.Count,
            input.Claims.Count));
        sb.AppendLine(string.Format(
            CultureInfo.InvariantCulture,
            "BUDGET {0} {1}",
            input.BudgetMinutes,
            input.ReportedTotalCostMinutes));

        foreach (KernelPackageRecord pkg in input.Packages)
        {
            sb.AppendLine(string.Format(
                CultureInfo.InvariantCulture,
                "PKG {0} {1} {2} {3}",
                pkg.PkgId, pkg.CandCount, pkg.SelectedCand, pkg.PinnedCand));
        }

        foreach (KernelCandidateRecord cand in input.Candidates)
        {
            sb.AppendLine(string.Format(
                CultureInfo.InvariantCulture,
                "CAND {0} {1} {2}",
                cand.PkgId, cand.CandId, cand.CostMinutes));
        }

        foreach (KernelDepRuleRecord dep in input.DepRules)
        {
            sb.Append(string.Format(
                CultureInfo.InvariantCulture,
                "DEP {0} {1} {2} {3}",
                dep.ReqPkg, dep.ReqCand, dep.DepPkg, dep.AllowedCands.Count));

            foreach (int allowed in dep.AllowedCands)
            {
                sb.Append(' ');
                sb.Append(allowed.ToString(CultureInfo.InvariantCulture));
            }

            sb.AppendLine();
        }

        foreach (KernelForbiddenRecord f in input.Forbidden)
        {
            sb.AppendLine(string.Format(CultureInfo.InvariantCulture, "FORBID {0} {1}", f.PkgId, f.CandId));
        }

        foreach (KernelFixRecord fix in input.Fixes)
        {
            sb.AppendLine(string.Format(CultureInfo.InvariantCulture, "FIX {0} {1} {2}", fix.AdvId, fix.PkgId, fix.CandId));
        }

        foreach (int claim in input.Claims)
        {
            sb.AppendLine(string.Format(CultureInfo.InvariantCulture, "CLAIM {0}", claim));
        }

        sb.AppendLine("END");
        return sb.ToString();
    }

    public static string Encode(OptimizeRequest request, OptimizeResult result, PlanVerificationPolicy? policy = null)
        => Serialize(Build(request, result, policy));
}

/// <summary>Parses line-based verdicts emitted by the Ada/SPARK verification kernel on stdout (ADR 0044).</summary>
public static class KernelOutputParser
{
    public static PlanVerificationResult Parse(string stdout)
    {
        ArgumentNullException.ThrowIfNull(stdout);

        string[] lines = stdout.Split(['\r', '\n'], StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);

        if (lines.Length == 0)
        {
            throw new InvalidInputException("verification kernel returned empty output.");
        }

        if (lines.Length == 1 && string.Equals(lines[0], "ACCEPT", StringComparison.Ordinal))
        {
            return new PlanVerificationResult(true, []);
        }

        List<string> violations = [];

        foreach (string line in lines)
        {
            if (line.StartsWith("REJECT ", StringComparison.Ordinal))
            {
                violations.Add(line["REJECT ".Length..].Trim());
            }
            else if (line.StartsWith("ERROR ", StringComparison.Ordinal))
            {
                throw new InvalidInputException($"verification kernel input error: {SafeText.Clean(line["ERROR ".Length..].Trim(), 200)}");
            }
            else
            {
                throw new InvalidInputException($"verification kernel returned unrecognized line: '{SafeText.Clean(line, 80)}'");
            }
        }

        if (violations.Count == 0)
        {
            throw new InvalidInputException("verification kernel did not return ACCEPT or REJECT.");
        }

        return new PlanVerificationResult(false, violations);
    }
}
