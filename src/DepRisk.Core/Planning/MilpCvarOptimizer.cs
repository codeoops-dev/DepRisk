using System.Globalization;
using System.Text;
using DepRisk.Core.Versioning;

namespace DepRisk.Core.Planning;

/// <summary>Result of evaluating the expected + tail-risk CVaR objective (docs/method.md section 6).</summary>
public sealed record CvarEvaluation(double ExpectedLoss, double CvarLoss, double CombinedObjective);

/// <summary>
/// Evaluates the exact empirical Rockafellar–Uryasev CVaR and convex-combination objective:
/// <c>J(x) = (1 - rho) * E[L(x)] + rho * CVaR_alpha(L(x))</c> (docs/method.md section 6, ADR 0043).
/// </summary>
public static class CvarObjective
{
    public static CvarEvaluation Evaluate(OptimizeRequest request, IReadOnlySet<string> fixedAdvisories)
    {
        ArgumentNullException.ThrowIfNull(request);
        ArgumentNullException.ThrowIfNull(fixedAdvisories);

        int scenarioCount = ResolveScenarioCount(request.Advisories);

        if (scenarioCount == 0)
        {
            double loss = 0;

            foreach (OptimizeAdvisory adv in request.Advisories)
            {
                if (!fixedAdvisories.Contains(adv.Id))
                {
                    loss += adv.Weight;
                }
            }

            return new CvarEvaluation(loss, loss, loss);
        }

        double[] losses = new double[scenarioCount];

        foreach (OptimizeAdvisory adv in request.Advisories)
        {
            if (fixedAdvisories.Contains(adv.Id))
            {
                continue;
            }

            if (adv.Scenarios is { Count: > 0 } scen)
            {
                int n = Math.Min(scenarioCount, scen.Count);

                for (int s = 0; s < n; s++)
                {
                    losses[s] += scen[s];
                }
            }
            else
            {
                for (int s = 0; s < scenarioCount; s++)
                {
                    losses[s] += adv.Weight;
                }
            }
        }

        return EvaluateLosses(losses, request.RiskAversion, request.CvarAlpha);
    }

    /// <summary>
    /// Exact empirical <c>E[L]</c>, <c>CVaR_alpha(L)</c>, and <c>(1 - rho) E[L] + rho CVaR_alpha(L)</c>.
    /// Mutates <paramref name="losses"/> in place by sorting.
    /// </summary>
    public static CvarEvaluation EvaluateLosses(double[] losses, double riskAversion, double cvarAlpha)
    {
        if (losses.Length == 0)
        {
            return new CvarEvaluation(0, 0, 0);
        }

        int n = losses.Length;
        double sum = 0;

        for (int i = 0; i < n; i++)
        {
            sum += losses[i];
        }

        double mean = sum / n;
        Array.Sort(losses);

        // Exact Rockafellar-Uryasev empirical CVaR_alpha: average of the upper (1 - alpha) tail mass.
        double q = (1.0 - cvarAlpha) * n;
        double cvar;

        if (q <= 0)
        {
            cvar = losses[n - 1];
        }
        else if (q >= n)
        {
            cvar = mean;
        }
        else
        {
            int full = (int)Math.Floor(q);
            double frac = q - full;
            double tailSum = 0;

            for (int i = 0; i < full; i++)
            {
                tailSum += losses[n - 1 - i];
            }

            if (frac > 0 && full < n)
            {
                tailSum += frac * losses[n - 1 - full];
            }

            cvar = tailSum / q;
        }

        double combined = ((1.0 - riskAversion) * mean) + (riskAversion * cvar);
        return new CvarEvaluation(mean, cvar, combined);
    }

    internal static int ResolveScenarioCount(IReadOnlyList<OptimizeAdvisory> advisories)
    {
        int count = 0;

        foreach (OptimizeAdvisory adv in advisories)
        {
            if (adv.Scenarios is { Count: > 0 } scen && scen.Count > count)
            {
                count = scen.Count;
            }
        }

        return count;
    }
}

/// <summary>
/// Emits the exact Rockafellar–Uryasev MILP from <c>docs/method.md</c> section 6 in standard CPLEX LP format
/// accepted by HiGHS, CBC, SCIP, and GLPK (ADR 0043).
/// </summary>
public static class MilpCvarLpWriter
{
    public static string Write(OptimizeRequest request)
    {
        ArgumentNullException.ThrowIfNull(request);

        Ecosystem ecosystem = Ecosystem.FromId(request.Ecosystem);
        int scenarioCount = Math.Max(1, CvarObjective.ResolveScenarioCount(request.Advisories));
        double rho = request.RiskAversion;
        double alpha = request.CvarAlpha;

        StringBuilder sb = new();
        sb.AppendLine("\\ DepRisk MILP + CVaR remediation model (docs/method.md section 6, ADR 0043)");
        sb.AppendLine("Minimize");
        sb.Append(" obj: ");

        // Objective: (1 - rho) / S * sum_s L_s(x) + rho * (eta + 1 / ((1 - alpha) * S) * sum_s u_s)
        // Since L_s(x) = const_s - sum_{p,v} gain_{p,v,s} x_{p,v}, we express the linear variable terms explicitly.
        bool firstTerm = true;

        void AppendTerm(double coeff, string varName)
        {
            if (Math.Abs(coeff) < 1e-12)
            {
                return;
            }

            string sign = coeff < 0 ? " - " : (firstTerm ? "" : " + ");
            sb.Append(sign);
            sb.Append(Math.Abs(coeff).ToString("G10", CultureInfo.InvariantCulture));
            sb.Append(' ');
            sb.Append(varName);
            firstTerm = false;
        }

        Dictionary<string, double[]> advScenarios = new(StringComparer.OrdinalIgnoreCase);

        foreach (OptimizeAdvisory adv in request.Advisories)
        {
            double[] arr = new double[scenarioCount];

            for (int s = 0; s < scenarioCount; s++)
            {
                arr[s] = adv.Scenarios is { Count: > 0 } sc && s < sc.Count ? sc[s] : adv.Weight;
            }

            if (advScenarios.TryGetValue(adv.Id, out double[]? existing))
            {
                for (int s = 0; s < scenarioCount; s++)
                {
                    existing[s] += arr[s];
                }
            }
            else
            {
                advScenarios[adv.Id] = arr;
            }
        }

        // Expected-loss reduction terms: -(1 - rho) * mean_gain_{p,v} * x_{p,v}
        for (int p = 0; p < request.Packages.Count; p++)
        {
            OptimizePackage pkg = request.Packages[p];

            for (int v = 0; v < pkg.Candidates.Count; v++)
            {
                OptimizeCandidate cand = pkg.Candidates[v];
                double meanGain = 0;

                foreach (string advId in cand.FixedAdvisories)
                {
                    if (advScenarios.TryGetValue(advId, out double[]? sc))
                    {
                        double sum = 0;

                        for (int s = 0; s < scenarioCount; s++)
                        {
                            sum += sc[s];
                        }

                        meanGain += sum / scenarioCount;
                    }
                }

                AppendTerm(-(1.0 - rho) * meanGain, VarX(p, v));
            }
        }

        // CVaR terms: rho * eta + rho / ((1 - alpha) * S) * sum_s u_s
        AppendTerm(rho, "eta");
        double tailCoeff = rho / ((1.0 - alpha) * scenarioCount);

        for (int s = 0; s < scenarioCount; s++)
        {
            AppendTerm(tailCoeff, $"u_{s}");
        }

        if (firstTerm)
        {
            sb.Append("0 eta");
        }

        sb.AppendLine();
        sb.AppendLine("Subject To");

        // P1: Uniqueness constraints sum_v x_{p,v} = 1
        for (int p = 0; p < request.Packages.Count; p++)
        {
            OptimizePackage pkg = request.Packages[p];
            sb.Append($" one_{p}: ");

            for (int v = 0; v < pkg.Candidates.Count; v++)
            {
                if (v > 0)
                {
                    sb.Append(" + ");
                }

                sb.Append(VarX(p, v));
            }

            sb.AppendLine(" = 1");
        }

        // P3: Integer effort budget constraint sum_{p,v} cost_{p,v} * x_{p,v} <= B
        sb.Append(" budget: ");
        bool anyCost = false;

        for (int p = 0; p < request.Packages.Count; p++)
        {
            OptimizePackage pkg = request.Packages[p];

            for (int v = 0; v < pkg.Candidates.Count; v++)
            {
                int cost = pkg.Candidates[v].CostMinutes;

                if (cost <= 0)
                {
                    continue;
                }

                if (anyCost)
                {
                    sb.Append(" + ");
                }

                sb.Append(cost.ToString(CultureInfo.InvariantCulture));
                sb.Append(' ');
                sb.Append(VarX(p, v));
                anyCost = true;
            }
        }

        if (!anyCost)
        {
            sb.Append("0 eta");
        }

        sb.AppendLine($" <= {request.BudgetMinutes.ToString(CultureInfo.InvariantCulture)}");

        // P2: Dependency compatibility constraints: x_{p,v} - sum_{w compatible} x_{q,w} <= 0
        Dictionary<string, int> pkgIndex = new(StringComparer.OrdinalIgnoreCase);

        for (int p = 0; p < request.Packages.Count; p++)
        {
            pkgIndex[request.Packages[p].Id] = p;
        }

        int depConstraint = 0;

        for (int p = 0; p < request.Packages.Count; p++)
        {
            OptimizePackage pkg = request.Packages[p];

            for (int v = 0; v < pkg.Candidates.Count; v++)
            {
                OptimizeCandidate cand = pkg.Candidates[v];

                foreach ((string depId, string rangeText) in cand.Dependencies.OrderBy(d => d.Key, StringComparer.Ordinal))
                {
                    if (!pkgIndex.TryGetValue(depId, out int q))
                    {
                        continue;
                    }

                    OptimizePackage depPkg = request.Packages[q];
                    List<int> compatible = [];

                    for (int w = 0; w < depPkg.Candidates.Count; w++)
                    {
                        if (PlanVerifier.Satisfies(ecosystem, rangeText, depPkg.Candidates[w].Version))
                        {
                            compatible.Add(w);
                        }
                    }

                    if (compatible.Count == depPkg.Candidates.Count)
                    {
                        continue; // Always satisfied.
                    }

                    sb.Append($" dep_{depConstraint++}: {VarX(p, v)}");

                    foreach (int w in compatible)
                    {
                        sb.Append($" - {VarX(q, w)}");
                    }

                    sb.AppendLine(" <= 0");
                }
            }
        }

        // CVaR linearization: u_s + eta + sum_{p,v} gain_{p,v,s} x_{p,v} >= totalBaseLoss_s
        for (int s = 0; s < scenarioCount; s++)
        {
            double baseLoss = 0;

            foreach (double[] sc in advScenarios.Values)
            {
                baseLoss += sc[s];
            }

            sb.Append($" cvar_{s}: u_{s} + eta");

            for (int p = 0; p < request.Packages.Count; p++)
            {
                OptimizePackage pkg = request.Packages[p];

                for (int v = 0; v < pkg.Candidates.Count; v++)
                {
                    double gain = 0;

                    foreach (string advId in pkg.Candidates[v].FixedAdvisories)
                    {
                        if (advScenarios.TryGetValue(advId, out double[]? sc))
                        {
                            gain += sc[s];
                        }
                    }

                    if (gain > 1e-12)
                    {
                        sb.Append(" + ");
                        sb.Append(gain.ToString("G10", CultureInfo.InvariantCulture));
                        sb.Append(' ');
                        sb.Append(VarX(p, v));
                    }
                }
            }

            sb.AppendLine($" >= {baseLoss.ToString("G10", CultureInfo.InvariantCulture)}");
        }

        sb.AppendLine("Bounds");
        sb.AppendLine(" eta free");

        for (int s = 0; s < scenarioCount; s++)
        {
            sb.AppendLine($" u_{s} >= 0");
        }

        sb.AppendLine("Binary");

        for (int p = 0; p < request.Packages.Count; p++)
        {
            for (int v = 0; v < request.Packages[p].Candidates.Count; v++)
            {
                sb.AppendLine($" {VarX(p, v)}");
            }
        }

        sb.AppendLine("End");
        return sb.ToString();
    }

    private static string VarX(int pkgIdx, int candIdx) => $"x_{pkgIdx}_{candIdx}";
}

/// <summary>
/// Deterministic, zero-dependency exact branch-and-bound MILP+CVaR optimizer (ADR 0043).
/// Minimizes <c>(1 - rho) * E[L(x)] + rho * CVaR_alpha(L(x))</c> subject to P1–P5.
/// Warm-started with <see cref="GreedyOptimizer"/> and bounded by <see cref="MaxNodes"/>.
/// </summary>
public sealed class MilpCvarOptimizer(string toolVersion, int maxNodes = 200_000) : IPlanOptimizer
{
    public const string SolverName = "milp-cvar";

    public int MaxNodes { get; } = maxNodes > 0 ? maxNodes : throw new ArgumentOutOfRangeException(nameof(maxNodes));

    public OptimizeResult Solve(OptimizeRequest request)
    {
        ArgumentNullException.ThrowIfNull(request);

        Ecosystem ecosystem = Ecosystem.FromId(request.Ecosystem);
        int pkgCount = request.Packages.Count;

        if (pkgCount == 0)
        {
            return new OptimizeResult(
                OptimizeResult.CurrentSchemaVersion,
                new PlanSolverInfo(SolverName, toolVersion),
                "optimal",
                new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase),
                [],
                0);
        }

        // Order packages deterministically: packages with multiple candidates and higher total advisory weight first.
        Dictionary<string, double> pkgWeight = new(StringComparer.OrdinalIgnoreCase);

        foreach (OptimizeAdvisory adv in request.Advisories)
        {
            pkgWeight[adv.Package] = pkgWeight.TryGetValue(adv.Package, out double w) ? w + adv.Weight : adv.Weight;
        }

        OptimizePackage[] ordered = request.Packages
            .OrderByDescending(p => p.Candidates.Count > 1)
            .ThenByDescending(p => pkgWeight.TryGetValue(p.Id, out double w) ? w : 0)
            .ThenBy(p => p.Id, StringComparer.OrdinalIgnoreCase)
            .ToArray();

        Dictionary<string, int> pkgIndex = new(StringComparer.OrdinalIgnoreCase);

        for (int i = 0; i < pkgCount; i++)
        {
            pkgIndex[ordered[i].Id] = i;
        }

        // Precompute compatibility matrix: compat[p][v][q] = bitmask/bool array of compatible candidates of q when p chooses v.
        // We check both outgoing deps of p and incoming deps from already-assigned packages q < p.
        bool[,][,]? compat = null; // Simple direct helper is fast for pruned candidate sets.
        _ = compat;

        // Warm-start incumbent from GreedyOptimizer so we immediately have a strong feasible upper bound.
        OptimizeResult greedy = new GreedyOptimizer(toolVersion).Solve(request);
        int[] bestChoice = new int[pkgCount];

        for (int i = 0; i < pkgCount; i++)
        {
            string ver = greedy.Selected.TryGetValue(ordered[i].Id, out string? v) ? v : ordered[i].CurrentVersion;
            int idx = FindCandidateIndex(ordered[i], ver);
            bestChoice[i] = idx >= 0 ? idx : 0;
        }

        HashSet<string> greedyFixed = new(greedy.ClaimedFixed, StringComparer.OrdinalIgnoreCase);
        double bestObj = CvarObjective.Evaluate(request, greedyFixed).CombinedObjective;
        int bestCost = greedy.TotalCostMinutes;

        // Order each package's candidates deterministically: candidates that fix more advisories first, then lower cost, then version.
        int[][] candOrder = new int[pkgCount][];

        for (int i = 0; i < pkgCount; i++)
        {
            OptimizePackage pkg = ordered[i];
            candOrder[i] = Enumerable.Range(0, pkg.Candidates.Count)
                .OrderByDescending(c => pkg.Candidates[c].FixedAdvisories.Count)
                .ThenBy(c => pkg.Candidates[c].CostMinutes)
                .ThenBy(c => pkg.Candidates[c].Version, StringComparer.Ordinal)
                .ToArray();
        }

        int[] currentChoice = new int[pkgCount];
        Array.Fill(currentChoice, -1);

        int nodesVisited = 0;
        bool truncated = false;

        void Search(int depth, int costSoFar)
        {
            if (truncated)
            {
                return;
            }

            if (++nodesVisited > MaxNodes)
            {
                truncated = true;
                return;
            }

            if (depth == pkgCount)
            {
                HashSet<string> fixedSet = CollectFixed(ordered, currentChoice, pkgCount);
                double obj = CvarObjective.Evaluate(request, fixedSet).CombinedObjective;

                if (obj < bestObj - 1e-12 || (Math.Abs(obj - bestObj) <= 1e-12 && costSoFar < bestCost))
                {
                    bestObj = obj;
                    bestCost = costSoFar;
                    Array.Copy(currentChoice, bestChoice, pkgCount);
                }

                return;
            }

            // Admissible lower bound: assume every remaining package can fix every advisory fixable by any of its
            // candidates whose cost fits the remaining budget.
            int remainingBudget = request.BudgetMinutes - costSoFar;
            HashSet<string> optimisticFixed = CollectFixed(ordered, currentChoice, depth);

            for (int p = depth; p < pkgCount; p++)
            {
                foreach (OptimizeCandidate cand in ordered[p].Candidates)
                {
                    if (cand.CostMinutes <= remainingBudget)
                    {
                        foreach (string advId in cand.FixedAdvisories)
                        {
                            optimisticFixed.Add(advId);
                        }
                    }
                }
            }

            double lowerBound = CvarObjective.Evaluate(request, optimisticFixed).CombinedObjective;

            if (lowerBound > bestObj + 1e-12)
            {
                return; // Prune: cannot beat incumbent.
            }

            OptimizePackage pkg = ordered[depth];

            foreach (int cIdx in candOrder[depth])
            {
                OptimizeCandidate cand = pkg.Candidates[cIdx];
                int nextCost = costSoFar + cand.CostMinutes;

                if (nextCost > request.BudgetMinutes)
                {
                    continue;
                }

                if (!IsCompatibleWithAssigned(ecosystem, ordered, pkgIndex, currentChoice, depth, cand))
                {
                    continue;
                }

                currentChoice[depth] = cIdx;
                Search(depth + 1, nextCost);
                currentChoice[depth] = -1;

                if (truncated)
                {
                    return;
                }
            }
        }

        Search(0, 0);

        Dictionary<string, string> finalSelected = new(StringComparer.OrdinalIgnoreCase);
        HashSet<string> finalFixed = new(StringComparer.OrdinalIgnoreCase);
        int totalCost = 0;

        for (int i = 0; i < pkgCount; i++)
        {
            OptimizeCandidate cand = ordered[i].Candidates[bestChoice[i]];
            finalSelected[ordered[i].Id] = cand.Version;
            totalCost += cand.CostMinutes;

            foreach (string advId in cand.FixedAdvisories)
            {
                finalFixed.Add(advId);
            }
        }

        Dictionary<string, string> sortedSelected = finalSelected
            .OrderBy(kv => kv.Key, StringComparer.OrdinalIgnoreCase)
            .ToDictionary(kv => kv.Key, kv => kv.Value, StringComparer.OrdinalIgnoreCase);

        return new OptimizeResult(
            OptimizeResult.CurrentSchemaVersion,
            new PlanSolverInfo(SolverName, toolVersion),
            truncated ? "feasible" : "optimal",
            sortedSelected,
            finalFixed.OrderBy(id => id, StringComparer.Ordinal).ToList(),
            totalCost);
    }

    private static int FindCandidateIndex(OptimizePackage pkg, string version)
    {
        for (int i = 0; i < pkg.Candidates.Count; i++)
        {
            if (string.Equals(pkg.Candidates[i].Version, version, StringComparison.OrdinalIgnoreCase))
            {
                return i;
            }
        }

        return -1;
    }

    private static HashSet<string> CollectFixed(OptimizePackage[] ordered, int[] choice, int count)
    {
        HashSet<string> set = new(StringComparer.OrdinalIgnoreCase);

        for (int i = 0; i < count; i++)
        {
            foreach (string advId in ordered[i].Candidates[choice[i]].FixedAdvisories)
            {
                set.Add(advId);
            }
        }

        return set;
    }

    private static bool IsCompatibleWithAssigned(
        Ecosystem ecosystem,
        OptimizePackage[] ordered,
        Dictionary<string, int> pkgIndex,
        int[] assigned,
        int depth,
        OptimizeCandidate candidate)
    {
        string pkgId = ordered[depth].Id;

        // 1. Check dependencies of candidate on already-assigned packages (q < depth).
        foreach ((string depId, string rangeText) in candidate.Dependencies)
        {
            if (pkgIndex.TryGetValue(depId, out int q) && q < depth)
            {
                OptimizeCandidate depCand = ordered[q].Candidates[assigned[q]];

                if (!PlanVerifier.Satisfies(ecosystem, rangeText, depCand.Version))
                {
                    return false;
                }
            }
        }

        // 2. Check dependencies of already-assigned packages (q < depth) on pkgId.
        for (int q = 0; q < depth; q++)
        {
            OptimizeCandidate assignedCand = ordered[q].Candidates[assigned[q]];

            if (assignedCand.Dependencies.TryGetValue(pkgId, out string? reqRange)
                && !PlanVerifier.Satisfies(ecosystem, reqRange, candidate.Version))
            {
                return false;
            }
        }

        return true;
    }
}
