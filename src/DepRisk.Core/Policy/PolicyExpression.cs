using System.Globalization;
using DepRisk.Core.Model;
using DepRisk.Core.Ranking;
using DepRisk.Core.Reach;

namespace DepRisk.Core.Policy;

/// <summary>
/// A policy gate: <c>--fail-on</c> expression. Syntax: clauses separated by commas (any clause may fail the gate);
/// each clause is terms joined by '&amp;' (all terms must hold for the same finding).
/// Terms: <c>any</c>, <c>kev</c>, <c>ransomware</c>, <c>direct</c>, <c>fixable</c>,
/// <c>cvss&gt;=N</c>, <c>cvss&gt;N</c> (0 to 10), <c>epss&gt;=P</c>, <c>epss&gt;P</c> (0 to 1),
/// <c>severity&gt;=LEVEL</c> (low, moderate or medium, high, critical), and the reachability terms <c>reachable</c>,
/// <c>possibly-reachable</c>, <c>reach-unknown</c>, <c>unreachable</c>, and <c>not-unreachable</c> (reachable, possibly reachable, or
/// unknown: everything that is not proven unreachable, the safe way to gate).
/// A term about a signal that is not available for a finding is false for that finding (never "zero"); that includes the
/// reachability terms for a finding that was not analyzed. Example: <c>kev&amp;fixable,cvss&gt;=9&amp;not-unreachable</c>.
/// </summary>
public sealed class PolicyExpression
{
    private readonly List<List<Term>> _clauses;

    private PolicyExpression(string text, List<List<Term>> clauses)
    {
        Text = text;
        _clauses = clauses;
    }

    public string Text { get; }

    /// <summary>True if any term needs a reachability verdict (the caller must then supply symbol maps).</summary>
    public bool UsesReachability => _clauses.Any(clause => clause.Any(term => term.UsesReachability));

    /// <summary>True if any term gates on Monte Carlo risk quantiles (requires --model risk and calibrated --risk-params).</summary>
    public bool UsesRiskQuantiles => _clauses.Any(clause => clause.Any(term => term.UsesRiskQuantiles));

    /// <summary>True if any term gates on SPDX license policy (license-denied or license-unknown).</summary>
    public bool UsesLicense => _clauses.Any(clause => clause.Any(term => term.UsesLicense));

    /// <summary>True if the expression contains a <c>license-denied</c> term.</summary>
    public bool ChecksLicenseDenied => _clauses.Any(clause => clause.Any(term => term.LicenseKind == LicensePolicyEvaluator.StatusDenied));

    /// <summary>True if the expression contains a <c>license-unknown</c> term.</summary>
    public bool ChecksLicenseUnknown => _clauses.Any(clause => clause.Any(term => term.LicenseKind == LicensePolicyEvaluator.StatusUnknown));

    public static bool TryParse(string? text, out PolicyExpression? expression, out string error)
    {
        expression = null;
        error = string.Empty;

        if (string.IsNullOrWhiteSpace(text))
        {
            error = "the policy expression is empty";
            return false;
        }

        List<List<Term>> clauses = [];

        foreach (string clauseText in text.Split(','))
        {
            List<Term> terms = [];

            foreach (string termText in clauseText.Split('&'))
            {
                if (!Term.TryParse(termText.Trim(), out Term? term, out string termError))
                {
                    error = termError;
                    return false;
                }

                terms.Add(term!);
            }

            clauses.Add(terms);
        }

        expression = new PolicyExpression(text.Trim(), clauses);
        return true;
    }

    /// <summary>True if any clause holds for the finding.</summary>
    public bool Matches(RankedFinding finding)
    {
        ArgumentNullException.ThrowIfNull(finding);
        return _clauses.Any(clause => clause.All(term => term.Holds(finding)));
    }

    /// <summary>The findings that trip the gate, in the order given.</summary>
    public IReadOnlyList<RankedFinding> Evaluate(IEnumerable<RankedFinding> findings)
    {
        ArgumentNullException.ThrowIfNull(findings);
        return findings.Where(Matches).ToList();
    }

    private sealed class Term
    {
        private readonly Func<RankedFinding, bool> _predicate;

        private Term(Func<RankedFinding, bool> predicate, bool usesReachability = false, bool usesRiskQuantiles = false, string? licenseKind = null)
        {
            _predicate = predicate;
            UsesReachability = usesReachability;
            UsesRiskQuantiles = usesRiskQuantiles;
            LicenseKind = licenseKind;
        }

        public bool UsesReachability { get; }

        public bool UsesRiskQuantiles { get; }

        public string? LicenseKind { get; }

        public bool UsesLicense => LicenseKind is not null;

        public bool Holds(RankedFinding finding) => _predicate(finding);

        public static bool TryParse(string text, out Term? term, out string error)
        {
            term = null;
            error = string.Empty;

            if (text.Length == 0)
            {
                error = "empty term (check for a stray ',' or '&')";
                return false;
            }

            string lower = text.ToLowerInvariant();

            switch (lower)
            {
                case "any":
                    term = new Term(_ => true);
                    return true;
                case "kev":
                    term = new Term(f => f.Signals.Kev is not null);
                    return true;
                case "ransomware":
                    term = new Term(f => f.Signals.Kev is { KnownRansomwareUse: true });
                    return true;
                case "direct":
                    term = new Term(f => f.Locations.Any(l => l.IsDirect));
                    return true;
                case "fixable":
                    term = new Term(f => f.FixedVersions.Count > 0);
                    return true;
                case "reachable":
                    term = ReachTerm(label => label == ReachLabels.Reachable);
                    return true;
                case "possibly-reachable":
                    term = ReachTerm(label => label == ReachLabels.PossiblyReachable);
                    return true;
                case "reach-unknown":
                    term = ReachTerm(label => label == ReachLabels.Unknown);
                    return true;
                case "unreachable":
                    term = ReachTerm(label => label == ReachLabels.Unreachable);
                    return true;
                case "not-unreachable":
                    term = ReachTerm(label => label != ReachLabels.Unreachable);
                    return true;
                case "license-denied":
                    term = new Term(_ => false, licenseKind: LicensePolicyEvaluator.StatusDenied);
                    return true;
                case "license-unknown":
                    term = new Term(_ => false, licenseKind: LicensePolicyEvaluator.StatusUnknown);
                    return true;
            }

            return TryParseComparison(lower, out term, out error);
        }

        /// <summary>A term on the reachability label; false for a finding that has no verdict.</summary>
        private static Term ReachTerm(Func<string, bool> label) =>
            new(f => f.Reachability is { } r && label(r.Label), usesReachability: true);

        private static bool TryParseComparison(string lower, out Term? term, out string error)
        {
            term = null;
            error = string.Empty;

            int op = lower.IndexOf(">=", StringComparison.Ordinal);
            int opLength = 2;
            bool inclusive = true;

            if (op < 0)
            {
                op = lower.IndexOf('>', StringComparison.Ordinal);
                opLength = 1;
                inclusive = false;
            }

            if (op <= 0)
            {
                error = $"unknown term '{Shown(lower)}' (terms: any, kev, ransomware, direct, fixable, cvss>=N, epss>=P, severity>=LEVEL, reachable, possibly-reachable, reach-unknown, unreachable, not-unreachable)";
                return false;
            }

            string name = lower[..op].Trim();
            string value = lower[(op + opLength)..].Trim();

            switch (name)
            {
                case "cvss":
                    if (!TryNumber(value, 0, 10, out double cvss, out error))
                    {
                        error = $"cvss: {error}";
                        return false;
                    }

                    term = new Term(f => f.Signals.Cvss is { } c && Compare(c.BaseScore, cvss, inclusive));
                    return true;

                case "epss":
                    if (!TryNumber(value, 0, 1, out double epss, out error))
                    {
                        error = $"epss: {error}";
                        return false;
                    }

                    term = new Term(f => f.Signals.Epss is { } e && Compare(e.Probability, epss, inclusive));
                    return true;

                case "severity":
                    if (!inclusive)
                    {
                        error = "severity only supports '>=' (for example severity>=high)";
                        return false;
                    }

                    int level = BaselineRanker.SeverityRank(value);

                    if (level == 0)
                    {
                        error = $"severity: unknown level '{Shown(value)}' (low, moderate, medium, high, critical)";
                        return false;
                    }

                    term = new Term(f => BaselineRanker.SeverityRank(f.Severity) >= level);
                    return true;

                case "risk-mean":
                case "risk-p50":
                case "risk-p90":
                case "risk-p95":
                case "risk-cvar95":
                    if (!TryNumber(value, 0, 1_000_000, out double riskThreshold, out error))
                    {
                        error = $"{name}: {error}";
                        return false;
                    }

                    Func<FindingRisk, double> selector = name switch
                    {
                        "risk-mean" => r => r.Mean,
                        "risk-p50" => r => r.P50,
                        "risk-p90" => r => r.P90,
                        "risk-p95" => r => r.P95,
                        _ => r => r.Cvar95,
                    };

                    term = new Term(f => f.Risk is { } r && Compare(selector(r), riskThreshold, inclusive), usesRiskQuantiles: true);
                    return true;

                default:
                    error = $"unknown term '{Shown(lower)}' (terms: any, kev, ransomware, direct, fixable, cvss>=N, epss>=P, severity>=LEVEL, reachable, possibly-reachable, reach-unknown, unreachable, not-unreachable, risk-mean>=N, risk-p50>=N, risk-p90>=N, risk-p95>=N, risk-cvar95>=N)";
                    return false;
            }
        }

        /// <summary>Text echoed in an error message: control characters removed and length bounded.</summary>
        private static string Shown(string text) => SafeText.Clean(text, 60);

        private static bool Compare(double actual, double threshold, bool inclusive) =>
            inclusive ? actual >= threshold : actual > threshold;

        private static bool TryNumber(string text, double min, double max, out double value, out string error)
        {
            error = string.Empty;

            if (!double.TryParse(text, NumberStyles.Float, CultureInfo.InvariantCulture, out value)
                || !double.IsFinite(value)
                || value < min
                || value > max)
            {
                error = $"'{Shown(text)}' is not a number between {min.ToString(CultureInfo.InvariantCulture)} and {max.ToString(CultureInfo.InvariantCulture)}";
                return false;
            }

            return true;
        }
    }
}
