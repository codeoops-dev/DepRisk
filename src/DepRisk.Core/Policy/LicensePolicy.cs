using DepRisk.Core.Model;

namespace DepRisk.Core.Policy;

public sealed record LicenseFinding(
    string Package,
    string Version,
    string? License,
    string Status,
    string Reason,
    string Source);

public sealed record LicenseSummary(int Total, int Allowed, int Denied, int Unknown);

public sealed record LicenseResult(
    int SchemaVersion,
    ToolInfo Tool,
    string Ecosystem,
    IReadOnlyList<string> Allow,
    IReadOnlyList<string> Deny,
    bool FailOnUnknown,
    LicenseSummary Summary,
    IReadOnlyList<LicenseFinding> Packages)
{
    public const int CurrentSchemaVersion = 1;
}

/// <summary>
/// Deterministic, offline SPDX license policy evaluator (S68, ADR 0064).
/// Supports single SPDX identifiers and compound <c>OR</c> / <c>AND</c> expressions.
/// Unknown or missing licenses are never silently treated as allowed when <c>--fail-on-unknown</c> is enabled.
/// </summary>
public static class LicensePolicyEvaluator
{
    public const string StatusAllowed = "allowed";
    public const string StatusDenied = "denied";
    public const string StatusUnknown = "unknown";

    public static LicenseResult Evaluate(
        ToolInfo tool,
        string ecosystem,
        IEnumerable<(string Package, string Version, string? License, string Source)> items,
        IReadOnlyList<string> allow,
        IReadOnlyList<string> deny,
        bool failOnUnknown)
    {
        ArgumentNullException.ThrowIfNull(tool);
        ArgumentNullException.ThrowIfNull(items);

        HashSet<string> allowSet = allow
            .Where(s => !string.IsNullOrWhiteSpace(s))
            .Select(s => s.Trim())
            .ToHashSet(StringComparer.OrdinalIgnoreCase);

        HashSet<string> denySet = deny
            .Where(s => !string.IsNullOrWhiteSpace(s))
            .Select(s => s.Trim())
            .ToHashSet(StringComparer.OrdinalIgnoreCase);

        List<LicenseFinding> findings = [];

        foreach ((string pkg, string ver, string? rawLicense, string source) in items
            .OrderBy(i => i.Package, StringComparer.OrdinalIgnoreCase)
            .ThenBy(i => i.Version, StringComparer.Ordinal))
        {
            string? license = NormalizeLicense(rawLicense);
            (string status, string reason) = Classify(license, allowSet, denySet);
            findings.Add(new LicenseFinding(pkg, ver, license, status, reason, source));
        }

        LicenseSummary summary = new(
            findings.Count,
            findings.Count(f => f.Status == StatusAllowed),
            findings.Count(f => f.Status == StatusDenied),
            findings.Count(f => f.Status == StatusUnknown));

        return new LicenseResult(
            LicenseResult.CurrentSchemaVersion,
            tool,
            ecosystem,
            allowSet.OrderBy(s => s, StringComparer.OrdinalIgnoreCase).ToList(),
            denySet.OrderBy(s => s, StringComparer.OrdinalIgnoreCase).ToList(),
            failOnUnknown,
            summary,
            findings);
    }

    public static bool GateFailed(LicenseResult result) =>
        result.Summary.Denied > 0 || (result.FailOnUnknown && result.Summary.Unknown > 0);

    public static string? NormalizeLicense(string? raw)
    {
        if (string.IsNullOrWhiteSpace(raw))
        {
            return null;
        }

        string trimmed = raw.Trim();

        if (trimmed.Equals("NONE", StringComparison.OrdinalIgnoreCase)
            || trimmed.Equals("NOASSERTION", StringComparison.OrdinalIgnoreCase)
            || trimmed.Equals("UNKNOWN", StringComparison.OrdinalIgnoreCase)
            || trimmed.Equals("UNLICENSED", StringComparison.OrdinalIgnoreCase))
        {
            return null;
        }

        return trimmed;
    }

    private static (string Status, string Reason) Classify(string? license, HashSet<string> allow, HashSet<string> deny)
    {
        if (license is null)
        {
            return (StatusUnknown, "no SPDX license metadata found offline");
        }

        // Split top-level OR branches: if ANY branch is permissible, the OR expression is permissible.
        List<List<string>> orBranches = ParseSpdxDisjunction(license);

        if (orBranches.Count == 0)
        {
            return (StatusUnknown, "unrecognized SPDX expression");
        }

        bool anyBranchAcceptable = false;
        string? denyReason = null;

        foreach (List<string> andTerms in orBranches)
        {
            string? deniedTerm = andTerms.FirstOrDefault(deny.Contains);

            if (deniedTerm is not null)
            {
                denyReason ??= $"matches denied license '{deniedTerm}'";
                continue;
            }

            if (allow.Count > 0)
            {
                string? disallowed = andTerms.FirstOrDefault(t => !allow.Contains(t));

                if (disallowed is not null)
                {
                    denyReason ??= $"'{disallowed}' is not in allow list";
                    continue;
                }
            }

            anyBranchAcceptable = true;
            break;
        }

        if (anyBranchAcceptable)
        {
            return (StatusAllowed, allow.Count > 0 ? "matches allow list" : "not denied");
        }

        return (StatusDenied, denyReason ?? "denied by license policy");
    }

    private static List<List<string>> ParseSpdxDisjunction(string expression)
    {
        string cleaned = expression.Replace("(", " ", StringComparison.Ordinal).Replace(")", " ", StringComparison.Ordinal);
        List<List<string>> branches = [];

        foreach (string orPart in cleaned.Split(" OR ", StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries))
        {
            List<string> terms = orPart
                .Split(" AND ", StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries)
                .Where(t => t.Length > 0)
                .ToList();

            if (terms.Count > 0)
            {
                branches.Add(terms);
            }
        }

        return branches;
    }
}
