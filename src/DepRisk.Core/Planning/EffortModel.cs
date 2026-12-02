using System.Globalization;
using System.Text.RegularExpressions;
using DepRisk.Core.Model;
using DepRisk.Core.Versioning;

namespace DepRisk.Core.Planning;

/// <summary>Change class of a dependency version transition (ADR 0040, docs/method.md section 5).</summary>
public static class SemverChangeClass
{
    public const string None = "none";
    public const string Patch = "patch";
    public const string Minor = "minor";
    public const string Major = "major";
    public const string Prerelease = "prerelease";
    public const string Downgrade = "downgrade";

    public static readonly IReadOnlyList<string> ChangeClasses = [Patch, Minor, Major, Prerelease, Downgrade];

    public static string Classify(NuGetVersion from, NuGetVersion to)
    {
        int cmp = to.CompareTo(from);

        if (cmp == 0)
        {
            return None;
        }

        if (cmp < 0)
        {
            return Downgrade;
        }

        if (to.IsPrerelease)
        {
            return Prerelease;
        }

        if (to.Major > from.Major)
        {
            return Major;
        }

        if (to.Minor > from.Minor)
        {
            return Minor;
        }

        return Patch;
    }
}

/// <summary>
/// Parses human-friendly effort budgets into integer minutes (<c>1h = 60</c>) for exact integer arithmetic in planning and
/// the Ada/SPARK verification kernel (ADR 0003, ADR 0040).
/// </summary>
public static partial class EffortBudget
{
    public const int MinMinutes = 1;
    public const int MaxMinutes = 10_000 * 60;

    public static bool TryParse(string? text, out int minutes)
    {
        minutes = 0;

        if (string.IsNullOrWhiteSpace(text))
        {
            return false;
        }

        string s = text.Trim().ToLowerInvariant();

        if (int.TryParse(s, NumberStyles.None, CultureInfo.InvariantCulture, out int plain))
        {
            return Accept(plain, out minutes);
        }

        Match hm = HoursAndMinutes().Match(s);

        if (hm.Success)
        {
            if (!int.TryParse(hm.Groups[1].Value, NumberStyles.None, CultureInfo.InvariantCulture, out int h)
                || !int.TryParse(hm.Groups[2].Value, NumberStyles.None, CultureInfo.InvariantCulture, out int m)
                || h > 10_000 || m >= 60)
            {
                return false;
            }

            return Accept(h * 60 + m, out minutes);
        }

        Match hours = HoursOnly().Match(s);

        if (hours.Success)
        {
            if (!double.TryParse(hours.Groups[1].Value, NumberStyles.AllowDecimalPoint, CultureInfo.InvariantCulture, out double h)
                || !double.IsFinite(h) || h <= 0 || h > 10_000)
            {
                return false;
            }

            int rounded = (int)Math.Round(h * 60.0, MidpointRounding.AwayFromZero);
            return Accept(rounded, out minutes);
        }

        Match mins = MinutesOnly().Match(s);

        if (mins.Success && int.TryParse(mins.Groups[1].Value, NumberStyles.None, CultureInfo.InvariantCulture, out int mv))
        {
            return Accept(mv, out minutes);
        }

        return false;
    }

    public static string Format(int minutes)
    {
        if (minutes % 60 == 0)
        {
            return $"{minutes / 60}h";
        }

        return minutes >= 60 ? $"{minutes / 60}h{minutes % 60}m" : $"{minutes}m";
    }

    private static bool Accept(int candidate, out int minutes)
    {
        if (candidate < MinMinutes || candidate > MaxMinutes)
        {
            minutes = 0;
            return false;
        }

        minutes = candidate;
        return true;
    }

    [GeneratedRegex(@"^(\d+)h(\d+)m$")]
    private static partial Regex HoursAndMinutes();

    [GeneratedRegex(@"^(\d+(?:\.\d+)?)h$")]
    private static partial Regex HoursOnly();

    [GeneratedRegex(@"^(\d+)m$")]
    private static partial Regex MinutesOnly();
}

/// <summary>
/// Uncalibrated default effort cost model in integer minutes (ADR 0040, docs/method.md section 5).
/// </summary>
public static class EffortModel
{
    public const string UncalibratedLabel = "uncalibrated-defaults";

    public static int BaseMinutes(string changeClass) => changeClass switch
    {
        SemverChangeClass.None => 0,
        SemverChangeClass.Patch => 30,
        SemverChangeClass.Minor => 90,
        SemverChangeClass.Prerelease => 120,
        SemverChangeClass.Downgrade => 240,
        SemverChangeClass.Major => 360,
        _ => throw new ArgumentOutOfRangeException(nameof(changeClass), changeClass, "unknown change class"),
    };

    public static int DefaultUseMinutes(string changeClass) => changeClass switch
    {
        SemverChangeClass.None => 0,
        SemverChangeClass.Patch => 0,
        SemverChangeClass.Minor => 30,
        SemverChangeClass.Prerelease => 60,
        SemverChangeClass.Downgrade => 60,
        SemverChangeClass.Major => 120,
        _ => throw new ArgumentOutOfRangeException(nameof(changeClass), changeClass, "unknown change class"),
    };

    public static int CostMinutes(NuGetVersion from, NuGetVersion to, int? useMinutesOverride = null)
    {
        string cls = SemverChangeClass.Classify(from, to);

        if (cls == SemverChangeClass.None)
        {
            return 0;
        }

        int use = useMinutesOverride ?? DefaultUseMinutes(cls);
        return checked(BaseMinutes(cls) + Math.Max(0, use));
    }
}

public sealed record PlanSolverInfo(string Name, string Version);

public sealed record PlanInputDigests(string ScanDigest, string AdvisoriesDigest, string CatalogDigest, string PolicyDigest);

public sealed record PlanParameters(int BudgetMinutes, int Samples, string Seed, double RiskAversion, double CvarAlpha);

public sealed record PlanPackageChange(string Package, string From, string To, string ChangeClass, int CostMinutes);

public sealed record PlanSummary(int PackagesChanged, int TotalCostMinutes, int BudgetMinutes, int AdvisoriesBefore, int AdvisoriesFixed);

/// <summary>A remediation plan conforming to <c>schemas/plan.v1.schema.json</c> (ADR 0040).</summary>
public sealed record RemediationPlan(
    int SchemaVersion,
    ToolInfo Tool,
    string Ecosystem,
    PlanSolverInfo Solver,
    string EffortCalibration,
    PlanInputDigests Inputs,
    PlanParameters Parameters,
    IReadOnlyList<PlanPackageChange> Changes,
    IReadOnlyList<string> ClaimedFixed,
    PlanSummary Summary)
{
    public const int CurrentSchemaVersion = 1;
}
