using DepRisk.Core.Planning;
using DepRisk.Core.Policy;
using DepRisk.Core.Reach;
using DepRisk.Core.Risk;

namespace DepRisk.Core.Config;

/// <summary>
/// Parsed and validated <c>deprisk.toml</c> configuration (ADR 0035). All sections are validated on load so misconfiguration is
/// never hidden; command-line options always override values from this file.
/// </summary>
public sealed record DepRiskConfig(
    ProjectConfig Project,
    DataConfig Data,
    ReachConfig Reach,
    RiskConfig Risk,
    PolicyConfig Policy,
    VexConfig Vex,
    PlanConfig Plan)
{
    public static DepRiskConfig Empty { get; } = new(
        new ProjectConfig(null, false, null),
        new DataConfig(null, null, null, null),
        new ReachConfig(null, null, null, null),
        new RiskConfig(null, null, null, null, null),
        new PolicyConfig(null, null, null, null, null),
        new VexConfig(null, null, null),
        new PlanConfig(null, null, null, null, null));

    private static readonly string[] EntrypointModes = ["auto", "public-api", "none"];
    private static readonly string[] PlanSolvers = ["greedy", "highs", "cbc"];

    public static DepRiskConfig Parse(string text, string sourceName = "deprisk.toml")
    {
        TomlDocument doc = StrictToml.Parse(text, sourceName);

        foreach (TomlEntry entry in doc.Root.Entries.Values)
        {
            throw Error(sourceName, entry.LineNumber, $"top-level key '{SafeText.Clean(entry.Key, 40)}' is not allowed; place keys inside a [section].");
        }

        ProjectConfig project = Empty.Project;
        DataConfig data = Empty.Data;
        ReachConfig reach = Empty.Reach;
        RiskConfig risk = Empty.Risk;
        PolicyConfig policy = Empty.Policy;
        VexConfig vex = Empty.Vex;
        PlanConfig plan = Empty.Plan;

        foreach (TomlTable table in doc.Tables.Values)
        {
            if (table.Name.Length == 0)
            {
                continue;
            }

            switch (table.Name)
            {
                case "project":
                    project = ParseProject(table, sourceName);
                    break;
                case "data":
                    data = ParseData(table, sourceName);
                    break;
                case "reach":
                    reach = ParseReach(table, sourceName);
                    break;
                case "risk":
                    risk = ParseRisk(table, sourceName);
                    break;
                case "policy":
                    policy = ParsePolicy(table, sourceName);
                    break;
                case "vex":
                    vex = ParseVex(table, sourceName);
                    break;
                case "plan":
                    plan = ParsePlan(table, sourceName);
                    break;
                default:
                    throw Error(sourceName, table.LineNumber, $"unknown section '[{SafeText.Clean(table.Name, 40)}]'.");
            }
        }

        return new DepRiskConfig(project, data, reach, risk, policy, vex, plan);
    }

    private static ProjectConfig ParseProject(TomlTable table, string sourceName)
    {
        Ecosystem? ecosystem = null;
        bool ecosystemSet = false;
        bool? strict = null;

        foreach (TomlEntry entry in table.Entries.Values)
        {
            switch (entry.Key)
            {
                case "ecosystem":
                {
                    string val = RequireString(entry, sourceName);
                    ecosystemSet = true;
                    ecosystem = val.ToLowerInvariant() switch
                    {
                        "auto" => null,
                        "nuget" => Ecosystem.NuGet,
                        "npm" => Ecosystem.Npm,
                        "pypi" => Ecosystem.PyPI,
                        "cargo" => Ecosystem.Cargo,
                        "go" => Ecosystem.Go,
                        "maven" => Ecosystem.Maven,
                        "composer" => Ecosystem.Composer,
                        _ => throw Error(sourceName, entry.LineNumber, $"project.ecosystem must be 'auto', 'nuget', 'npm', 'pypi', 'cargo', 'go', 'maven', or 'composer', not '{SafeText.Clean(val, 40)}'."),
                    };
                    break;
                }

                case "strict":
                    strict = RequireBool(entry, sourceName);
                    break;

                default:
                    throw UnknownKey(sourceName, table.Name, entry);
            }
        }

        return new ProjectConfig(ecosystem, ecosystemSet, strict);
    }

    private static DataConfig ParseData(TomlTable table, string sourceName)
    {
        string? advisories = null;
        string? epss = null;
        string? kev = null;
        string? symbols = null;

        foreach (TomlEntry entry in table.Entries.Values)
        {
            switch (entry.Key)
            {
                case "advisories":
                    advisories = RequireNonEmptyString(entry, sourceName);
                    break;
                case "epss":
                    epss = RequireNonEmptyString(entry, sourceName);
                    break;
                case "kev":
                    kev = RequireNonEmptyString(entry, sourceName);
                    break;
                case "symbols":
                    symbols = RequireNonEmptyString(entry, sourceName);
                    break;
                default:
                    throw UnknownKey(sourceName, table.Name, entry);
            }
        }

        return new DataConfig(advisories, epss, kev, symbols);
    }

    private static ReachConfig ParseReach(TomlTable table, string sourceName)
    {
        string? source = null;
        string? mode = null;
        List<string>? entrypoints = null;
        int? timeoutSeconds = null;

        foreach (TomlEntry entry in table.Entries.Values)
        {
            switch (entry.Key)
            {
                case "source":
                    source = RequireNonEmptyString(entry, sourceName);
                    break;

                case "entrypoints_mode":
                {
                    string val = RequireString(entry, sourceName);

                    if (!EntrypointModes.Contains(val, StringComparer.Ordinal))
                    {
                        throw Error(sourceName, entry.LineNumber, $"reach.entrypoints_mode must be one of: {string.Join(", ", EntrypointModes)}.");
                    }

                    mode = val;
                    break;
                }

                case "entrypoints":
                {
                    TomlArray arr = RequireArray(entry, sourceName);
                    entrypoints = new List<string>(arr.Items.Count);

                    foreach (TomlValue item in arr.Items)
                    {
                        if (item is not TomlString s || string.IsNullOrWhiteSpace(s.Value))
                        {
                            throw Error(sourceName, item.LineNumber, "reach.entrypoints must contain non-empty strings.");
                        }

                        bool csharp = SymbolSyntax.IsValid(s.Value) && !s.Value.EndsWith(".#ctor", StringComparison.Ordinal);

                        if (!csharp && !SymbolSyntax.IsValidJsFunctionId(s.Value))
                        {
                            throw Error(sourceName, item.LineNumber, $"reach.entrypoints entry '{SafeText.Clean(s.Value, 80)}' is not a valid C# or JS/TS entry point name.");
                        }

                        entrypoints.Add(s.Value);
                    }

                    break;
                }

                case "timeout_seconds":
                {
                    TomlInteger integer = RequireInteger(entry, sourceName);

                    if (!integer.TryGetInt32(out int seconds) || seconds < 1 || seconds > 3600)
                    {
                        throw Error(sourceName, entry.LineNumber, "reach.timeout_seconds must be a whole number from 1 to 3600.");
                    }

                    timeoutSeconds = seconds;
                    break;
                }

                case "analyzer":
                    throw Error(sourceName, entry.LineNumber, "reach.analyzer cannot be set in deprisk.toml for security reasons; pass --analyzer or set DEPRISK_REACH.");

                default:
                    throw UnknownKey(sourceName, table.Name, entry);
            }
        }

        return new ReachConfig(source, mode, entrypoints, timeoutSeconds);
    }

    private static RiskConfig ParseRisk(TomlTable table, string sourceName)
    {
        string? model = null;
        int? samples = null;
        ulong? seed = null;
        string? rankBy = null;
        string? parametersPath = null;

        foreach (TomlEntry entry in table.Entries.Values)
        {
            switch (entry.Key)
            {
                case "model":
                {
                    string val = RequireString(entry, sourceName);

                    if (val is not ("baseline" or "risk"))
                    {
                        throw Error(sourceName, entry.LineNumber, $"risk.model must be 'baseline' or 'risk', not '{SafeText.Clean(val, 40)}'.");
                    }

                    model = val;
                    break;
                }

                case "samples":
                {
                    TomlInteger integer = RequireInteger(entry, sourceName);

                    if (!integer.TryGetInt32(out int n) || n < RiskModel.MinSamples || n > RiskModel.MaxSamples)
                    {
                        throw Error(sourceName, entry.LineNumber, $"risk.samples must be a whole number from {RiskModel.MinSamples} to {RiskModel.MaxSamples}.");
                    }

                    samples = n;
                    break;
                }

                case "seed":
                {
                    TomlInteger integer = RequireInteger(entry, sourceName);

                    if (!integer.TryGetUInt64(out ulong s))
                    {
                        throw Error(sourceName, entry.LineNumber, "risk.seed must be a whole number from 0 to 18446744073709551615.");
                    }

                    seed = s;
                    break;
                }

                case "rank_by":
                {
                    string val = RequireString(entry, sourceName);
                    rankBy = RiskRanker.NormalizeStatistic(val)
                        ?? throw Error(sourceName, entry.LineNumber, $"risk.rank_by must be one of: {string.Join(", ", RiskRanker.Statistics)} (cvar is accepted for cvar95).");
                    break;
                }

                case "params":
                    parametersPath = RequireNonEmptyString(entry, sourceName);
                    break;

                default:
                    throw UnknownKey(sourceName, table.Name, entry);
            }
        }

        return new RiskConfig(model, samples, seed, rankBy, parametersPath);
    }

    private static PolicyConfig ParsePolicy(TomlTable table, string sourceName)
    {
        string? failOn = null;
        string? symbolsFailOn = null;
        int? dataFreshnessDays = null;
        bool? onlyNew = null;
        IReadOnlyList<string>? licenseAllow = null;
        IReadOnlyList<string>? licenseDeny = null;

        foreach (TomlEntry entry in table.Entries.Values)
        {
            switch (entry.Key)
            {
                case "fail_on":
                {
                    string val = RequireNonEmptyString(entry, sourceName);

                    if (!PolicyExpression.TryParse(val, out _, out string policyError))
                    {
                        throw Error(sourceName, entry.LineNumber, $"policy.fail_on: {policyError}");
                    }

                    failOn = val;
                    break;
                }

                case "symbols_fail_on":
                {
                    string val = RequireNonEmptyString(entry, sourceName);

                    try
                    {
                        SymbolCheck.ParseGate(val);
                    }
                    catch (InvalidInputException ex)
                    {
                        throw Error(sourceName, entry.LineNumber, $"policy.symbols_fail_on: {ex.Message}");
                    }

                    symbolsFailOn = val;
                    break;
                }

                case "data_freshness_days":
                {
                    TomlInteger integer = RequireInteger(entry, sourceName);

                    if (!integer.TryGetInt32(out int days) || days < DataFreshness.MinDays || days > DataFreshness.MaxDays)
                    {
                        throw Error(sourceName, entry.LineNumber, $"policy.data_freshness_days must be a whole number from {DataFreshness.MinDays} to {DataFreshness.MaxDays}.");
                    }

                    dataFreshnessDays = days;
                    break;
                }

                case "only_new":
                    onlyNew = RequireBool(entry, sourceName);
                    break;

                case "license_allow":
                    licenseAllow = RequireStringList(entry, sourceName, "policy.license_allow");
                    break;

                case "license_deny":
                    licenseDeny = RequireStringList(entry, sourceName, "policy.license_deny");
                    break;

                default:
                    throw UnknownKey(sourceName, table.Name, entry);
            }
        }

        return new PolicyConfig(failOn, symbolsFailOn, dataFreshnessDays, onlyNew, licenseAllow, licenseDeny);
    }

    private static PlanConfig ParsePlan(TomlTable table, string sourceName)
    {
        int? budgetMinutes = null;
        string? solver = null;
        IReadOnlyList<string>? pin = null;
        IReadOnlyList<string>? noMajor = null;
        string? catalog = null;

        foreach (TomlEntry entry in table.Entries.Values)
        {
            switch (entry.Key)
            {
                case "budget":
                {
                    string val = RequireNonEmptyString(entry, sourceName);

                    if (!EffortBudget.TryParse(val, out int minutes))
                    {
                        throw Error(sourceName, entry.LineNumber, $"plan.budget '{SafeText.Clean(val, 40)}' is invalid (examples: \"6h\", \"90m\", \"2h30m\").");
                    }

                    budgetMinutes = minutes;
                    break;
                }

                case "solver":
                {
                    string val = RequireNonEmptyString(entry, sourceName);

                    if (!PlanSolvers.Contains(val, StringComparer.Ordinal))
                    {
                        throw Error(sourceName, entry.LineNumber, $"plan.solver must be one of: {string.Join(", ", PlanSolvers)}.");
                    }

                    solver = val;
                    break;
                }

                case "pin":
                    pin = RequireStringList(entry, sourceName, "plan.pin");
                    break;

                case "no_major":
                    noMajor = RequireStringList(entry, sourceName, "plan.no_major");
                    break;

                case "catalog":
                    catalog = RequireNonEmptyString(entry, sourceName);
                    break;

                default:
                    throw UnknownKey(sourceName, table.Name, entry);
            }
        }

        return new PlanConfig(budgetMinutes, solver, pin, noMajor, catalog);
    }

    private static List<string> RequireStringList(TomlEntry entry, string sourceName, string label)
    {
        TomlArray arr = RequireArray(entry, sourceName);
        List<string> list = new(arr.Items.Count);

        foreach (TomlValue item in arr.Items)
        {
            if (item is not TomlString s || string.IsNullOrWhiteSpace(s.Value))
            {
                throw Error(sourceName, item.LineNumber, $"{label} must contain non-empty strings.");
            }

            list.Add(s.Value);
        }

        return list;
    }

    private static VexConfig ParseVex(TomlTable table, string sourceName)
    {
        string? product = null;
        string? author = null;
        string? role = null;

        foreach (TomlEntry entry in table.Entries.Values)
        {
            switch (entry.Key)
            {
                case "product":
                    product = RequireNonEmptyString(entry, sourceName);
                    break;
                case "author":
                    author = RequireNonEmptyString(entry, sourceName);
                    break;
                case "role":
                    role = RequireNonEmptyString(entry, sourceName);
                    break;
                case "key":
                case "key_file":
                case "passphrase":
                    throw Error(sourceName, entry.LineNumber, $"vex.{entry.Key} cannot be set in deprisk.toml for security reasons; pass --key on the command line.");
                default:
                    throw UnknownKey(sourceName, table.Name, entry);
            }
        }

        return new VexConfig(product, author, role);
    }

    private static string RequireString(TomlEntry entry, string sourceName) =>
        entry.Value is TomlString s
            ? s.Value
            : throw Error(sourceName, entry.LineNumber, $"key '{SafeText.Clean(entry.Key, 40)}' must be a string.");

    private static string RequireNonEmptyString(TomlEntry entry, string sourceName)
    {
        string value = RequireString(entry, sourceName);

        if (string.IsNullOrWhiteSpace(value))
        {
            throw Error(sourceName, entry.LineNumber, $"key '{SafeText.Clean(entry.Key, 40)}' must not be empty.");
        }

        return value;
    }

    private static bool RequireBool(TomlEntry entry, string sourceName) =>
        entry.Value is TomlBoolean b
            ? b.Value
            : throw Error(sourceName, entry.LineNumber, $"key '{SafeText.Clean(entry.Key, 40)}' must be a boolean (true or false).");

    private static TomlInteger RequireInteger(TomlEntry entry, string sourceName) =>
        entry.Value is TomlInteger i
            ? i
            : throw Error(sourceName, entry.LineNumber, $"key '{SafeText.Clean(entry.Key, 40)}' must be an integer.");

    private static TomlArray RequireArray(TomlEntry entry, string sourceName) =>
        entry.Value is TomlArray a
            ? a
            : throw Error(sourceName, entry.LineNumber, $"key '{SafeText.Clean(entry.Key, 40)}' must be an array.");

    private static InvalidInputException UnknownKey(string sourceName, string section, TomlEntry entry) =>
        Error(sourceName, entry.LineNumber, $"unknown key '{SafeText.Clean(entry.Key, 40)}' in section '[{section}]'.");

    private static InvalidInputException Error(string sourceName, int lineNo, string message) =>
        new($"{sourceName}:{lineNo}: {message}");
}

public sealed record ProjectConfig(Ecosystem? Ecosystem, bool EcosystemSet, bool? Strict);

public sealed record DataConfig(string? Advisories, string? Epss, string? Kev, string? Symbols);

public sealed record ReachConfig(string? Source, string? EntrypointsMode, IReadOnlyList<string>? Entrypoints, int? TimeoutSeconds);

public sealed record RiskConfig(string? Model, int? Samples, ulong? Seed, string? RankBy, string? Params);

public sealed record PolicyConfig(
    string? FailOn,
    string? SymbolsFailOn,
    int? DataFreshnessDays,
    bool? OnlyNew,
    IReadOnlyList<string>? LicenseAllow,
    IReadOnlyList<string>? LicenseDeny = null);

public sealed record VexConfig(string? Product, string? Author, string? Role);

public sealed record PlanConfig(int? BudgetMinutes, string? Solver, IReadOnlyList<string>? Pin, IReadOnlyList<string>? NoMajor, string? Catalog);
