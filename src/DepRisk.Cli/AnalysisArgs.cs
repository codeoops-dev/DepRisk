using DepRisk.Core;
using DepRisk.Core.Risk;
using DepRisk.Data;
using DepRisk.Data.Config;
using DepRisk.Data.Risk;

namespace DepRisk.Cli;

/// <summary>
/// The options that describe an analysis (what <c>rank</c> computes), for the commands that explain or export it:
/// <c>--advisories</c>, <c>--epss</c>, <c>--kev</c>, <c>--ecosystem</c>, <c>--strict</c>, <c>--config</c>, <c>--no-config</c>,
/// the reachability options, and the risk model options.
/// </summary>
internal sealed class AnalysisArgs
{
    private string? _advisories;
    private string? _epss;
    private string? _kev;
    private Ecosystem? _ecosystem;
    private bool _ecosystemSet;
    private string _model = "baseline";
    private bool _modelSet;
    private readonly RiskOptionArgs _risk = new(5000);

    public ConfigArgs Config { get; } = new();

    public ReachArgs Reach { get; } = new();

    public bool Strict { get; private set; }

    public bool TryRead(string[] args, ref int index, string arg, string commandName)
    {
        if (Config.TryRead(args, ref index, arg))
        {
            return true;
        }

        if (Reach.TryRead(args, ref index, arg))
        {
            return true;
        }

        if (_risk.TryRead(args, ref index, arg))
        {
            return true;
        }

        if (OptionValue.TryValue(args, ref index, arg, "--advisories", "-a", out string? value))
        {
            _advisories = value;
        }
        else if (OptionValue.TryValue(args, ref index, arg, "--epss", null, out value))
        {
            _epss = value;
        }
        else if (OptionValue.TryValue(args, ref index, arg, "--kev", null, out value))
        {
            _kev = value;
        }
        else if (OptionValue.TryValue(args, ref index, arg, EcosystemOption.Name, null, out value))
        {
            _ecosystem = EcosystemOption.Parse(value!, commandName);
            _ecosystemSet = true;
        }
        else if (OptionValue.TryValue(args, ref index, arg, "--model", null, out value))
        {
            _model = value!;
            _modelSet = true;
        }
        else if (arg == "--strict")
        {
            Strict = true;
        }
        else
        {
            return false;
        }

        return true;
    }

    /// <summary>Loads <c>deprisk.toml</c> (if enabled) and fills in any options not passed on the command line (ADR 0035).</summary>
    public LoadedConfig? LoadAndApplyConfig(CliContext context)
    {
        LoadedConfig? loaded = Config.Load(context);

        if (loaded is null)
        {
            return null;
        }

        _advisories ??= loaded.ResolvePath(loaded.Config.Data.Advisories);
        _epss ??= loaded.ResolvePath(loaded.Config.Data.Epss);
        _kev ??= loaded.ResolvePath(loaded.Config.Data.Kev);

        if (!_ecosystemSet && loaded.Config.Project.EcosystemSet)
        {
            _ecosystem = loaded.Config.Project.Ecosystem;
        }

        if (!Strict && loaded.Config.Project.Strict == true)
        {
            Strict = true;
        }

        if (!_modelSet && loaded.Config.Risk.Model is not null)
        {
            _model = loaded.Config.Risk.Model;
        }

        Reach.ApplyConfig(loaded);
        _risk.ApplyConfig(loaded);
        return loaded;
    }

    /// <summary>Checks that <c>--advisories</c> was given. A command that wants its own wording for the error passes it as <paramref name="message"/>.</summary>
    public void RequireAdvisories(string commandName, string? message = null)
    {
        if (_advisories is null)
        {
            throw new InvalidInputException(message ?? $"'{commandName}' needs advisory data: pass --advisories <directory | .zip | .json> (OSV format), as for 'match'.");
        }
    }

    public RankPipelineOptions ToPipelineOptions(string commandName, string scanPath, CliContext context)
    {
        RequireAdvisories(commandName);
        string advisoriesOption = _advisories!;

        Reach.Validate(commandName, symbolsRequired: false);

        if (_model is not ("baseline" or "risk"))
        {
            throw new InvalidInputException($"--model must be 'baseline' (the reference ordering) or 'risk' (the uncertainty model), not '{TerminalText.Safe(_model, 40)}'.");
        }

        if (_model == "baseline" && _risk.AnyGiven)
        {
            throw new InvalidInputException($"'{commandName}': --samples, --seed, --rank-by, and --risk-params only apply with --model risk.");
        }

        RiskRequest? risk = null;

        if (_model == "risk")
        {
            _risk.Validate();
            risk = _risk.Build(context);
        }

        string advisories = Path.GetFullPath(advisoriesOption, context.WorkingDirectory);

        return new RankPipelineOptions(
            scanPath,
            advisories,
            _epss is null ? null : Path.GetFullPath(_epss, context.WorkingDirectory),
            _kev is null ? null : Path.GetFullPath(_kev, context.WorkingDirectory),
            _ecosystem,
            Strict,
            Reach.Symbols is null ? null : Reach.ToOptions(scanPath, advisories, _ecosystem, Strict, context),
            risk);
    }
}
