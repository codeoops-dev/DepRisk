using DepRisk.Core;
using DepRisk.Core.Reach;
using DepRisk.Data.Config;
using DepRisk.Data.Reach;

namespace DepRisk.Cli;

/// <summary>
/// The reachability options shared by <c>reach</c>, <c>rank</c>, and <c>ci</c>: <c>--symbols</c>, <c>--source</c>, <c>--analyzer</c>,
/// <c>--entrypoints</c>, <c>--entrypoint</c> (repeatable), <c>--timeout</c>.
/// </summary>
internal sealed class ReachArgs
{
    private const int DefaultTimeoutSeconds = 300;
    private const int MaxTimeoutSeconds = 3600;
    private static readonly string[] EntrypointModes = ["auto", "public-api", "none"];

    private bool _modeSet;
    private bool _timeoutSet;

    public string? Symbols { get; private set; }

    public string? Source { get; private set; }

    public string? Analyzer { get; private set; }

    public string Mode { get; private set; } = "auto";

    public List<string> ExplicitEntrypoints { get; } = [];

    public int TimeoutSeconds { get; private set; } = DefaultTimeoutSeconds;

    /// <summary>True if any reachability option was given (they all need <c>--symbols</c>).</summary>
    public bool AnyGiven { get; private set; }

    /// <summary>Reads the option at <paramref name="index"/> if it is a reachability option; returns whether it was.</summary>
    public bool TryRead(string[] args, ref int index, string arg)
    {
        if (OptionValue.TryValue(args, ref index, arg, "--symbols", "-s", out string? value))
        {
            Symbols = value;
        }
        else if (OptionValue.TryValue(args, ref index, arg, "--source", null, out value))
        {
            Source = value;
        }
        else if (OptionValue.TryValue(args, ref index, arg, "--analyzer", null, out value))
        {
            Analyzer = value;
        }
        else if (OptionValue.TryValue(args, ref index, arg, "--entrypoints", null, out value))
        {
            Mode = value!;
            _modeSet = true;
        }
        else if (OptionValue.TryValue(args, ref index, arg, "--entrypoint", null, out value))
        {
            ExplicitEntrypoints.Add(value!);
        }
        else if (OptionValue.TryValue(args, ref index, arg, "--timeout", null, out value))
        {
            if (!OptionNumber.TryInt(value, out int seconds) || seconds < 1 || seconds > MaxTimeoutSeconds)
            {
                throw new InvalidInputException($"--timeout must be a whole number of seconds from 1 to {MaxTimeoutSeconds}.");
            }

            TimeoutSeconds = seconds;
            _timeoutSet = true;
        }
        else
        {
            return false;
        }

        AnyGiven = true;
        return true;
    }

    /// <summary>Applies defaults from <c>deprisk.toml</c> for options not passed on the command line (ADR 0035).</summary>
    public void ApplyConfig(LoadedConfig? loaded)
    {
        if (loaded is null)
        {
            return;
        }

        Symbols ??= loaded.ResolvePath(loaded.Config.Data.Symbols);
        Source ??= loaded.ResolvePath(loaded.Config.Reach.Source);

        if (!_modeSet && loaded.Config.Reach.EntrypointsMode is not null)
        {
            Mode = loaded.Config.Reach.EntrypointsMode;
        }

        if (ExplicitEntrypoints.Count == 0 && loaded.Config.Reach.Entrypoints is { Count: > 0 } fromConfig)
        {
            ExplicitEntrypoints.AddRange(fromConfig);
        }

        if (!_timeoutSet && loaded.Config.Reach.TimeoutSeconds is { } timeout)
        {
            TimeoutSeconds = timeout;
        }
    }

    /// <summary>Checks the values. <paramref name="symbolsRequired"/> is true for <c>reach</c>; elsewhere the options are optional but depend on <c>--symbols</c>.</summary>
    public void Validate(string commandName, bool symbolsRequired)
    {
        if (!EntrypointModes.Contains(Mode, StringComparer.Ordinal))
        {
            throw new InvalidInputException($"--entrypoints must be one of: {string.Join(", ", EntrypointModes)}.");
        }

        foreach (string name in ExplicitEntrypoints)
        {
            // Which form is right depends on the ecosystem, which is known once the project is read; the service checks that.
            bool csharp = SymbolSyntax.IsValid(name) && !name.EndsWith(".#ctor", StringComparison.Ordinal);

            if (!csharp && !SymbolSyntax.IsValidJsFunctionId(name))
            {
                throw new InvalidInputException(
                    $"--entrypoint '{SafeText.Clean(name, 80)}' is not an entry point name (C#: Namespace.Type.Method or Namespace.Type.*; JavaScript and TypeScript: path/to/file.js::name or path/to/file.js::*).");
            }
        }

        if (Symbols is null && symbolsRequired)
        {
            throw new InvalidInputException(
                $"'{commandName}' needs symbol maps: pass --symbols <file | directory> (docs/symbol-maps.md). OSV has no symbol data for NuGet or npm, "
                + "so the symbols through which a flaw is reached must come from a symbol map.");
        }

        if (Symbols is null && AnyGiven)
        {
            throw new InvalidInputException(
                $"'{commandName}': --source, --analyzer, --entrypoints, --entrypoint, and --timeout only apply together with --symbols.");
        }
    }

    public ReachOptions ToOptions(string scanPath, string advisoriesPath, Ecosystem? ecosystem, bool strict, CliContext context) =>
        new(
            scanPath,
            advisoriesPath,
            Path.GetFullPath(Symbols!, context.WorkingDirectory),
            Source,
            ecosystem,
            strict,
            Mode,
            ExplicitEntrypoints,
            Analyzer,
            TimeSpan.FromSeconds(TimeoutSeconds),
            context.WorkingDirectory);
}
