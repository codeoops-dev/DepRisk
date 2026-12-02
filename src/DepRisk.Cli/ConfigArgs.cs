using DepRisk.Core;
using DepRisk.Data.Config;

namespace DepRisk.Cli;

/// <summary>
/// Shared <c>--config &lt;file&gt;</c> and <c>--no-config</c> options for commands that read <c>deprisk.toml</c> (ADR 0035).
/// </summary>
internal sealed class ConfigArgs
{
    public string? ConfigPath { get; private set; }

    public bool NoConfig { get; private set; }

    public bool TryRead(string[] args, ref int index, string arg)
    {
        if (OptionValue.TryValue(args, ref index, arg, "--config", null, out string? value))
        {
            ConfigPath = value;
            return true;
        }

        if (arg == "--no-config")
        {
            NoConfig = true;
            return true;
        }

        return false;
    }

    public LoadedConfig? Load(CliContext context)
    {
        if (NoConfig && ConfigPath is not null)
        {
            throw new InvalidInputException("--config and --no-config cannot be used together.");
        }

        if (NoConfig)
        {
            return null;
        }

        if (ConfigPath is not null)
        {
            return DepRiskConfigLoader.Load(Path.GetFullPath(ConfigPath, context.WorkingDirectory));
        }

        return DepRiskConfigLoader.TryLoadDefault(context.WorkingDirectory);
    }

    public static string FoldDigest(string inputsDigest, LoadedConfig? config) =>
        config is null ? inputsDigest : config.FoldInputsDigest(inputsDigest);
}
