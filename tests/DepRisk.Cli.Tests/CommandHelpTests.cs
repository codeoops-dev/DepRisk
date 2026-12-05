using Xunit;

namespace DepRisk.Cli.Tests;

public sealed class CommandHelpTests
{
    public static TheoryData<string> AllCommands =>
    [
        "init", "scan", "graph", "match", "reach", "symbols", "catalog",
        "plan", "verify", "apply", "explain", "vex", "rank", "ci",
        "license", "bench", "audit", "bundle", "mcp", "doctor", "version",
    ];

    [Theory]
    [MemberData(nameof(AllCommands))]
    public void Every_command_supports_double_dash_help_short_h_and_help_subcommand(string command)
    {
        foreach (string[] argv in new[]
        {
            new[] { command, "--help" },
            new[] { command, "-h" },
            new[] { "help", command },
        })
        {
            StringWriter stdout = new();
            StringWriter stderr = new();
            int code = CliApp.Run(argv, stdout, stderr);

            Assert.Equal(0, code);
            Assert.Equal(string.Empty, stderr.ToString());
            Assert.Contains($"deprisk {command}", stdout.ToString(), StringComparison.Ordinal);
        }
    }
}
