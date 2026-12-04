using DepRisk.Core.Config;
using Xunit;

namespace DepRisk.Core.Tests;

/// <summary>
/// Red-team security tests for CLI-only config boundaries and terminal/log injection sanitization (S57, ADR 0056).
/// </summary>
public sealed class RedTeamSecurityTests
{
    [Theory]
    [InlineData("[reach]\nanalyzer = \"/tmp/evil-analyzer\"\n")]
    [InlineData("[plan]\noptimizer = \"/tmp/evil-solver\"\n")]
    [InlineData("[plan]\nkernel = \"/tmp/evil-kernel\"\n")]
    [InlineData("[project]\ngit = \"/tmp/evil-git\"\n")]
    [InlineData("[vex]\nkey = \"/etc/shadow\"\n")]
    [InlineData("[policy]\nkey_file = \"/etc/shadow\"\n")]
    [InlineData("[data]\nout = \"/etc/cron.d/pwn\"\n")]
    [InlineData("[project]\npassphrase = \"secret\"\n")]
    public void Malicious_deprisk_toml_cannot_smuggle_cli_only_security_paths_or_keys(string toml)
    {
        Assert.Throws<InvalidInputException>(() => DepRiskConfig.Parse(toml, "deprisk.toml"));
    }

    [Theory]
    [InlineData("\u001b[31mCRITICAL\u001b[0m")]
    [InlineData("\u001b]0;pwned-title\u0007hello")]
    [InlineData("normal\r\n{\"seq\":999,\"command\":\"forged\"}")]
    [InlineData("line1\u2028line2\u2029line3\u0085c1")]
    [InlineData("null\0byte\u007fdel")]
    public void SafeText_strips_all_ansi_escape_control_and_crlf_log_forging_characters(string hostile)
    {
        string cleaned = SafeText.Clean(hostile, 500);

        foreach (char c in cleaned)
        {
            Assert.False(c < 0x20, $"Control char U+{(int)c:X4} survived SafeText.Clean");
            Assert.False(c is >= '\u007F' and <= '\u009F', $"DEL/C1 char U+{(int)c:X4} survived SafeText.Clean");
            Assert.False(c is '\u2028' or '\u2029', $"Unicode line separator U+{(int)c:X4} survived SafeText.Clean");
        }

        Assert.DoesNotContain("\r", cleaned, StringComparison.Ordinal);
        Assert.DoesNotContain("\n", cleaned, StringComparison.Ordinal);
        Assert.DoesNotContain("\u001b", cleaned, StringComparison.Ordinal);
    }
}
