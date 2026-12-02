using DepRisk.Core;
using DepRisk.Core.Config;
using Xunit;

namespace DepRisk.Core.Tests;

/// <summary>Strict TOML subset parser for <c>deprisk.toml</c> (ADR 0035).</summary>
public sealed class StrictTomlTests
{
    [Fact]
    public void Parses_sections_scalars_escapes_and_multiline_arrays()
    {
        string toml = """
            # top comment
            [project]
            ecosystem = "nuget" # inline comment
            strict = true

            [data]
            advisories = 'C:\data\osv.zip'
            note = "line1\n\t\"quoted\"\\\u0041"

            [reach]
            timeout_seconds = 1_200
            entrypoints = [
                "App.Program.Main", # comment inside array
                'src/index.js::main',
            ]

            [risk]
            seed = 18446744073709551615
            weight = 0.95
            """;

        TomlDocument doc = StrictToml.Parse(toml);

        Assert.Equal("nuget", ((TomlString)doc.Tables["project"].Entries["ecosystem"].Value).Value);
        Assert.True(((TomlBoolean)doc.Tables["project"].Entries["strict"].Value).Value);
        Assert.Equal(@"C:\data\osv.zip", ((TomlString)doc.Tables["data"].Entries["advisories"].Value).Value);
        Assert.Equal("line1\n\t\"quoted\"\\A", ((TomlString)doc.Tables["data"].Entries["note"].Value).Value);

        TomlInteger timeout = (TomlInteger)doc.Tables["reach"].Entries["timeout_seconds"].Value;
        Assert.True(timeout.TryGetInt32(out int t) && t == 1200);

        TomlArray eps = (TomlArray)doc.Tables["reach"].Entries["entrypoints"].Value;
        Assert.Equal(2, eps.Items.Count);
        Assert.Equal("App.Program.Main", ((TomlString)eps.Items[0]).Value);
        Assert.Equal("src/index.js::main", ((TomlString)eps.Items[1]).Value);

        TomlInteger seed = (TomlInteger)doc.Tables["risk"].Entries["seed"].Value;
        Assert.True(seed.TryGetUInt64(out ulong s) && s == ulong.MaxValue);

        Assert.Equal(0.95, ((TomlFloat)doc.Tables["risk"].Entries["weight"].Value).Value);
    }

    [Theory]
    [InlineData("[[items]]\nname = \"a\"\n", "arrays of tables")]
    [InlineData("[a]\nx = { b = 1 }\n", "inline tables")]
    [InlineData("[a]\nx = \"\"\"multi\"\"\"\n", "multiline strings")]
    [InlineData("[a]\nx = '''multi'''\n", "multiline literal")]
    [InlineData("[a]\nx = 0x10\n", "non-decimal")]
    [InlineData("[a]\nx = 01\n", "leading zeros")]
    [InlineData("[a]\nx = inf\n", "special float")]
    [InlineData("[a]\nx = nan\n", "special float")]
    [InlineData("[a]\nx = 2026-01-01\n", "date/time")]
    [InlineData("[a]\nx = [[1]]\n", "nested arrays")]
    [InlineData("[a]\nb.c = 1\n", "dotted keys")]
    [InlineData("[a]\nx = 1\n[a]\ny = 2\n", "duplicate section")]
    [InlineData("[a]\nx = 1\nx = 2\n", "duplicate key")]
    [InlineData("[a]\nx = \"unterminated\n", "unterminated")]
    [InlineData("[a]\nx = [1, 2\n", "unterminated array")]
    [InlineData("[a]\nx = 1 trailing\n", "trailing text")]
    [InlineData("[a\nx = 1\n", "expected '.' or ']'")]
    [InlineData("[a]\nx = \"bad\\q\"\n", "invalid escape")]
    public void Rejects_constructs_outside_the_strict_subset(string toml, string expectedMessagePart)
    {
        InvalidInputException ex = Assert.Throws<InvalidInputException>(() => StrictToml.Parse(toml));
        Assert.Contains(expectedMessagePart, ex.Message);
    }

    [Fact]
    public void Rejects_control_characters()
    {
        string toml = "[project]\necosystem = \"nu\u001bget\"\n";
        InvalidInputException ex = Assert.Throws<InvalidInputException>(() => StrictToml.Parse(toml));
        Assert.Contains("control characters", ex.Message);
    }
}
