using DepRisk.Core.Reach;
using Xunit;

namespace DepRisk.Core.Tests;

/// <summary>Heuristic symbol mining from fix-commit diffs (ADR 0038).</summary>
public sealed class SymbolMinerTests
{
    [Fact]
    public void Mines_csharp_methods_and_constructors_from_changed_lines()
    {
        string csFile = """
            namespace Example.Lib;

            public sealed class Parser
            {
                public Parser(string input)
                {
                    Validate(input);
                }

                public string Parse(string raw)
                {
                    return raw.Trim();
                }

                public string Untouched()
                {
                    return "ok";
                }
            }
            """;

        string diff = """
            diff --git a/src/Parser.cs b/src/Parser.cs
            --- a/src/Parser.cs
            +++ b/src/Parser.cs
            @@ -7,1 +7,1 @@
            +        Validate(input);
            @@ -12,1 +12,1 @@
            +        return raw.Trim();
            """;

        IReadOnlyList<MinedCandidate> mined = SymbolMiner.Mine(diff, SymbolLanguages.CSharp, path => path == "src/Parser.cs" ? csFile : null);

        Assert.Equal(2, mined.Count);
        Assert.Equal("Example.Lib.Parser.#ctor", mined[0].Symbol);
        Assert.Equal("Example.Lib.Parser.Parse", mined[1].Symbol);
    }

    [Fact]
    public void Mines_javascript_exported_functions_methods_and_default_exports()
    {
        string jsFile = """
            export function parseInput(x) {
                return x.trim();
            }

            export class Engine {
                run(data) {
                    return data;
                }
            }

            export default function() {
                return true;
            }
            """;

        string diff = """
            diff --git a/src/index.js b/src/index.js
            --- a/src/index.js
            +++ b/src/index.js
            @@ -2,1 +2,1 @@
            +    return x.trim();
            @@ -7,1 +7,1 @@
            +        return data;
            @@ -12,1 +12,1 @@
            +    return true;
            """;

        IReadOnlyList<MinedCandidate> mined = SymbolMiner.Mine(diff, SymbolLanguages.JavaScript, path => path == "src/index.js" ? jsFile : null);

        Assert.Equal(3, mined.Count);
        Assert.Equal("Engine.run", mined[0].Symbol);
        Assert.Equal("default", mined[1].Symbol);
        Assert.Equal("parseInput", mined[2].Symbol);
    }
}
