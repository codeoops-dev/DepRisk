using DepRisk.Data.Reach;
using Xunit;

namespace DepRisk.Data.Tests;

/// <summary>ADR 0037: path and symbol consistency in reachability analyzer answers.</summary>
public sealed class ReachProtocolPathConsistencyTests
{
    private static string Request() =>
        ReachProtocol.BuildRequest("/src", "auto", [], [new ReachTarget("k1", ["A.B.C"], true)]);

    [Fact]
    public void Reachable_with_connected_static_chain_ending_at_symbol_is_accepted()
    {
        string path = """[{"from":"P.Main","to":"P.Helper","kind":"static","file":"P.cs","line":5},{"from":"P.Helper","to":"A.B.C","kind":"static","file":"P.cs","line":12}]""";
        AnalyzerOutput output = ReachProtocol.ParseResult(FakeAnalyzer.Result(Request(), "reachable", "static-path", "A.B.C", path), ["k1"]);

        Assert.Equal("reachable", output.Verdicts["k1"].Label);
        Assert.Equal(2, output.Verdicts["k1"].Path.Count);
    }

    [Fact]
    public void Possibly_reachable_accepts_dynamic_edges_and_all_static_edges_from_dynamic_entrypoints()
    {
        string dynamicPath = """[{"from":"P.Main","to":"P.Dispatch","kind":"dynamic","file":"P.cs","line":5},{"from":"P.Dispatch","to":"A.B.C","kind":"static","file":"P.cs","line":12}]""";
        AnalyzerOutput dyn = ReachProtocol.ParseResult(FakeAnalyzer.Result(Request(), "possibly-reachable", "dynamic-path", "A.B.C", dynamicPath), ["k1"]);
        Assert.Equal("possibly-reachable", dyn.Verdicts["k1"].Label);

        // A dynamic-only entrypoint (e.g. framework-decorated method) can reach a target via static edges only.
        string staticOnlyPath = """[{"from":"P.Controller.Get","to":"A.B.C","kind":"static","file":"P.cs","line":12}]""";
        AnalyzerOutput stat = ReachProtocol.ParseResult(FakeAnalyzer.Result(Request(), "possibly-reachable", "dynamic-path", "A.B.C", staticOnlyPath), ["k1"]);
        Assert.Equal("possibly-reachable", stat.Verdicts["k1"].Label);
    }

    [Fact]
    public void Truncated_100_edge_static_chain_is_accepted_even_when_tail_was_cut()
    {
        IEnumerable<string> edges = Enumerable.Range(0, 100)
            .Select(i => $"{{\"from\":\"M{i}\",\"to\":\"M{i + 1}\",\"kind\":\"static\",\"file\":\"P.cs\",\"line\":{i + 1}}}");
        string path = "[" + string.Join(",", edges) + "]";

        AnalyzerOutput output = ReachProtocol.ParseResult(FakeAnalyzer.Result(Request(), "reachable", "static-path", "A.B.C", path), ["k1"]);
        Assert.Equal(100, output.Verdicts["k1"].Path.Count);
    }

    [Theory]
    [InlineData("reachable", "static-path", null, """[{"from":"P.Main","to":"A.B.C","kind":"static","file":"P.cs","line":7}]""", "must name the matched symbol")]
    [InlineData("reachable", "static-path", "A.B.C", "[]", "non-empty call path")]
    [InlineData("reachable", "static-path", "A.B.C", """[{"from":"P.Main","to":"A.B.C","kind":"dynamic","file":"P.cs","line":7}]""", "only static edges")]
    [InlineData("reachable", "static-path", "A.B.C", """[{"from":"P.Main","to":"P.One","kind":"static","file":"P.cs","line":5},{"from":"P.Two","to":"A.B.C","kind":"static","file":"P.cs","line":9}]""", "disconnected")]
    [InlineData("reachable", "static-path", "A.B.C", """[{"from":"P.Main","to":"Other.Sym","kind":"static","file":"P.cs","line":7}]""", "instead of the matched symbol")]
    [InlineData("possibly-reachable", "dynamic-path", null, """[{"from":"P.Main","to":"A.B.C","kind":"dynamic","file":"P.cs","line":7}]""", "must name the matched symbol")]
    [InlineData("possibly-reachable", "dynamic-path", "A.B.C", "[]", "non-empty call path")]
    [InlineData("possibly-reachable", "dynamic-path", "A.B.C", """[{"from":"P.Main","to":"P.One","kind":"dynamic","file":"P.cs","line":5},{"from":"P.Two","to":"A.B.C","kind":"static","file":"P.cs","line":9}]""", "disconnected")]
    [InlineData("unreachable", "no-path", null, """[{"from":"P.Main","to":"A.B.C","kind":"static","file":"P.cs","line":7}]""", "must not carry a call path")]
    [InlineData("unreachable", "no-path", "A.B.C", "[]", "must not name a matched symbol")]
    [InlineData("unknown", "incomplete-analysis", null, """[{"from":"P.Main","to":"A.B.C","kind":"static","file":"P.cs","line":7}]""", "must not carry a call path")]
    [InlineData("unknown", "incomplete-analysis", "A.B.C", "[]", "must not name a matched symbol")]
    public void Inconsistent_path_or_symbol_is_refused(string label, string reason, string? symbol, string path, string expectedMessage)
    {
        string json = FakeAnalyzer.Result(Request(), label, reason, symbol, path);
        AnalyzerException ex = Assert.Throws<AnalyzerException>(() => ReachProtocol.ParseResult(json, ["k1"]));

        Assert.Contains(expectedMessage, ex.Message);
    }
}
