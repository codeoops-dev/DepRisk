using DepRisk.Core.Model;

namespace DepRisk.Core.Reach;

/// <summary>The labels and reasons of a reachability verdict (ADR 0012, ADR 0013).</summary>
public static class ReachLabels
{
    public const string Reachable = "reachable";
    public const string PossiblyReachable = "possibly-reachable";
    public const string Unreachable = "unreachable";
    public const string Unknown = "unknown";

    public static readonly IReadOnlyList<string> AllLabels = [Reachable, PossiblyReachable, Unreachable, Unknown];

    // Reasons the analyzer gives.
    public const string StaticPath = "static-path";
    public const string DynamicPath = "dynamic-path";
    public const string NoPath = "no-path";
    public const string NoSymbols = "no-symbols";
    public const string NoEntrypoints = "no-entrypoints";
    public const string SymbolListIncomplete = "symbol-list-incomplete";
    public const string IncompleteAnalysis = "incomplete-analysis";
    public const string UnresolvedReflection = "unresolved-reflection";
    public const string UnresolvedReceiver = "unresolved-receiver";

    // Reasons the CLI adds.
    public const string TransitivePackage = "transitive-package-code-not-analyzed";
    public const string NoAnalyzerForEcosystem = "no-analyzer-for-ecosystem";

    public static readonly IReadOnlyList<string> AnalyzerReasons =
    [
        StaticPath, DynamicPath, NoPath, NoSymbols, NoEntrypoints, SymbolListIncomplete, IncompleteAnalysis, UnresolvedReflection, UnresolvedReceiver,
    ];

    /// <summary>
    /// The reasons the analyzer can give with a label (ADR 0026): a path of static edges is <c>reachable</c>, a path that needs a dynamic edge is
    /// <c>possibly-reachable</c>, no path from a complete search of a complete list is <c>unreachable</c>, and everything the analyzer could not
    /// settle is <c>unknown</c>. Any other pairing contradicts itself.
    /// </summary>
    public static IReadOnlyList<string> ReasonsFor(string label) => label switch
    {
        Reachable => [StaticPath],
        PossiblyReachable => [DynamicPath],
        Unreachable => [NoPath],
        Unknown => [NoSymbols, NoEntrypoints, SymbolListIncomplete, IncompleteAnalysis, UnresolvedReflection, UnresolvedReceiver],
        _ => [],
    };

    /// <summary>Does the reason belong to the label (see <see cref="ReasonsFor"/>)?</summary>
    public static bool Fits(string label, string reason) => ReasonsFor(label).Contains(reason);

    /// <summary>
    /// Checks that an analyzer verdict's <paramref name="symbol"/> and <paramref name="path"/> agree with its <paramref name="label"/>
    /// (ADR 0037). Returns null when consistent, or a short description of the contradiction.
    /// </summary>
    public static string? PathProblem(string label, string? symbol, IReadOnlyList<ReachPathEdge> path, int maxPathEdges = 100)
    {
        if (label is Reachable or PossiblyReachable)
        {
            if (string.IsNullOrWhiteSpace(symbol))
            {
                return $"a '{label}' answer must name the matched symbol";
            }

            if (path.Count == 0)
            {
                return $"a '{label}' answer must include a non-empty call path";
            }

            for (int i = 0; i < path.Count; i++)
            {
                ReachPathEdge edge = path[i];

                if (string.IsNullOrWhiteSpace(edge.From) || string.IsNullOrWhiteSpace(edge.To))
                {
                    return $"edge {i} in the call path has an empty endpoint";
                }

                if (label == Reachable && edge.Kind != "static")
                {
                    return $"a '{Reachable}' answer must contain only static edges (edge {i} is '{SafeText.Clean(edge.Kind, 20)}')";
                }

                if (i > 0 && !string.Equals(path[i - 1].To, edge.From, StringComparison.Ordinal))
                {
                    return $"the call path is disconnected between edge {i - 1} ('{SafeText.Clean(path[i - 1].To, 80)}') and edge {i} ('{SafeText.Clean(edge.From, 80)}')";
                }
            }

            if (path.Count < maxPathEdges && !string.Equals(path[^1].To, symbol, StringComparison.Ordinal))
            {
                return $"the call path ends at '{SafeText.Clean(path[^1].To, 80)}' instead of the matched symbol '{SafeText.Clean(symbol, 80)}'";
            }

            return null;
        }

        if (path.Count > 0)
        {
            return $"an '{label}' answer must not carry a call path";
        }

        if (symbol is not null)
        {
            return $"an '{label}' answer must not name a matched symbol";
        }

        return null;
    }

    /// <summary>The reason in words, for people (the machine-readable reason stays in the result).</summary>
    public static string Describe(string reason) => reason switch
    {
        StaticPath => "a call path exists",
        DynamicPath => "a path exists only through dynamic edges (dispatch, reflection by name, calls on values of unknown type)",
        NoPath => "no path from any entrypoint",
        NoSymbols => "no symbol list for this advisory (add one with --symbols)",
        NoEntrypoints => "no entrypoint found (for a library use --entrypoints public-api; or name one with --entrypoint)",
        SymbolListIncomplete => "no path found, but the symbol list is not declared complete",
        IncompleteAnalysis => "some source could not be read completely",
        UnresolvedReflection => "reflection with a target that cannot be read is reachable",
        UnresolvedReceiver => "a call on a value of unknown type could reach it",
        TransitivePackage => "transitive dependency: its own code is not analyzed, so absence of a path proves nothing",
        NoAnalyzerForEcosystem => "there is no reachability analyzer for this ecosystem yet",
        _ => "unrecognized reason",
    };

    /// <summary>Most urgent first: what a person should look at first.</summary>
    public static int Priority(string label) => label switch
    {
        Reachable => 0,
        PossiblyReachable => 1,
        Unknown => 2,
        _ => 3,
    };
}
