using System.Globalization;
using System.Text;
using DepRisk.Core;
using DepRisk.Core.Hypergraph;
using DepRisk.Core.Model;
using DepRisk.Core.Reach;

namespace DepRisk.Cli;

/// <summary>
/// Zero-dependency, 100% offline visual graph renderer producing pure inline SVG (HTML) and
/// GitHub-Flavored Mermaid <c>flowchart LR</c> (Markdown) for dependency hypergraphs and
/// reachability call paths (S72, ADR 0066).
/// </summary>
internal static class OfflineGraphVisualizer
{
    private const int MaxSvgNodesPerColumn = 18;
    private const int MaxMermaidEdges = 40;
    private const int MaxCallChains = 12;

    // ---- DEPENDENCY HYPERGRAPH ---------------------------------------------------------------------------------------------------

    public static string RenderHypergraphMermaid(HypergraphResult result)
    {
        StringBuilder sb = new();
        sb.Append("```mermaid\nflowchart LR\n");

        Dictionary<string, string> idByKey = new(StringComparer.Ordinal);
        int nextId = 0;
        int edgeCount = 0;

        string NodeId(string key, string label, bool violated)
        {
            if (!idByKey.TryGetValue(key, out string? id))
            {
                id = $"n{nextId++}";
                idByKey[key] = id;
                string safeLabel = MermaidLabel(label, 48);
                sb.Append(violated
                    ? $"  {id}[\"{safeLabel} (VIOLATED)\"]\n"
                    : $"  {id}[\"{safeLabel}\"]\n");
            }

            return id;
        }

        foreach (ProjectHypergraph project in result.Projects)
        {
            foreach (TargetHypergraph target in project.Targets)
            {
                HashSet<string> violatedPkgs = target.Hyperedges
                    .SelectMany(e => e.Requires)
                    .Where(r => r.Satisfied == false)
                    .Select(r => r.Package)
                    .ToHashSet(StringComparer.OrdinalIgnoreCase);

                foreach (Hyperedge edge in target.Hyperedges)
                {
                    if (edgeCount >= MaxMermaidEdges)
                    {
                        break;
                    }

                    string fromId = NodeId($"owner:{edge.Owner}", edge.Owner, false);
                    foreach (Requirement req in edge.Requires)
                    {
                        if (edgeCount >= MaxMermaidEdges)
                        {
                            break;
                        }

                        string toLabel = req.Resolved is null ? req.Package : $"{req.Package} {req.Resolved}";
                        string toId = NodeId($"pkg:{req.Package}", toLabel, violatedPkgs.Contains(req.Package));
                        string arrow = req.Satisfied == false ? "-.->|violated|" : "-->";
                        sb.Append($"  {fromId} {arrow} {toId}\n");
                        edgeCount++;
                    }
                }
            }
        }

        if (nextId == 0)
        {
            sb.Append("  empty[\"No dependency edges\"]\n");
        }

        sb.Append("```\n");
        return sb.ToString();
    }

    public static string RenderHypergraphSvg(HypergraphResult result, IReadOnlyDictionary<string, int> anchorIndexByNodeKey)
    {
        List<(string Key, string Label, bool Violated, int Anchor)> leftCol = [];
        List<(string Key, string Label, bool Violated, int Anchor)> rightCol = [];
        Dictionary<string, int> leftPos = new(StringComparer.Ordinal);
        Dictionary<string, int> rightPos = new(StringComparer.Ordinal);
        List<(int From, int To, bool Violated)> edges = [];

        foreach (ProjectHypergraph project in result.Projects)
        {
            foreach (TargetHypergraph target in project.Targets)
            {
                HashSet<string> violatedPkgs = target.Hyperedges
                    .SelectMany(e => e.Requires)
                    .Where(r => r.Satisfied == false)
                    .Select(r => r.Package)
                    .ToHashSet(StringComparer.OrdinalIgnoreCase);

                foreach (Hyperedge edge in target.Hyperedges)
                {
                    if (leftCol.Count >= MaxSvgNodesPerColumn)
                    {
                        break;
                    }

                    if (!leftPos.TryGetValue(edge.Owner, out int fromIdx))
                    {
                        fromIdx = leftCol.Count;
                        leftPos[edge.Owner] = fromIdx;
                        int anchor = anchorIndexByNodeKey.GetValueOrDefault(edge.Owner, 0);
                        leftCol.Add((edge.Owner, edge.Owner, false, anchor));
                    }

                    foreach (Requirement req in edge.Requires)
                    {
                        if (!rightPos.TryGetValue(req.Package, out int toIdx))
                        {
                            if (rightCol.Count >= MaxSvgNodesPerColumn)
                            {
                                continue;
                            }

                            toIdx = rightCol.Count;
                            rightPos[req.Package] = toIdx;
                            string label = req.Resolved is null ? req.Package : $"{req.Package} {req.Resolved}";
                            int anchor = anchorIndexByNodeKey.GetValueOrDefault(req.Package, 0);
                            rightCol.Add((req.Package, label, violatedPkgs.Contains(req.Package), anchor));
                        }

                        edges.Add((fromIdx, toIdx, req.Satisfied == false));
                    }
                }
            }
        }

        if (leftCol.Count == 0 && rightCol.Count == 0)
        {
            return "<p class=\"meta\">No hypergraph edges to render.</p>\n";
        }

        int rows = Math.Max(leftCol.Count, Math.Max(rightCol.Count, 1));
        const int boxW = 290;
        const int boxH = 32;
        const int rowStep = 44;
        const int leftX = 24;
        const int rightX = 480;
        const int svgW = 800;
        int svgH = 36 + rows * rowStep;

        StringBuilder sb = new();
        sb.Append($"<div class=\"graph-wrap\"><svg class=\"dep-svg\" viewBox=\"0 0 {svgW} {svgH}\" width=\"100%\" role=\"img\" aria-label=\"Dependency hypergraph\">\n");
        sb.Append("<defs><marker id=\"arr\" viewBox=\"0 0 10 10\" refX=\"9\" refY=\"5\" markerWidth=\"6\" markerHeight=\"6\" orient=\"auto\"><path d=\"M 0 1 L 10 5 L 0 9 z\" fill=\"var(--muted)\"/></marker>");
        sb.Append("<marker id=\"arr-bad\" viewBox=\"0 0 10 10\" refX=\"9\" refY=\"5\" markerWidth=\"6\" markerHeight=\"6\" orient=\"auto\"><path d=\"M 0 1 L 10 5 L 0 9 z\" fill=\"var(--red)\"/></marker></defs>\n");

        foreach ((int from, int to, bool violated) in edges.Take(80))
        {
            int x1 = leftX + boxW;
            int y1 = 20 + from * rowStep + boxH / 2;
            int x2 = rightX;
            int y2 = 20 + to * rowStep + boxH / 2;
            int cx = (x1 + x2) / 2;
            string stroke = violated ? "var(--red)" : "var(--border)";
            string dash = violated ? " stroke-dasharray=\"5,3\"" : string.Empty;
            string marker = violated ? "url(#arr-bad)" : "url(#arr)";
            sb.Append($"<path d=\"M {x1} {y1} C {cx} {y1}, {cx} {y2}, {x2} {y2}\" fill=\"none\" stroke=\"{stroke}\" stroke-width=\"1.6\"{dash} marker-end=\"{marker}\"/>\n");
        }

        for (int i = 0; i < leftCol.Count; i++)
        {
            int y = 20 + i * rowStep;
            AppendSvgNode(sb, leftX, y, boxW, boxH, leftCol[i].Label, "var(--accent)", leftCol[i].Anchor > 0 ? $"#node-{leftCol[i].Anchor}" : null);
        }

        for (int i = 0; i < rightCol.Count; i++)
        {
            int y = 20 + i * rowStep;
            string stroke = rightCol[i].Violated ? "var(--red)" : "var(--border)";
            AppendSvgNode(sb, rightX, y, boxW, boxH, rightCol[i].Label, stroke, rightCol[i].Anchor > 0 ? $"#node-{rightCol[i].Anchor}" : null);
        }

        sb.Append("</svg></div>\n");
        return sb.ToString();
    }

    // ---- REACHABILITY CALL GRAPH -------------------------------------------------------------------------------------------------

    public static string RenderReachCallGraphMermaid(IReadOnlyList<(RankedFinding Finding, IReadOnlyList<ReachPathEdge> Path)> items)
    {
        if (items.Count == 0)
        {
            return string.Empty;
        }

        StringBuilder sb = new();
        sb.Append("```mermaid\nflowchart LR\n");
        int nodeSeq = 0;

        foreach ((RankedFinding f, IReadOnlyList<ReachPathEdge> path) in items.Take(MaxCallChains))
        {
            if (path.Count == 0)
            {
                continue;
            }

            List<string> chain = path.Select(e => e.From).ToList();
            chain.Add(path[^1].To);

            string? prev = null;
            for (int i = 0; i < chain.Count; i++)
            {
                string id = $"c{nodeSeq++}";
                string label = i == chain.Count - 1
                    ? $"{ShortLabel(chain[i], 42)} ({f.Id})"
                    : ShortLabel(chain[i], 42);
                sb.Append($"  {id}[\"{MermaidLabel(label, 52)}\"]\n");
                if (prev is not null)
                {
                    sb.Append($"  {prev} --> {id}\n");
                }

                prev = id;
            }
        }

        sb.Append("```\n");
        return sb.ToString();
    }

    public static string RenderReachCallGraphSvg(IReadOnlyList<(RankedFinding Finding, IReadOnlyList<ReachPathEdge> Path)> items)
    {
        List<(RankedFinding Finding, IReadOnlyList<ReachPathEdge> Path)> shown = items.Where(x => x.Path.Count > 0).Take(MaxCallChains).ToList();
        if (shown.Count == 0)
        {
            return string.Empty;
        }

        int maxCols = shown.Max(x => Math.Min(x.Path.Count + 1, 5));
        const int boxW = 200;
        const int boxH = 34;
        const int colGap = 44;
        const int rowStep = 50;
        const int padX = 20;
        const int padY = 20;
        int svgW = Math.Max(760, padX * 2 + maxCols * boxW + (maxCols - 1) * colGap);
        int svgH = padY * 2 + shown.Count * rowStep;

        StringBuilder sb = new();
        sb.Append($"<div class=\"graph-wrap\"><svg class=\"dep-svg\" viewBox=\"0 0 {svgW} {svgH}\" width=\"100%\" role=\"img\" aria-label=\"Reachability call paths\">\n");
        sb.Append("<defs><marker id=\"rarr\" viewBox=\"0 0 10 10\" refX=\"9\" refY=\"5\" markerWidth=\"6\" markerHeight=\"6\" orient=\"auto\"><path d=\"M 0 1 L 10 5 L 0 9 z\" fill=\"var(--red)\"/></marker></defs>\n");

        for (int row = 0; row < shown.Count; row++)
        {
            (RankedFinding finding, IReadOnlyList<ReachPathEdge> path) = shown[row];
            List<string> chain = path.Select(e => e.From).ToList();
            chain.Add(path[^1].To);
            if (chain.Count > 5)
            {
                chain = [chain[0], chain[1], "...", chain[^2], chain[^1]];
            }

            int y = padY + row * rowStep;
            string href = $"#finding-{finding.Rank.ToString(CultureInfo.InvariantCulture)}";
            bool isReachable = finding.Reachability?.Label == ReachLabels.Reachable;
            string targetColor = isReachable ? "var(--red)" : "var(--orange)";

            for (int col = 0; col < chain.Count; col++)
            {
                int x = padX + col * (boxW + colGap);
                string stroke = col == 0 ? "var(--accent)" : (col == chain.Count - 1 ? targetColor : "var(--border)");
                AppendSvgNode(sb, x, y, boxW, boxH, ShortLabel(chain[col], 26), stroke, href);

                if (col + 1 < chain.Count)
                {
                    int x1 = x + boxW;
                    int x2 = x + boxW + colGap;
                    int midY = y + boxH / 2;
                    sb.Append($"<line x1=\"{x1}\" y1=\"{midY}\" x2=\"{x2}\" y2=\"{midY}\" stroke=\"{targetColor}\" stroke-width=\"1.8\" marker-end=\"url(#rarr)\"/>\n");
                }
            }
        }

        sb.Append("</svg></div>\n");
        return sb.ToString();
    }

    // ---- HELPERS -----------------------------------------------------------------------------------------------------------------

    private static void AppendSvgNode(StringBuilder sb, int x, int y, int w, int h, string label, string stroke, string? href)
    {
        if (href is not null)
        {
            sb.Append($"<a href=\"{OfflineReportRenderer.H(href, 64)}\">");
        }

        sb.Append($"<rect x=\"{x}\" y=\"{y}\" width=\"{w}\" height=\"{h}\" rx=\"6\" fill=\"var(--card)\" stroke=\"{stroke}\" stroke-width=\"1.6\"/>");
        sb.Append($"<text x=\"{x + 10}\" y=\"{y + 21}\" fill=\"var(--fg)\" font-size=\"12\" font-family=\"ui-monospace, SFMono-Regular, Menlo, Consolas, monospace\">{OfflineReportRenderer.H(ShortLabel(label, 34), 60)}</text>");

        if (href is not null)
        {
            sb.Append("</a>");
        }

        sb.Append('\n');
    }

    private static string ShortLabel(string text, int max)
    {
        if (text.Length <= max)
        {
            return text;
        }

        return "..." + text[^(max - 3)..];
    }

    /// <summary>Sanitizes text for Mermaid node labels so no Mermaid syntax, directive, or HTML can be injected.</summary>
    internal static string MermaidLabel(string? text, int maxLength)
    {
        string clean = SafeText.Clean(text ?? string.Empty, maxLength);
        StringBuilder sb = new(clean.Length);
        foreach (char c in clean)
        {
            if (c is '"' or '\'' or '`' or '<' or '>' or '[' or ']' or '(' or ')' or '{' or '}' or '|' or ';' or '\\')
            {
                sb.Append(' ');
            }
            else
            {
                sb.Append(c);
            }
        }

        return sb.ToString().Trim();
    }
}
