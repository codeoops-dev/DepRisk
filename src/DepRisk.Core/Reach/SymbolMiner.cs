using System.Text.RegularExpressions;

namespace DepRisk.Core.Reach;

/// <summary>One candidate symbol extracted from a fix commit's diff (ADR 0038).</summary>
public sealed record MinedCandidate(string Symbol, string File, int Line);

/// <summary>
/// Heuristic, offline extractor of candidate C# and JavaScript/TypeScript symbols from a git unified diff (ADR 0038).
/// Results are always drafts (<c>complete: null</c>) for human review; every emitted symbol is checked against <see cref="SymbolSyntax"/>.
/// </summary>
public static partial class SymbolMiner
{
    public static IReadOnlyList<MinedCandidate> Mine(
        string unifiedDiff,
        string language,
        Func<string, string?>? readFileAtCommit = null)
    {
        ArgumentNullException.ThrowIfNull(unifiedDiff);

        List<(string Path, List<int> ChangedLines, List<string> HunkHeaders)> files = ParseDiff(unifiedDiff);
        Dictionary<string, MinedCandidate> found = new(StringComparer.Ordinal);

        foreach ((string path, List<int> changedLines, List<string> hunkHeaders) in files)
        {
            if (language == SymbolLanguages.CSharp && path.EndsWith(".cs", StringComparison.OrdinalIgnoreCase))
            {
                string? content = readFileAtCommit?.Invoke(path);

                if (content is not null)
                {
                    MineCSharpFile(path, content, changedLines, found);
                }
            }
            else if (language == SymbolLanguages.JavaScript && IsJsOrTsFile(path))
            {
                string? content = readFileAtCommit?.Invoke(path);

                if (content is not null)
                {
                    MineJsFile(path, content, changedLines, found);
                }
                else
                {
                    MineJsHunkHeaders(path, hunkHeaders, found);
                }
            }
            else if (language == SymbolLanguages.Python && path.EndsWith(".py", StringComparison.OrdinalIgnoreCase))
            {
                string? content = readFileAtCommit?.Invoke(path);

                if (content is not null)
                {
                    MinePythonFile(path, content, changedLines, found);
                }
            }
            else if (language == SymbolLanguages.Java && path.EndsWith(".java", StringComparison.OrdinalIgnoreCase))
            {
                string? content = readFileAtCommit?.Invoke(path);

                if (content is not null)
                {
                    MineJavaFile(path, content, changedLines, found);
                }
            }
        }

        return found.Values
            .OrderBy(c => c.Symbol, StringComparer.Ordinal)
            .ToList();
    }

    private static List<(string Path, List<int> ChangedLines, List<string> HunkHeaders)> ParseDiff(string diff)
    {
        List<(string Path, List<int> ChangedLines, List<string> HunkHeaders)> result = [];
        string? currentPath = null;
        List<int>? currentLines = null;
        List<string>? currentHeaders = null;

        foreach (string rawLine in diff.Replace("\r\n", "\n", StringComparison.Ordinal).Split('\n'))
        {
            if (rawLine.StartsWith("+++ b/", StringComparison.Ordinal))
            {
                currentPath = rawLine[6..].Trim();
                currentLines = [];
                currentHeaders = [];
                result.Add((currentPath, currentLines, currentHeaders));
                continue;
            }

            if (rawLine.StartsWith("+++ /dev/null", StringComparison.Ordinal))
            {
                currentPath = null;
                currentLines = null;
                currentHeaders = null;
                continue;
            }

            if (currentPath is null || currentLines is null || currentHeaders is null)
            {
                continue;
            }

            Match hunk = HunkHeader().Match(rawLine);

            if (hunk.Success)
            {
                int start = int.Parse(hunk.Groups[1].Value, System.Globalization.CultureInfo.InvariantCulture);
                int count = hunk.Groups[2].Success ? int.Parse(hunk.Groups[2].Value, System.Globalization.CultureInfo.InvariantCulture) : 1;

                if (start > 0)
                {
                    int end = start + Math.Max(0, count - 1);

                    for (int line = start; line <= end; line++)
                    {
                        currentLines.Add(line);
                    }
                }

                string context = hunk.Groups[3].Value.Trim();

                if (context.Length > 0)
                {
                    currentHeaders.Add(context);
                }
            }
        }

        return result;
    }

    private static void MineCSharpFile(string path, string content, List<int> changedLines, Dictionary<string, MinedCandidate> found)
    {
        if (changedLines.Count == 0)
        {
            return;
        }

        string[] lines = content.Replace("\r\n", "\n", StringComparison.Ordinal).Split('\n');
        HashSet<int> changed = [.. changedLines];

        string? currentNamespace = null;
        string? currentType = null;
        int typeBraceDepth = -1;
        string? currentMember = null;
        int memberBraceDepth = -1;
        int braceDepth = 0;

        for (int i = 0; i < lines.Length; i++)
        {
            int lineNo = i + 1;
            string line = lines[i];
            string trimmed = StripLineComment(line).Trim();

            if (trimmed.Length > 0)
            {
                Match nsMatch = CSharpNamespace().Match(trimmed);

                if (nsMatch.Success)
                {
                    currentNamespace = nsMatch.Groups[1].Value;
                }

                Match typeMatch = CSharpType().Match(trimmed);

                if (typeMatch.Success)
                {
                    currentType = typeMatch.Groups[1].Value;
                    typeBraceDepth = braceDepth;
                    currentMember = null;
                    memberBraceDepth = -1;
                }
                else if (currentType is not null && currentMember is null)
                {
                    Match ctorMatch = CSharpCtor().Match(trimmed);

                    if (ctorMatch.Success && string.Equals(ctorMatch.Groups[1].Value, currentType, StringComparison.Ordinal))
                    {
                        currentMember = "#ctor";
                        memberBraceDepth = braceDepth;
                    }
                    else
                    {
                        Match methodMatch = CSharpMethod().Match(trimmed);

                        if (methodMatch.Success)
                        {
                            string name = methodMatch.Groups[1].Value;

                            if (name is not ("if" or "for" or "foreach" or "while" or "switch" or "catch" or "lock" or "using" or "return" or "new"))
                            {
                                currentMember = name;
                                memberBraceDepth = braceDepth;
                            }
                        }
                    }
                }
            }

            if (changed.Contains(lineNo) && currentNamespace is not null && currentType is not null && currentMember is not null)
            {
                string symbol = $"{currentNamespace}.{currentType}.{currentMember}";

                if (SymbolSyntax.IsValid(symbol))
                {
                    found.TryAdd(symbol, new MinedCandidate(symbol, path, lineNo));
                }
            }

            int opens = CountChar(trimmed, '{');
            int closes = CountChar(trimmed, '}');
            braceDepth = Math.Max(0, braceDepth + opens - closes);

            if (currentMember is not null && (braceDepth <= memberBraceDepth && (closes > 0 || trimmed.EndsWith(';'))))
            {
                currentMember = null;
                memberBraceDepth = -1;
            }

            if (currentType is not null && braceDepth <= typeBraceDepth && closes > 0)
            {
                currentType = null;
                typeBraceDepth = -1;
            }
        }
    }

    private static void MineJsFile(string path, string content, List<int> changedLines, Dictionary<string, MinedCandidate> found)
    {
        if (changedLines.Count == 0)
        {
            return;
        }

        string[] lines = content.Replace("\r\n", "\n", StringComparison.Ordinal).Split('\n');
        HashSet<int> changed = [.. changedLines];

        string? currentClass = null;
        int classBraceDepth = -1;
        string? currentFn = null;
        int fnBraceDepth = -1;
        int braceDepth = 0;

        for (int i = 0; i < lines.Length; i++)
        {
            int lineNo = i + 1;
            string trimmed = StripLineComment(lines[i]).Trim();

            if (trimmed.Length > 0)
            {
                Match cls = JsClass().Match(trimmed);

                if (cls.Success)
                {
                    currentClass = cls.Groups[1].Value;
                    classBraceDepth = braceDepth;
                    currentFn = null;
                    fnBraceDepth = -1;
                }
                else
                {
                    Match defExp = JsExportDefault().Match(trimmed);

                    if (defExp.Success)
                    {
                        currentFn = "default";
                        fnBraceDepth = braceDepth;
                    }
                    else
                    {
                        Match fn = JsFunction().Match(trimmed);

                        if (fn.Success)
                        {
                            currentFn = fn.Groups[1].Value;
                            fnBraceDepth = braceDepth;
                        }
                        else
                        {
                            Match cjs = JsExportsAssign().Match(trimmed);

                            if (cjs.Success)
                            {
                                currentFn = cjs.Groups[1].Value;
                                fnBraceDepth = braceDepth;
                            }
                            else if (currentClass is not null && currentFn is null)
                            {
                                Match method = JsClassMethod().Match(trimmed);

                                if (method.Success)
                                {
                                    string name = method.Groups[1].Value;

                                    if (name is not ("if" or "for" or "while" or "switch" or "catch" or "return" or "constructor"))
                                    {
                                        currentFn = $"{currentClass}.{name}";
                                        fnBraceDepth = braceDepth;
                                    }
                                }
                            }
                        }
                    }
                }
            }

            if (changed.Contains(lineNo) && currentFn is not null && SymbolSyntax.IsValidJsPath(currentFn))
            {
                found.TryAdd(currentFn, new MinedCandidate(currentFn, path, lineNo));
            }

            int opens = CountChar(trimmed, '{');
            int closes = CountChar(trimmed, '}');
            braceDepth = Math.Max(0, braceDepth + opens - closes);

            if (currentFn is not null && braceDepth <= fnBraceDepth && (closes > 0 || (opens == 0 && trimmed.EndsWith(';'))))
            {
                currentFn = null;
                fnBraceDepth = -1;
            }

            if (currentClass is not null && braceDepth <= classBraceDepth && closes > 0)
            {
                currentClass = null;
                classBraceDepth = -1;
            }
        }
    }

    private static void MineJsHunkHeaders(string path, List<string> headers, Dictionary<string, MinedCandidate> found)
    {
        foreach (string header in headers)
        {
            Match fn = JsFunction().Match(header);

            if (fn.Success && SymbolSyntax.IsValidJsPath(fn.Groups[1].Value))
            {
                found.TryAdd(fn.Groups[1].Value, new MinedCandidate(fn.Groups[1].Value, path, 0));
            }
        }
    }

    private static void MinePythonFile(string path, string content, List<int> changedLines, Dictionary<string, MinedCandidate> found)
    {
        if (changedLines.Count == 0)
        {
            return;
        }

        string module = PythonModuleFromPath(path);
        string[] lines = content.Replace("\r\n", "\n", StringComparison.Ordinal).Split('\n');
        HashSet<int> changed = [.. changedLines];

        string? currentClass = null;
        int classIndent = -1;
        string? currentFunc = null;
        int funcIndent = -1;

        for (int i = 0; i < lines.Length; i++)
        {
            int lineNo = i + 1;
            string raw = lines[i];
            string trimmed = raw.TrimStart(' ', '\t');

            if (trimmed.Length > 0 && !trimmed.StartsWith('#'))
            {
                int indent = raw.Length - trimmed.Length;

                if (currentFunc is not null && indent <= funcIndent)
                {
                    currentFunc = null;
                    funcIndent = -1;
                }

                if (currentClass is not null && indent <= classIndent)
                {
                    currentClass = null;
                    classIndent = -1;
                }

                Match cls = PythonClass().Match(trimmed);

                if (cls.Success)
                {
                    currentClass = cls.Groups[1].Value;
                    classIndent = indent;
                    currentFunc = null;
                    funcIndent = -1;
                }
                else
                {
                    Match fn = PythonDef().Match(trimmed);

                    if (fn.Success)
                    {
                        currentFunc = fn.Groups[1].Value;
                        funcIndent = indent;
                    }
                }
            }

            if (changed.Contains(lineNo) && currentFunc is not null && !string.IsNullOrEmpty(module))
            {
                string symbol = currentClass is not null ? $"{module}.{currentClass}.{currentFunc}" : $"{module}.{currentFunc}";

                if (SymbolSyntax.IsValidPython(symbol))
                {
                    found.TryAdd(symbol, new MinedCandidate(symbol, path, lineNo));
                }
            }
        }
    }

    private static string PythonModuleFromPath(string path)
    {
        string normalized = path.Replace('\\', '/');

        if (normalized.StartsWith("src/", StringComparison.Ordinal))
        {
            normalized = normalized[4..];
        }

        if (normalized.EndsWith("/__init__.py", StringComparison.OrdinalIgnoreCase))
        {
            normalized = normalized[..^12];
        }
        else if (normalized.EndsWith(".py", StringComparison.OrdinalIgnoreCase))
        {
            normalized = normalized[..^3];
        }

        return normalized.Replace('/', '.').Trim('.');
    }

    private static void MineJavaFile(string path, string content, List<int> changedLines, Dictionary<string, MinedCandidate> found)
    {
        if (changedLines.Count == 0)
        {
            return;
        }

        string[] lines = content.Replace("\r\n", "\n", StringComparison.Ordinal).Split('\n');
        HashSet<int> changed = [.. changedLines];

        string? currentPackage = null;
        string? currentType = null;
        int typeBraceDepth = -1;
        string? currentMember = null;
        int memberBraceDepth = -1;
        int braceDepth = 0;

        for (int i = 0; i < lines.Length; i++)
        {
            int lineNo = i + 1;
            string trimmed = StripLineComment(lines[i]).Trim();

            if (trimmed.Length > 0)
            {
                Match pkg = JavaPackage().Match(trimmed);

                if (pkg.Success)
                {
                    currentPackage = pkg.Groups[1].Value;
                }

                Match typeMatch = JavaType().Match(trimmed);

                if (typeMatch.Success)
                {
                    currentType = typeMatch.Groups[1].Value;
                    typeBraceDepth = braceDepth;
                    currentMember = null;
                    memberBraceDepth = -1;
                }
                else if (currentType is not null && currentMember is null)
                {
                    Match ctorMatch = CSharpCtor().Match(trimmed);

                    if (ctorMatch.Success && string.Equals(ctorMatch.Groups[1].Value, currentType, StringComparison.Ordinal))
                    {
                        currentMember = "#ctor";
                        memberBraceDepth = braceDepth;
                    }
                    else
                    {
                        Match methodMatch = JavaMethod().Match(trimmed);

                        if (methodMatch.Success)
                        {
                            string name = methodMatch.Groups[1].Value;

                            if (name is not ("if" or "for" or "while" or "switch" or "catch" or "synchronized" or "return" or "new"))
                            {
                                currentMember = name;
                                memberBraceDepth = braceDepth;
                            }
                        }
                    }
                }
            }

            if (changed.Contains(lineNo) && currentPackage is not null && currentType is not null && currentMember is not null)
            {
                string symbol = $"{currentPackage}.{currentType}.{currentMember}";

                if (SymbolSyntax.IsValid(symbol))
                {
                    found.TryAdd(symbol, new MinedCandidate(symbol, path, lineNo));
                }
            }

            int opens = CountChar(trimmed, '{');
            int closes = CountChar(trimmed, '}');
            braceDepth = Math.Max(0, braceDepth + opens - closes);

            if (currentMember is not null && braceDepth <= memberBraceDepth && (closes > 0 || trimmed.EndsWith(';')))
            {
                currentMember = null;
                memberBraceDepth = -1;
            }

            if (currentType is not null && braceDepth <= typeBraceDepth && closes > 0)
            {
                currentType = null;
                typeBraceDepth = -1;
            }
        }
    }

    private static bool IsJsOrTsFile(string path) =>
        path.EndsWith(".js", StringComparison.OrdinalIgnoreCase)
        || path.EndsWith(".mjs", StringComparison.OrdinalIgnoreCase)
        || path.EndsWith(".cjs", StringComparison.OrdinalIgnoreCase)
        || path.EndsWith(".ts", StringComparison.OrdinalIgnoreCase)
        || path.EndsWith(".mts", StringComparison.OrdinalIgnoreCase)
        || path.EndsWith(".cts", StringComparison.OrdinalIgnoreCase)
        || path.EndsWith(".jsx", StringComparison.OrdinalIgnoreCase)
        || path.EndsWith(".tsx", StringComparison.OrdinalIgnoreCase);

    private static string StripLineComment(string line)
    {
        int idx = line.IndexOf("//", StringComparison.Ordinal);
        return idx < 0 ? line : line[..idx];
    }

    private static int CountChar(string s, char target)
    {
        int n = 0;

        foreach (char c in s)
        {
            if (c == target) n++;
        }

        return n;
    }

    [GeneratedRegex(@"^@@ -\d+(?:,\d+)? \+(\d+)(?:,(\d+))? @@(.*)$")]
    private static partial Regex HunkHeader();

    [GeneratedRegex(@"^namespace\s+([A-Za-z_][A-Za-z0-9_.]*)")]
    private static partial Regex CSharpNamespace();

    [GeneratedRegex(@"\b(?:class|struct|record|interface)\s+([A-Za-z_][A-Za-z0-9_]*)")]
    private static partial Regex CSharpType();

    [GeneratedRegex(@"^(?:public|internal|protected|private)\s+(?:static\s+)?([A-Za-z_][A-Za-z0-9_]*)\s*\(")]
    private static partial Regex CSharpCtor();

    [GeneratedRegex(@"^(?:(?:public|internal|protected|private|static|virtual|override|sealed|async|new|partial|extern|unsafe)\s+)+[A-Za-z_][A-Za-z0-9_<>,.\[\]?]*\s+([A-Za-z_][A-Za-z0-9_]*)\s*(?:<[^>]+>)?\s*\(")]
    private static partial Regex CSharpMethod();

    [GeneratedRegex(@"^(?:export\s+(?:default\s+)?)?class\s+([A-Za-z_$][A-Za-z0-9_$]*)")]
    private static partial Regex JsClass();

    [GeneratedRegex(@"^export\s+default\s+(?:async\s+)?function\b")]
    private static partial Regex JsExportDefault();

    [GeneratedRegex(@"^(?:export\s+)?(?:async\s+)?function\s+([A-Za-z_$][A-Za-z0-9_$]*)\s*\(")]
    private static partial Regex JsFunction();

    [GeneratedRegex(@"^(?:module\.)?exports\.([A-Za-z_$][A-Za-z0-9_$]*)\s*=")]
    private static partial Regex JsExportsAssign();

    [GeneratedRegex(@"^(?:(?:public|private|protected|static|async|get|set)\s+)*([A-Za-z_$][A-Za-z0-9_$]*)\s*\(")]
    private static partial Regex JsClassMethod();

    [GeneratedRegex(@"^class\s+([A-Za-z_][A-Za-z0-9_]*)")]
    private static partial Regex PythonClass();

    [GeneratedRegex(@"^(?:async\s+)?def\s+([A-Za-z_][A-Za-z0-9_]*)\s*\(")]
    private static partial Regex PythonDef();

    [GeneratedRegex(@"^package\s+([A-Za-z_][A-Za-z0-9_.]*)\s*;")]
    private static partial Regex JavaPackage();

    [GeneratedRegex(@"\b(?:class|interface|enum|record)\s+([A-Za-z_][A-Za-z0-9_]*)")]
    private static partial Regex JavaType();

    [GeneratedRegex(@"^(?:(?:public|protected|private|static|final|abstract|synchronized|native|default)\s+)+(?:<[^>]+>\s+)?[A-Za-z_][A-Za-z0-9_<>,.\[\]?]*\s+([A-Za-z_][A-Za-z0-9_]*)\s*\(")]
    private static partial Regex JavaMethod();
}
