using DepRisk.Core;
using DepRisk.Core.Model;

namespace DepRisk.Data.Go;

/// <summary>
/// Parses a Go <c>go.mod</c> file into a <see cref="ProjectGraph"/> offline with zero external dependencies (ADR 0054).
/// Reads <c>module &lt;path&gt;</c> and both single-line and block <c>require (...)</c> directives.
/// Modules without <c>// indirect</c> are marked direct; modules with <c>// indirect</c> are marked transitive.
/// </summary>
public static class GoModParser
{
    public const int MaxEntries = 50_000;

    public static ProjectGraph Parse(string text, string displayPath, string fallbackProjectName)
    {
        ArgumentNullException.ThrowIfNull(text);
        ArgumentNullException.ThrowIfNull(displayPath);
        ArgumentNullException.ThrowIfNull(fallbackProjectName);

        string projectName = fallbackProjectName;
        bool foundModuleDirective = false;
        bool inRequireBlock = false;
        List<ResolvedPackage> packages = [];
        HashSet<string> seen = new(StringComparer.OrdinalIgnoreCase);

        string[] lines = text.Replace("\r\n", "\n", StringComparison.Ordinal).Split('\n');

        foreach (string rawLine in lines)
        {
            string trimmed = rawLine.Trim();

            if (trimmed.Length == 0 || trimmed.StartsWith("//", StringComparison.Ordinal))
            {
                continue;
            }

            if (inRequireBlock)
            {
                if (trimmed == ")" || trimmed.StartsWith(")", StringComparison.Ordinal))
                {
                    inRequireBlock = false;
                    continue;
                }

                TryAddRequireLine(trimmed, displayPath, packages, seen);
                continue;
            }

            if (trimmed.StartsWith("module ", StringComparison.Ordinal) || trimmed.StartsWith("module\t", StringComparison.Ordinal))
            {
                string rest = StripLineComment(trimmed["module".Length..]).Trim().Trim('"');
                if (rest.Length > 0)
                {
                    projectName = rest;
                    foundModuleDirective = true;
                }

                continue;
            }

            if (trimmed.StartsWith("require", StringComparison.Ordinal)
                && (trimmed.Length == 7 || char.IsWhiteSpace(trimmed[7]) || trimmed[7] == '('))
            {
                string rest = trimmed[7..].Trim();

                if (rest.StartsWith('('))
                {
                    string afterParen = rest[1..].Trim();
                    if (afterParen.EndsWith(')'))
                    {
                        string inside = afterParen[..^1].Trim();
                        if (inside.Length > 0)
                        {
                            TryAddRequireLine(inside, displayPath, packages, seen);
                        }
                    }
                    else
                    {
                        inRequireBlock = true;
                        if (afterParen.Length > 0 && !afterParen.StartsWith("//", StringComparison.Ordinal))
                        {
                            TryAddRequireLine(afterParen, displayPath, packages, seen);
                        }
                    }
                }
                else if (rest.Length > 0)
                {
                    TryAddRequireLine(rest, displayPath, packages, seen);
                }
            }
        }

        if (!foundModuleDirective && packages.Count == 0)
        {
            throw new InvalidInputException($"{displayPath}: not a valid go.mod file (no 'module' or 'require' directives found).");
        }

        packages.Sort((a, b) =>
        {
            int cmp = StringComparer.OrdinalIgnoreCase.Compare(a.Id, b.Id);
            return cmp != 0 ? cmp : StringComparer.Ordinal.Compare(a.Version, b.Version);
        });

        TargetGraph target = new("go", packages);
        return new ProjectGraph(projectName, displayPath, [target]);
    }

    public static bool IsValidModulePath(string path) =>
        !string.IsNullOrWhiteSpace(path)
        && path.Length <= 256
        && !path.Any(c => char.IsControl(c) || char.IsWhiteSpace(c) || c == '\\');

    private static void TryAddRequireLine(string line, string displayPath, List<ResolvedPackage> packages, HashSet<string> seen)
    {
        bool isIndirect = false;
        int commentIndex = line.IndexOf("//", StringComparison.Ordinal);

        if (commentIndex >= 0)
        {
            string comment = line[(commentIndex + 2)..];
            isIndirect = comment.Contains("indirect", StringComparison.OrdinalIgnoreCase);
            line = line[..commentIndex].Trim();
        }

        if (line.Length == 0)
        {
            return;
        }

        string[] parts = line.Split([' ', '\t'], StringSplitOptions.RemoveEmptyEntries);

        if (parts.Length < 2)
        {
            return;
        }

        string modulePath = parts[0].Trim('"');
        string version = parts[1].Trim('"');

        if (!IsValidModulePath(modulePath) || !Ecosystem.Go.TryParseVersion(version, out _))
        {
            return;
        }

        if (packages.Count >= MaxEntries)
        {
            throw new InvalidInputException($"{displayPath}: too many Go module requirements (limit {MaxEntries}).");
        }

        string key = modulePath + "@" + version;
        if (!seen.Add(key))
        {
            return;
        }

        bool isDirect = !isIndirect;
        packages.Add(new ResolvedPackage(modulePath, version, isDirect, [], isDirect ? version : null));
    }

    private static string StripLineComment(string text)
    {
        int idx = text.IndexOf("//", StringComparison.Ordinal);
        return idx >= 0 ? text[..idx] : text;
    }
}
