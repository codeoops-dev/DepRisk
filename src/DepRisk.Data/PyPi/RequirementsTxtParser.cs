using System.Text;
using DepRisk.Core;
using DepRisk.Core.Model;
using DepRisk.Core.Versioning;

namespace DepRisk.Data.PyPi;

/// <summary>
/// Parses a pinned <c>requirements.txt</c> file into a <see cref="ProjectGraph"/> offline (ADR 0053).
/// Accepts pinned entries (<c>name==version</c> or <c>name===version</c>), stripping extras (<c>[...]</c>),
/// environment markers (<c>; ...</c>), inline comments (<c># ...</c>), and <c>--hash=...</c> continuations.
/// Unpinned requirements are skipped because DepRisk only matches concrete resolved versions.
/// </summary>
public static class RequirementsTxtParser
{
    public const int MaxEntries = 50_000;

    public static ProjectGraph Parse(string text, string displayPath, string fallbackProjectName)
    {
        ArgumentNullException.ThrowIfNull(text);
        ArgumentNullException.ThrowIfNull(displayPath);
        ArgumentNullException.ThrowIfNull(fallbackProjectName);

        List<string> logicalLines = JoinContinuations(text);
        List<ResolvedPackage> packages = [];
        HashSet<string> seen = new(StringComparer.OrdinalIgnoreCase);

        foreach (string rawLine in logicalLines)
        {
            string line = StripComment(rawLine).Trim();

            if (line.Length == 0 || line.StartsWith('-'))
            {
                continue;
            }

            // Strip environment markers ("; python_version >= ...")
            int semi = line.IndexOf(';', StringComparison.Ordinal);
            if (semi >= 0)
            {
                line = line[..semi].Trim();
            }

            // Strip trailing pip options like "--hash=sha256:..."
            int opt = line.IndexOf(" --", StringComparison.Ordinal);
            if (opt >= 0)
            {
                line = line[..opt].Trim();
            }

            string op;
            int opIndex = line.IndexOf("===", StringComparison.Ordinal);
            if (opIndex > 0)
            {
                op = "===";
            }
            else
            {
                opIndex = line.IndexOf("==", StringComparison.Ordinal);
                if (opIndex <= 0)
                {
                    continue; // unpinned specifier (e.g. requests>=2.0) — cannot match a concrete version
                }

                op = "==";
            }

            string rawName = line[..opIndex].Trim();
            string rawVersion = line[(opIndex + op.Length)..].Trim();

            // Strip extras: "requests[security,socks]" -> "requests"
            int bracket = rawName.IndexOf('[', StringComparison.Ordinal);
            if (bracket >= 0)
            {
                rawName = rawName[..bracket].Trim();
            }

            if (rawName.Length == 0 || rawVersion.Length == 0 || !IsValidPyPiPackageName(rawName))
            {
                continue;
            }

            if (!Pep440Version.TryParse(rawVersion, out _))
            {
                continue;
            }

            if (packages.Count >= MaxEntries)
            {
                throw new InvalidInputException($"{displayPath}: too many pinned requirements (limit {MaxEntries}).");
            }

            string normId = Ecosystem.NormalizePep503(rawName);
            string key = normId + "@" + rawVersion;

            if (!seen.Add(key))
            {
                continue;
            }

            packages.Add(new ResolvedPackage(normId, rawVersion, IsDirect: true, [], $"{op}{rawVersion}"));
        }

        if (packages.Count == 0)
        {
            throw new InvalidInputException(
                $"{displayPath}: no pinned requirements (package==version) found. Pin versions (e.g. 'pip freeze > requirements.txt') or use uv.lock / poetry.lock.");
        }

        packages.Sort((a, b) =>
        {
            int cmp = StringComparer.OrdinalIgnoreCase.Compare(a.Id, b.Id);
            return cmp != 0 ? cmp : StringComparer.Ordinal.Compare(a.Version, b.Version);
        });

        TargetGraph target = new("python", packages);
        return new ProjectGraph(fallbackProjectName, displayPath, [target]);
    }

    public static bool IsValidPyPiPackageName(string name)
    {
        if (string.IsNullOrWhiteSpace(name) || name.Length > 256)
        {
            return false;
        }

        if (!char.IsAsciiLetterOrDigit(name[0]) || !char.IsAsciiLetterOrDigit(name[^1]))
        {
            return false;
        }

        foreach (char c in name)
        {
            if (!char.IsAsciiLetterOrDigit(c) && c is not ('-' or '_' or '.'))
            {
                return false;
            }
        }

        return true;
    }

    private static List<string> JoinContinuations(string text)
    {
        List<string> result = [];
        StringBuilder current = new();
        string[] lines = text.Replace("\r\n", "\n", StringComparison.Ordinal).Split('\n');

        foreach (string line in lines)
        {
            if (line.EndsWith('\\'))
            {
                current.Append(line[..^1]).Append(' ');
            }
            else
            {
                current.Append(line);
                result.Add(current.ToString());
                current.Clear();
            }
        }

        if (current.Length > 0)
        {
            result.Add(current.ToString());
        }

        return result;
    }

    private static string StripComment(string line)
    {
        int hash = line.IndexOf('#', StringComparison.Ordinal);
        return hash >= 0 ? line[..hash] : line;
    }
}
