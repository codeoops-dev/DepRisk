using DepRisk.Core;
using DepRisk.Core.Model;

namespace DepRisk.Data.Maven;

/// <summary>
/// Parses a Gradle <c>gradle.lockfile</c> into a <see cref="ProjectGraph"/> offline (ADR 0059).
/// Reads lines of the form <c>groupId:artifactId:version=configuration1,configuration2</c>.
/// </summary>
public static class GradleLockParser
{
    public const int MaxEntries = 50_000;

    public static ProjectGraph Parse(string text, string displayPath, string fallbackProjectName)
    {
        ArgumentNullException.ThrowIfNull(text);
        ArgumentNullException.ThrowIfNull(displayPath);
        ArgumentNullException.ThrowIfNull(fallbackProjectName);

        List<ResolvedPackage> packages = [];
        HashSet<string> seen = new(StringComparer.OrdinalIgnoreCase);

        foreach (string rawLine in text.Replace("\r\n", "\n", StringComparison.Ordinal).Split('\n'))
        {
            string line = rawLine.Trim();
            if (line.Length == 0 || line.StartsWith('#') || line.StartsWith("empty=", StringComparison.Ordinal))
            {
                continue;
            }

            int eq = line.IndexOf('=', StringComparison.Ordinal);
            string coord = eq > 0 ? line[..eq].Trim() : line;
            string[] parts = coord.Split(':');
            if (parts.Length < 3)
            {
                continue;
            }

            string groupId = parts[0].Trim();
            string artifactId = parts[1].Trim();
            string version = parts[2].Trim();

            if (!PomXmlParser.IsValidCoordinate(groupId) || !PomXmlParser.IsValidCoordinate(artifactId) || !Ecosystem.Maven.TryParseVersion(version, out _))
            {
                continue;
            }

            if (packages.Count >= MaxEntries)
            {
                throw new InvalidInputException($"{displayPath}: too many Gradle lockfile entries (limit {MaxEntries}).");
            }

            string id = $"{groupId}:{artifactId}";
            if (!seen.Add(id + "@" + version))
            {
                continue;
            }

            packages.Add(new ResolvedPackage(id, version, IsDirect: true, [], version));
        }

        if (packages.Count == 0)
        {
            throw new InvalidInputException($"{displayPath}: no resolved Maven coordinates found in gradle.lockfile.");
        }

        packages.Sort((a, b) =>
        {
            int cmp = StringComparer.OrdinalIgnoreCase.Compare(a.Id, b.Id);
            return cmp != 0 ? cmp : StringComparer.Ordinal.Compare(a.Version, b.Version);
        });

        return new ProjectGraph(fallbackProjectName, displayPath, [new TargetGraph("maven", packages)]);
    }
}
