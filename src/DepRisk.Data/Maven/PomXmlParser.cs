using System.Xml;
using System.Xml.Linq;
using DepRisk.Core;
using DepRisk.Core.Model;

namespace DepRisk.Data.Maven;

/// <summary>
/// Parses a Maven <c>pom.xml</c> into a <see cref="ProjectGraph"/> offline with hardened XXE-proof XML settings
/// (<c>DtdProcessing.Prohibit</c>, null <c>XmlResolver</c>; ADR 0059). Resolves <c>${property}</c> placeholders
/// declared in <c>&lt;properties&gt;</c> and reads direct <c>&lt;dependencies&gt;</c>.
/// </summary>
public static class PomXmlParser
{
    public const int MaxDependencies = 50_000;

    private static readonly XmlReaderSettings SafeXmlSettings = new()
    {
        DtdProcessing = DtdProcessing.Prohibit,
        XmlResolver = null,
        IgnoreComments = true,
        IgnoreProcessingInstructions = true,
        MaxCharactersFromEntities = 1024,
        MaxCharactersInDocument = 16L * 1024 * 1024,
    };

    public static ProjectGraph Parse(string xml, string displayPath, string fallbackProjectName)
    {
        ArgumentNullException.ThrowIfNull(xml);
        ArgumentNullException.ThrowIfNull(displayPath);
        ArgumentNullException.ThrowIfNull(fallbackProjectName);

        XDocument doc;
        try
        {
            using StringReader sr = new(xml);
            using XmlReader reader = XmlReader.Create(sr, SafeXmlSettings);
            doc = XDocument.Load(reader, LoadOptions.None);
        }
        catch (XmlException ex)
        {
            throw new InvalidInputException($"{displayPath}: invalid pom.xml ({ex.Message})", ex);
        }

        XElement? root = doc.Root;
        if (root is null || !root.Name.LocalName.Equals("project", StringComparison.Ordinal))
        {
            throw new InvalidInputException($"{displayPath}: not a Maven POM (<project> root element expected).");
        }

        XNamespace ns = root.Name.Namespace;
        string? projectGroup = root.Element(ns + "groupId")?.Value.Trim()
            ?? root.Element(ns + "parent")?.Element(ns + "groupId")?.Value.Trim();
        string? projectArtifact = root.Element(ns + "artifactId")?.Value.Trim();
        string? projectVersion = root.Element(ns + "version")?.Value.Trim()
            ?? root.Element(ns + "parent")?.Element(ns + "version")?.Value.Trim();

        string projectName = !string.IsNullOrWhiteSpace(projectGroup) && !string.IsNullOrWhiteSpace(projectArtifact)
            ? $"{projectGroup}:{projectArtifact}"
            : !string.IsNullOrWhiteSpace(projectArtifact) ? projectArtifact : fallbackProjectName;

        Dictionary<string, string> props = new(StringComparer.Ordinal);
        if (!string.IsNullOrWhiteSpace(projectVersion))
        {
            props["project.version"] = projectVersion;
            props["version"] = projectVersion;
        }

        if (!string.IsNullOrWhiteSpace(projectGroup))
        {
            props["project.groupId"] = projectGroup;
        }

        XElement? propertiesEl = root.Element(ns + "properties");
        if (propertiesEl is not null)
        {
            foreach (XElement prop in propertiesEl.Elements())
            {
                props[prop.Name.LocalName] = prop.Value.Trim();
            }
        }

        List<ResolvedPackage> packages = [];
        HashSet<string> seen = new(StringComparer.OrdinalIgnoreCase);

        XElement? depsEl = root.Element(ns + "dependencies");
        if (depsEl is not null)
        {
            foreach (XElement dep in depsEl.Elements(ns + "dependency"))
            {
                string? g = ResolveProps(dep.Element(ns + "groupId")?.Value.Trim(), props);
                string? a = ResolveProps(dep.Element(ns + "artifactId")?.Value.Trim(), props);
                string? v = ResolveProps(dep.Element(ns + "version")?.Value.Trim(), props);

                if (string.IsNullOrWhiteSpace(g) || string.IsNullOrWhiteSpace(a) || string.IsNullOrWhiteSpace(v))
                {
                    continue;
                }

                if (v.Contains("${", StringComparison.Ordinal) || !IsValidCoordinate(g) || !IsValidCoordinate(a))
                {
                    continue;
                }

                if (!Ecosystem.Maven.TryParseVersion(v, out _))
                {
                    continue;
                }

                if (packages.Count >= MaxDependencies)
                {
                    throw new InvalidInputException($"{displayPath}: too many dependencies in pom.xml (limit {MaxDependencies}).");
                }

                string id = $"{g}:{a}";
                if (!seen.Add(id + "@" + v))
                {
                    continue;
                }

                packages.Add(new ResolvedPackage(id, v, IsDirect: true, [], v));
            }
        }

        packages.Sort((a, b) =>
        {
            int cmp = StringComparer.OrdinalIgnoreCase.Compare(a.Id, b.Id);
            return cmp != 0 ? cmp : StringComparer.Ordinal.Compare(a.Version, b.Version);
        });

        return new ProjectGraph(projectName, displayPath, [new TargetGraph("maven", packages)]);
    }

    public static bool IsValidCoordinate(string value) =>
        !string.IsNullOrWhiteSpace(value)
        && value.Length <= 256
        && value.All(c => char.IsAsciiLetterOrDigit(c) || c is '.' or '-' or '_');

    private static string? ResolveProps(string? raw, Dictionary<string, string> props)
    {
        if (string.IsNullOrWhiteSpace(raw) || !raw.Contains("${", StringComparison.Ordinal))
        {
            return raw;
        }

        string current = raw;
        for (int pass = 0; pass < 4; pass++)
        {
            int start = current.IndexOf("${", StringComparison.Ordinal);
            if (start < 0)
            {
                break;
            }

            int end = current.IndexOf('}', start + 2);
            if (end < 0)
            {
                break;
            }

            string key = current[(start + 2)..end];
            if (!props.TryGetValue(key, out string? replacement))
            {
                break;
            }

            current = current[..start] + replacement + current[(end + 1)..];
        }

        return current;
    }
}
