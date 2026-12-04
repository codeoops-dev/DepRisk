using System.Text;
using DepRisk.Core.Versioning;

namespace DepRisk.Core;

/// <summary>
/// A package ecosystem DepRisk can read: how it is named in result files, how OSV names it, and which version
/// strings count as valid for it. Ecosystems are a closed set (ADR 0010, ADR 0053); adding one is a deliberate change.
/// </summary>
public sealed class Ecosystem
{
    private enum VersionKind
    {
        NuGet,
        StrictSemVer,
        Pep440,
        GoSemVer,
        MavenFlexible,
    }

    /// <summary>NuGet: <c>project.assets.json</c> or <c>packages.lock.json</c>, versions are NuGet versions (SemVer 2 plus an optional fourth part).</summary>
    public static readonly Ecosystem NuGet = new("nuget", "NuGet", "NuGet", VersionKind.NuGet);

    /// <summary>npm: <c>package-lock.json</c>, <c>pnpm-lock.yaml</c>, or <c>yarn.lock</c>, versions are strict SemVer 2.0 (exactly three numeric parts).</summary>
    public static readonly Ecosystem Npm = new("npm", "npm", "npm", VersionKind.StrictSemVer);

    /// <summary>PyPI: <c>uv.lock</c>, <c>poetry.lock</c>, or pinned <c>requirements.txt</c>, versions follow PEP 440 (ADR 0053).</summary>
    public static readonly Ecosystem PyPI = new("pypi", "PyPI", "PyPI", VersionKind.Pep440);

    /// <summary>Cargo: <c>Cargo.lock</c>, OSV <c>crates.io</c>, strict SemVer 2.0 (ADR 0054).</summary>
    public static readonly Ecosystem Cargo = new("cargo", "crates.io", "Cargo", VersionKind.StrictSemVer);

    /// <summary>Go: <c>go.mod</c>, OSV <c>Go</c>, SemVer 2.0 with optional leading <c>v</c> (ADR 0054).</summary>
    public static readonly Ecosystem Go = new("go", "Go", "Go", VersionKind.GoSemVer);

    /// <summary>Maven: <c>pom.xml</c> or <c>gradle.lockfile</c>, OSV <c>Maven</c>, <c>groupId:artifactId</c> (ADR 0059).</summary>
    public static readonly Ecosystem Maven = new("maven", "Maven", "Maven", VersionKind.MavenFlexible);

    /// <summary>Composer: <c>composer.lock</c>, OSV <c>Packagist</c>, SemVer 2.0 with optional leading <c>v</c> (ADR 0059).</summary>
    public static readonly Ecosystem Composer = new("composer", "Packagist", "Composer", VersionKind.GoSemVer);

    private readonly VersionKind _versionKind;

    private Ecosystem(string id, string osvName, string displayName, VersionKind versionKind)
    {
        Id = id;
        OsvName = osvName;
        DisplayName = displayName;
        _versionKind = versionKind;
    }

    public static IReadOnlyList<Ecosystem> All { get; } = [NuGet, Npm, PyPI, Cargo, Go, Maven, Composer];

    /// <summary>The identifier used in result files and on the command line (<c>nuget</c>, <c>npm</c>, <c>pypi</c>).</summary>
    public string Id { get; }

    /// <summary>The ecosystem name OSV uses in <c>affected[].package.ecosystem</c> (matched exactly, ignoring case).</summary>
    public string OsvName { get; }

    /// <summary>The name shown to people.</summary>
    public string DisplayName { get; }

    public static bool TryFromId(string? id, out Ecosystem? ecosystem)
    {
        ecosystem = All.FirstOrDefault(e => string.Equals(e.Id, id, StringComparison.Ordinal));
        return ecosystem is not null;
    }

    /// <summary>Like <see cref="TryFromId"/>, but throws for an identifier that is not an ecosystem (for data that must be one).</summary>
    public static Ecosystem FromId(string id) =>
        TryFromId(id, out Ecosystem? ecosystem) && ecosystem is not null
            ? ecosystem
            : throw new ArgumentException($"'{id}' is not a known ecosystem.", nameof(id));

    /// <summary>
    /// Canonical package name key for matching across lockfiles and advisories. For PyPI this applies PEP 503
    /// normalization (lowercase, any run of <c>[-_.]</c> collapsed to a single <c>-</c>); for NuGet and npm it returns
    /// <paramref name="name"/> unchanged.
    /// </summary>
    public string NormalizePackageName(string name)
    {
        ArgumentNullException.ThrowIfNull(name);
        return _versionKind == VersionKind.Pep440 ? NormalizePep503(name) : name;
    }

    /// <summary>PEP 503 canonical PyPI package name: lowercase with runs of <c>[-_.]</c> collapsed to <c>-</c>.</summary>
    public static string NormalizePep503(string name)
    {
        ArgumentNullException.ThrowIfNull(name);

        StringBuilder sb = new(name.Length);
        bool inSep = false;

        foreach (char c in name.Trim())
        {
            if (c is '-' or '_' or '.')
            {
                if (!inSep && sb.Length > 0)
                {
                    sb.Append('-');
                    inSep = true;
                }
            }
            else
            {
                sb.Append(char.ToLowerInvariant(c));
                inSep = false;
            }
        }

        if (sb.Length > 0 && sb[^1] == '-')
        {
            sb.Length--;
        }

        return sb.ToString();
    }

    /// <summary>
    /// Parses a version of this ecosystem. For npm the text must be a valid SemVer 2.0 version; for PyPI it must be a
    /// valid PEP 440 version (projected into <see cref="NuGetVersion"/> for shared APIs, while <see cref="Pep440Version"/>
    /// handles exact PEP 440 ordering in advisory matching and hypergraph checks).
    /// </summary>
    public bool TryParseVersion(string? text, out NuGetVersion? version)
    {
        version = null;

        if (_versionKind == VersionKind.Pep440)
        {
            if (!Pep440Version.TryParse(text, out Pep440Version? pep) || pep is null)
            {
                return false;
            }

            version = pep.ToNuGetProjection();
            return true;
        }

        if (_versionKind == VersionKind.MavenFlexible)
        {
            return TryParseMavenVersion(text, out version);
        }

        if (_versionKind == VersionKind.GoSemVer)
        {
            if (string.IsNullOrWhiteSpace(text))
            {
                return false;
            }

            string normalized = text.Trim();
            if (normalized.Length > 1 && normalized[0] is 'v' or 'V')
            {
                normalized = normalized[1..];
            }

            if (!IsStrictSemVer(normalized))
            {
                return false;
            }

            return NuGetVersion.TryParse(normalized, out version);
        }

        if (_versionKind == VersionKind.StrictSemVer && !IsStrictSemVer(text))
        {
            return false;
        }

        return NuGetVersion.TryParse(text, out version);
    }

    public override string ToString() => Id;

    private static bool IsStrictSemVer(string? text)
    {
        if (string.IsNullOrEmpty(text))
        {
            return false;
        }

        string rest = text;
        int plus = rest.IndexOf('+', StringComparison.Ordinal);

        if (plus >= 0)
        {
            if (!AllIdentifiers(rest[(plus + 1)..], allowLeadingZeros: true))
            {
                return false;
            }

            rest = rest[..plus];
        }

        int dash = rest.IndexOf('-', StringComparison.Ordinal);

        if (dash >= 0)
        {
            if (!AllIdentifiers(rest[(dash + 1)..], allowLeadingZeros: false))
            {
                return false;
            }

            rest = rest[..dash];
        }

        string[] parts = rest.Split('.');

        return parts.Length == 3 && parts.All(IsNumericWithoutLeadingZeros);
    }

    /// <summary>Dot-separated identifiers of [0-9A-Za-z-]; numeric ones must not have leading zeros (prerelease only).</summary>
    private static bool AllIdentifiers(string text, bool allowLeadingZeros)
    {
        if (text.Length == 0)
        {
            return false;
        }

        foreach (string identifier in text.Split('.'))
        {
            if (identifier.Length == 0 || !identifier.All(c => char.IsAsciiLetterOrDigit(c) || c == '-'))
            {
                return false;
            }

            if (!allowLeadingZeros && identifier.All(char.IsAsciiDigit) && !IsNumericWithoutLeadingZeros(identifier))
            {
                return false;
            }
        }

        return true;
    }

    private static bool IsNumericWithoutLeadingZeros(string part) =>
        part.Length > 0
        && part.All(char.IsAsciiDigit)
        && (part.Length == 1 || part[0] != '0');

    private static bool TryParseMavenVersion(string? text, out NuGetVersion? version)
    {
        version = null;
        if (string.IsNullOrWhiteSpace(text))
        {
            return false;
        }

        string s = text.Trim();

        // Strip common Maven final-release suffixes (.Final, .RELEASE, .GA, -RELEASE, -Final, -GA)
        foreach (string suffix in new[] { ".Final", ".RELEASE", ".GA", "-Final", "-RELEASE", "-GA" })
        {
            if (s.EndsWith(suffix, StringComparison.OrdinalIgnoreCase) && s.Length > suffix.Length)
            {
                s = s[..^suffix.Length];
                break;
            }
        }

        if (NuGetVersion.TryParse(s, out version))
        {
            return true;
        }

        // Handle dot-separated qualifier like 3.1.2.alpha1 -> 3.1.2-alpha1
        string[] dotParts = s.Split('.');
        int numCount = 0;
        while (numCount < dotParts.Length && numCount < 4 && dotParts[numCount].Length > 0 && dotParts[numCount].All(char.IsAsciiDigit))
        {
            numCount++;
        }

        if (numCount == 0)
        {
            return false;
        }

        string numeric = string.Join('.', dotParts[..numCount]);
        if (numCount < dotParts.Length)
        {
            string qualifier = string.Join('.', dotParts[numCount..]).Replace('_', '-');
            return NuGetVersion.TryParse(numeric + "-" + qualifier, out version);
        }

        return NuGetVersion.TryParse(numeric, out version);
    }
}
