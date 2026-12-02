using System.Xml;
using System.Xml.Linq;
using DepRisk.Core;
using DepRisk.Core.Planning;
using DepRisk.Core.Versioning;

namespace DepRisk.Data.Planning;

/// <summary>
/// Offline producer of <c>catalog.v1</c> from a local NuGet global-packages cache (<c>&lt;cache&gt;/&lt;id&gt;/&lt;version&gt;/&lt;id&gt;.nuspec</c>, ADR 0039).
/// Never makes network calls, never follows symbolic links, and disables XML DTD processing.
/// </summary>
public static class NuGetCacheCatalogBuilder
{
    private const int MaxNuspecBytes = 2 * 1024 * 1024;

    public static CandidateCatalog Build(string cacheDirectory, IReadOnlySet<string>? filterPackageIds = null)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(cacheDirectory);
        string root = Path.GetFullPath(cacheDirectory);

        if (!Directory.Exists(root))
        {
            throw new InvalidInputException($"NuGet package cache directory does not exist: {SafeText.Clean(root, 200)}");
        }

        Dictionary<string, List<(CatalogVersion Entry, NuGetVersion Parsed)>> byPackage = new(StringComparer.OrdinalIgnoreCase);
        Dictionary<string, string> canonicalIds = new(StringComparer.OrdinalIgnoreCase);

        foreach (string pkgDir in Directory.EnumerateDirectories(root))
        {
            DirectoryInfo pkgInfo = new(pkgDir);

            if (pkgInfo.LinkTarget is not null)
            {
                continue;
            }

            if (filterPackageIds is not null && !filterPackageIds.Contains(pkgInfo.Name))
            {
                continue;
            }

            foreach (string verDir in Directory.EnumerateDirectories(pkgDir))
            {
                DirectoryInfo verInfo = new(verDir);

                if (verInfo.LinkTarget is not null)
                {
                    continue;
                }

                string? nuspec = Directory.EnumerateFiles(verDir, "*.nuspec").FirstOrDefault();

                if (nuspec is null)
                {
                    continue;
                }

                if (TryReadNuspec(nuspec, out string? id, out CatalogVersion? version, out NuGetVersion? parsed)
                    && id is not null && version is not null && parsed is not null)
                {
                    if (filterPackageIds is not null && !filterPackageIds.Contains(id))
                    {
                        continue;
                    }

                    canonicalIds.TryAdd(id, id);
                    string key = canonicalIds[id];

                    if (!byPackage.TryGetValue(key, out List<(CatalogVersion Entry, NuGetVersion Parsed)>? list))
                    {
                        list = [];
                        byPackage[key] = list;
                    }

                    if (!list.Any(x => string.Equals(x.Entry.Version, version.Version, StringComparison.OrdinalIgnoreCase)))
                    {
                        list.Add((version, parsed));
                    }
                }
            }
        }

        List<CatalogPackage> packages = byPackage
            .OrderBy(p => p.Key, StringComparer.OrdinalIgnoreCase)
            .Select(p => new CatalogPackage(
                p.Key,
                p.Value.OrderBy(v => v.Parsed).Select(v => v.Entry).ToList()))
            .ToList();

        return new CandidateCatalog(Ecosystem.NuGet.Id, "local-nuget-cache", null, packages);
    }

    private static bool TryReadNuspec(string path, out string? id, out CatalogVersion? catalogVersion, out NuGetVersion? parsed)
    {
        id = null;
        catalogVersion = null;
        parsed = null;

        FileInfo info = new(path);

        if (info.LinkTarget is not null || info.Length > MaxNuspecBytes)
        {
            return false;
        }

        XDocument doc;

        try
        {
            XmlReaderSettings settings = new()
            {
                DtdProcessing = DtdProcessing.Prohibit,
                XmlResolver = null,
                MaxCharactersInDocument = MaxNuspecBytes,
            };

            using FileStream stream = File.OpenRead(path);
            using XmlReader reader = XmlReader.Create(stream, settings);
            doc = XDocument.Load(reader);
        }
        catch (Exception ex) when (ex is XmlException or IOException or UnauthorizedAccessException)
        {
            return false;
        }

        XElement? metadata = doc.Root?.Elements().FirstOrDefault(e => e.Name.LocalName == "metadata");

        if (metadata is null)
        {
            return false;
        }

        string? rawId = metadata.Elements().FirstOrDefault(e => e.Name.LocalName == "id")?.Value.Trim();
        string? rawVersion = metadata.Elements().FirstOrDefault(e => e.Name.LocalName == "version")?.Value.Trim();

        if (string.IsNullOrWhiteSpace(rawId) || string.IsNullOrWhiteSpace(rawVersion) || !Ecosystem.NuGet.TryParseVersion(rawVersion, out parsed) || parsed is null)
        {
            return false;
        }

        string? license = null;
        XElement? licenseEl = metadata.Elements().FirstOrDefault(e => e.Name.LocalName == "license");

        if (licenseEl is not null && string.Equals(licenseEl.Attribute("type")?.Value, "expression", StringComparison.OrdinalIgnoreCase))
        {
            string trimmed = licenseEl.Value.Trim();

            if (!string.IsNullOrEmpty(trimmed) && trimmed.Length <= 200 && !trimmed.Any(char.IsControl))
            {
                license = trimmed;
            }
        }

        Dictionary<string, string> deps = new(StringComparer.OrdinalIgnoreCase);
        XElement? depsEl = metadata.Elements().FirstOrDefault(e => e.Name.LocalName == "dependencies");

        if (depsEl is not null)
        {
            foreach (XElement dep in depsEl.Descendants().Where(e => e.Name.LocalName == "dependency"))
            {
                string? depId = dep.Attribute("id")?.Value.Trim();
                string? depVer = dep.Attribute("version")?.Value.Trim();

                if (!string.IsNullOrWhiteSpace(depId) && !string.IsNullOrWhiteSpace(depVer))
                {
                    deps.TryAdd(depId, UrlCredentials.Mask(depVer));
                }
            }
        }

        id = rawId;
        catalogVersion = new CatalogVersion(rawVersion, license, deps);
        return true;
    }
}
