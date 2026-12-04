using System.Text.Json;
using System.Xml;
using DepRisk.Core;
using DepRisk.Core.Model;
using DepRisk.Core.Planning;
using DepRisk.Core.Policy;
using DepRisk.Data.Planning;

namespace DepRisk.Data;

public sealed record LicenseOptions(
    string ScanPath,
    Ecosystem? Ecosystem,
    IReadOnlyList<string> Allow,
    IReadOnlyList<string> Deny,
    bool FailOnUnknown,
    string? CatalogPath);

public sealed record LicenseOutcome(LicenseResult Result, string InputsDigest);

/// <summary>
/// Offline SPDX license extractor and evaluator (S68, ADR 0064).
/// Reads resolved packages via <see cref="ScanService"/> and extracts SPDX license metadata strictly offline from
/// CycloneDX/SPDX SBOMs, <c>catalog.v1</c>, <c>composer.lock</c>, <c>package-lock.json</c>, <c>pnpm-lock.yaml</c>,
/// and <c>pom.xml</c> (XXE-hardened). Zero network calls.
/// </summary>
public static class LicenseService
{
    private const long MaxMetadataFileBytes = 32L * 1024 * 1024;
    private static readonly JsonDocumentOptions JsonOptions = new() { MaxDepth = 64, CommentHandling = JsonCommentHandling.Disallow };

    public static LicenseOutcome Run(LicenseOptions options, ToolInfo tool)
    {
        ArgumentNullException.ThrowIfNull(options);
        ArgumentNullException.ThrowIfNull(tool);

        ScanResult scan = ScanService.Scan(options.ScanPath, tool, options.Ecosystem);
        Dictionary<(string Pkg, string Ver), (string License, string Source)> metadata = new();

        // 1. Optional catalog.v1 license metadata
        string catalogDigest = "none";

        if (!string.IsNullOrWhiteSpace(options.CatalogPath))
        {
            LoadedCatalog catalog = CandidateCatalogLoader.Load(options.CatalogPath);
            catalogDigest = catalog.Digest;

            foreach (CatalogPackage entry in catalog.Catalog.Packages)
            {
                foreach (CatalogVersion cv in entry.Versions)
                {
                    if (!string.IsNullOrWhiteSpace(cv.License))
                    {
                        metadata.TryAdd((entry.Id.ToLowerInvariant(), cv.Version), (cv.License!, "catalog.v1"));
                    }
                }
            }
        }

        // 2. Local manifest / lockfile / SBOM metadata under ScanPath
        CollectLocalLicenseMetadata(options.ScanPath, metadata);

        // 3. Deduplicate resolved packages and pair with extracted license metadata
        Dictionary<(string PkgLower, string Ver), (string Package, string Version)> uniquePackages = new();

        foreach (ProjectGraph project in scan.Projects)
        {
            foreach (TargetGraph target in project.Targets)
            {
                foreach (ResolvedPackage pkg in target.Packages)
                {
                    uniquePackages.TryAdd((pkg.Id.ToLowerInvariant(), pkg.Version), (pkg.Id, pkg.Version));
                }
            }
        }

        List<(string Package, string Version, string? License, string Source)> items = [];

        foreach (((string pkgLower, string ver), (string pkgId, string version)) in uniquePackages)
        {
            if (metadata.TryGetValue((pkgLower, ver), out (string License, string Source) found))
            {
                items.Add((pkgId, version, found.License, found.Source));
            }
            else if (metadata.TryGetValue((pkgLower, "*"), out (string License, string Source) wildcard))
            {
                items.Add((pkgId, version, wildcard.License, wildcard.Source));
            }
            else
            {
                items.Add((pkgId, version, null, "none"));
            }
        }

        LicenseResult result = LicensePolicyEvaluator.Evaluate(
            tool,
            scan.Ecosystem,
            items,
            options.Allow,
            options.Deny,
            options.FailOnUnknown);

        string scanDigest = Digest.Sha256Hex(ScanResultJson.Serialize(scan));
        string inputsDigest = Digest.Sha256Hex(
            $"scan:{scanDigest}\ncatalog:{catalogDigest}\nallow:{string.Join(',', result.Allow)}\ndeny:{string.Join(',', result.Deny)}\nfailUnknown:{options.FailOnUnknown}\n");

        return new LicenseOutcome(result, inputsDigest);
    }

    private static void CollectLocalLicenseMetadata(string scanPath, Dictionary<(string Pkg, string Ver), (string License, string Source)> metadata)
    {
        string full = Path.GetFullPath(scanPath);
        List<string> candidates = [];

        if (File.Exists(full))
        {
            candidates.Add(full);
        }
        else if (Directory.Exists(full))
        {
            foreach (string name in new[] { "package-lock.json", "composer.lock", "pnpm-lock.yaml", "pom.xml", "bom.json", "sbom.json", "sbom.cdx.json", "sbom.spdx.json" })
            {
                string p = Path.Combine(full, name);
                if (File.Exists(p))
                {
                    candidates.Add(p);
                }
            }
        }

        foreach (string file in candidates)
        {
            try
            {
                FileInfo fi = new(file);
                if (fi.Length > MaxMetadataFileBytes || (fi.Attributes & FileAttributes.ReparsePoint) != 0)
                {
                    continue;
                }

                string name = Path.GetFileName(file).ToLowerInvariant();
                if (name.EndsWith(".xml", StringComparison.Ordinal) || name.Contains("pom.xml", StringComparison.Ordinal))
                {
                    ReadPomLicenses(file, metadata);
                }
                else if (name.EndsWith(".yaml", StringComparison.Ordinal) || name.EndsWith(".yml", StringComparison.Ordinal) || name.Contains("pnpm-lock", StringComparison.Ordinal))
                {
                    ReadPnpmLicenses(file, metadata);
                }
                else
                {
                    ReadJsonLicenses(file, name, metadata);
                }
            }
            catch
            {
                // Best-effort offline metadata extraction: malformed optional metadata falls back to unknown.
            }
        }
    }

    private static void ReadJsonLicenses(string file, string fileName, Dictionary<(string Pkg, string Ver), (string License, string Source)> metadata)
    {
        byte[] bytes = File.ReadAllBytes(file);
        using JsonDocument doc = JsonDocument.Parse(bytes, JsonOptions);
        JsonElement root = doc.RootElement;

        if (root.ValueKind != JsonValueKind.Object)
        {
            return;
        }

        // CycloneDX SBOM
        if (root.TryGetProperty("bomFormat", out JsonElement bf) && bf.ValueKind == JsonValueKind.String
            && bf.GetString()!.Equals("CycloneDX", StringComparison.OrdinalIgnoreCase)
            && root.TryGetProperty("components", out JsonElement components) && components.ValueKind == JsonValueKind.Array)
        {
            foreach (JsonElement comp in components.EnumerateArray())
            {
                string? name = TryString(comp, "name");
                string? group = TryString(comp, "group");
                string? ver = TryString(comp, "version");
                if (string.IsNullOrWhiteSpace(name) || string.IsNullOrWhiteSpace(ver))
                {
                    continue;
                }

                string pkgId = string.IsNullOrWhiteSpace(group) ? name! : $"{group}:{name}";
                string? lic = ExtractCycloneDxLicense(comp);
                if (lic is not null)
                {
                    metadata.TryAdd((pkgId.ToLowerInvariant(), ver!), (lic, "cyclonedx"));
                    metadata.TryAdd((name!.ToLowerInvariant(), ver!), (lic, "cyclonedx"));
                }
            }

            return;
        }

        // SPDX SBOM
        if (root.TryGetProperty("spdxVersion", out _) && root.TryGetProperty("packages", out JsonElement spdxPkgs) && spdxPkgs.ValueKind == JsonValueKind.Array)
        {
            foreach (JsonElement pkg in spdxPkgs.EnumerateArray())
            {
                string? name = TryString(pkg, "name");
                string? ver = TryString(pkg, "versionInfo");
                string? lic = TryString(pkg, "licenseConcluded") ?? TryString(pkg, "licenseDeclared");
                if (!string.IsNullOrWhiteSpace(name) && !string.IsNullOrWhiteSpace(ver) && !string.IsNullOrWhiteSpace(lic))
                {
                    metadata.TryAdd((name!.ToLowerInvariant(), ver!), (lic!, "spdx"));
                }
            }

            return;
        }

        // composer.lock (packages + packages-dev arrays)
        if (fileName.Contains("composer", StringComparison.Ordinal) || root.TryGetProperty("content-hash", out _))
        {
            foreach (string section in new[] { "packages", "packages-dev" })
            {
                if (!root.TryGetProperty(section, out JsonElement arr) || arr.ValueKind != JsonValueKind.Array)
                {
                    continue;
                }

                foreach (JsonElement pkg in arr.EnumerateArray())
                {
                    string? name = TryString(pkg, "name");
                    string? ver = TryString(pkg, "version")?.TrimStart('v', 'V');
                    if (string.IsNullOrWhiteSpace(name) || string.IsNullOrWhiteSpace(ver))
                    {
                        continue;
                    }

                    if (pkg.TryGetProperty("license", out JsonElement licEl) && licEl.ValueKind == JsonValueKind.Array)
                    {
                        List<string> lics = licEl.EnumerateArray()
                            .Where(x => x.ValueKind == JsonValueKind.String && !string.IsNullOrWhiteSpace(x.GetString()))
                            .Select(x => x.GetString()!.Trim())
                            .ToList();

                        if (lics.Count > 0)
                        {
                            metadata.TryAdd((name!.ToLowerInvariant(), ver!), (string.Join(" OR ", lics), "composer.lock"));
                        }
                    }
                }
            }

            return;
        }

        // package-lock.json v2/v3 ("packages" object)
        if (root.TryGetProperty("packages", out JsonElement npmPkgs) && npmPkgs.ValueKind == JsonValueKind.Object)
        {
            foreach (JsonProperty prop in npmPkgs.EnumerateObject())
            {
                if (string.IsNullOrEmpty(prop.Name) || prop.Value.ValueKind != JsonValueKind.Object)
                {
                    continue;
                }

                string? ver = TryString(prop.Value, "version");
                string? lic = TryString(prop.Value, "license");
                if (string.IsNullOrWhiteSpace(ver) || string.IsNullOrWhiteSpace(lic))
                {
                    continue;
                }

                string pkgName = TryString(prop.Value, "name") ?? ExtractNpmNameFromPath(prop.Name);
                if (!string.IsNullOrWhiteSpace(pkgName))
                {
                    metadata.TryAdd((pkgName.ToLowerInvariant(), ver!), (lic!, "package-lock.json"));
                }
            }
        }
    }

    private static string? ExtractCycloneDxLicense(JsonElement comp)
    {
        if (!comp.TryGetProperty("licenses", out JsonElement lics) || lics.ValueKind != JsonValueKind.Array)
        {
            return null;
        }

        List<string> found = [];

        foreach (JsonElement item in lics.EnumerateArray())
        {
            if (item.ValueKind != JsonValueKind.Object)
            {
                continue;
            }

            if (TryString(item, "expression") is { Length: > 0 } expr)
            {
                found.Add(expr);
            }
            else if (item.TryGetProperty("license", out JsonElement inner) && inner.ValueKind == JsonValueKind.Object)
            {
                string? id = TryString(inner, "id") ?? TryString(inner, "name");
                if (!string.IsNullOrWhiteSpace(id))
                {
                    found.Add(id!);
                }
            }
        }

        return found.Count == 0 ? null : string.Join(" OR ", found);
    }

    private static string ExtractNpmNameFromPath(string key)
    {
        const string marker = "node_modules/";
        int idx = key.LastIndexOf(marker, StringComparison.Ordinal);
        return idx >= 0 ? key[(idx + marker.Length)..] : key;
    }

    private static void ReadPnpmLicenses(string file, Dictionary<(string Pkg, string Ver), (string License, string Source)> metadata)
    {
        string? currentPkg = null;
        string? currentVer = null;

        foreach (string raw in File.ReadLines(file))
        {
            string trimmed = raw.Trim();
            if (trimmed.Length == 0 || trimmed.StartsWith('#'))
            {
                continue;
            }

            if (raw.StartsWith("  ", StringComparison.Ordinal) && !raw.StartsWith("   ", StringComparison.Ordinal) && trimmed.EndsWith(':'))
            {
                string header = trimmed.TrimEnd(':').Trim('\'', '"');
                int at = header.LastIndexOf('@');
                if (at > 0 && at < header.Length - 1)
                {
                    currentPkg = header[..at].TrimStart('/');
                    currentVer = header[(at + 1)..].Split('(')[0];
                }
            }
            else if (currentPkg is not null && currentVer is not null && trimmed.StartsWith("license:", StringComparison.Ordinal))
            {
                string lic = trimmed[8..].Trim().Trim('\'', '"');
                if (lic.Length > 0)
                {
                    metadata.TryAdd((currentPkg.ToLowerInvariant(), currentVer), (lic, "pnpm-lock.yaml"));
                }
            }
        }
    }

    private static void ReadPomLicenses(string file, Dictionary<(string Pkg, string Ver), (string License, string Source)> metadata)
    {
        XmlReaderSettings settings = new()
        {
            DtdProcessing = DtdProcessing.Prohibit,
            XmlResolver = null,
            MaxCharactersInDocument = 4 * 1024 * 1024,
        };

        using FileStream fs = File.OpenRead(file);
        using XmlReader reader = XmlReader.Create(fs, settings);
        XmlDocument xml = new() { XmlResolver = null };
        xml.Load(reader);

        XmlNodeList? licenseNodes = xml.GetElementsByTagName("license");
        List<string> projectLicenses = [];

        if (licenseNodes is not null)
        {
            foreach (XmlNode ln in licenseNodes)
            {
                foreach (XmlNode child in ln.ChildNodes)
                {
                    if (child.LocalName == "name" && !string.IsNullOrWhiteSpace(child.InnerText))
                    {
                        projectLicenses.Add(child.InnerText.Trim());
                    }
                }
            }
        }

        if (projectLicenses.Count > 0)
        {
            string? groupId = xml.SelectSingleNode("/*[local-name()='project']/*[local-name()='groupId']")?.InnerText?.Trim();
            string? artifactId = xml.SelectSingleNode("/*[local-name()='project']/*[local-name()='artifactId']")?.InnerText?.Trim();
            if (!string.IsNullOrWhiteSpace(groupId) && !string.IsNullOrWhiteSpace(artifactId))
            {
                metadata.TryAdd(($"{groupId}:{artifactId}".ToLowerInvariant(), "*"), (string.Join(" OR ", projectLicenses), "pom.xml"));
            }
        }
    }

    private static string? TryString(JsonElement obj, string prop) =>
        obj.TryGetProperty(prop, out JsonElement el) && el.ValueKind == JsonValueKind.String ? el.GetString() : null;
}

public static class LicenseResultJson
{
    public static string Serialize(LicenseResult result)
    {
        ArgumentNullException.ThrowIfNull(result);
        return JsonSerializer.Serialize(result, OutputJson.Options) + "\n";
    }
}
