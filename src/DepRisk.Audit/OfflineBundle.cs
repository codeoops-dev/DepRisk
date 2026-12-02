using System.IO.Compression;
using System.Security.Cryptography;
using System.Text;
using System.Text.Encodings.Web;
using System.Text.Json;
using DepRisk.Core;
using DepRisk.Core.Model;

namespace DepRisk.Audit;

public sealed record BundleInput(string Role, string SourcePath);

public sealed record BundleFileEntry(string Role, string Path, string Sha256, long Bytes);

public sealed record BundleManifest(
    int SchemaVersion,
    ToolInfo Tool,
    string CreatedAt,
    IReadOnlyList<BundleFileEntry> Files)
{
    public const int CurrentSchemaVersion = 1;
}

public sealed record BundleVerification(
    BundleManifest Manifest,
    string? KeyId,
    string BundleDigest);

/// <summary>
/// Creates, verifies, and safely imports DSSE-signed offline data bundles (<c>bundle.v1</c>, ADR 0047).
/// Every payload entry is hashed (SHA-256) into a canonical manifest signed with ECDSA P-256 (DSSEv1).
/// Verification checks the signature, exact file set (no missing or extra entries), path safety, and every byte's SHA-256
/// before <see cref="Import"/> writes anything to disk.
/// </summary>
public static class OfflineBundle
{
    public const string ManifestEntryName = "manifest.dsse.json";
    public const string PayloadType = "application/vnd.deprisk.bundle-manifest+json";
    public const int MaxFiles = 4096;
    public const long MaxTotalUncompressedBytes = 1024L * 1024L * 1024L; // 1 GiB

    public static readonly IReadOnlySet<string> AllowedRoles = new HashSet<string>(
        ["advisories", "epss", "kev", "symbols", "catalog", "risk-params"],
        StringComparer.Ordinal);

    private static readonly UTF8Encoding Utf8NoBom = new(encoderShouldEmitUTF8Identifier: false);
    private static readonly DateTimeOffset FixedZipTimestamp = new(2026, 1, 1, 0, 0, 0, TimeSpan.Zero);

    public static BundleVerification Create(
        IReadOnlyList<BundleInput> inputs,
        AuditSigner privateKey,
        string outputZipPath,
        ToolInfo tool,
        string createdAt)
    {
        ArgumentNullException.ThrowIfNull(inputs);
        ArgumentNullException.ThrowIfNull(privateKey);
        ArgumentException.ThrowIfNullOrWhiteSpace(outputZipPath);
        ArgumentNullException.ThrowIfNull(tool);
        ArgumentException.ThrowIfNullOrWhiteSpace(createdAt);

        if (inputs.Count == 0)
        {
            throw new InvalidInputException("a bundle needs at least one input (--advisories, --epss, --kev, --symbols, --catalog, or --risk-params).");
        }

        List<(BundleFileEntry Entry, string FullSourcePath)> staged = [];
        HashSet<string> seenPaths = new(StringComparer.Ordinal);
        long totalBytes = 0;

        foreach (BundleInput input in inputs)
        {
            if (!AllowedRoles.Contains(input.Role))
            {
                throw new InvalidInputException($"unsupported bundle role '{SafeText.Clean(input.Role, 40)}'.");
            }

            string fullSource = Path.GetFullPath(input.SourcePath);

            if (File.Exists(fullSource))
            {
                StageFile(input.Role, fullSource, Path.GetFileName(fullSource), staged, seenPaths, ref totalBytes);
            }
            else if (Directory.Exists(fullSource))
            {
                foreach (string file in Directory.EnumerateFiles(fullSource, "*", SearchOption.AllDirectories)
                    .OrderBy(f => f, StringComparer.Ordinal))
                {
                    string rel = Path.GetRelativePath(fullSource, file).Replace('\\', '/');
                    StageFile(input.Role, file, rel, staged, seenPaths, ref totalBytes);
                }
            }
            else
            {
                throw new InvalidInputException($"bundle input not found: {SafeText.Clean(input.SourcePath, 200)}");
            }
        }

        if (staged.Count == 0)
        {
            throw new InvalidInputException("no files were found in the specified bundle inputs.");
        }

        staged.Sort((a, b) => string.Compare(a.Entry.Path, b.Entry.Path, StringComparison.Ordinal));
        BundleManifest manifest = new(
            BundleManifest.CurrentSchemaVersion,
            tool,
            createdAt,
            staged.Select(s => s.Entry).ToList());

        byte[] manifestBytes = SerializeManifestBytes(manifest);
        string envelopeJson = Dsse.Sign(privateKey, PayloadType, manifestBytes);

        string fullOut = Path.GetFullPath(outputZipPath);
        string? parent = Path.GetDirectoryName(fullOut);

        if (!string.IsNullOrEmpty(parent))
        {
            Directory.CreateDirectory(parent);
        }

        using (FileStream fs = File.Create(fullOut))
        using (ZipArchive zip = new(fs, ZipArchiveMode.Create, leaveOpen: false))
        {
            ZipArchiveEntry manifestEntry = zip.CreateEntry(ManifestEntryName, CompressionLevel.Optimal);
            manifestEntry.LastWriteTime = FixedZipTimestamp;

            using (Stream ms = manifestEntry.Open())
            {
                byte[] envBytes = Utf8NoBom.GetBytes(envelopeJson);
                ms.Write(envBytes, 0, envBytes.Length);
            }

            foreach ((BundleFileEntry entry, string sourceFile) in staged)
            {
                ZipArchiveEntry zEntry = zip.CreateEntry(entry.Path, CompressionLevel.Optimal);
                zEntry.LastWriteTime = FixedZipTimestamp;

                using Stream src = File.OpenRead(sourceFile);
                using Stream dst = zEntry.Open();
                src.CopyTo(dst);
            }
        }

        string bundleDigest = Digest.Sha256Hex(File.ReadAllBytes(fullOut));
        return new BundleVerification(manifest, privateKey.KeyId(), bundleDigest);
    }

    public static BundleVerification Verify(string bundleZipPath, AuditSigner publicKey)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(bundleZipPath);
        ArgumentNullException.ThrowIfNull(publicKey);

        string fullPath = Path.GetFullPath(bundleZipPath);

        if (!File.Exists(fullPath))
        {
            throw new InvalidInputException($"bundle file not found: {SafeText.Clean(bundleZipPath, 200)}");
        }

        FileInfo fi = new(fullPath);

        if (fi.LinkTarget is not null)
        {
            throw new AuditException("bundle file must not be a symbolic link.");
        }

        string bundleDigest = Digest.Sha256Hex(File.ReadAllBytes(fullPath));

        using FileStream fs = File.OpenRead(fullPath);
        using ZipArchive zip = OpenArchiveStrict(fs);

        (BundleManifest manifest, string? keyId) = VerifyArchiveInternal(zip, publicKey);
        return new BundleVerification(manifest, keyId, bundleDigest);
    }

    public static BundleVerification Import(string bundleZipPath, AuditSigner publicKey, string destinationDir, bool force)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(bundleZipPath);
        ArgumentNullException.ThrowIfNull(publicKey);
        ArgumentException.ThrowIfNullOrWhiteSpace(destinationDir);

        string fullZip = Path.GetFullPath(bundleZipPath);

        if (!File.Exists(fullZip))
        {
            throw new InvalidInputException($"bundle file not found: {SafeText.Clean(bundleZipPath, 200)}");
        }

        string fullDest = Path.GetFullPath(destinationDir);

        if (Directory.Exists(fullDest) && Directory.EnumerateFileSystemEntries(fullDest).Any() && !force)
        {
            throw new InvalidInputException(
                $"destination '{SafeText.Clean(destinationDir, 120)}' already exists and is not empty (pass --force to overwrite).");
        }

        string bundleDigest = Digest.Sha256Hex(File.ReadAllBytes(fullZip));

        using FileStream fs = File.OpenRead(fullZip);
        using ZipArchive zip = OpenArchiveStrict(fs);

        // 1. Verify the ENTIRE bundle (signature + every entry's SHA-256 + no extra entries) BEFORE writing any file.
        (BundleManifest manifest, string? keyId) = VerifyArchiveInternal(zip, publicKey);

        // 2. Extract only verified manifest entries into fullDest with strict path-containment check.
        Directory.CreateDirectory(fullDest);
        string destPrefix = fullDest.EndsWith(Path.DirectorySeparatorChar) ? fullDest : fullDest + Path.DirectorySeparatorChar;

        foreach (BundleFileEntry entry in manifest.Files)
        {
            string targetPath = Path.GetFullPath(Path.Combine(fullDest, entry.Path.Replace('/', Path.DirectorySeparatorChar)));

            if (!targetPath.StartsWith(destPrefix, StringComparison.Ordinal))
            {
                throw new AuditException($"bundle entry escapes destination directory: '{SafeText.Clean(entry.Path, 120)}'.");
            }

            string? dir = Path.GetDirectoryName(targetPath);

            if (!string.IsNullOrEmpty(dir))
            {
                Directory.CreateDirectory(dir);
            }

            ZipArchiveEntry zEntry = zip.GetEntry(entry.Path)
                ?? throw new AuditException($"missing verified bundle entry '{SafeText.Clean(entry.Path, 120)}'.");

            using Stream src = zEntry.Open();
            using FileStream dst = File.Create(targetPath);
            src.CopyTo(dst);
        }

        return new BundleVerification(manifest, keyId, bundleDigest);
    }

    public static string SerializeVerificationJson(BundleVerification verification, ToolInfo tool)
    {
        using MemoryStream stream = new();

        using (Utf8JsonWriter writer = new(stream, new JsonWriterOptions { Indented = true, Encoder = JavaScriptEncoder.UnsafeRelaxedJsonEscaping }))
        {
            writer.WriteStartObject();
            writer.WriteNumber("schemaVersion", BundleManifest.CurrentSchemaVersion);

            writer.WriteStartObject("tool");
            writer.WriteString("name", tool.Name);
            writer.WriteString("version", tool.Version);
            writer.WriteEndObject();

            writer.WriteBoolean("verified", true);
            writer.WriteString("bundleDigest", verification.BundleDigest);

            if (verification.KeyId is not null)
            {
                writer.WriteString("keyId", verification.KeyId);
            }

            writer.WriteString("createdAt", verification.Manifest.CreatedAt);
            writer.WriteStartArray("files");

            foreach (BundleFileEntry f in verification.Manifest.Files)
            {
                writer.WriteStartObject();
                writer.WriteString("role", f.Role);
                writer.WriteString("path", f.Path);
                writer.WriteString("sha256", f.Sha256);
                writer.WriteNumber("bytes", f.Bytes);
                writer.WriteEndObject();
            }

            writer.WriteEndArray();
            writer.WriteEndObject();
        }

        return Utf8NoBom.GetString(stream.ToArray()) + "\n";
    }

    private static ZipArchive OpenArchiveStrict(FileStream fs)
    {
        try
        {
            return new ZipArchive(fs, ZipArchiveMode.Read, leaveOpen: true);
        }
        catch (InvalidDataException ex)
        {
            throw new AuditException($"bundle is not a valid ZIP archive ({ex.Message})", ex);
        }
    }

    private static (BundleManifest Manifest, string? KeyId) VerifyArchiveInternal(ZipArchive zip, AuditSigner publicKey)
    {
        if (zip.Entries.Count == 0 || zip.Entries.Count > MaxFiles + 1)
        {
            throw new AuditException($"bundle entry count ({zip.Entries.Count}) is outside allowed bounds [1, {MaxFiles + 1}].");
        }

        Dictionary<string, ZipArchiveEntry> entries = new(StringComparer.Ordinal);

        foreach (ZipArchiveEntry e in zip.Entries)
        {
            if (e.FullName.EndsWith('/'))
            {
                continue; // Directory entry
            }

            if (!entries.TryAdd(e.FullName, e))
            {
                throw new AuditException($"bundle contains duplicate ZIP entry '{SafeText.Clean(e.FullName, 120)}'.");
            }
        }

        if (!entries.TryGetValue(ManifestEntryName, out ZipArchiveEntry? manifestEntry))
        {
            throw new AuditException($"bundle is missing '{ManifestEntryName}'.");
        }

        string envelopeJson;

        using (Stream s = manifestEntry.Open())
        using (StreamReader reader = new(s, Encoding.UTF8))
        {
            envelopeJson = reader.ReadToEnd();
        }

        DsseVerification dsse = Dsse.Verify(envelopeJson, publicKey);

        if (!string.Equals(dsse.PayloadType, PayloadType, StringComparison.Ordinal))
        {
            throw new AuditException($"unexpected DSSE payloadType '{SafeText.Clean(dsse.PayloadType, 80)}' (expected '{PayloadType}').");
        }

        BundleManifest manifest = ParseManifest(dsse.Payload);

        // Check exact set equality: no extra entries in ZIP outside manifest + manifest.dsse.json.
        HashSet<string> expectedPaths = new(StringComparer.Ordinal);
        long totalBytes = 0;

        foreach (BundleFileEntry item in manifest.Files)
        {
            ValidateRelativeBundlePath(item.Path, item.Role);

            if (!expectedPaths.Add(item.Path))
            {
                throw new AuditException($"bundle manifest contains duplicate path '{SafeText.Clean(item.Path, 120)}'.");
            }

            if (!entries.TryGetValue(item.Path, out ZipArchiveEntry? zipEntry))
            {
                throw new AuditException($"bundle is missing signed file '{SafeText.Clean(item.Path, 120)}'.");
            }

            (string actualSha, long actualBytes) = HashEntryBounded(zipEntry, ref totalBytes);

            if (actualBytes != item.Bytes || !string.Equals(actualSha, item.Sha256, StringComparison.Ordinal))
            {
                throw new AuditException(
                    $"bundle file '{SafeText.Clean(item.Path, 120)}' failed integrity check (expected {item.Sha256} / {item.Bytes} B, got {actualSha} / {actualBytes} B).");
            }
        }

        foreach (string actualPath in entries.Keys)
        {
            if (actualPath != ManifestEntryName && !expectedPaths.Contains(actualPath))
            {
                throw new AuditException($"bundle contains unsigned extra file '{SafeText.Clean(actualPath, 120)}'.");
            }
        }

        return (manifest, dsse.KeyId);
    }

    private static (string Sha256Hex, long Bytes) HashEntryBounded(ZipArchiveEntry entry, ref long totalBytes)
    {
        using Stream stream = entry.Open();
        using IncrementalHash hasher = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
        byte[] buffer = new byte[16 * 1024];
        long count = 0;
        int read;

        while ((read = stream.Read(buffer, 0, buffer.Length)) > 0)
        {
            count += read;
            totalBytes += read;

            if (totalBytes > MaxTotalUncompressedBytes)
            {
                throw new AuditException($"bundle exceeds the {MaxTotalUncompressedBytes / (1024 * 1024)} MiB uncompressed limit.");
            }

            hasher.AppendData(buffer, 0, read);
        }

        return (Convert.ToHexString(hasher.GetHashAndReset()).ToLowerInvariant(), count);
    }

    private static void StageFile(
        string role,
        string fullSourcePath,
        string relWithinRole,
        List<(BundleFileEntry Entry, string FullSourcePath)> staged,
        HashSet<string> seenPaths,
        ref long totalBytes)
    {
        if (staged.Count >= MaxFiles)
        {
            throw new InvalidInputException($"bundle exceeds the {MaxFiles} file limit.");
        }

        FileInfo fi = new(fullSourcePath);

        if (fi.LinkTarget is not null)
        {
            throw new InvalidInputException($"bundle input must not be a symbolic link: {SafeText.Clean(fullSourcePath, 200)}");
        }

        string entryPath = $"files/{role}/{relWithinRole.TrimStart('/')}";
        ValidateRelativeBundlePath(entryPath, role);

        if (!seenPaths.Add(entryPath))
        {
            throw new InvalidInputException($"duplicate bundle entry path '{SafeText.Clean(entryPath, 120)}'.");
        }

        totalBytes += fi.Length;

        if (totalBytes > MaxTotalUncompressedBytes)
        {
            throw new InvalidInputException($"bundle inputs exceed the {MaxTotalUncompressedBytes / (1024 * 1024)} MiB limit.");
        }

        byte[] bytes = File.ReadAllBytes(fullSourcePath);
        string sha = Digest.Sha256Hex(bytes);
        staged.Add((new BundleFileEntry(role, entryPath, sha, bytes.LongLength), fullSourcePath));
    }

    private static void ValidateRelativeBundlePath(string path, string role)
    {
        if (string.IsNullOrWhiteSpace(path)
            || path.StartsWith('/')
            || path.Contains('\\')
            || path.Contains('\0')
            || !path.StartsWith($"files/{role}/", StringComparison.Ordinal))
        {
            throw new AuditException($"invalid bundle entry path '{SafeText.Clean(path, 120)}'.");
        }

        foreach (string seg in path.Split('/'))
        {
            if (seg is "" or "." or "..")
            {
                throw new AuditException($"unsafe bundle path segment in '{SafeText.Clean(path, 120)}'.");
            }
        }
    }

    private static byte[] SerializeManifestBytes(BundleManifest manifest)
    {
        using MemoryStream stream = new();

        using (Utf8JsonWriter writer = new(stream, new JsonWriterOptions { Indented = false, Encoder = JavaScriptEncoder.UnsafeRelaxedJsonEscaping }))
        {
            writer.WriteStartObject();
            writer.WriteNumber("schemaVersion", manifest.SchemaVersion);

            writer.WriteStartObject("tool");
            writer.WriteString("name", manifest.Tool.Name);
            writer.WriteString("version", manifest.Tool.Version);
            writer.WriteEndObject();

            writer.WriteString("createdAt", manifest.CreatedAt);
            writer.WriteStartArray("files");

            foreach (BundleFileEntry f in manifest.Files)
            {
                writer.WriteStartObject();
                writer.WriteString("role", f.Role);
                writer.WriteString("path", f.Path);
                writer.WriteString("sha256", f.Sha256);
                writer.WriteNumber("bytes", f.Bytes);
                writer.WriteEndObject();
            }

            writer.WriteEndArray();
            writer.WriteEndObject();
        }

        return stream.ToArray();
    }

    private static BundleManifest ParseManifest(byte[] payload)
    {
        JsonDocument doc;

        try
        {
            doc = JsonDocument.Parse(payload, new JsonDocumentOptions { MaxDepth = 16, CommentHandling = JsonCommentHandling.Disallow });
        }
        catch (JsonException ex)
        {
            throw new AuditException($"bundle manifest is not valid JSON ({ex.Message})", ex);
        }

        using (doc)
        {
            JsonElement root = doc.RootElement;

            if (root.ValueKind != JsonValueKind.Object)
            {
                throw new AuditException("bundle manifest must be a JSON object.");
            }

            if (!root.TryGetProperty("schemaVersion", out JsonElement sv) || sv.ValueKind != JsonValueKind.Number
                || !sv.TryGetInt32(out int ver) || ver != BundleManifest.CurrentSchemaVersion)
            {
                throw new AuditException("bundle manifest has unsupported schemaVersion.");
            }

            if (!root.TryGetProperty("tool", out JsonElement toolEl) || toolEl.ValueKind != JsonValueKind.Object
                || !toolEl.TryGetProperty("name", out JsonElement tn) || tn.ValueKind != JsonValueKind.String
                || !toolEl.TryGetProperty("version", out JsonElement tv) || tv.ValueKind != JsonValueKind.String)
            {
                throw new AuditException("bundle manifest is missing valid 'tool'.");
            }

            if (!root.TryGetProperty("createdAt", out JsonElement ca) || ca.ValueKind != JsonValueKind.String || string.IsNullOrWhiteSpace(ca.GetString()))
            {
                throw new AuditException("bundle manifest is missing 'createdAt'.");
            }

            if (!root.TryGetProperty("files", out JsonElement filesEl) || filesEl.ValueKind != JsonValueKind.Array || filesEl.GetArrayLength() == 0)
            {
                throw new AuditException("bundle manifest must list at least one file.");
            }

            List<BundleFileEntry> files = [];

            foreach (JsonElement f in filesEl.EnumerateArray())
            {
                if (f.ValueKind != JsonValueKind.Object
                    || !f.TryGetProperty("role", out JsonElement r) || r.ValueKind != JsonValueKind.String
                    || !f.TryGetProperty("path", out JsonElement p) || p.ValueKind != JsonValueKind.String
                    || !f.TryGetProperty("sha256", out JsonElement h) || h.ValueKind != JsonValueKind.String
                    || !f.TryGetProperty("bytes", out JsonElement b) || b.ValueKind != JsonValueKind.Number || !b.TryGetInt64(out long len) || len < 0)
                {
                    throw new AuditException("bundle manifest contains malformed file entry.");
                }

                string role = r.GetString()!;

                if (!AllowedRoles.Contains(role))
                {
                    throw new AuditException($"bundle manifest has unsupported role '{SafeText.Clean(role, 40)}'.");
                }

                files.Add(new BundleFileEntry(role, p.GetString()!, h.GetString()!, len));
            }

            return new BundleManifest(ver, new ToolInfo(tn.GetString()!, tv.GetString()!), ca.GetString()!, files);
        }
    }
}
