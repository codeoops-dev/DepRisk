using System.Globalization;
using System.Text;
using DepRisk.Audit;
using DepRisk.Core;
using DepRisk.Core.Model;

namespace DepRisk.Cli;

/// <summary>
/// <c>deprisk bundle create|verify|import</c>: DSSE-signed offline data bundles (ADR 0047).
/// </summary>
internal static class BundleCommand
{
    private static readonly string[] SupportedFormats = ["table", "json"];

    public static ExitCode Run(string[] args, TextWriter output, CliContext context)
    {
        if (args.Length == 0)
        {
            throw new InvalidInputException("'bundle' needs a subcommand: create, verify, or import.");
        }

        return args[0] switch
        {
            "create" => RunCreate(args[1..], output, context),
            "verify" => RunVerify(args[1..], output, context),
            "import" => RunImport(args[1..], output, context),
            _ => throw new InvalidInputException($"unknown 'bundle' subcommand '{SafeText.Clean(args[0], 40)}' (expected: create, verify, import)."),
        };
    }

    private static ExitCode RunCreate(string[] args, TextWriter output, CliContext context)
    {
        string? keyFile = null;
        string? outFile = null;
        string? timestamp = null;
        string format = "table";
        List<BundleInput> inputs = [];

        for (int i = 0; i < args.Length; i++)
        {
            string arg = args[i];

            if (OptionValue.TryValue(args, ref i, arg, "--key", null, out string? value))
            {
                keyFile = value;
            }
            else if (OptionValue.TryValue(args, ref i, arg, "--out", "-o", out value))
            {
                outFile = value;
            }
            else if (OptionValue.TryValue(args, ref i, arg, "--advisories", null, out value))
            {
                inputs.Add(new BundleInput("advisories", Path.GetFullPath(value!, context.WorkingDirectory)));
            }
            else if (OptionValue.TryValue(args, ref i, arg, "--epss", null, out value))
            {
                inputs.Add(new BundleInput("epss", Path.GetFullPath(value!, context.WorkingDirectory)));
            }
            else if (OptionValue.TryValue(args, ref i, arg, "--kev", null, out value))
            {
                inputs.Add(new BundleInput("kev", Path.GetFullPath(value!, context.WorkingDirectory)));
            }
            else if (OptionValue.TryValue(args, ref i, arg, "--symbols", null, out value))
            {
                inputs.Add(new BundleInput("symbols", Path.GetFullPath(value!, context.WorkingDirectory)));
            }
            else if (OptionValue.TryValue(args, ref i, arg, "--catalog", null, out value))
            {
                inputs.Add(new BundleInput("catalog", Path.GetFullPath(value!, context.WorkingDirectory)));
            }
            else if (OptionValue.TryValue(args, ref i, arg, "--risk-params", null, out value))
            {
                inputs.Add(new BundleInput("risk-params", Path.GetFullPath(value!, context.WorkingDirectory)));
            }
            else if (OptionValue.TryValue(args, ref i, arg, "--timestamp", null, out value))
            {
                timestamp = value;
            }
            else if (OptionValue.TryValue(args, ref i, arg, "--format", "-f", out value))
            {
                format = value!;
            }
            else
            {
                throw new InvalidInputException($"unknown option '{SafeText.Clean(arg, 60)}' for 'bundle create'.");
            }
        }

        if (keyFile is null)
        {
            throw new InvalidInputException("'bundle create' needs --key <ecdsa-private-key.pem>.");
        }

        if (outFile is null)
        {
            throw new InvalidInputException("'bundle create' needs --out <bundle.zip>.");
        }

        if (!SupportedFormats.Contains(format, StringComparer.Ordinal))
        {
            throw new InvalidInputException($"format '{SafeText.Clean(format, 40)}' is not supported for 'bundle create'.");
        }

        string createdAt = timestamp ?? DateTimeOffset.UtcNow.ToString("yyyy-MM-ddTHH:mm:ssZ", CultureInfo.InvariantCulture);
        ToolInfo tool = new(ProductInfo.CommandName, VersionInfo.Current);

        AuditSigner signer;

        try
        {
            signer = AuditSigner.LoadPrivate(
                Path.GetFullPath(keyFile, context.WorkingDirectory),
                () => KeyPassphrase.Read(context.GetEnvironmentVariable, context.WorkingDirectory));
        }
        catch (AuditException ex)
        {
            throw new InvalidInputException(ex.Message, ex);
        }

        string outPath = Path.GetFullPath(outFile, context.WorkingDirectory);
        bool existed = File.Exists(outPath);

        BundleVerification created;

        using (signer)
        {
            created = OfflineBundle.Create(inputs, signer, outPath, tool, createdAt);
        }

        string json = OfflineBundle.SerializeVerificationJson(created, tool);
        AuditRecorder.RecordIfEnabled(
            context,
            new AuditDraft(
                "bundle create",
                ArgRedactor.Redact(args),
                created.BundleDigest,
                Digest.Sha256Hex(json),
                [new AuditChange(outFile.Replace('\\', '/'), existed ? "existing file" : null, "written")]));

        if (format == "json")
        {
            output.Write(json);
        }
        else
        {
            output.WriteLine($"Wrote signed offline bundle to {outFile} ({created.Manifest.Files.Count} file(s), sha256: {created.BundleDigest})");
        }

        return ExitCode.Success;
    }

    private static ExitCode RunVerify(string[] args, TextWriter output, CliContext context)
    {
        string? bundleFile = null;
        string? pubKeyFile = null;
        string format = "table";

        for (int i = 0; i < args.Length; i++)
        {
            string arg = args[i];

            if (OptionValue.TryValue(args, ref i, arg, "--pubkey", null, out string? value))
            {
                pubKeyFile = value;
            }
            else if (OptionValue.TryValue(args, ref i, arg, "--format", "-f", out value))
            {
                format = value!;
            }
            else if (arg.StartsWith('-'))
            {
                throw new InvalidInputException($"unknown option '{SafeText.Clean(arg, 60)}' for 'bundle verify'.");
            }
            else if (bundleFile is null)
            {
                bundleFile = arg;
            }
            else
            {
                throw new InvalidInputException("'bundle verify' takes one <bundle.zip> path.");
            }
        }

        if (bundleFile is null || pubKeyFile is null)
        {
            throw new InvalidInputException("'bundle verify' needs <bundle.zip> and --pubkey <public-key.pem>.");
        }

        if (!SupportedFormats.Contains(format, StringComparer.Ordinal))
        {
            throw new InvalidInputException($"format '{SafeText.Clean(format, 40)}' is not supported for 'bundle verify'.");
        }

        using AuditSigner pubKey = LoadPublicKeyOrThrow(pubKeyFile, context);
        BundleVerification verified = OfflineBundle.Verify(Path.GetFullPath(bundleFile, context.WorkingDirectory), pubKey);
        ToolInfo tool = new(ProductInfo.CommandName, VersionInfo.Current);
        string json = OfflineBundle.SerializeVerificationJson(verified, tool);

        AuditRecorder.RecordIfEnabled(
            context,
            new AuditDraft("bundle verify", ArgRedactor.Redact(args), verified.BundleDigest, Digest.Sha256Hex(json), []));

        if (format == "json")
        {
            output.Write(json);
        }
        else
        {
            output.Write(RenderSummary("verified", verified));
        }

        return ExitCode.Success;
    }

    private static ExitCode RunImport(string[] args, TextWriter output, CliContext context)
    {
        string? bundleFile = null;
        string? pubKeyFile = null;
        string? destDir = null;
        bool force = false;
        string format = "table";

        for (int i = 0; i < args.Length; i++)
        {
            string arg = args[i];

            if (OptionValue.TryValue(args, ref i, arg, "--pubkey", null, out string? value))
            {
                pubKeyFile = value;
            }
            else if (OptionValue.TryValue(args, ref i, arg, "--dest", "-d", out value))
            {
                destDir = value;
            }
            else if (arg == "--force")
            {
                force = true;
            }
            else if (OptionValue.TryValue(args, ref i, arg, "--format", "-f", out value))
            {
                format = value!;
            }
            else if (arg.StartsWith('-'))
            {
                throw new InvalidInputException($"unknown option '{SafeText.Clean(arg, 60)}' for 'bundle import'.");
            }
            else if (bundleFile is null)
            {
                bundleFile = arg;
            }
            else
            {
                throw new InvalidInputException("'bundle import' takes one <bundle.zip> path.");
            }
        }

        if (bundleFile is null || pubKeyFile is null || destDir is null)
        {
            throw new InvalidInputException("'bundle import' needs <bundle.zip>, --pubkey <public-key.pem>, and --dest <dir>.");
        }

        if (!SupportedFormats.Contains(format, StringComparer.Ordinal))
        {
            throw new InvalidInputException($"format '{SafeText.Clean(format, 40)}' is not supported for 'bundle import'.");
        }

        using AuditSigner pubKey = LoadPublicKeyOrThrow(pubKeyFile, context);
        BundleVerification imported = OfflineBundle.Import(
            Path.GetFullPath(bundleFile, context.WorkingDirectory),
            pubKey,
            Path.GetFullPath(destDir, context.WorkingDirectory),
            force);

        ToolInfo tool = new(ProductInfo.CommandName, VersionInfo.Current);
        string json = OfflineBundle.SerializeVerificationJson(imported, tool);

        AuditRecorder.RecordIfEnabled(
            context,
            new AuditDraft(
                "bundle import",
                ArgRedactor.Redact(args),
                imported.BundleDigest,
                Digest.Sha256Hex(json),
                [new AuditChange(destDir.Replace('\\', '/'), null, $"imported {imported.Manifest.Files.Count} file(s)")]));

        if (format == "json")
        {
            output.Write(json);
        }
        else
        {
            output.Write(RenderSummary($"imported into {destDir}", imported));
        }

        return ExitCode.Success;
    }

    private static AuditSigner LoadPublicKeyOrThrow(string pubKeyFile, CliContext context)
    {
        try
        {
            return AuditSigner.LoadPublic(Path.GetFullPath(pubKeyFile, context.WorkingDirectory));
        }
        catch (AuditException ex)
        {
            throw new InvalidInputException(ex.Message, ex);
        }
    }

    private static string RenderSummary(string action, BundleVerification v)
    {
        StringBuilder sb = new();
        sb.Append($"deprisk bundle: {action} ({v.Manifest.Files.Count} file(s), createdAt: {v.Manifest.CreatedAt})\n");
        sb.Append($"  sha256: {v.BundleDigest}\n");

        foreach (BundleFileEntry f in v.Manifest.Files)
        {
            sb.Append($"  [{f.Role}] {f.Path} ({f.Bytes} B)\n");
        }

        return sb.ToString();
    }
}
