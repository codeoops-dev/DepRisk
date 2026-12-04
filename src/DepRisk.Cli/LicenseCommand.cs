using System.Text;
using DepRisk.Audit;
using DepRisk.Core;
using DepRisk.Core.Model;
using DepRisk.Core.Policy;
using DepRisk.Data;
using DepRisk.Data.Config;

namespace DepRisk.Cli;

/// <summary>
/// <c>deprisk license [path] [--ecosystem ...] [--allow spdx,...] [--deny spdx,...] [--fail-on-unknown]
/// [--catalog file] [--format table|json|md|html] [--out file]</c>:
/// offline SPDX license inventory and policy gate (S68, ADR 0064).
/// </summary>
internal static class LicenseCommand
{
    private static readonly string[] SupportedFormats = ["table", "json", "md", "html"];

    public static ExitCode Run(string[] args, TextWriter output, TextWriter error, CliContext context)
    {
        string path = ".";
        bool pathSet = false;
        Ecosystem? ecosystem = null;
        bool ecosystemSet = false;
        List<string> allow = [];
        List<string> deny = [];
        bool failOnUnknown = false;
        string? catalogPath = null;
        string format = "table";
        string? outFile = null;
        ConfigArgs configArgs = new();

        for (int i = 0; i < args.Length; i++)
        {
            string arg = args[i];

            if (configArgs.TryRead(args, ref i, arg))
            {
                continue;
            }

            if (OptionValue.TryValue(args, ref i, arg, EcosystemOption.Name, null, out string? value))
            {
                ecosystem = EcosystemOption.Parse(value!, "license");
                ecosystemSet = true;
            }
            else if (OptionValue.TryValue(args, ref i, arg, "--allow", null, out value))
            {
                allow.AddRange(SplitList(value!));
            }
            else if (OptionValue.TryValue(args, ref i, arg, "--deny", null, out value))
            {
                deny.AddRange(SplitList(value!));
            }
            else if (arg == "--fail-on-unknown")
            {
                failOnUnknown = true;
            }
            else if (OptionValue.TryValue(args, ref i, arg, "--catalog", null, out value))
            {
                catalogPath = value;
            }
            else if (OptionValue.TryValue(args, ref i, arg, "--format", "-f", out value))
            {
                format = value!;
            }
            else if (OptionValue.TryValue(args, ref i, arg, "--out", "-o", out value))
            {
                outFile = value;
            }
            else if (arg.StartsWith('-'))
            {
                throw new InvalidInputException($"unknown option '{SafeText.Clean(arg, 60)}' for 'license'.");
            }
            else if (!pathSet)
            {
                path = arg;
                pathSet = true;
            }
            else
            {
                throw new InvalidInputException("'license' takes at most one path.");
            }
        }

        if (!SupportedFormats.Contains(format, StringComparer.Ordinal))
        {
            throw new InvalidInputException($"format '{SafeText.Clean(format, 40)}' is not supported for 'license' (supported: {string.Join(", ", SupportedFormats)}).");
        }

        LoadedConfig? loadedConfig = configArgs.Load(context);

        if (!ecosystemSet && loadedConfig is { Config.Project.EcosystemSet: true })
        {
            ecosystem = loadedConfig.Config.Project.Ecosystem;
        }

        if (allow.Count == 0 && loadedConfig?.Config.Policy.LicenseAllow is { Count: > 0 } cfgAllow)
        {
            allow.AddRange(cfgAllow);
        }

        if (deny.Count == 0 && loadedConfig?.Config.Policy.LicenseDeny is { Count: > 0 } cfgDeny)
        {
            deny.AddRange(cfgDeny);
        }

        catalogPath ??= loadedConfig?.ResolvePath(loadedConfig.Config.Plan.Catalog);

        LicenseOutcome outcome = LicenseService.Run(
            new LicenseOptions(
                Path.GetFullPath(path, context.WorkingDirectory),
                ecosystem,
                allow,
                deny,
                failOnUnknown,
                catalogPath is null ? null : Path.GetFullPath(catalogPath, context.WorkingDirectory)),
            new ToolInfo(ProductInfo.CommandName, VersionInfo.Current));

        string json = LicenseResultJson.Serialize(outcome.Result);
        string text = format switch
        {
            "json" => json,
            "md" => OfflineReportRenderer.RenderLicenseMarkdown(outcome.Result),
            "html" => OfflineReportRenderer.RenderLicenseHtml(outcome.Result),
            _ => RenderTable(outcome.Result),
        };

        List<AuditChange> changes = [];

        if (outFile is not null)
        {
            string outPath = Path.GetFullPath(outFile, context.WorkingDirectory);
            bool existed = File.Exists(outPath);

            try
            {
                File.WriteAllText(outPath, text, new UTF8Encoding(encoderShouldEmitUTF8Identifier: false));
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
            {
                throw new InvalidInputException($"cannot write '{SafeText.Clean(outFile, 120)}' ({ex.Message})", ex);
            }

            changes.Add(new AuditChange(outFile.Replace('\\', '/'), existed ? "existing file" : null, "written"));
        }

        bool failed = LicensePolicyEvaluator.GateFailed(outcome.Result);
        changes.Add(new AuditChange(
            "license gate",
            $"allow={outcome.Result.Allow.Count},deny={outcome.Result.Deny.Count},failUnknown={outcome.Result.FailOnUnknown}",
            failed ? $"failed ({outcome.Result.Summary.Denied} denied, {outcome.Result.Summary.Unknown} unknown)" : "passed"));

        AuditRecorder.RecordIfEnabled(
            context,
            new AuditDraft("license", ArgRedactor.Redact(args), ConfigArgs.FoldDigest(outcome.InputsDigest, loadedConfig), Digest.Sha256Hex(json), changes));

        if (outFile is null)
        {
            output.Write(text);
        }
        else
        {
            LicenseSummary s = outcome.Result.Summary;
            output.Write($"Wrote {format} license report to {outFile} ({s.Total} package(s): {s.Allowed} allowed, {s.Denied} denied, {s.Unknown} unknown)\n");
        }

        if (failed)
        {
            error.WriteLine($"{ProductInfo.CommandName}: license gate FAILED ({outcome.Result.Summary.Denied} denied, {outcome.Result.Summary.Unknown} unknown).");
            return ExitCode.PolicyGateFailed;
        }

        return ExitCode.Success;
    }

    internal static IEnumerable<string> SplitList(string value) =>
        value.Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);

    private static string RenderTable(LicenseResult result)
    {
        StringBuilder sb = new();
        LicenseSummary s = result.Summary;
        sb.Append($"deprisk license: {s.Total} package(s), ecosystem {Ecosystem.FromId(result.Ecosystem).DisplayName}\n");
        sb.Append($"policy: allow=[{(result.Allow.Count == 0 ? "*" : string.Join(", ", result.Allow))}]  deny=[{string.Join(", ", result.Deny)}]  fail-on-unknown={result.FailOnUnknown}\n");
        sb.Append($"summary: {s.Allowed} allowed, {s.Denied} denied, {s.Unknown} unknown\n");

        foreach (LicenseFinding f in result.Packages)
        {
            string lic = f.License ?? "(unknown)";
            sb.Append($"  {f.Status,-8} {TerminalText.Safe(f.Package, 60),-42} {TerminalText.Safe(f.Version, 24),-16} {TerminalText.Safe(lic, 40),-24} [{f.Source}]\n");
        }

        return sb.ToString();
    }
}
