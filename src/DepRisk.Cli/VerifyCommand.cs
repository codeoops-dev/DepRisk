using System.Text;
using DepRisk.Audit;
using DepRisk.Core;
using DepRisk.Core.Model;
using DepRisk.Core.Planning;
using DepRisk.Data;
using DepRisk.Data.Config;
using DepRisk.Data.Planning;

namespace DepRisk.Cli;

/// <summary>
/// <c>deprisk verify &lt;plan.json&gt; [path] --advisories &lt;...&gt; --catalog &lt;file&gt; [--kernel &lt;exe&gt;]
/// [--budget 6h] [--pin pkg]... [--no-major pkg]... [--license-allow spdx]... [--format table|json] [--out file]</c>:
/// independently verifies a <c>plan.v1</c> file against the project, advisories, catalog, and policy (ADR 0046).
/// </summary>
internal static class VerifyCommand
{
    private static readonly string[] SupportedFormats = ["table", "json"];

    public static ExitCode Run(string[] args, TextWriter output, CliContext context)
    {
        string? planFile = null;
        string projectPath = ".";
        bool projectPathSet = false;
        string? advisoriesPath = null;
        string? catalogPath = null;
        string? kernelPath = null;
        int? budgetMinutes = null;
        string? ecosystemName = null;
        bool strict = false;
        string format = "table";
        string? outFile = null;
        List<string> cliPins = [];
        List<string> cliNoMajor = [];
        List<string> cliLicenses = [];
        ConfigArgs configArgs = new();

        for (int i = 0; i < args.Length; i++)
        {
            string arg = args[i];

            if (configArgs.TryRead(args, ref i, arg))
            {
                continue;
            }

            if (OptionValue.TryValue(args, ref i, arg, "--advisories", null, out string? value))
            {
                advisoriesPath = value;
            }
            else if (OptionValue.TryValue(args, ref i, arg, "--catalog", null, out value))
            {
                catalogPath = value;
            }
            else if (OptionValue.TryValue(args, ref i, arg, "--kernel", null, out value))
            {
                kernelPath = value;
            }
            else if (OptionValue.TryValue(args, ref i, arg, "--budget", null, out value))
            {
                if (!EffortBudget.TryParse(value, out int mins))
                {
                    throw new InvalidInputException($"--budget '{TerminalText.Safe(value ?? string.Empty, 40)}' is invalid (examples: 6h, 90m, 2h30m).");
                }

                budgetMinutes = mins;
            }
            else if (OptionValue.TryValue(args, ref i, arg, "--ecosystem", null, out value))
            {
                ecosystemName = value;
            }
            else if (arg == "--strict")
            {
                strict = true;
            }
            else if (OptionValue.TryValue(args, ref i, arg, "--pin", null, out value))
            {
                cliPins.Add(value!);
            }
            else if (OptionValue.TryValue(args, ref i, arg, "--no-major", null, out value))
            {
                cliNoMajor.Add(value!);
            }
            else if (OptionValue.TryValue(args, ref i, arg, "--license-allow", null, out value))
            {
                cliLicenses.Add(value!);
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
                throw new InvalidInputException($"unknown option '{SafeText.Clean(arg, 60)}' for 'verify'.");
            }
            else if (planFile is null)
            {
                planFile = arg;
            }
            else if (!projectPathSet)
            {
                projectPath = arg;
                projectPathSet = true;
            }
            else
            {
                throw new InvalidInputException("'verify' takes <plan.json> and at most one project path.");
            }
        }

        if (planFile is null)
        {
            throw new InvalidInputException("'verify' needs a plan file: deprisk verify <plan.json> [path] --advisories <...> --catalog <file>");
        }

        if (!SupportedFormats.Contains(format, StringComparer.Ordinal))
        {
            throw new InvalidInputException($"format '{SafeText.Clean(format, 40)}' is not supported for 'verify' (supported: {string.Join(", ", SupportedFormats)}).");
        }

        LoadedConfig? loadedConfig = configArgs.Load(context);
        advisoriesPath ??= loadedConfig?.ResolvePath(loadedConfig.Config.Data.Advisories);
        catalogPath ??= loadedConfig?.ResolvePath(loadedConfig.Config.Plan.Catalog);

        if (advisoriesPath is null)
        {
            throw new InvalidInputException("'verify' needs --advisories <dir|.zip|.json>.");
        }

        if (catalogPath is null)
        {
            throw new InvalidInputException("'verify' needs --catalog <catalog.json>.");
        }

        Ecosystem? ecosystem = ecosystemName is null or "auto"
            ? loadedConfig?.Config.Project.Ecosystem
            : Ecosystem.FromId(ecosystemName);
        HashSet<string> pins = new(cliPins.Count > 0 ? cliPins : (loadedConfig?.Config.Plan.Pin ?? []), StringComparer.OrdinalIgnoreCase);
        HashSet<string> noMajor = new(cliNoMajor.Count > 0 ? cliNoMajor : (loadedConfig?.Config.Plan.NoMajor ?? []), StringComparer.OrdinalIgnoreCase);
        IReadOnlyList<string>? licenseList = cliLicenses.Count > 0 ? cliLicenses : loadedConfig?.Config.Policy.LicenseAllow;
        HashSet<string>? allowedLicenses = licenseList is { Count: > 0 } ? new HashSet<string>(licenseList, StringComparer.OrdinalIgnoreCase) : null;

        VerifyPlanOptions options = new(
            Path.GetFullPath(planFile, context.WorkingDirectory),
            Path.GetFullPath(projectPath, context.WorkingDirectory),
            Path.GetFullPath(advisoriesPath, context.WorkingDirectory),
            Path.GetFullPath(catalogPath, context.WorkingDirectory),
            ecosystem,
            strict,
            budgetMinutes,
            pins,
            noMajor,
            allowedLicenses,
            kernelPath is not null ? Path.GetFullPath(kernelPath, context.WorkingDirectory) : null);

        VerifyPlanOutcome outcome = VerifyPlanService.Run(
            options,
            new ToolInfo(ProductInfo.CommandName, VersionInfo.Current));

        string json = KernelVerdictJson.Serialize(outcome.Verdict);
        string text = format == "json" ? json : RenderTable(outcome.Verdict);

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

        AuditRecorder.RecordIfEnabled(
            context,
            new AuditDraft("verify", ArgRedactor.Redact(args), ConfigArgs.FoldDigest(outcome.InputsDigest, loadedConfig), Digest.Sha256Hex(json), changes));

        if (outFile is null)
        {
            output.Write(text);
        }
        else
        {
            string status = outcome.Verdict.Accepted ? "ACCEPT" : "REJECT";
            output.WriteLine($"Wrote verification verdict to {outFile} ({status}, verifier: {outcome.Verdict.Verifier.Kind})");
        }

        return outcome.Verdict.Accepted ? ExitCode.Success : ExitCode.PlanVerificationFailed;
    }

    private static string RenderTable(KernelVerdict verdict)
    {
        StringBuilder sb = new();
        string status = verdict.Accepted ? "ACCEPT" : "REJECT";
        sb.Append($"deprisk verify: {status} ({verdict.Verifier.Kind}: {verdict.Verifier.Name} {verdict.Verifier.Version})\n");
        sb.Append($"  properties: {string.Join(", ", verdict.PropertiesChecked)}\n");
        sb.Append($"  planDigest: {verdict.PlanDigest}\n");

        if (verdict.Violations.Count > 0)
        {
            sb.Append($"  violations ({verdict.Violations.Count}):\n");

            foreach (string v in verdict.Violations)
            {
                sb.Append($"    - {TerminalText.Safe(v, 200)}\n");
            }
        }

        return sb.ToString();
    }
}
