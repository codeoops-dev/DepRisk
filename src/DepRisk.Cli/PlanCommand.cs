using System.Globalization;
using System.Text;
using DepRisk.Audit;
using DepRisk.Core;
using DepRisk.Core.Model;
using DepRisk.Core.Planning;
using DepRisk.Data;
using DepRisk.Data.Config;
using DepRisk.Data.Planning;
using DepRisk.Data.Reach;

namespace DepRisk.Cli;

/// <summary>
/// <c>deprisk plan [path] --advisories &lt;...&gt; --catalog &lt;file&gt; [--budget 6h] [--pin pkg]... [--no-major pkg]... [--license-allow spdx]...
/// [--format table|json] [--out file]</c>: computes and independently verifies (P1–P5) a deterministic remediation plan (ADR 0042).
/// </summary>
internal static class PlanCommand
{
    private const int DefaultBudgetMinutes = 360; // 6h
    private static readonly string[] SupportedFormats = ["table", "json", "md", "html"];

    public static ExitCode Run(string[] args, TextWriter output, CliContext context)
    {
        string path = ".";
        bool pathSet = false;
        string? catalogPath = null;
        int? budgetMinutes = null;
        string? solver = null;
        string? externalOptimizer = null;
        double riskAversion = 0.3;
        double cvarAlpha = 0.95;
        string format = "table";
        string? outFile = null;
        List<string> cliPins = [];
        List<string> cliNoMajor = [];
        List<string> cliLicenses = [];
        AnalysisArgs analysis = new();

        for (int i = 0; i < args.Length; i++)
        {
            string arg = args[i];

            if (analysis.TryRead(args, ref i, arg, "plan"))
            {
                continue;
            }

            if (OptionValue.TryValue(args, ref i, arg, "--catalog", null, out string? value))
            {
                catalogPath = value;
            }
            else if (OptionValue.TryValue(args, ref i, arg, "--budget", null, out value))
            {
                if (!EffortBudget.TryParse(value, out int mins))
                {
                    throw new InvalidInputException($"--budget '{TerminalText.Safe(value ?? string.Empty, 40)}' is invalid (examples: 6h, 90m, 2h30m).");
                }

                budgetMinutes = mins;
            }
            else if (OptionValue.TryValue(args, ref i, arg, "--solver", null, out value))
            {
                solver = value;
            }
            else if (OptionValue.TryValue(args, ref i, arg, "--optimizer", null, out value))
            {
                externalOptimizer = value;
            }
            else if (OptionValue.TryValue(args, ref i, arg, "--risk-aversion", null, out value))
            {
                if (!double.TryParse(value, NumberStyles.Float, CultureInfo.InvariantCulture, out double rho) || double.IsNaN(rho) || rho < 0 || rho > 1)
                {
                    throw new InvalidInputException($"--risk-aversion '{TerminalText.Safe(value ?? string.Empty, 40)}' must be a number in [0, 1].");
                }

                riskAversion = rho;
            }
            else if (OptionValue.TryValue(args, ref i, arg, "--cvar-alpha", null, out value))
            {
                if (!double.TryParse(value, NumberStyles.Float, CultureInfo.InvariantCulture, out double alpha) || double.IsNaN(alpha) || alpha <= 0 || alpha >= 1)
                {
                    throw new InvalidInputException($"--cvar-alpha '{TerminalText.Safe(value ?? string.Empty, 40)}' must be a number in (0, 1).");
                }

                cvarAlpha = alpha;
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
                throw new InvalidInputException($"unknown option '{SafeText.Clean(arg, 60)}' for 'plan'.");
            }
            else if (!pathSet)
            {
                path = arg;
                pathSet = true;
            }
            else
            {
                throw new InvalidInputException("'plan' takes at most one project path.");
            }
        }

        if (!SupportedFormats.Contains(format, StringComparer.Ordinal))
        {
            throw new InvalidInputException($"format '{SafeText.Clean(format, 40)}' is not supported for 'plan' (supported: {string.Join(", ", SupportedFormats)}).");
        }

        LoadedConfig? loadedConfig = analysis.LoadAndApplyConfig(context);
        catalogPath ??= loadedConfig?.ResolvePath(loadedConfig.Config.Plan.Catalog);
        budgetMinutes ??= loadedConfig?.Config.Plan.BudgetMinutes ?? DefaultBudgetMinutes;
        solver ??= loadedConfig?.Config.Plan.Solver ?? "greedy";

        if (externalOptimizer is not null && !string.Equals(solver, "external", StringComparison.OrdinalIgnoreCase))
        {
            throw new InvalidInputException("--optimizer can only be used with --solver external.");
        }

        if (catalogPath is null)
        {
            throw new InvalidInputException("'plan' needs a candidate version catalog: pass --catalog <catalog.json> (build one offline with 'deprisk catalog build').");
        }

        HashSet<string> pins = new(cliPins.Count > 0 ? cliPins : (loadedConfig?.Config.Plan.Pin ?? []), StringComparer.OrdinalIgnoreCase);
        HashSet<string> noMajor = new(cliNoMajor.Count > 0 ? cliNoMajor : (loadedConfig?.Config.Plan.NoMajor ?? []), StringComparer.OrdinalIgnoreCase);
        IReadOnlyList<string>? licenseList = cliLicenses.Count > 0 ? cliLicenses : loadedConfig?.Config.Policy.LicenseAllow;
        HashSet<string>? allowedLicenses = licenseList is { Count: > 0 } ? new HashSet<string>(licenseList, StringComparer.OrdinalIgnoreCase) : null;

        string scanPath = Path.GetFullPath(path, context.WorkingDirectory);
        RankPipelineOptions pipelineOptions = analysis.ToPipelineOptions("plan", scanPath, context);
        string? resolvedOptimizer = externalOptimizer is not null ? Path.GetFullPath(externalOptimizer, context.WorkingDirectory) : null;

        PlanOptions planOptions = new(
            pipelineOptions,
            Path.GetFullPath(catalogPath, context.WorkingDirectory),
            budgetMinutes.Value,
            riskAversion,
            cvarAlpha,
            pins,
            noMajor,
            allowedLicenses,
            solver,
            resolvedOptimizer);

        PlanOutcome outcome = PlanService.Run(
            planOptions,
            new ToolInfo(ProductInfo.CommandName, VersionInfo.Current),
            new AnalyzerProcess(),
            Environment.GetEnvironmentVariable,
            AppContext.BaseDirectory);

        string json = PlanJson.Serialize(outcome.Plan);
        string text = format switch
        {
            "json" => json,
            "md" => OfflineReportRenderer.RenderPlanMarkdown(outcome.Plan),
            "html" => OfflineReportRenderer.RenderPlanHtml(outcome.Plan),
            _ => RenderTable(outcome.Plan),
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

        AuditRecorder.RecordIfEnabled(
            context,
            new AuditDraft("plan", ArgRedactor.Redact(args), ConfigArgs.FoldDigest(outcome.InputsDigest, loadedConfig), Digest.Sha256Hex(json), changes));

        if (outFile is null)
        {
            output.Write(text);
        }
        else
        {
            output.Write($"Wrote {format} plan ({outcome.Plan.Summary.PackagesChanged} change(s), {outcome.Plan.Summary.AdvisoriesFixed}/{outcome.Plan.Summary.AdvisoriesBefore} advisories fixed, cost {EffortBudget.Format(outcome.Plan.Summary.TotalCostMinutes)}/{EffortBudget.Format(outcome.Plan.Summary.BudgetMinutes)}) to {outFile}\n");
        }

        return ExitCode.Success;
    }

    private static string RenderTable(RemediationPlan plan)
    {
        StringBuilder sb = new();
        sb.Append($"deprisk plan: {plan.Summary.PackagesChanged} package change(s), {plan.Summary.AdvisoriesFixed}/{plan.Summary.AdvisoriesBefore} advisory(ies) fixed\n");
        sb.Append($"solver: {plan.Solver.Name} {plan.Solver.Version}  ecosystem: {plan.Ecosystem}  verified: P1-P5 ok\n");
        sb.Append($"effort: {EffortBudget.Format(plan.Summary.TotalCostMinutes)} / {EffortBudget.Format(plan.Summary.BudgetMinutes)} ({plan.EffortCalibration})\n");

        if (plan.Changes.Count == 0)
        {
            sb.Append("\nNo upgrades selected within the budget and policy constraints.\n");
        }
        else
        {
            sb.Append("\nChanges:\n");

            foreach (PlanPackageChange c in plan.Changes)
            {
                sb.Append($"  {TerminalText.Safe(c.Package, 80),-36} {c.From} -> {c.To}  ({c.ChangeClass}, {EffortBudget.Format(c.CostMinutes)})\n");
            }
        }

        if (plan.ClaimedFixed.Count > 0)
        {
            sb.Append($"\nClaimed fixed ({plan.ClaimedFixed.Count}): {string.Join(", ", plan.ClaimedFixed)}\n");
        }

        return sb.ToString();
    }
}
