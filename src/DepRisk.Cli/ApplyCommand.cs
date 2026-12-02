using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;
using DepRisk.Audit;
using DepRisk.Core;
using DepRisk.Core.Model;
using DepRisk.Core.Planning;
using DepRisk.Data;
using DepRisk.Data.Config;
using DepRisk.Data.Planning;

namespace DepRisk.Cli;

/// <summary>
/// <c>deprisk apply &lt;plan.json&gt; (--dry-run | --write --advisories &lt;...&gt; --catalog &lt;file&gt; [--kernel &lt;exe&gt;]) [path]</c>:
/// read-only preview (<c>--dry-run</c>) or independently verified manifest update with atomic rollback (<c>--write</c>, ADR 0042, ADR 0049).
/// </summary>
internal static partial class ApplyCommand
{
    public static ExitCode Run(string[] args, TextWriter output, CliContext context)
    {
        string? planFile = null;
        string projectPath = ".";
        bool projectPathSet = false;
        bool dryRun = false;
        bool write = false;
        string? advisoriesPath = null;
        string? catalogPath = null;
        string? kernelPath = null;
        int? budgetMinutes = null;
        string? ecosystemName = null;
        bool strict = false;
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

            if (arg == "--dry-run")
            {
                dryRun = true;
            }
            else if (arg == "--write")
            {
                write = true;
            }
            else if (OptionValue.TryValue(args, ref i, arg, "--advisories", null, out string? value))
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
            else if (arg.StartsWith('-'))
            {
                throw new InvalidInputException($"unknown option '{SafeText.Clean(arg, 60)}' for 'apply'.");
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
                throw new InvalidInputException("'apply' takes <plan.json> and at most one project path.");
            }
        }

        if (planFile is null)
        {
            throw new InvalidInputException("'apply' needs a plan file: deprisk apply <plan.json> (--dry-run | --write --advisories <...> --catalog <file>) [path]");
        }

        if (dryRun == write)
        {
            throw new InvalidInputException(
                "'apply' requires exactly one mode: --dry-run (read-only preview) or --write (independently verified manifest edit with rollback, ADR 0049).");
        }

        string fullPlanPath = Path.GetFullPath(planFile, context.WorkingDirectory);
        RemediationPlan plan = PlanJson.Load(fullPlanPath);
        string root = Path.GetFullPath(projectPath, context.WorkingDirectory);

        if (!Directory.Exists(root))
        {
            throw new InvalidInputException($"project directory does not exist: {SafeText.Clean(root, 200)}");
        }

        List<string> manifestFiles = plan.Ecosystem == "nuget"
            ? FindFiles(root, f => f.EndsWith(".csproj", StringComparison.OrdinalIgnoreCase)
                || string.Equals(Path.GetFileName(f), "Directory.Packages.props", StringComparison.OrdinalIgnoreCase))
            : FindFiles(root, f => string.Equals(Path.GetFileName(f), "package.json", StringComparison.OrdinalIgnoreCase));

        if (dryRun)
        {
            return RunDryRun(args, fullPlanPath, plan, root, manifestFiles, output, context);
        }

        // --write mode: mandatory independent verification BEFORE touching any file (ADR 0049).
        LoadedConfig? loadedConfig = configArgs.Load(context);
        advisoriesPath ??= loadedConfig?.ResolvePath(loadedConfig.Config.Data.Advisories);
        catalogPath ??= loadedConfig?.ResolvePath(loadedConfig.Config.Plan.Catalog);

        if (advisoriesPath is null || catalogPath is null)
        {
            throw new InvalidInputException(
                "'apply --write' requires independent plan verification before modifying files: pass --advisories <...> and --catalog <file> (and optionally --kernel <deprisk-kernel>).");
        }

        Ecosystem? ecosystem = ecosystemName is null or "auto"
            ? loadedConfig?.Config.Project.Ecosystem
            : Ecosystem.FromId(ecosystemName);
        HashSet<string> pins = new(cliPins.Count > 0 ? cliPins : (loadedConfig?.Config.Plan.Pin ?? []), StringComparer.OrdinalIgnoreCase);
        HashSet<string> noMajor = new(cliNoMajor.Count > 0 ? cliNoMajor : (loadedConfig?.Config.Plan.NoMajor ?? []), StringComparer.OrdinalIgnoreCase);
        IReadOnlyList<string>? licenseList = cliLicenses.Count > 0 ? cliLicenses : loadedConfig?.Config.Policy.LicenseAllow;
        HashSet<string>? allowedLicenses = licenseList is { Count: > 0 } ? new HashSet<string>(licenseList, StringComparer.OrdinalIgnoreCase) : null;

        VerifyPlanOptions verifyOpts = new(
            fullPlanPath,
            root,
            Path.GetFullPath(advisoriesPath, context.WorkingDirectory),
            Path.GetFullPath(catalogPath, context.WorkingDirectory),
            ecosystem,
            strict,
            budgetMinutes,
            pins,
            noMajor,
            allowedLicenses,
            kernelPath is not null ? Path.GetFullPath(kernelPath, context.WorkingDirectory) : null);

        VerifyPlanOutcome verified = VerifyPlanService.Run(
            verifyOpts,
            new ToolInfo(ProductInfo.CommandName, VersionInfo.Current));

        if (!verified.Verdict.Accepted)
        {
            throw new PlanVerificationException(verified.Verdict.Violations);
        }

        // Snapshot originals and compute all manifest updates in memory first.
        Dictionary<string, byte[]> originals = new(StringComparer.Ordinal);
        Dictionary<string, string> updated = new(StringComparer.Ordinal);
        List<AuditChange> auditChanges = [];
        StringBuilder sb = new();
        sb.Append($"deprisk apply --write: verified ({verified.Verdict.Verifier.Kind}, {string.Join("/", verified.Verdict.PropertiesChecked)})\n");

        foreach (string mf in manifestFiles)
        {
            byte[] raw = File.ReadAllBytes(mf);
            string currentText = Encoding.UTF8.GetString(raw);
            string nextText = currentText;
            List<string> appliedNotes = [];

            foreach (PlanPackageChange change in plan.Changes)
            {
                if (TryApplyPackageEdit(plan.Ecosystem, nextText, change.Package, change.To, out string edited))
                {
                    nextText = edited;
                    appliedNotes.Add($"{TerminalText.Safe(change.Package, 80)} {change.From} -> {change.To}");
                }
            }

            if (appliedNotes.Count > 0 && !string.Equals(nextText, currentText, StringComparison.Ordinal))
            {
                originals[mf] = raw;
                updated[mf] = nextText;
                string rel = Path.GetRelativePath(root, mf).Replace('\\', '/');
                auditChanges.Add(new AuditChange(rel, Digest.Sha256Hex(raw), Digest.Sha256Hex(Encoding.UTF8.GetBytes(nextText))));

                foreach (string note in appliedNotes)
                {
                    sb.Append($"  [updated] {rel}: {note}\n");
                }
            }
        }

        // Atomic write with automatic rollback if any write fails.
        List<string> writtenFiles = [];
        UTF8Encoding utf8NoBom = new(encoderShouldEmitUTF8Identifier: false);

        try
        {
            foreach ((string mf, string text) in updated)
            {
                File.WriteAllText(mf, text, utf8NoBom);
                writtenFiles.Add(mf);
            }
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            foreach (string mf in writtenFiles)
            {
                try
                {
                    File.WriteAllBytes(mf, originals[mf]);
                }
                catch (IOException)
                {
                    // Best-effort rollback for remaining files.
                }
            }

            throw new InvalidInputException($"apply failed and rolled back {writtenFiles.Count} file(s) ({ex.Message})", ex);
        }

        sb.Append($"Updated {writtenFiles.Count} manifest file(s).\n");
        string rendered = sb.ToString();

        AuditRecorder.RecordIfEnabled(
            context,
            new AuditDraft("apply", ArgRedactor.Redact(args), ConfigArgs.FoldDigest(verified.InputsDigest, loadedConfig), Digest.Sha256Hex(rendered), auditChanges));

        output.Write(rendered);
        return ExitCode.Success;
    }

    private static ExitCode RunDryRun(
        string[] args,
        string fullPlanPath,
        RemediationPlan plan,
        string root,
        List<string> manifestFiles,
        TextWriter output,
        CliContext context)
    {
        StringBuilder sb = new();
        sb.Append($"deprisk apply --dry-run: {plan.Changes.Count} planned change(s) ({plan.Ecosystem}, {EffortBudget.Format(plan.Summary.TotalCostMinutes)}/{EffortBudget.Format(plan.Summary.BudgetMinutes)})\n");
        sb.Append("No files were modified.\n");

        foreach (PlanPackageChange change in plan.Changes)
        {
            List<string> matchedFiles = [];

            foreach (string mf in manifestFiles)
            {
                string content = File.ReadAllText(mf);

                if (ManifestMentionsPackage(plan.Ecosystem, content, change.Package))
                {
                    matchedFiles.Add(Path.GetRelativePath(root, mf).Replace('\\', '/'));
                }
            }

            if (matchedFiles.Count > 0)
            {
                foreach (string rel in matchedFiles)
                {
                    sb.Append($"  [edit] {rel}: {TerminalText.Safe(change.Package, 80)} {change.From} -> {change.To} ({change.ChangeClass})\n");
                }
            }
            else
            {
                sb.Append($"  [transitive] {TerminalText.Safe(change.Package, 80)} {change.From} -> {change.To}: no direct manifest entry found (pin or add explicit reference to override)\n");
            }
        }

        string rendered = sb.ToString();
        string planDigest = Digest.Sha256Hex(File.ReadAllBytes(fullPlanPath));

        AuditRecorder.RecordIfEnabled(
            context,
            new AuditDraft("apply-dry-run", ArgRedactor.Redact(args), planDigest, Digest.Sha256Hex(rendered), []));

        output.Write(rendered);
        return ExitCode.Success;
    }

    private static bool TryApplyPackageEdit(string ecosystem, string content, string packageId, string targetVersion, out string edited)
    {
        edited = content;

        if (ecosystem == "nuget")
        {
            string escaped = Regex.Escape(packageId);
            Regex pattern = new(
                $@"(<(?:PackageReference|PackageVersion)\b[^>]*\bInclude\s*=\s*""{escaped}""[^>]*\bVersion\s*=\s*"")([^""]*)("")",
                RegexOptions.IgnoreCase);

            bool matched = false;
            string result = pattern.Replace(content, m =>
            {
                matched = true;
                return m.Groups[1].Value + targetVersion + m.Groups[3].Value;
            });

            if (matched)
            {
                edited = result;
                return true;
            }

            return false;
        }

        // npm package.json: update exact string value for packageId while preserving surrounding formatting.
        string escNpm = Regex.Escape(packageId);
        Regex npmPattern = new($@"(""{escNpm}""\s*:\s*"")([^""]*)("")", RegexOptions.IgnoreCase);

        if (ManifestMentionsPackage("npm", content, packageId) && npmPattern.IsMatch(content))
        {
            edited = npmPattern.Replace(content, m => m.Groups[1].Value + targetVersion + m.Groups[3].Value, 1);
            return true;
        }

        return false;
    }

    private static List<string> FindFiles(string root, Func<string, bool> predicate)
    {
        List<string> result = [];
        Stack<string> stack = new();
        stack.Push(root);

        while (stack.Count > 0)
        {
            string dir = stack.Pop();

            foreach (string sub in Directory.EnumerateDirectories(dir))
            {
                string name = Path.GetFileName(sub);

                if (name is ".git" or "bin" or "obj" or "node_modules" or ".deprisk" || new DirectoryInfo(sub).LinkTarget is not null)
                {
                    continue;
                }

                stack.Push(sub);
            }

            foreach (string file in Directory.EnumerateFiles(dir))
            {
                if (new FileInfo(file).LinkTarget is null && predicate(file))
                {
                    result.Add(file);
                }
            }
        }

        result.Sort(StringComparer.Ordinal);
        return result;
    }

    private static bool ManifestMentionsPackage(string ecosystem, string content, string packageId)
    {
        if (ecosystem == "nuget")
        {
            string escaped = Regex.Escape(packageId);
            return Regex.IsMatch(content, $@"<(?:PackageReference|PackageVersion)\b[^>]*\bInclude\s*=\s*""{escaped}""", RegexOptions.IgnoreCase);
        }

        try
        {
            using JsonDocument doc = JsonDocument.Parse(content);

            foreach (string section in new[] { "dependencies", "devDependencies", "optionalDependencies" })
            {
                if (doc.RootElement.TryGetProperty(section, out JsonElement obj) && obj.ValueKind == JsonValueKind.Object)
                {
                    foreach (JsonProperty p in obj.EnumerateObject())
                    {
                        if (string.Equals(p.Name, packageId, StringComparison.OrdinalIgnoreCase))
                        {
                            return true;
                        }
                    }
                }
            }
        }
        catch (JsonException)
        {
            // ignore malformed package.json during preview
        }

        return false;
    }
}
