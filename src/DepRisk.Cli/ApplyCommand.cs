using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;
using DepRisk.Audit;
using DepRisk.Core;
using DepRisk.Core.Planning;
using DepRisk.Data.Planning;

namespace DepRisk.Cli;

/// <summary>
/// <c>deprisk apply &lt;plan.json&gt; --dry-run [path]</c>: read-only preview of the manifest edits a verified <c>plan.v1</c> would make (ADR 0042).
/// Automatic file mutation requires the formally verified SPARK kernel (v0.4), so <c>--dry-run</c> is mandatory in v0.3.
/// </summary>
internal static partial class ApplyCommand
{
    public static ExitCode Run(string[] args, TextWriter output, CliContext context)
    {
        string? planFile = null;
        string projectPath = ".";
        bool projectPathSet = false;
        bool dryRun = false;

        for (int i = 0; i < args.Length; i++)
        {
            string arg = args[i];

            if (arg == "--dry-run")
            {
                dryRun = true;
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
            throw new InvalidInputException("'apply' needs a plan file: deprisk apply <plan.json> --dry-run [path]");
        }

        if (!dryRun)
        {
            throw new InvalidInputException(
                "'apply' currently supports --dry-run only (read-only preview). Automatic manifest editing and sandboxed validation wait for the formally verified SPARK kernel (v0.4). Pass --dry-run.");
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
            // ignore malformed package.json during dry-run preview
        }

        return false;
    }
}
