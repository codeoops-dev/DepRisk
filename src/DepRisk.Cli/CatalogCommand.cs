using System.Text;
using DepRisk.Audit;
using DepRisk.Core;
using DepRisk.Core.Model;
using DepRisk.Core.Planning;
using DepRisk.Data;
using DepRisk.Data.Planning;

namespace DepRisk.Cli;

/// <summary>
/// <c>deprisk catalog build [path] --cache &lt;nuget-cache-dir&gt; [--all] [--out file]</c> and <c>deprisk catalog check &lt;file&gt;</c>:
/// produces or validates an offline <c>catalog.v1</c> candidate-version file for v0.3 remediation planning (ADR 0039).
/// </summary>
internal static class CatalogCommand
{
    public static ExitCode Run(string[] args, TextWriter output, CliContext context)
    {
        if (args.Length == 0 || args[0] is not ("build" or "check"))
        {
            throw new InvalidInputException(
                args.Length == 0
                    ? "'catalog' needs a subcommand. Available: build, check."
                    : $"unknown catalog subcommand '{SafeText.Clean(args[0], 40)}'. Available: build, check.");
        }

        return args[0] == "build" ? RunBuild(args, output, context) : RunCheck(args, output, context);
    }

    private static ExitCode RunBuild(string[] args, TextWriter output, CliContext context)
    {
        string path = ".";
        bool pathSet = false;
        string? cacheDir = null;
        string? outFile = null;
        bool includeAll = false;

        for (int i = 1; i < args.Length; i++)
        {
            string arg = args[i];

            if (OptionValue.TryValue(args, ref i, arg, "--cache", null, out string? value))
            {
                cacheDir = value;
            }
            else if (OptionValue.TryValue(args, ref i, arg, "--out", "-o", out value))
            {
                outFile = value;
            }
            else if (arg == "--all")
            {
                includeAll = true;
            }
            else if (arg.StartsWith('-'))
            {
                throw new InvalidInputException($"unknown option '{SafeText.Clean(arg, 60)}' for 'catalog build'.");
            }
            else if (!pathSet)
            {
                path = arg;
                pathSet = true;
            }
            else
            {
                throw new InvalidInputException("'catalog build' takes at most one project path.");
            }
        }

        if (string.IsNullOrWhiteSpace(cacheDir))
        {
            string? fromEnv = context.GetEnvironmentVariable("NUGET_PACKAGES");
            cacheDir = !string.IsNullOrWhiteSpace(fromEnv)
                ? fromEnv
                : Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.UserProfile), ".nuget", "packages");
        }

        HashSet<string>? filterIds = null;
        string scanDigest = "all";

        if (!includeAll)
        {
            string scanPath = Path.GetFullPath(path, context.WorkingDirectory);
            ScanOutcome scanned = ScanService.ScanDetailed(scanPath, new ToolInfo(ProductInfo.CommandName, VersionInfo.Current), Ecosystem.NuGet);
            scanDigest = scanned.InputsDigest;
            filterIds = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

            foreach (ProjectGraph project in scanned.Result.Projects)
            {
                foreach (TargetGraph target in project.Targets)
                {
                    foreach (ResolvedPackage pkg in target.Packages)
                    {
                        filterIds.Add(pkg.Id);
                    }
                }
            }
        }

        string resolvedCache = Path.GetFullPath(cacheDir, context.WorkingDirectory);
        CandidateCatalog catalog = NuGetCacheCatalogBuilder.Build(resolvedCache, filterIds);
        string json = CandidateCatalogLoader.Serialize(catalog);
        string outputDigest = Digest.Sha256Hex(json);

        List<AuditChange> changes = [];

        if (outFile is not null)
        {
            string outPath = Path.GetFullPath(outFile, context.WorkingDirectory);
            bool existed = File.Exists(outPath);

            try
            {
                File.WriteAllText(outPath, json, new UTF8Encoding(encoderShouldEmitUTF8Identifier: false));
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
            {
                throw new InvalidInputException($"cannot write '{SafeText.Clean(outFile, 120)}' ({ex.Message})", ex);
            }

            changes.Add(new AuditChange(outFile.Replace('\\', '/'), existed ? "existing file" : null, "written"));
        }

        string inputsDigest = Digest.Sha256Hex($"scan:{scanDigest}\ncache:{resolvedCache}\n");
        AuditRecorder.RecordIfEnabled(
            context,
            new AuditDraft("catalog-build", ArgRedactor.Redact(args), inputsDigest, outputDigest, changes));

        if (outFile is null)
        {
            output.Write(json);
        }
        else
        {
            output.Write($"Wrote catalog.v1 ({catalog.Packages.Count} package(s), {catalog.TotalVersionCount} version(s), sha256 {outputDigest[..12]}) to {outFile}\n");
        }

        return ExitCode.Success;
    }

    private static ExitCode RunCheck(string[] args, TextWriter output, CliContext context)
    {
        string? file = null;

        for (int i = 1; i < args.Length; i++)
        {
            string arg = args[i];

            if (arg.StartsWith('-'))
            {
                throw new InvalidInputException($"unknown option '{SafeText.Clean(arg, 60)}' for 'catalog check'.");
            }
            else if (file is null)
            {
                file = arg;
            }
            else
            {
                throw new InvalidInputException("'catalog check' takes exactly one catalog file path.");
            }
        }

        if (file is null)
        {
            throw new InvalidInputException("'catalog check' needs a catalog file path: deprisk catalog check <catalog.json>");
        }

        LoadedCatalog loaded = CandidateCatalogLoader.Load(Path.GetFullPath(file, context.WorkingDirectory));
        output.Write($"catalog OK: {loaded.Catalog.Ecosystem}, {loaded.Catalog.Packages.Count} package(s), {loaded.Catalog.TotalVersionCount} version(s), source '{TerminalText.Safe(loaded.Catalog.Source, 80)}', sha256 {loaded.Digest[..12]}\n");
        return ExitCode.Success;
    }
}
