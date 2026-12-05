using DepRisk.Audit;
using DepRisk.Core;
using DepRisk.Core.Planning;
using DepRisk.Data.Reach;

namespace DepRisk.Cli;

/// <summary>
/// Entry point for command dispatch. Takes explicit writers so it can be tested without touching the console.
/// </summary>
internal static class CliApp
{
    public static int Run(string[] args, TextWriter output, TextWriter error) =>
        Run(args, output, error, CliContext.Default());

    public static int Run(string[] args, TextWriter output, TextWriter error, CliContext context)
    {
        try
        {
            return (int)Dispatch(args, output, error, context);
        }
        catch (PlanVerificationException ex)
        {
            error.WriteLine($"{ProductInfo.CommandName}: plan verification failed: {ex.Message}");
            return (int)ExitCode.PlanVerificationFailed;
        }
        catch (AuditException ex)
        {
            error.WriteLine($"{ProductInfo.CommandName}: audit: {ex.Message}");
            return (int)ExitCode.AuditIntegrityFailure;
        }
        catch (AnalyzerIntegrityException ex)
        {
            error.WriteLine($"{ProductInfo.CommandName}: integrity: {ex.Message}");
            return (int)ExitCode.AuditIntegrityFailure;
        }
        catch (InvalidInputException ex)
        {
            error.WriteLine($"{ProductInfo.CommandName}: {ex.Message}");
            return (int)ExitCode.InvalidInput;
        }
        catch (Exception ex)
        {
            error.WriteLine($"{ProductInfo.CommandName}: internal error: {ex.GetType().Name}: {ex.Message}");

            if (Environment.GetEnvironmentVariable("DEPRISK_DEBUG") == "1")
            {
                error.WriteLine(ex.ToString());
            }

            return (int)ExitCode.InternalError;
        }
    }

    private static ExitCode Dispatch(string[] args, TextWriter output, TextWriter error, CliContext context)
    {
        if (args.Length == 0)
        {
            PrintUsage(output);
            return ExitCode.Success;
        }

        string command = args[0];
        string[] rest = args[1..];

        if (command == "help" && rest.Length == 1 && CommandHelp.TryPrint(rest[0], output))
        {
            return ExitCode.Success;
        }

        if (command is not ("-h" or "--help" or "help") && CommandHelp.HasHelpFlag(rest) && CommandHelp.TryPrint(command, output))
        {
            return ExitCode.Success;
        }

        switch (command)
        {
            case "-h":
            case "--help":
            case "help":
                PrintUsage(output);
                return ExitCode.Success;

            case "-v":
            case "--version":
            case "version":
                output.WriteLine($"{ProductInfo.CommandName} {VersionInfo.Current}");
                return ExitCode.Success;

            case "doctor":
                return DoctorCommand.Run(args[1..], output, context);

            case "init":
                return InitCommand.Run(args[1..], output, context);

            case "scan":
                return ScanCommand.Run(args[1..], output, context);

            case "graph":
                return GraphCommand.Run(args[1..], output, context);

            case "match":
                return MatchCommand.Run(args[1..], output, context);

            case "reach":
                return ReachCommand.Run(args[1..], output, context);

            case "symbols":
                return SymbolsCommand.Run(args[1..], output, error, context);

            case "catalog":
                return CatalogCommand.Run(args[1..], output, context);

            case "plan":
                return PlanCommand.Run(args[1..], output, context);

            case "verify":
                return VerifyCommand.Run(args[1..], output, context);

            case "apply":
                return ApplyCommand.Run(args[1..], output, context);

            case "explain":
                return ExplainCommand.Run(args[1..], output, context);

            case "vex":
                return VexCommand.Run(args[1..], output, context);

            case "bench":
                return BenchCommand.Run(args[1..], output, context);

            case "rank":
                return RankCommand.Run(args[1..], output, context);

            case "ci":
                return RankCommand.Run(args[1..], output, error, context, "ci", ci: true);

            case "license":
                return LicenseCommand.Run(args[1..], output, error, context);

            case "audit":
                return AuditCommand.Run(args[1..], output, error, context);

            case "bundle":
                return BundleCommand.Run(args[1..], output, context);

            case "mcp":
                return McpCommand.Run(args[1..], output, error, context);

            default:
                error.WriteLine($"{ProductInfo.CommandName}: unknown command '{command}'. Run '{ProductInfo.CommandName} --help'.");
                return ExitCode.InvalidInput;
        }
    }

    private static void PrintUsage(TextWriter output)
    {
        output.WriteLine($"{ProductInfo.Name} {VersionInfo.Current}");
        output.WriteLine();
        output.WriteLine("Usage:");
        output.WriteLine($"  {ProductInfo.CommandName} <command> [options]");
        output.WriteLine();
        output.WriteLine("Commands:");
        output.WriteLine("  init [path]   Start a signed audit log in this project (creates .deprisk/); --key-file <file>, --encrypt");
        output.WriteLine("  scan [path]   Read the resolved dependency graph: NuGet (project.assets.json, packages.lock.json), npm/pnpm/Yarn (package-lock.json, pnpm-lock.yaml, yarn.lock), PyPI, Cargo, Go, Maven/Gradle, Composer, or CycloneDX/SPDX SBOM");
        output.WriteLine("                  --ecosystem auto|nuget|npm|pypi|cargo|go|maven|composer   what to read (default: auto, from the files found)");
        output.WriteLine("                  --format table|json   output format (default: table)");
        output.WriteLine("                  --out <file>          write the result to a file");
        output.WriteLine("  graph [path]  Dependency hypergraph of the resolved graph; checks every requirement across all 7 ecosystems");
        output.WriteLine("                  --format table|json|dot|md|html  --out <file>  --ecosystem auto|nuget|npm|pypi|cargo|go|maven|composer");
        output.WriteLine("  match [path]  Match dependencies against local OSV advisories (offline)");
        output.WriteLine("                  --advisories <dir|.zip|.json>   advisory data (required)");
        output.WriteLine("                  --format table|json  --out <file>  --strict  --ecosystem auto|nuget|npm|pypi|cargo|go|maven|composer");
        output.WriteLine("  reach [path]  Can the vulnerable code be reached from your application? (C#, JS/TS, Python, Java, Rust, Go, and PHP; needs symbol maps and the analyzer)");
        output.WriteLine("                  --advisories <...>  --symbols <file|dir>  --source <dir>  --entrypoints auto|public-api|none");
        output.WriteLine("                  --entrypoint <Ns.Type.Method>  --analyzer <file>  --timeout <seconds>  --format table|json  --out <file>");
        output.WriteLine("  symbols template [path]  Draft symbol map entries for the advisory and package pairs that have none (the draft is refused until filled in)");
        output.WriteLine("                  --advisories <...>  [--symbols <file|dir>: leave out what is covered]  --format table|json  --out <file>  --force  --strict  --ecosystem auto|nuget|npm|pypi|cargo|go|maven|composer");
        output.WriteLine("  symbols check [path]  Do the symbol maps still fit this project? Unused, incomplete, missing entries; optional gate");
        output.WriteLine("                  --advisories <...>  --symbols <file|dir>  --fail-on missing,incomplete,unused  --strict  --ecosystem auto|nuget|npm|pypi|cargo|go|maven|composer");
        output.WriteLine("  symbols mine  Draft candidate symbols from a fix commit in a local git clone (offline; draft keeps complete: null)");
        output.WriteLine("                  --repo <dir>  --commit <sha|ref>  --advisory <id>  --package <name>  [--language csharp|javascript|python|java|rust|go|php]  --format table|json  --out <file>  --force  --git <path>");
        output.WriteLine("  catalog build [path]  Build an offline catalog.v1 of candidate versions from a local NuGet package cache");
        output.WriteLine("                  --cache <dir>  --all  --out <file>");
        output.WriteLine("  catalog check <file>  Validate a catalog.v1 candidate-version file offline");
        output.WriteLine("  plan [path]   Compute and verify (P1-P5) a deterministic remediation plan under an effort budget (offline)");
        output.WriteLine("                  --advisories <...>  --catalog <file>  --budget 6h  --solver greedy|milp|external  --optimizer <exe>  --pin <pkg>  --no-major <pkg>  --license-allow <spdx>  --format table|json|md|html  --out <file>");
        output.WriteLine("  verify <plan> [path]  Independently verify a plan.v1 file with the SPARK kernel (--kernel <exe>, P1-P6) or C# reference verifier (P1-P5)");
        output.WriteLine("                  --advisories <...>  --catalog <file>  [--kernel <exe>]  [--budget 6h]  [--pin <pkg>]  [--no-major <pkg>]  [--license-allow <spdx>]  --format table|json  --out <file>");
        output.WriteLine("  apply <plan>  Preview (--dry-run) or verified-apply (--write --advisories <...> --catalog <file> [--kernel <exe>]) manifest edits from a plan.v1 file");
        output.WriteLine("  explain <id> [path]  Why a finding stands where it does: evidence, reachability path, risk, what would change it");
        output.WriteLine("                  --advisories <...>  --package <id>  (analysis options as for rank)  --format table|json|md|html  --out <file>");
        output.WriteLine("  vex [path]    OpenVEX 0.2.0 statements for the findings (not_affected only for proven unreachable ones)");
        output.WriteLine("                  --sign --key <private key> (--subject-file <file> | --subject-digest sha256:<hex>)  Sign it: a DSSE envelope with an in-toto statement");
        output.WriteLine("  vex verify <envelope> --pubkey <public key> [--subject-file <file>]  Verify a signed OpenVEX document");
        output.WriteLine("                  --product <purl|iri>  --author <text>  [--role <text>]  [--timestamp <rfc3339>]  (analysis options)  --out <file>");
        output.WriteLine("  rank [path]   Like match, ordered by CISA KEV, EPSS, and CVSS (baseline; offline)");
        output.WriteLine("                  --advisories <...> (required)  --epss <csv[.gz]>  --kev <json>");
        output.WriteLine("                  --format table|json|sarif|md|html  --out <file>  --strict  --ecosystem auto|nuget|npm|pypi|cargo|go|maven|composer");
        output.WriteLine("                  --symbols <file|dir> (adds reachability; also --source --analyzer --entrypoints --entrypoint --timeout)");
        output.WriteLine("                  --model baseline|risk (risk: seeded Monte Carlo; also --samples --seed --rank-by mean|p50|p90|p95|cvar95 --risk-params <file>)");
        output.WriteLine("  ci [path]     Like rank, plus a policy gate: exit code 1 if a finding matches --fail-on or data is older than --max-data-age");
        output.WriteLine("                  --fail-on \"kev&fixable,cvss>=9\"  (terms: any kev ransomware direct fixable cvss>=N epss>=P severity>=LEVEL license-denied license-unknown; with --symbols also reachable possibly-reachable reach-unknown unreachable not-unreachable)");
        output.WriteLine("                  --only-new  --save-baseline  --store <dir>  --max-data-age <days>  --format table|json|sarif|md|html  --out <file>  (verdict is printed on standard error)");
        output.WriteLine("  license [path]  Offline SPDX license inventory and policy gate (SBOMs, catalog.v1, package-lock.json, pnpm-lock.yaml, composer.lock, pom.xml)");
        output.WriteLine("                  --ecosystem auto|nuget|npm|pypi|cargo|go|maven|composer  --allow <spdx,...>  --deny <spdx,...>  --fail-on-unknown  --catalog <file>  --format table|json|md|html  --out <file>");
        output.WriteLine("  bench --cases <manifest.json>  Compare the baselines (B1 CVSS, B2 KEV/EPSS/CVSS, B3 reachable-only) with the risk model on labeled cases");
        output.WriteLine("                  --split dev|test|all  --samples <n>  --seed <n>  --rank-by <stat>  --risk-params <file>  --bootstrap <n>  --analyzer <file>");
        output.WriteLine("                  --timeout <seconds>  --strict  --format table|json  --out <file>");
        output.WriteLine("  bench calibrate --cases <manifest.json> --out <risk-params.json>  Fit the Reach factor on the dev split (--prior uniform|current, --min-count <n>, --risk-params <file>)");
        output.WriteLine("  audit verify  Verify the audit log (--pubkey <file>, --head <hash>)");
        output.WriteLine("  bundle create|verify|import  Package, DSSE-sign, verify, and unpack offline data bundles (advisories, epss, kev, symbols, catalog, risk-params)");
        output.WriteLine("                  create --key <pem> --out <bundle.zip> [--advisories ...] [--epss ...] [--kev ...] [--symbols ...] [--catalog ...] [--risk-params ...]");
        output.WriteLine("                  verify <bundle.zip> --pubkey <pem> [--format table|json]  |  import <bundle.zip> --pubkey <pem> --dest <dir> [--force]");
        output.WriteLine("  mcp           Start an offline, read-only Model Context Protocol (MCP) JSON-RPC 2.0 server on stdin/stdout (ADR 0060)");
        output.WriteLine("  doctor        Check that this installation is healthy (--format table|json)");
        output.WriteLine("  version       Print the version");
        output.WriteLine("  help [cmd]    Show this help, or detailed help for one command (also: deprisk <command> --help)");
        output.WriteLine();
        output.WriteLine("Tip: run 'deprisk <command> --help' for options and examples.");
        output.WriteLine("Configuration: analysis commands read ./deprisk.toml when present (--config <file> or --no-config; CLI options override).");
        output.WriteLine($"Documentation: {ProductInfo.RepositoryUrl}");
    }
}
