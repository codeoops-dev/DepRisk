namespace DepRisk.Cli;

/// <summary>
/// Per-command help registry for <c>deprisk &lt;command&gt; --help</c>, <c>deprisk &lt;command&gt; -h</c>,
/// and <c>deprisk help &lt;command&gt;</c> (S73, ADR 0067).
/// </summary>
internal static class CommandHelp
{
    public static bool HasHelpFlag(string[] args)
    {
        foreach (string arg in args)
        {
            if (arg == "--")
            {
                break;
            }

            if (arg is "-h" or "--help")
            {
                return true;
            }
        }

        return false;
    }

    public static bool TryPrint(string command, TextWriter output)
    {
        string? text = command switch
        {
            "init" => """
                deprisk init — Initialize a signed audit log in this project (.deprisk/)

                Usage:
                  deprisk init [path] [--key-file <file>] [--encrypt]

                Options:
                  --key-file <file>   Use an existing Ed25519 private key (PEM)
                  --encrypt           Encrypt the audit log with a passphrase

                Example:
                  deprisk init .
                """,
            "scan" => """
                deprisk scan — Read the resolved dependency graph (offline, 7 ecosystems + SBOMs)

                Usage:
                  deprisk scan [path] [options]

                Options:
                  --ecosystem <eco>   auto|nuget|npm|pypi|cargo|go|maven|composer (default: auto)
                  --format <fmt>      table|json (default: table)
                  --out <file>        Write output to a file
                  --config <file>     Use a specific deprisk.toml (--no-config to ignore)

                Example:
                  deprisk scan . --format json --out graph.json
                """,
            "graph" => """
                deprisk graph — Build the dependency hypergraph and render visual SVG/Mermaid graphs (offline)

                Usage:
                  deprisk graph [path] [options]

                Options:
                  --ecosystem <eco>   auto|nuget|npm|pypi|cargo|go|maven|composer (default: auto)
                  --format <fmt>      table|json|dot|md|html (default: table)
                  --out <file>        Write output to a file

                Examples:
                  deprisk graph . --format html --out dep-graph.html
                  deprisk graph . --format md --out dep-graph.md
                """,
            "match" => """
                deprisk match — Match resolved dependencies against local OSV advisories (offline)

                Usage:
                  deprisk match [path] --advisories <dir|.zip|.json> [options]

                Options:
                  --advisories <path> Local OSV zip, directory, or JSON file (required)
                  --ecosystem <eco>   auto|nuget|npm|pypi|cargo|go|maven|composer
                  --format <fmt>      table|json (default: table)
                  --out <file>        Write output to a file
                  --strict            Fail on unreadable advisory records

                Example:
                  deprisk match . --advisories osv-nuget.zip --format json
                """,
            "reach" => """
                deprisk reach — Conservative static call-graph reachability across all 7 languages (offline)
                  Languages: C# (NuGet), JS/TS (npm), Python (PyPI), Java (Maven), Rust (Cargo), Go, PHP (Composer)

                Usage:
                  deprisk reach [path] --advisories <...> --symbols <file|dir> [options]

                Options:
                  --advisories <path> Local OSV advisories (required)
                  --symbols <path>    Symbol map file or directory (required; see data/symbols/curated/)
                  --source <dir>      Source directory to analyze (default: scan path)
                  --entrypoints <m>   auto|public-api|none (default: auto)
                  --entrypoint <id>   Add an explicit entrypoint (repeatable)
                  --analyzer <exe>    Override path to deprisk-reach binary
                  --timeout <sec>     Per-run analyzer timeout in seconds
                  --format <fmt>      table|json (default: table)
                  --out <file>        Write output to a file

                Example:
                  deprisk reach . --advisories osv-npm.zip --symbols data/symbols/curated/npm-curated.json --source src/
                """,
            "symbols" => """
                deprisk symbols — Draft, validate, and mine vulnerable-symbol maps (offline)

                Subcommands:
                  deprisk symbols template [path] --advisories <...> [--symbols <...>] [--out <file>]
                  deprisk symbols check [path] --advisories <...> --symbols <...> [--fail-on missing,incomplete,unused]
                  deprisk symbols mine --repo <dir> --commit <ref> --advisory <id> --package <pkg> [--language csharp|javascript|python|java|rust|go|php]

                Example:
                  deprisk symbols check . --advisories osv-nuget.zip --symbols data/symbols/curated/
                """,
            "catalog" => """
                deprisk catalog — Build or validate an offline candidate-version catalog (catalog.v1)

                Subcommands:
                  deprisk catalog build [path] [--cache <dir>] [--all] [--out <file>]
                  deprisk catalog check <catalog.json>

                Example:
                  deprisk catalog build . --out catalog.json
                """,
            "plan" => """
                deprisk plan — Compute and verify (P1-P5) a budget-constrained remediation plan (offline)

                Usage:
                  deprisk plan [path] --advisories <...> --catalog <file> [options]

                Options:
                  --budget <dur>        Effort budget, e.g. 2h, 6h, 1d
                  --solver <mode>       greedy|milp|external (default: greedy)
                  --optimizer <exe>     External solver executable (for --solver external)
                  --pin <pkg>           Pin a package (repeatable)
                  --no-major <pkg>      Forbid major upgrades for a package (repeatable)
                  --license-allow <s>   Restrict upgrades to allowed SPDX licenses
                  --format <fmt>        table|json|md|html (default: table)
                  --out <file>          Write plan to a file

                Example:
                  deprisk plan . --advisories osv.zip --catalog catalog.json --budget 6h --solver milp --format html --out plan.html
                """,
            "verify" => """
                deprisk verify — Independently verify a remediation plan (C# P1-P5 or Ada/SPARK kernel P1-P6)

                Usage:
                  deprisk verify <plan.json> [path] --advisories <...> --catalog <file> [--kernel <deprisk-kernel>] [options]

                Options:
                  --kernel <exe>      Path to GNATprove-verified Ada/SPARK deprisk-kernel (P1-P6)
                  --format <fmt>      table|json (default: table)
                  --out <file>        Write verification report to a file

                Example:
                  deprisk verify plan.json . --advisories osv.zip --catalog catalog.json --kernel ./deprisk-kernel
                """,
            "apply" => """
                deprisk apply — Preview (--dry-run) or verified-apply (--write) manifest edits from plan.v1

                Usage:
                  deprisk apply <plan.json> --dry-run
                  deprisk apply <plan.json> --write --advisories <...> --catalog <file> [--kernel <exe>]

                Example:
                  deprisk apply plan.json --dry-run
                """,
            "explain" => """
                deprisk explain — Explain why a finding ranks where it does (signals, reachability, what would change it)

                Usage:
                  deprisk explain <advisory-id> [path] --advisories <...> [options]

                Options:
                  --package <id>      Disambiguate when an advisory affects multiple packages
                  --format <fmt>      table|json|md|html (default: table)
                  --out <file>        Write explanation to a file

                Example:
                  deprisk explain GHSA-5crp-9r3c-p9vr . --advisories osv-nuget.zip --format html --out explain.html
                """,
            "vex" => """
                deprisk vex — Export and DSSE/in-toto sign or verify OpenVEX 0.2.0 statements (offline)

                Usage:
                  deprisk vex [path] --advisories <...> --product <purl> --author <name> [--symbols <...>] [--sign --key <pem> --subject-file <file>] [--out <file>]
                  deprisk vex verify <envelope.intoto.json> --pubkey <pem> [--subject-file <file>]

                Example:
                  deprisk vex . --advisories osv.zip --symbols data/symbols/curated/ --product pkg:nuget/App@1.0.0 --author "SecOps" --out vex.json
                """,
            "rank" => """
                deprisk rank — Rank vulnerabilities by CISA KEV, FIRST EPSS, CVSS, reachability, and risk model (offline)

                Usage:
                  deprisk rank [path] --advisories <...> [options]

                Options:
                  --advisories <path> Local OSV advisories (required)
                  --epss <csv[.gz]>   Local FIRST EPSS CSV or .csv.gz
                  --kev <json>        Local CISA KEV JSON
                  --symbols <path>    Enable 7-language static reachability (also --source, --entrypoints, --entrypoint)
                  --model <m>         baseline|risk (with --samples, --seed, --rank-by, --risk-params)
                  --format <fmt>      table|json|sarif|md|html (default: table)
                  --out <file>        Write report to a file
                  --vscode-links      Include clickable vscode://file/... links in HTML call-site snippets (opt-in)

                Example:
                  deprisk rank . --advisories osv-npm.zip --epss epss.csv.gz --kev kev.json --symbols data/symbols/curated/ --format html --out report.html --vscode-links
                """,
            "ci" => """
                deprisk ci — Policy gate for CI/CD (exit 1 on policy breach or stale feeds; offline)

                Usage:
                  deprisk ci [path] --advisories <...> --fail-on "<expr>" [options]

                Options:
                  --fail-on <expr>        Boolean gate: kev, ransomware, direct, fixable, cvss>=N, epss>=P, severity>=LEVEL,
                                          reachable, possibly-reachable, reach-unknown, unreachable, not-unreachable,
                                          license-denied, license-unknown
                  --license-allow <spdx>  Allowed SPDX license IDs (comma-separated)
                  --license-deny <spdx>   Denied SPDX license IDs (comma-separated)
                  --only-new              Gate only findings not in the saved baseline
                  --save-baseline         Save current findings as baseline under .deprisk/store/
                  --max-data-age <days>   Fail if local feeds are older than N days
                  --format <fmt>          table|json|sarif|md|html (default: table)
                  --out <file>            Write report to a file
                  --vscode-links          Include clickable vscode://file/... links in HTML snippets (opt-in)

                Example:
                  deprisk ci . --advisories osv.zip --kev kev.json --fail-on "kev&fixable,cvss>=9,license-denied" --format md --out summary.md
                """,
            "license" => """
                deprisk license — Offline SPDX license inventory and allow/deny policy gate

                Usage:
                  deprisk license [path] [options]

                Options:
                  --ecosystem <eco>   auto|nuget|npm|pypi|cargo|go|maven|composer (default: auto)
                  --allow <spdx,...>  Allowed SPDX identifiers (repeatable or comma-separated)
                  --deny <spdx,...>   Denied SPDX identifiers (repeatable or comma-separated)
                  --fail-on-unknown   Exit 1 if any package has an unknown license
                  --catalog <file>    Enrich licenses from an offline catalog.v1 file
                  --format <fmt>      table|json|md|html (default: table)
                  --out <file>        Write report to a file

                Example:
                  deprisk license . --deny GPL-3.0-only,AGPL-3.0-only --format html --out licenses.html
                """,
            "bench" => """
                deprisk bench — Benchmark ranking models and calibrate risk priors on labeled datasets (offline)

                Subcommands:
                  deprisk bench --cases <manifest.json> [--split dev|test|all] [--samples <n>] [--seed <n>] [--format table|json]
                  deprisk bench calibrate --cases <manifest.json> --out <risk-params.json> [--prior uniform|current]

                Example:
                  deprisk bench --cases benchmarks/datasets/v1.5-curated/manifest.json --split dev --format json
                """,
            "audit" => """
                deprisk audit — Verify the hash-chained, Ed25519-signed audit log (.deprisk/)

                Usage:
                  deprisk audit verify [--pubkey <pem>] [--head <sha256>]

                Example:
                  deprisk audit verify
                """,
            "bundle" => """
                deprisk bundle — Create, verify, and import DSSE-signed offline data bundles

                Subcommands:
                  deprisk bundle create --key <pem> --out <bundle.zip> [--advisories ...] [--epss ...] [--kev ...] [--symbols ...] [--catalog ...]
                  deprisk bundle verify <bundle.zip> --pubkey <pem> [--format table|json]
                  deprisk bundle import <bundle.zip> --pubkey <pem> --dest <dir> [--force]

                Example:
                  deprisk bundle verify offline-bundle.zip --pubkey bundle.pub
                """,
            "mcp" => """
                deprisk mcp — Start an offline, read-only Model Context Protocol (MCP) JSON-RPC 2.0 server on stdin/stdout (ADR 0060)

                Usage:
                  deprisk mcp [--root <dir>]

                Exposes 11 read-only tools (deprisk_doctor, deprisk_scan, deprisk_graph, deprisk_match, deprisk_reach,
                deprisk_rank, deprisk_explain, deprisk_plan, deprisk_verify, deprisk_license, deprisk_audit_verify).
                Never mutates files and never makes network calls.
                """,
            "doctor" => """
                deprisk doctor — Check installation health, bundled deprisk-reach integrity, audit log, and config

                Usage:
                  deprisk doctor [--format table|json]

                Example:
                  deprisk doctor
                """,
            "version" => """
                deprisk version — Print the installed DepRisk CLI version

                Usage:
                  deprisk version
                  deprisk --version
                """,
            _ => null,
        };

        if (text is null)
        {
            return false;
        }

        output.WriteLine(text);
        return true;
    }
}
