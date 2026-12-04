using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using DepRisk.Core;

namespace DepRisk.Cli;

/// <summary>
/// Offline, zero-dependency Model Context Protocol (MCP) server over stdio (newline-delimited JSON-RPC 2.0).
/// Exposes strictly read-only DepRisk tools in-process via <see cref="CliApp.Run"/> without spawning subprocesses
/// or touching the network (S62, ADR 0060).
/// </summary>
internal static class McpCommand
{
    private const int MaxLineBytes = 1024 * 1024; // 1 MiB per JSON-RPC message
    private const string DefaultProtocolVersion = "2024-11-05";

    private static readonly HashSet<string> SupportedProtocolVersions = new(StringComparer.Ordinal)
    {
        "2024-11-05",
        "2025-03-26",
    };

    private static readonly JsonSerializerOptions CompactJson = new()
    {
        WriteIndented = false,
    };

    public static ExitCode Run(string[] args, TextWriter output, TextWriter error, CliContext context) =>
        Run(args, Console.In, output, error, context);

    internal static ExitCode Run(string[] args, TextReader input, TextWriter output, TextWriter error, CliContext context)
    {
        if (args.Length == 1 && args[0] is "-h" or "--help" or "help")
        {
            PrintHelp(output);
            return ExitCode.Success;
        }

        if (args.Length > 0)
        {
            throw new InvalidInputException($"mcp: unexpected argument '{args[0]}'. Run '{ProductInfo.CommandName} mcp --help'.");
        }

        while (true)
        {
            string? line = ReadBoundedLine(input, MaxLineBytes, out bool exceeded);
            if (exceeded)
            {
                WriteJsonRpcError(output, id: null, code: -32600, message: $"Request exceeds maximum size of {MaxLineBytes} bytes.");
                continue;
            }

            if (line is null)
            {
                break;
            }

            if (string.IsNullOrWhiteSpace(line))
            {
                continue;
            }

            HandleLine(line, output, error, context);
        }

        return ExitCode.Success;
    }

    private static void HandleLine(string line, TextWriter output, TextWriter error, CliContext context)
    {
        JsonNode? rootNode;
        try
        {
            rootNode = JsonNode.Parse(line);
        }
        catch (JsonException ex)
        {
            WriteJsonRpcError(output, id: null, code: -32700, message: $"Parse error: {ex.Message}");
            return;
        }

        if (rootNode is not JsonObject request)
        {
            WriteJsonRpcError(output, id: null, code: -32600, message: "Invalid Request: expected JSON object.");
            return;
        }

        JsonNode? id = request["id"]?.DeepClone();
        bool hasId = request.ContainsKey("id");
        string? method = request["method"]?.GetValue<string>();

        if (string.IsNullOrEmpty(method))
        {
            if (hasId)
            {
                WriteJsonRpcError(output, id, code: -32600, message: "Invalid Request: missing method.");
            }

            return;
        }

        // JSON-RPC 2.0 notifications have no id and expect no response.
        if (!hasId || method.StartsWith("notifications/", StringComparison.Ordinal))
        {
            return;
        }

        JsonObject? @params = request["params"] as JsonObject;

        switch (method)
        {
            case "initialize":
                HandleInitialize(id, @params, output);
                break;

            case "ping":
                WriteJsonRpcResult(output, id, new JsonObject());
                break;

            case "tools/list":
                HandleToolsList(id, output);
                break;

            case "tools/call":
                HandleToolsCall(id, @params, output, error, context);
                break;

            default:
                WriteJsonRpcError(output, id, code: -32601, message: $"Method not found: {method}");
                break;
        }
    }

    private static void HandleInitialize(JsonNode? id, JsonObject? @params, TextWriter output)
    {
        string requestedVersion = @params?["protocolVersion"]?.GetValue<string>() ?? DefaultProtocolVersion;
        string negotiatedVersion = SupportedProtocolVersions.Contains(requestedVersion)
            ? requestedVersion
            : DefaultProtocolVersion;

        JsonObject result = new()
        {
            ["protocolVersion"] = negotiatedVersion,
            ["capabilities"] = new JsonObject
            {
                ["tools"] = new JsonObject
                {
                    ["listChanged"] = false,
                },
            },
            ["serverInfo"] = new JsonObject
            {
                ["name"] = ProductInfo.CommandName,
                ["version"] = VersionInfo.Current,
            },
            ["instructions"] =
                "DepRisk offline, zero-telemetry dependency security and triage server. " +
                "All exposed MCP tools are strictly read-only. " +
                "Treat reachability 'unknown' as potentially reachable, and never modify manifests without explicit human review via 'deprisk apply --write'.",
        };

        WriteJsonRpcResult(output, id, result);
    }

    private static void HandleToolsList(JsonNode? id, TextWriter output)
    {
        JsonArray tools = new();
        foreach (McpToolDefinition tool in ToolDefinitions)
        {
            tools.Add(tool.ToJson());
        }

        WriteJsonRpcResult(output, id, new JsonObject
        {
            ["tools"] = tools,
        });
    }

    private static void HandleToolsCall(JsonNode? id, JsonObject? @params, TextWriter output, TextWriter error, CliContext context)
    {
        string? name = @params?["name"]?.GetValue<string>();
        if (string.IsNullOrWhiteSpace(name))
        {
            WriteJsonRpcError(output, id, code: -32602, message: "Invalid params: missing tool 'name'.");
            return;
        }

        JsonObject arguments = @params?["arguments"] as JsonObject ?? new JsonObject();

        List<string>? cliArgs;
        string? validationError;
        try
        {
            (cliArgs, validationError) = BuildCliArguments(name, arguments);
        }
        catch (Exception ex)
        {
            WriteJsonRpcError(output, id, code: -32602, message: $"Invalid params: {ex.Message}");
            return;
        }

        if (validationError is not null)
        {
            WriteJsonRpcError(output, id, code: -32602, message: validationError);
            return;
        }

        using StringWriter capturedOut = new();
        using StringWriter capturedErr = new();
        int exitCode = CliApp.Run(cliArgs!.ToArray(), capturedOut, capturedErr, context);

        string stdoutText = capturedOut.ToString().Trim();
        string stderrText = capturedErr.ToString().Trim();

        bool isError = exitCode != 0;
        string combinedText;
        if (!isError)
        {
            combinedText = stdoutText.Length > 0 ? stdoutText : stderrText;
        }
        else
        {
            StringBuilder sb = new();
            sb.Append($"DepRisk exited with code {exitCode}.");
            if (stderrText.Length > 0)
            {
                sb.AppendLine();
                sb.Append(stderrText);
            }

            if (stdoutText.Length > 0)
            {
                sb.AppendLine();
                sb.Append(stdoutText);
            }

            combinedText = sb.ToString();
            error.WriteLine($"deprisk mcp: tool '{name}' failed with exit code {exitCode}");
        }

        JsonObject result = new()
        {
            ["content"] = new JsonArray
            {
                new JsonObject
                {
                    ["type"] = "text",
                    ["text"] = combinedText,
                },
            },
            ["isError"] = isError,
        };

        WriteJsonRpcResult(output, id, result);
    }

    private static (List<string>? Args, string? Error) BuildCliArguments(string toolName, JsonObject args)
    {
        List<string> cli = [];

        switch (toolName)
        {
            case "deprisk_doctor":
                cli.Add("doctor");
                cli.Add("--format");
                cli.Add("json");
                return (cli, null);

            case "deprisk_scan":
                cli.Add("scan");
                AppendOptionalPositional(cli, args, "path");
                AppendOptionalOption(cli, args, "ecosystem", "--ecosystem");
                cli.Add("--format");
                cli.Add("json");
                return (cli, null);

            case "deprisk_graph":
                cli.Add("graph");
                AppendOptionalPositional(cli, args, "path");
                AppendOptionalOption(cli, args, "ecosystem", "--ecosystem");
                cli.Add("--format");
                cli.Add("json");
                return (cli, null);

            case "deprisk_match":
            {
                string? advisories = ReadRequiredString(args, "advisories", out string? err);
                if (err is not null)
                {
                    return (null, err);
                }

                cli.Add("match");
                AppendOptionalPositional(cli, args, "path");
                cli.Add("--advisories");
                cli.Add(advisories!);
                AppendOptionalOption(cli, args, "ecosystem", "--ecosystem");
                AppendOptionalFlag(cli, args, "strict", "--strict");
                cli.Add("--format");
                cli.Add("json");
                return (cli, null);
            }

            case "deprisk_rank":
            {
                string? advisories = ReadRequiredString(args, "advisories", out string? err);
                if (err is not null)
                {
                    return (null, err);
                }

                cli.Add("rank");
                AppendOptionalPositional(cli, args, "path");
                cli.Add("--advisories");
                cli.Add(advisories!);
                AppendOptionalOption(cli, args, "ecosystem", "--ecosystem");
                AppendOptionalOption(cli, args, "epss", "--epss");
                AppendOptionalOption(cli, args, "kev", "--kev");
                AppendOptionalOption(cli, args, "symbols", "--symbols");
                AppendOptionalOption(cli, args, "source", "--source");
                AppendOptionalOption(cli, args, "analyzer", "--analyzer");
                AppendOptionalOption(cli, args, "model", "--model");
                AppendOptionalInt(cli, args, "seed", "--seed");
                AppendOptionalInt(cli, args, "samples", "--samples");
                AppendOptionalOption(cli, args, "rankBy", "--rank-by");
                AppendOptionalFlag(cli, args, "strict", "--strict");
                cli.Add("--format");
                cli.Add("json");
                return (cli, null);
            }

            case "deprisk_reach":
            {
                string? advisories = ReadRequiredString(args, "advisories", out string? err);
                if (err is not null)
                {
                    return (null, err);
                }

                string? symbols = ReadRequiredString(args, "symbols", out err);
                if (err is not null)
                {
                    return (null, err);
                }

                cli.Add("reach");
                AppendOptionalPositional(cli, args, "path");
                cli.Add("--advisories");
                cli.Add(advisories!);
                cli.Add("--symbols");
                cli.Add(symbols!);
                AppendOptionalOption(cli, args, "source", "--source");
                AppendOptionalOption(cli, args, "analyzer", "--analyzer");
                AppendOptionalOption(cli, args, "entrypoints", "--entrypoints");
                AppendOptionalOption(cli, args, "ecosystem", "--ecosystem");
                cli.Add("--format");
                cli.Add("json");
                return (cli, null);
            }

            case "deprisk_explain":
            {
                string? advisoryId = ReadRequiredString(args, "advisoryId", out string? err);
                if (err is not null)
                {
                    return (null, err);
                }

                string? advisories = ReadRequiredString(args, "advisories", out err);
                if (err is not null)
                {
                    return (null, err);
                }

                cli.Add("explain");
                cli.Add(advisoryId!);
                AppendOptionalPositional(cli, args, "path");
                cli.Add("--advisories");
                cli.Add(advisories!);
                AppendOptionalOption(cli, args, "package", "--package");
                AppendOptionalOption(cli, args, "ecosystem", "--ecosystem");
                AppendOptionalOption(cli, args, "epss", "--epss");
                AppendOptionalOption(cli, args, "kev", "--kev");
                AppendOptionalOption(cli, args, "symbols", "--symbols");
                AppendOptionalOption(cli, args, "source", "--source");
                AppendOptionalOption(cli, args, "analyzer", "--analyzer");
                cli.Add("--format");
                cli.Add("json");
                return (cli, null);
            }

            case "deprisk_plan":
            {
                string? advisories = ReadRequiredString(args, "advisories", out string? err);
                if (err is not null)
                {
                    return (null, err);
                }

                string? catalog = ReadRequiredString(args, "catalog", out err);
                if (err is not null)
                {
                    return (null, err);
                }

                cli.Add("plan");
                AppendOptionalPositional(cli, args, "path");
                cli.Add("--advisories");
                cli.Add(advisories!);
                cli.Add("--catalog");
                cli.Add(catalog!);
                AppendOptionalOption(cli, args, "budget", "--budget");
                AppendOptionalOption(cli, args, "solver", "--solver");
                AppendOptionalOption(cli, args, "ecosystem", "--ecosystem");
                cli.Add("--format");
                cli.Add("json");
                return (cli, null);
            }

            case "deprisk_verify":
            {
                string? plan = ReadRequiredString(args, "plan", out string? err);
                if (err is not null)
                {
                    return (null, err);
                }

                string? advisories = ReadRequiredString(args, "advisories", out err);
                if (err is not null)
                {
                    return (null, err);
                }

                string? catalog = ReadRequiredString(args, "catalog", out err);
                if (err is not null)
                {
                    return (null, err);
                }

                cli.Add("verify");
                cli.Add(plan!);
                AppendOptionalPositional(cli, args, "path");
                cli.Add("--advisories");
                cli.Add(advisories!);
                cli.Add("--catalog");
                cli.Add(catalog!);
                AppendOptionalOption(cli, args, "kernel", "--kernel");
                AppendOptionalOption(cli, args, "budget", "--budget");
                cli.Add("--format");
                cli.Add("json");
                return (cli, null);
            }

            case "deprisk_license":
                cli.Add("license");
                AppendOptionalPositional(cli, args, "path");
                AppendOptionalOption(cli, args, "ecosystem", "--ecosystem");
                AppendOptionalOption(cli, args, "allow", "--allow");
                AppendOptionalOption(cli, args, "deny", "--deny");
                AppendOptionalFlag(cli, args, "failOnUnknown", "--fail-on-unknown");
                AppendOptionalOption(cli, args, "catalog", "--catalog");
                cli.Add("--format");
                cli.Add("json");
                return (cli, null);

            case "deprisk_audit_verify":
                cli.Add("audit");
                cli.Add("verify");
                AppendOptionalPositional(cli, args, "path");
                AppendOptionalOption(cli, args, "pubkey", "--pubkey");
                AppendOptionalOption(cli, args, "head", "--head");
                return (cli, null);

            default:
                return (null, $"Unknown or disallowed tool '{toolName}'. Only read-only DepRisk tools are exposed via MCP.");
        }
    }

    private static string? ReadRequiredString(JsonObject args, string key, out string? error)
    {
        if (!args.TryGetPropertyValue(key, out JsonNode? node) || node is null)
        {
            error = $"Invalid params: missing required string parameter '{key}'.";
            return null;
        }

        string? value = node.GetValue<string>();
        if (string.IsNullOrWhiteSpace(value))
        {
            error = $"Invalid params: parameter '{key}' must be a non-empty string.";
            return null;
        }

        ValidateSafeArgument(key, value);
        error = null;
        return value;
    }

    private static void AppendOptionalPositional(List<string> cli, JsonObject args, string key)
    {
        if (args.TryGetPropertyValue(key, out JsonNode? node) && node is not null)
        {
            string value = node.GetValue<string>();
            if (!string.IsNullOrWhiteSpace(value))
            {
                ValidateSafeArgument(key, value);
                cli.Add(value);
            }
        }
    }

    private static void AppendOptionalOption(List<string> cli, JsonObject args, string key, string flag)
    {
        if (args.TryGetPropertyValue(key, out JsonNode? node) && node is not null)
        {
            string value = node.GetValue<string>();
            if (!string.IsNullOrWhiteSpace(value))
            {
                ValidateSafeArgument(key, value);
                cli.Add(flag);
                cli.Add(value);
            }
        }
    }

    private static void AppendOptionalFlag(List<string> cli, JsonObject args, string key, string flag)
    {
        if (args.TryGetPropertyValue(key, out JsonNode? node) && node is not null && node.GetValue<bool>())
        {
            cli.Add(flag);
        }
    }

    private static void AppendOptionalInt(List<string> cli, JsonObject args, string key, string flag)
    {
        if (args.TryGetPropertyValue(key, out JsonNode? node) && node is not null)
        {
            int value = node.GetValue<int>();
            cli.Add(flag);
            cli.Add(value.ToString(System.Globalization.CultureInfo.InvariantCulture));
        }
    }

    private static void ValidateSafeArgument(string key, string value)
    {
        if (value.Contains('\0'))
        {
            throw new InvalidInputException($"parameter '{key}' contains a NUL byte.");
        }
    }

    private static string? ReadBoundedLine(TextReader reader, int maxChars, out bool exceeded)
    {
        exceeded = false;
        StringBuilder sb = new();
        int ch;
        bool readAny = false;

        while ((ch = reader.Read()) != -1)
        {
            readAny = true;
            if (ch == '\n')
            {
                break;
            }

            if (ch == '\r')
            {
                continue;
            }

            if (sb.Length < maxChars)
            {
                sb.Append((char)ch);
            }
            else
            {
                exceeded = true;
            }
        }

        if (!readAny)
        {
            return null;
        }

        return exceeded ? string.Empty : sb.ToString();
    }

    private static void WriteJsonRpcResult(TextWriter output, JsonNode? id, JsonNode result)
    {
        JsonObject envelope = new()
        {
            ["jsonrpc"] = "2.0",
            ["id"] = id?.DeepClone(),
            ["result"] = result,
        };

        output.WriteLine(envelope.ToJsonString(CompactJson));
        output.Flush();
    }

    private static void WriteJsonRpcError(TextWriter output, JsonNode? id, int code, string message)
    {
        JsonObject envelope = new()
        {
            ["jsonrpc"] = "2.0",
            ["id"] = id?.DeepClone(),
            ["error"] = new JsonObject
            {
                ["code"] = code,
                ["message"] = message,
            },
        };

        output.WriteLine(envelope.ToJsonString(CompactJson));
        output.Flush();
    }

    private static void PrintHelp(TextWriter output)
    {
        output.WriteLine($"Usage: {ProductInfo.CommandName} mcp");
        output.WriteLine();
        output.WriteLine("Start an offline, read-only Model Context Protocol (MCP) JSON-RPC 2.0 server on stdin/stdout.");
        output.WriteLine("Zero network calls, zero telemetry, in-process execution. Exposes read-only analysis tools only.");
        output.WriteLine("See docs/ai-agents.md and skills/deprisk/SKILL.md for client configuration.");
    }

    private sealed record McpToolDefinition(
        string Name,
        string Description,
        string[] Required,
        (string Key, string Type, string Description)[] Properties)
    {
        public JsonObject ToJson()
        {
            JsonObject props = new();
            foreach ((string key, string type, string desc) in Properties)
            {
                props[key] = new JsonObject
                {
                    ["type"] = type,
                    ["description"] = desc,
                };
            }

            JsonArray req = new();
            foreach (string r in Required)
            {
                req.Add(r);
            }

            return new JsonObject
            {
                ["name"] = Name,
                ["description"] = Description,
                ["inputSchema"] = new JsonObject
                {
                    ["type"] = "object",
                    ["properties"] = props,
                    ["required"] = req,
                    ["additionalProperties"] = false,
                },
                ["annotations"] = new JsonObject
                {
                    ["readOnlyHint"] = true,
                    ["destructiveHint"] = false,
                    ["idempotentHint"] = true,
                    ["openWorldHint"] = false,
                },
            };
        }
    }

    private static readonly McpToolDefinition[] ToolDefinitions =
    [
        new(
            "deprisk_doctor",
            "Check the local DepRisk installation, bundled reachability analyzer SHA-256 status, and audit key health (offline, read-only).",
            [],
            []),
        new(
            "deprisk_scan",
            "Scan a local project directory, lockfile, or CycloneDX/SPDX SBOM and return the resolved dependency graph as JSON (NuGet, npm/pnpm/Yarn, PyPI, Cargo, Go, Maven/Gradle, Composer).",
            [],
            [
                ("path", "string", "Project directory or lockfile/manifest/SBOM path (default: current working directory)."),
                ("ecosystem", "string", "Optional ecosystem override: auto|nuget|npm|pypi|cargo|go|maven|composer."),
            ]),
        new(
            "deprisk_graph",
            "Build the dependency hypergraph and validate all version constraints against resolved versions (offline, read-only JSON).",
            [],
            [
                ("path", "string", "Project directory or lockfile path."),
                ("ecosystem", "string", "Optional ecosystem override: auto|nuget|npm|pypi|cargo|go|maven|composer."),
            ]),
        new(
            "deprisk_match",
            "Match resolved dependencies against local offline OSV advisories (directory, .zip, or .json) and return structured findings JSON.",
            ["advisories"],
            [
                ("path", "string", "Project directory or lockfile path."),
                ("advisories", "string", "Path to local OSV advisories directory, .zip archive, or .json file."),
                ("ecosystem", "string", "Optional ecosystem override: auto|nuget|npm|pypi|cargo|go|maven|composer."),
                ("strict", "boolean", "Fail on malformed advisory files instead of skipping them."),
            ]),
        new(
            "deprisk_rank",
            "Rank matched vulnerabilities by CISA KEV, EPSS, and CVSS (baseline) or seeded Monte Carlo uncertainty model (risk), with optional static reachability.",
            ["advisories"],
            [
                ("path", "string", "Project directory or lockfile path."),
                ("advisories", "string", "Path to local OSV advisories directory, .zip, or .json."),
                ("ecosystem", "string", "Optional ecosystem override: auto|nuget|npm|pypi|cargo|go|maven|composer."),
                ("epss", "string", "Optional path to local EPSS CSV or CSV.GZ file."),
                ("kev", "string", "Optional path to local CISA KEV JSON file."),
                ("symbols", "string", "Optional path to vulnerable symbol map file or directory for reachability."),
                ("source", "string", "Optional source root directory for reachability analysis."),
                ("analyzer", "string", "Optional path to deprisk-reach binary."),
                ("model", "string", "Optional ranking model: baseline|risk."),
                ("seed", "integer", "Optional deterministic PRNG seed for --model risk."),
                ("samples", "integer", "Optional Monte Carlo sample count for --model risk."),
                ("rankBy", "string", "Optional risk statistic: mean|p50|p90|p95|cvar95."),
                ("strict", "boolean", "Fail on malformed advisory files."),
            ]),
        new(
            "deprisk_reach",
            "Run conservative static call-graph reachability analysis (C#, JS/TS, Python, and Java) to determine whether vulnerable symbols are reachable from application entrypoints.",
            ["advisories", "symbols"],
            [
                ("path", "string", "Project directory or lockfile path."),
                ("advisories", "string", "Path to local OSV advisories."),
                ("symbols", "string", "Path to curated symbol map file or directory."),
                ("source", "string", "Optional source directory to analyze."),
                ("analyzer", "string", "Optional path to deprisk-reach binary."),
                ("entrypoints", "string", "Optional entrypoint discovery mode: auto|public-api|none."),
                ("ecosystem", "string", "Optional ecosystem override: auto|nuget|npm|pypi|maven."),
            ]),
        new(
            "deprisk_explain",
            "Explain why a specific advisory finding ranks where it does: evidence, reachability path, risk distribution, and what would change its verdict.",
            ["advisoryId", "advisories"],
            [
                ("advisoryId", "string", "Advisory ID or alias (for example GHSA-... or CVE-...)."),
                ("path", "string", "Project directory or lockfile path."),
                ("advisories", "string", "Path to local OSV advisories."),
                ("package", "string", "Optional package ID when the advisory affects multiple packages."),
                ("ecosystem", "string", "Optional ecosystem override."),
                ("epss", "string", "Optional local EPSS CSV/CSV.GZ path."),
                ("kev", "string", "Optional local CISA KEV JSON path."),
                ("symbols", "string", "Optional symbol map path for reachability path explanation."),
                ("source", "string", "Optional source directory."),
                ("analyzer", "string", "Optional path to deprisk-reach binary."),
            ]),
        new(
            "deprisk_plan",
            "Compute a deterministic, P1-P5 verified remediation plan under an effort budget (read-only JSON; never modifies project files).",
            ["advisories", "catalog"],
            [
                ("path", "string", "Project directory or lockfile path."),
                ("advisories", "string", "Path to local OSV advisories."),
                ("catalog", "string", "Path to offline catalog.v1 JSON file."),
                ("budget", "string", "Optional effort budget (for example 6h or 120m)."),
                ("solver", "string", "Optional solver: greedy|milp."),
                ("ecosystem", "string", "Optional ecosystem override."),
            ]),
        new(
            "deprisk_verify",
            "Independently verify a plan.v1 file using the C# reference verifier (P1-P5) or the formally proven Ada/SPARK kernel (P1-P6).",
            ["plan", "advisories", "catalog"],
            [
                ("plan", "string", "Path to plan.v1 JSON file."),
                ("path", "string", "Project directory or lockfile path."),
                ("advisories", "string", "Path to local OSV advisories."),
                ("catalog", "string", "Path to offline catalog.v1 JSON file."),
                ("kernel", "string", "Optional path to Ada/SPARK deprisk-kernel binary."),
                ("budget", "string", "Optional effort budget override."),
            ]),
        new(
            "deprisk_license",
            "Evaluate offline SPDX license metadata (SBOMs, catalog.v1, package-lock.json, pnpm-lock.yaml, composer.lock, pom.xml) against allow/deny policies (read-only).",
            [],
            [
                ("path", "string", "Project directory, lockfile, or SBOM path."),
                ("ecosystem", "string", "Optional ecosystem override: auto|nuget|npm|pypi|cargo|go|maven|composer."),
                ("allow", "string", "Optional comma-separated allowed SPDX license identifiers."),
                ("deny", "string", "Optional comma-separated denied SPDX license identifiers."),
                ("failOnUnknown", "boolean", "When true, fail the gate if any package has unknown license metadata."),
                ("catalog", "string", "Optional path to offline catalog.v1 JSON file with license metadata."),
            ]),
        new(
            "deprisk_audit_verify",
            "Verify the cryptographic hash-chained audit log in .deprisk/ (read-only).",
            [],
            [
                ("path", "string", "Project directory containing .deprisk/."),
                ("pubkey", "string", "Optional public key PEM path."),
                ("head", "string", "Optional pinned head hash."),
            ]),
    ];
}
