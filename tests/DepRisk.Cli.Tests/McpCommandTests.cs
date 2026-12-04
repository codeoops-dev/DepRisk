using System.Text.Json.Nodes;
using DepRisk.Core;
using Xunit;

namespace DepRisk.Cli.Tests;

public sealed class McpCommandTests
{
    private static List<JsonObject> RunSession(string workingDir, params string[] lines)
    {
        using StringReader input = new(string.Join("\n", lines) + "\n");
        using StringWriter output = new();
        using StringWriter error = new();

        ExitCode code = McpCommand.Run([], input, output, error, TestContext.For(workingDir));
        Assert.Equal(ExitCode.Success, code);

        List<JsonObject> responses = [];
        foreach (string line in output.ToString().Split('\n', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries))
        {
            JsonNode? node = JsonNode.Parse(line);
            Assert.NotNull(node);
            responses.Add(node!.AsObject());
        }

        return responses;
    }

    [Fact]
    public void Initialize_ping_and_notification_follow_jsonrpc_and_mcp_protocol()
    {
        List<JsonObject> responses = RunSession(
            Path.GetTempPath(),
            """{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-03-26","capabilities":{},"clientInfo":{"name":"test","version":"1.0"}}}""",
            """{"jsonrpc":"2.0","method":"notifications/initialized"}""",
            """{"jsonrpc":"2.0","id":2,"method":"ping"}""");

        Assert.Equal(2, responses.Count);

        JsonObject init = responses[0];
        Assert.Equal("2.0", init["jsonrpc"]?.GetValue<string>());
        Assert.Equal(1, init["id"]?.GetValue<int>());
        JsonObject initResult = init["result"]!.AsObject();
        Assert.Equal("2025-03-26", initResult["protocolVersion"]?.GetValue<string>());
        Assert.Equal("deprisk", initResult["serverInfo"]?["name"]?.GetValue<string>());
        Assert.Equal(VersionInfo.Current, initResult["serverInfo"]?["version"]?.GetValue<string>());
        Assert.Contains("read-only", initResult["instructions"]?.GetValue<string>() ?? string.Empty, StringComparison.OrdinalIgnoreCase);

        JsonObject ping = responses[1];
        Assert.Equal(2, ping["id"]?.GetValue<int>());
        Assert.NotNull(ping["result"]);
    }

    [Fact]
    public void Tools_list_exposes_only_read_only_tools_and_excludes_mutating_commands()
    {
        List<JsonObject> responses = RunSession(
            Path.GetTempPath(),
            """{"jsonrpc":"2.0","id":1,"method":"tools/list"}""");

        Assert.Single(responses);
        JsonArray tools = responses[0]["result"]!["tools"]!.AsArray();
        Assert.Equal(11, tools.Count);

        HashSet<string> names = new(StringComparer.Ordinal);
        foreach (JsonNode? item in tools)
        {
            JsonObject tool = item!.AsObject();
            string name = tool["name"]!.GetValue<string>();
            names.Add(name);

            JsonObject annotations = tool["annotations"]!.AsObject();
            Assert.True(annotations["readOnlyHint"]!.GetValue<bool>(), $"{name} must be readOnlyHint=true");
            Assert.False(annotations["destructiveHint"]!.GetValue<bool>(), $"{name} must be destructiveHint=false");
            Assert.False(annotations["openWorldHint"]!.GetValue<bool>(), $"{name} must be openWorldHint=false");
        }

        Assert.Contains("deprisk_doctor", names);
        Assert.Contains("deprisk_scan", names);
        Assert.Contains("deprisk_graph", names);
        Assert.Contains("deprisk_match", names);
        Assert.Contains("deprisk_rank", names);
        Assert.Contains("deprisk_reach", names);
        Assert.Contains("deprisk_explain", names);
        Assert.Contains("deprisk_plan", names);
        Assert.Contains("deprisk_verify", names);
        Assert.Contains("deprisk_license", names);
        Assert.Contains("deprisk_audit_verify", names);

        // Mutating commands must never be exposed via MCP
        Assert.DoesNotContain("deprisk_apply", names);
        Assert.DoesNotContain("deprisk_init", names);
        Assert.DoesNotContain("deprisk_bundle_create", names);
        Assert.DoesNotContain("deprisk_bundle_import", names);
    }

    [Fact]
    public void Tools_call_doctor_and_scan_and_match_return_structured_json_in_process()
    {
        string repoRoot = DocsConsistencyTests.Root();
        string pnpmFixture = Path.Combine(repoRoot, "tests", "fixtures", "npm", "pnpm-lock.fixture.yaml");
        string tempDir = Path.Combine(Path.GetTempPath(), "deprisk-mcp-test-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(tempDir);

        try
        {
            string advFile = Path.Combine(tempDir, "DEPRISK-MCP-0001.json");
            File.WriteAllText(
                advFile,
                """
                {
                  "id": "DEPRISK-MCP-0001",
                  "summary": "Synthetic npm advisory for MCP test",
                  "database_specific": { "severity": "HIGH" },
                  "affected": [
                    {
                      "package": { "ecosystem": "npm", "name": "follow-redirects" },
                      "ranges": [ { "type": "SEMVER", "events": [ { "introduced": "0" }, { "fixed": "1.15.7" } ] } ]
                    }
                  ]
                }
                """);

            string scanReq = new JsonObject
            {
                ["jsonrpc"] = "2.0",
                ["id"] = 2,
                ["method"] = "tools/call",
                ["params"] = new JsonObject
                {
                    ["name"] = "deprisk_scan",
                    ["arguments"] = new JsonObject
                    {
                        ["path"] = pnpmFixture,
                        ["ecosystem"] = "npm",
                    },
                },
            }.ToJsonString();

            string matchReq = new JsonObject
            {
                ["jsonrpc"] = "2.0",
                ["id"] = 3,
                ["method"] = "tools/call",
                ["params"] = new JsonObject
                {
                    ["name"] = "deprisk_match",
                    ["arguments"] = new JsonObject
                    {
                        ["path"] = pnpmFixture,
                        ["ecosystem"] = "npm",
                        ["advisories"] = tempDir,
                    },
                },
            }.ToJsonString();

            List<JsonObject> responses = RunSession(
                tempDir,
                """{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"deprisk_doctor","arguments":{}}}""",
                scanReq,
                matchReq);

            Assert.Equal(3, responses.Count);

            // 1. doctor
            JsonObject doctorResult = responses[0]["result"]!.AsObject();
            Assert.False(doctorResult["isError"]!.GetValue<bool>());
            JsonNode? doctorPayload = JsonNode.Parse(doctorResult["content"]![0]!["text"]!.GetValue<string>());
            Assert.NotNull(doctorPayload);

            // 2. scan
            JsonObject scanResult = responses[1]["result"]!.AsObject();
            Assert.False(scanResult["isError"]!.GetValue<bool>());
            JsonObject scanPayload = JsonNode.Parse(scanResult["content"]![0]!["text"]!.GetValue<string>())!.AsObject();
            Assert.Equal("npm", scanPayload["ecosystem"]?.GetValue<string>());

            // 3. match
            JsonObject matchResult = responses[2]["result"]!.AsObject();
            Assert.False(matchResult["isError"]!.GetValue<bool>());
            JsonObject matchPayload = JsonNode.Parse(matchResult["content"]![0]!["text"]!.GetValue<string>())!.AsObject();
            JsonArray findings = matchPayload["findings"]!.AsArray();
            Assert.Single(findings);
            Assert.Equal("follow-redirects", findings[0]!["package"]!["id"]?.GetValue<string>());
        }
        finally
        {
            Directory.Delete(tempDir, recursive: true);
        }
    }

    [Fact]
    public void Security_boundaries_reject_disallowed_tools_malformed_json_nul_bytes_and_oversized_lines()
    {
        string hugeLine = new('A', (1024 * 1024) + 128);
        string nulReq = new JsonObject
        {
            ["jsonrpc"] = "2.0",
            ["id"] = 4,
            ["method"] = "tools/call",
            ["params"] = new JsonObject
            {
                ["name"] = "deprisk_scan",
                ["arguments"] = new JsonObject
                {
                    ["path"] = "bad\0path",
                },
            },
        }.ToJsonString();

        List<JsonObject> responses = RunSession(
            Path.GetTempPath(),
            "not-json",
            """{"jsonrpc":"2.0","id":1,"method":"unknown/method"}""",
            """{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"deprisk_apply","arguments":{}}}""",
            hugeLine,
            nulReq,
            """{"jsonrpc":"2.0","id":5,"method":"ping"}""");

        Assert.Equal(6, responses.Count);
        Assert.Equal(-32700, responses[0]["error"]!["code"]!.GetValue<int>());
        Assert.Equal(-32601, responses[1]["error"]!["code"]!.GetValue<int>());
        Assert.Equal(-32602, responses[2]["error"]!["code"]!.GetValue<int>());
        Assert.Equal(-32600, responses[3]["error"]!["code"]!.GetValue<int>());
        Assert.Equal(-32602, responses[4]["error"]!["code"]!.GetValue<int>());
        Assert.NotNull(responses[5]["result"]); // Server stays healthy after adversarial lines
    }

    [Fact]
    public void Help_flag_prints_usage_and_exits_zero()
    {
        using StringWriter output = new();
        using StringWriter error = new();
        int code = CliApp.Run(["mcp", "--help"], output, error, TestContext.For(Path.GetTempPath()));

        Assert.Equal(0, code);
        Assert.Contains("deprisk mcp", output.ToString(), StringComparison.Ordinal);
    }
}
