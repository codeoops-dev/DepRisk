using System.Text.Json;
using DepRisk.Core;
using DepRisk.Core.Model;
using DepRisk.Core.Reach;
using DepRisk.Data.Reach;
using Xunit;

namespace DepRisk.Data.Tests;

public sealed class PythonJavaReachabilityTests
{
    [Fact]
    public void Language_mapping_and_syntax_validation_support_python_and_java()
    {
        Assert.True(SymbolLanguages.IsKnown(SymbolLanguages.Python));
        Assert.True(SymbolLanguages.IsKnown(SymbolLanguages.Java));

        Assert.Equal(SymbolLanguages.Python, ReachService.LanguageOf(Ecosystem.PyPI.Id));
        Assert.Equal(SymbolLanguages.Java, ReachService.LanguageOf(Ecosystem.Maven.Id));

        Assert.True(SymbolSyntax.IsValidPython("yaml.load"));
        Assert.True(SymbolSyntax.IsValidPython("urllib3.PoolManager.request"));
        Assert.True(SymbolSyntax.IsValidPython("yaml.*"));
        Assert.False(SymbolSyntax.IsValidPython("yaml"));
        Assert.False(SymbolSyntax.IsValidPython("yaml.#ctor"));

        Assert.True(SymbolSyntax.IsValid("org.yaml.snakeyaml.Yaml.load"));
        Assert.True(SymbolSyntax.IsValid("org.yaml.snakeyaml.Yaml.#ctor"));
        Assert.True(SymbolSyntax.IsValid("org.yaml.snakeyaml.Yaml.*"));
    }

    [Fact]
    public void Symbol_map_loader_reads_python_and_maven_java_entries()
    {
        string dir = Path.Combine(Path.GetTempPath(), $"deprisk-sym-py-java-{Guid.NewGuid():N}");
        Directory.CreateDirectory(dir);

        try
        {
            string pyMap = Path.Combine(dir, "py.json");
            File.WriteAllText(pyMap, """
            {
              "schemaVersion": 1,
              "language": "python",
              "entries": [
                {
                  "advisory": "GHSA-py-0001",
                  "package": "PyYAML",
                  "symbols": ["yaml.load", "yaml.unsafe_load"],
                  "complete": true,
                  "source": "unit-test"
                }
              ]
            }
            """);

            string javaMap = Path.Combine(dir, "java.json");
            File.WriteAllText(javaMap, """
            {
              "schemaVersion": 1,
              "language": "java",
              "entries": [
                {
                  "advisory": "GHSA-java-0001",
                  "package": "org.yaml:snakeyaml",
                  "symbols": ["org.yaml.snakeyaml.Yaml.load", "org.yaml.snakeyaml.Yaml.#ctor"],
                  "complete": true,
                  "source": "unit-test"
                }
              ]
            }
            """);

            LoadedSymbolMaps loaded = SymbolMapLoader.Load(dir);
            Assert.Equal(2, loaded.Map.Count);
            Assert.Equal(1, loaded.Map.CountFor(SymbolLanguages.Python));
            Assert.Equal(1, loaded.Map.CountFor(SymbolLanguages.Java));

            SymbolSet? pySet = loaded.Map.Find(["GHSA-py-0001"], "pyyaml", SymbolLanguages.Python);
            Assert.NotNull(pySet);
            Assert.Equal(["yaml.load", "yaml.unsafe_load"], pySet!.Symbols);

            SymbolSet? javaSet = loaded.Map.Find(["GHSA-java-0001"], "org.yaml:snakeyaml", SymbolLanguages.Java);
            Assert.NotNull(javaSet);
            Assert.Equal(["org.yaml.snakeyaml.Yaml.#ctor", "org.yaml.snakeyaml.Yaml.load"], javaSet!.Symbols);
        }
        finally
        {
            Directory.Delete(dir, recursive: true);
        }
    }

    [Fact]
    public void Reach_protocol_round_trips_python_and_java_requests_and_results()
    {
        ReachTarget pyTarget = new("GHSA-py-0001|pyyaml", ["yaml.load"], true);
        using JsonDocument pyReq = JsonDocument.Parse(ReachProtocol.BuildRequest("/app", "auto", ["app.py::main"], [pyTarget], SymbolLanguages.Python));
        Assert.Equal("python", pyReq.RootElement.GetProperty("language").GetString());

        ReachTarget javaTarget = new("GHSA-java-0001|org.yaml:snakeyaml", ["org.yaml.snakeyaml.Yaml.load"], true);
        using JsonDocument javaReq = JsonDocument.Parse(ReachProtocol.BuildRequest("/app", "auto", ["com.example.App.main"], [javaTarget], SymbolLanguages.Java));
        Assert.Equal("java", javaReq.RootElement.GetProperty("language").GetString());

        string digest = new('b', 64);
        string pyResult = $$"""
        {"schemaVersion":1,"analyzer":{"name":"deprisk-reach","version":"1.5.0"},"language":"python","sourceDigest":"{{digest}}",
         "stats":{"files":1,"filesSkipped":0,"filesWithErrors":0,"types":0,"methods":2,"edges":1,"entrypoints":1,"reflectionSites":0},
         "entrypoints":[{"method":"app.py::main","kind":"main"}],
         "results":[{"key":"GHSA-py-0001|pyyaml","label":"reachable","reason":"static-path","symbol":"yaml.load","path":[{"from":"app.py::main","to":"yaml.load","kind":"static","file":"app.py","line":4}]}],
         "diagnostics":[]}
        """;

        AnalyzerOutput parsedPy = ReachProtocol.ParseResult(pyResult, ["GHSA-py-0001|pyyaml"], SymbolLanguages.Python);
        Assert.Equal("reachable", parsedPy.Verdicts["GHSA-py-0001|pyyaml"].Label);

        string javaResult = $$"""
        {"schemaVersion":1,"analyzer":{"name":"deprisk-reach","version":"1.5.0"},"language":"java","sourceDigest":"{{digest}}",
         "stats":{"files":1,"filesSkipped":0,"filesWithErrors":0,"types":1,"methods":2,"edges":1,"entrypoints":1,"reflectionSites":0},
         "entrypoints":[{"method":"com.example.App.main","kind":"main"}],
         "results":[{"key":"GHSA-java-0001|org.yaml:snakeyaml","label":"unreachable","reason":"no-path","symbol":null,"path":[]}],
         "diagnostics":[]}
        """;

        AnalyzerOutput parsedJava = ReachProtocol.ParseResult(javaResult, ["GHSA-java-0001|org.yaml:snakeyaml"], SymbolLanguages.Java);
        Assert.Equal("unreachable", parsedJava.Verdicts["GHSA-java-0001|org.yaml:snakeyaml"].Label);
    }

    [Fact]
    public void Symbol_miner_extracts_python_and_java_candidates_from_diffs()
    {
        string pyDiff = """
        diff --git a/src/yaml/loader.py b/src/yaml/loader.py
        --- a/src/yaml/loader.py
        +++ b/src/yaml/loader.py
        @@ -1,1 +4,1 @@
        -    return old()
        +    return safe()
        """;
        string pyFile = """
        class FullLoader:
            def construct_object(self, node):
                # fix here
                return safe()
        """;

        IReadOnlyList<MinedCandidate> pyCandidates = SymbolMiner.Mine(pyDiff, SymbolLanguages.Python, _ => pyFile);
        Assert.Contains(pyCandidates, c => c.Symbol == "yaml.loader.FullLoader.construct_object");

        string javaDiff = """
        diff --git a/src/main/java/org/yaml/snakeyaml/Yaml.java b/src/main/java/org/yaml/snakeyaml/Yaml.java
        --- a/src/main/java/org/yaml/snakeyaml/Yaml.java
        +++ b/src/main/java/org/yaml/snakeyaml/Yaml.java
        @@ -1,1 +4,1 @@
        -        return old();
        +        return safe();
        """;
        string javaFile = """
        package org.yaml.snakeyaml;
        public class Yaml {
            public Object load(String s) {
                return safe();
            }
        }
        """;

        IReadOnlyList<MinedCandidate> javaCandidates = SymbolMiner.Mine(javaDiff, SymbolLanguages.Java, _ => javaFile);
        Assert.Contains(javaCandidates, c => c.Symbol == "org.yaml.snakeyaml.Yaml.load");
    }
}
