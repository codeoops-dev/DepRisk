using DepRisk.Core;
using DepRisk.Core.Reach;
using DepRisk.Data.Reach;
using Xunit;

namespace DepRisk.Data.Tests;

/// <summary>ADR 0038: <c>SymbolMineService</c> validation, commit-ref safety, and refused-until-reviewed drafts.</summary>
public sealed class SymbolMineServiceTests : IDisposable
{
    private readonly string _root = Path.Combine(Path.GetTempPath(), "deprisk-mine-" + Guid.NewGuid().ToString("N"));

    public SymbolMineServiceTests() => Directory.CreateDirectory(_root);

    public void Dispose() => Directory.Delete(_root, recursive: true);

    [Fact]
    public void Mined_draft_keeps_complete_null_and_empty_source_so_SymbolMapLoader_refuses_it()
    {
        FakeGit git = new(
            new string('a', 40),
            """
            diff --git a/src/Parser.cs b/src/Parser.cs
            --- a/src/Parser.cs
            +++ b/src/Parser.cs
            @@ -5,1 +5,1 @@
            +        return raw;
            """,
            new Dictionary<string, string>
            {
                ["src/Parser.cs"] = "namespace Example.Lib;\npublic class Parser {\n  public string Parse(string raw) {\n    // fix\n    return raw;\n  }\n}\n",
            });

        SymbolMineOutcome outcome = SymbolMineService.Run(
            new SymbolMineOptions(_root, "HEAD", "GHSA-1234-5678-9012", "Example.Lib", SymbolLanguages.CSharp, null),
            git);

        Assert.Single(outcome.Candidates);
        Assert.Equal("Example.Lib.Parser.Parse", outcome.Candidates[0].Symbol);
        Assert.Contains("\"complete\": null", outcome.DraftJson);
        Assert.Contains("\"source\": \"\"", outcome.DraftJson);

        string draftPath = Path.Combine(_root, "draft.json");
        File.WriteAllText(draftPath, outcome.DraftJson);

        // A mined draft MUST be refused by SymbolMapLoader until a human sets complete and source.
        Assert.Throws<InvalidInputException>(() => SymbolMapLoader.Load(draftPath));
    }

    [Theory]
    [InlineData("-evil")]
    [InlineData("--exec=sh")]
    [InlineData("HEAD;rm -rf /")]
    [InlineData("")]
    public void Rejects_unsafe_commit_revisions(string badRev)
    {
        Assert.Throws<InvalidInputException>(() =>
            SymbolMineService.Run(new SymbolMineOptions(_root, badRev, "GHSA-1", "Example.Lib", SymbolLanguages.CSharp, null)));
    }

    private sealed class FakeGit(string sha, string diff, IReadOnlyDictionary<string, string> files) : IGitDiffSource
    {
        public string ResolveCommitSha(string repoPath, string rev, string? gitPath) => sha;

        public string ReadCommitDiff(string repoPath, string commitSha, string? gitPath) => diff;

        public string? ReadFileAtCommit(string repoPath, string commitSha, string relativePath, string? gitPath) =>
            files.TryGetValue(relativePath, out string? content) ? content : null;
    }
}
