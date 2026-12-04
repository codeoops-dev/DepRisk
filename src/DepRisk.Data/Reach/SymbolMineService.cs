using System.Diagnostics;
using System.Text;
using System.Text.Encodings.Web;
using System.Text.Json;
using System.Text.RegularExpressions;
using DepRisk.Core;
using DepRisk.Core.Reach;

namespace DepRisk.Data.Reach;

public sealed record SymbolMineOptions(
    string RepoPath,
    string Commit,
    string Advisory,
    string Package,
    string Language,
    string? GitPath);

public sealed record SymbolMineOutcome(
    string CommitSha,
    string Language,
    string Advisory,
    string Package,
    IReadOnlyList<MinedCandidate> Candidates,
    string DraftJson,
    string InputsDigest);

public interface IGitDiffSource
{
    string ResolveCommitSha(string repoPath, string rev, string? gitPath);

    string ReadCommitDiff(string repoPath, string commitSha, string? gitPath);

    string? ReadFileAtCommit(string repoPath, string commitSha, string relativePath, string? gitPath);
}

/// <summary>
/// Hardened offline <c>git</c> runner for <c>deprisk symbols mine</c> (ADR 0038, Threat T33):
/// no shell, no network protocols, no global/system config, no external diff or textconv drivers, no fsmonitor,
/// bounded output (16 MiB) and timeout (30 s).
/// </summary>
public sealed partial class GitDiffReader : IGitDiffSource
{
    public const int MaxOutputBytes = 16 * 1024 * 1024;
    private static readonly TimeSpan Timeout = TimeSpan.FromSeconds(30);

    public string ResolveCommitSha(string repoPath, string rev, string? gitPath)
    {
        string output = RunGit(repoPath, gitPath, ["rev-parse", "--verify", $"{rev}^{{commit}}"]).Trim();

        if (output.Length < 40 || !output.All(c => c is (>= '0' and <= '9') or (>= 'a' and <= 'f')))
        {
            throw new InvalidInputException($"'{SafeText.Clean(rev, 80)}' did not resolve to a commit SHA in '{SafeText.Clean(repoPath, 160)}'.");
        }

        return output;
    }

    public string ReadCommitDiff(string repoPath, string commitSha, string? gitPath) =>
        RunGit(repoPath, gitPath, ["show", "--no-ext-diff", "--no-textconv", "--unified=0", "--format=", commitSha, "--"]);

    public string? ReadFileAtCommit(string repoPath, string commitSha, string relativePath, string? gitPath)
    {
        if (string.IsNullOrWhiteSpace(relativePath) || relativePath.StartsWith('-') || relativePath.Contains("..", StringComparison.Ordinal))
        {
            return null;
        }

        try
        {
            return RunGit(repoPath, gitPath, ["show", $"{commitSha}:{relativePath}"]);
        }
        catch (InvalidInputException)
        {
            return null;
        }
    }

    private static string RunGit(string repoPath, string? gitPath, IReadOnlyList<string> subArgs)
    {
        string executable = string.IsNullOrWhiteSpace(gitPath) ? "git" : gitPath;

        if (!string.IsNullOrWhiteSpace(gitPath) && !File.Exists(gitPath))
        {
            throw new InvalidInputException($"--git executable does not exist: {SafeText.Clean(gitPath, 200)}");
        }

        ProcessStartInfo psi = new()
        {
            FileName = executable,
            WorkingDirectory = repoPath,
            UseShellExecute = false,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            StandardOutputEncoding = Encoding.UTF8,
            StandardErrorEncoding = Encoding.UTF8,
            CreateNoWindow = true,
        };

        // Isolate git from global/system config, interactive prompts, and all network protocols (ADR 0038).
        psi.Environment["GIT_CONFIG_NOSYSTEM"] = "1";
        psi.Environment["GIT_CONFIG_GLOBAL"] = OperatingSystem.IsWindows() ? "NUL" : "/dev/null";
        psi.Environment["GIT_TERMINAL_PROMPT"] = "0";
        psi.Environment["GIT_ALLOW_PROTOCOL"] = string.Empty;

        psi.ArgumentList.Add("--no-pager");
        psi.ArgumentList.Add("-c");
        psi.ArgumentList.Add("core.fsmonitor=false");
        psi.ArgumentList.Add("-c");
        psi.ArgumentList.Add("core.hooksPath=");
        psi.ArgumentList.Add("-c");
        psi.ArgumentList.Add("diff.external=");
        psi.ArgumentList.Add("-c");
        psi.ArgumentList.Add("diff.textconv=");

        foreach (string a in subArgs)
        {
            psi.ArgumentList.Add(a);
        }

        Process process;

        try
        {
            process = Process.Start(psi) ?? throw new InvalidInputException("cannot start git.");
        }
        catch (Exception ex) when (ex is System.ComponentModel.Win32Exception or IOException)
        {
            throw new InvalidInputException($"cannot start git ({ex.Message}); pass --git <path> if git is not installed in the default location.", ex);
        }

        using (process)
        {
            Task<string> stderrTask = process.StandardError.ReadToEndAsync();
            StringBuilder stdout = new();
            char[] buffer = new char[8192];
            int totalChars = 0;

            while (true)
            {
                Task<int> readTask = process.StandardOutput.ReadAsync(buffer, 0, buffer.Length);

                if (!readTask.Wait(Timeout))
                {
                    TryKill(process);
                    throw new InvalidInputException($"git did not finish within {(int)Timeout.TotalSeconds} s and was stopped.");
                }

                int read = readTask.Result;

                if (read == 0)
                {
                    break;
                }

                totalChars += read;

                if (totalChars > MaxOutputBytes)
                {
                    TryKill(process);
                    throw new InvalidInputException($"git output exceeded the {MaxOutputBytes / (1024 * 1024)} MiB limit.");
                }

                stdout.Append(buffer, 0, read);
            }

            if (!process.WaitForExit((int)Timeout.TotalMilliseconds))
            {
                TryKill(process);
                throw new InvalidInputException($"git did not exit within {(int)Timeout.TotalSeconds} s.");
            }

            string stderr = stderrTask.GetAwaiter().GetResult();

            if (process.ExitCode != 0)
            {
                string firstLine = stderr.Split('\n', 2)[0].Trim();
                throw new InvalidInputException($"git failed (exit {process.ExitCode}): {SafeText.Clean(firstLine, 200)}");
            }

            return stdout.ToString();
        }
    }

    private static void TryKill(Process process)
    {
        try
        {
            process.Kill(entireProcessTree: true);
        }
        catch
        {
            // best effort
        }
    }
}

/// <summary>
/// <c>deprisk symbols mine</c> (ADR 0038): extracts candidate symbols from a fix commit in a local git clone and writes a
/// <c>symbol-map.v1</c> draft with <c>complete: null</c> and <c>source: ""</c> so the loader refuses it until a person reviews it.
/// </summary>
public static partial class SymbolMineService
{
    public static SymbolMineOutcome Run(SymbolMineOptions options, IGitDiffSource? git = null)
    {
        ArgumentNullException.ThrowIfNull(options);

        if (!SymbolLanguages.IsKnown(options.Language))
        {
            throw new InvalidInputException($"--language must be 'csharp', 'javascript', 'python', or 'java', not '{SafeText.Clean(options.Language, 40)}'.");
        }

        if (!CommitRefPattern().IsMatch(options.Commit))
        {
            throw new InvalidInputException($"--commit '{SafeText.Clean(options.Commit, 80)}' is not a safe git revision (must start with a letter or digit and contain no spaces or leading '-').");
        }

        if (SymbolTemplate.ProblemOf(options.Advisory, options.Package, options.Language) is { } nameProblem)
        {
            throw new InvalidInputException($"cannot write a symbol map entry: {nameProblem}.");
        }

        string repoFull = Path.GetFullPath(options.RepoPath);

        if (!Directory.Exists(repoFull))
        {
            throw new InvalidInputException($"repository directory does not exist: {SafeText.Clean(repoFull, 200)}");
        }

        IGitDiffSource source = git ?? new GitDiffReader();
        string sha = source.ResolveCommitSha(repoFull, options.Commit, options.GitPath);
        string diff = source.ReadCommitDiff(repoFull, sha, options.GitPath);

        IReadOnlyList<MinedCandidate> candidates = SymbolMiner.Mine(
            diff,
            options.Language,
            relPath => source.ReadFileAtCommit(repoFull, sha, relPath, options.GitPath));

        string draft = DraftJson(options.Language, options.Advisory, options.Package, candidates.Select(c => c.Symbol));
        string inputsDigest = Digest.Sha256Hex($"commit:{sha}\ndiff:{Digest.Sha256Hex(diff)}\n");

        return new SymbolMineOutcome(sha, options.Language, options.Advisory, options.Package, candidates, draft, inputsDigest);
    }

    public static string DraftJson(string language, string advisory, string package, IEnumerable<string> candidateSymbols)
    {
        using MemoryStream stream = new();

        using (Utf8JsonWriter writer = new(stream, new JsonWriterOptions { Indented = true, NewLine = "\n", Encoder = JavaScriptEncoder.UnsafeRelaxedJsonEscaping }))
        {
            writer.WriteStartObject();
            writer.WriteNumber("schemaVersion", 1);
            writer.WriteString("language", language);
            writer.WriteStartArray("entries");
            writer.WriteStartObject();
            writer.WriteString("advisory", advisory);
            writer.WriteString("package", package);
            writer.WriteStartArray("symbols");

            foreach (string symbol in candidateSymbols.Distinct(StringComparer.Ordinal).OrderBy(s => s, StringComparer.Ordinal))
            {
                writer.WriteStringValue(symbol);
            }

            writer.WriteEndArray();
            writer.WriteNull("complete");
            writer.WriteString("source", string.Empty);
            writer.WriteEndObject();
            writer.WriteEndArray();
            writer.WriteEndObject();
        }

        return Encoding.UTF8.GetString(stream.ToArray()) + "\n";
    }

    [GeneratedRegex(@"^[A-Za-z0-9][A-Za-z0-9._/~^-]{0,127}$")]
    private static partial Regex CommitRefPattern();
}
