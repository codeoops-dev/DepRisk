using System.Diagnostics;
using System.Text;
using DepRisk.Core;
using DepRisk.Core.Planning;

namespace DepRisk.Data.Planning;

public sealed record OptimizerRun(int ExitCode, string StdOut, string StdErr);

/// <summary>Runs an external optimizer executable: one JSON request on stdin, one JSON result on stdout.</summary>
public interface IOptimizerProcess
{
    OptimizerRun Run(string executable, string requestJson, TimeSpan timeout);
}

/// <summary>
/// Starts an untrusted external optimizer as a child process: no shell, no arguments, <c>optimize-request.v1</c> on stdin,
/// <c>optimize-result.v1</c> read from stdout with a hard size cap and a hard timeout that kills the process tree (ADR 0043).
/// </summary>
public sealed class OptimizerProcess : IOptimizerProcess
{
    public const int MaxOutputChars = 64 * 1024 * 1024;
    private const int MaxErrorChars = 8 * 1024;

    public OptimizerRun Run(string executable, string requestJson, TimeSpan timeout)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(executable);

        ProcessStartInfo start = new(executable)
        {
            RedirectStandardInput = true,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            UseShellExecute = false,
            CreateNoWindow = true,
            StandardInputEncoding = new UTF8Encoding(encoderShouldEmitUTF8Identifier: false),
            StandardOutputEncoding = Encoding.UTF8,
            StandardErrorEncoding = Encoding.UTF8,
        };

        using Process process = new() { StartInfo = start };

        try
        {
            process.Start();
        }
        catch (Exception ex) when (ex is System.ComponentModel.Win32Exception or InvalidOperationException or IOException)
        {
            throw new InvalidInputException($"cannot start external optimizer '{SafeText.Clean(executable, 120)}' ({ex.Message})", ex);
        }

        Task<string> stdout = Task.Run(() => ReadLimited(process.StandardOutput, MaxOutputChars));
        Task<string> stderr = Task.Run(() => ReadLimited(process.StandardError, MaxErrorChars));

        try
        {
            process.StandardInput.Write(requestJson);
            process.StandardInput.Close();
        }
        catch (IOException)
        {
            // Optimizer may exit early; exit code and stderr report why.
        }

        if (!process.WaitForExit(timeout))
        {
            try
            {
                process.Kill(entireProcessTree: true);
            }
            catch (Exception ex) when (ex is InvalidOperationException or System.ComponentModel.Win32Exception)
            {
                // Already exited.
            }

            throw new InvalidInputException(
                $"external optimizer did not finish within {(int)timeout.TotalSeconds} s and was stopped.");
        }

        process.WaitForExit();
        return new OptimizerRun(process.ExitCode, stdout.GetAwaiter().GetResult(), stderr.GetAwaiter().GetResult());
    }

    private static string ReadLimited(StreamReader reader, int limit)
    {
        StringBuilder builder = new();
        char[] buffer = new char[8192];
        int read;

        while ((read = reader.Read(buffer, 0, buffer.Length)) > 0)
        {
            if (builder.Length <= limit)
            {
                builder.Append(buffer, 0, Math.Min(read, limit + 1 - builder.Length));
            }
        }

        return builder.ToString();
    }
}

/// <summary>
/// Untrusted external optimizer adapter behind <see cref="IPlanOptimizer"/> (ADR 0043).
/// Serializes <c>optimize-request.v1</c>, invokes <see cref="IOptimizerProcess"/>, and strictly parses <c>optimize-result.v1</c>.
/// Verification (P1–P5) is always enforced independently by <see cref="PlanVerifier"/> in <see cref="PlanService"/>.
/// </summary>
public sealed class ExternalOptimizer(string executable, IOptimizerProcess process, TimeSpan timeout) : IPlanOptimizer
{
    public static readonly TimeSpan DefaultTimeout = TimeSpan.FromSeconds(30);

    private readonly string _executable = !string.IsNullOrWhiteSpace(executable)
        ? executable
        : throw new ArgumentException("executable path is required.", nameof(executable));

    private readonly IOptimizerProcess _process = process ?? throw new ArgumentNullException(nameof(process));
    private readonly TimeSpan _timeout = timeout > TimeSpan.Zero ? timeout : DefaultTimeout;

    public OptimizeResult Solve(OptimizeRequest request)
    {
        ArgumentNullException.ThrowIfNull(request);

        string requestJson = OptimizerProtocolJson.SerializeRequest(request);
        OptimizerRun run = _process.Run(_executable, requestJson, _timeout);

        if (run.ExitCode != 0)
        {
            string err = SafeText.Clean(run.StdErr.Trim(), 200);
            string detail = err.Length > 0 ? $": {err}" : string.Empty;
            throw new InvalidInputException($"external optimizer exited with code {run.ExitCode}{detail}");
        }

        if (run.StdOut.Length > OptimizerProcess.MaxOutputChars)
        {
            throw new InvalidInputException("external optimizer output exceeded the 64 MiB limit.");
        }

        return OptimizerProtocolJson.ParseResult(run.StdOut);
    }
}
