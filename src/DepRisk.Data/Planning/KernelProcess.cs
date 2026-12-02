using System.Diagnostics;
using System.Text;
using DepRisk.Core;

namespace DepRisk.Data.Planning;

public sealed record KernelRun(int ExitCode, string StdOut, string StdErr);

/// <summary>Runs the Ada/SPARK verification kernel binary: <c>kernel-input.v1</c> on stdin, verdict lines on stdout.</summary>
public interface IKernelProcess
{
    KernelRun Run(string executable, string kernelInput, TimeSpan timeout);
}

/// <summary>
/// Isolated child-process runner for <c>deprisk-kernel</c>: no shell, no arguments, bounded stdout/stderr,
/// and a hard timeout that kills the entire process tree (ADR 0046).
/// </summary>
public sealed class KernelProcess : IKernelProcess
{
    public const int MaxOutputChars = 1 * 1024 * 1024;
    private const int MaxErrorChars = 8 * 1024;
    public static readonly TimeSpan DefaultTimeout = TimeSpan.FromSeconds(30);

    public KernelRun Run(string executable, string kernelInput, TimeSpan timeout)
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
            throw new InvalidInputException($"cannot start verification kernel '{SafeText.Clean(executable, 120)}' ({ex.Message})", ex);
        }

        Task<string> stdout = Task.Run(() => ReadLimited(process.StandardOutput, MaxOutputChars));
        Task<string> stderr = Task.Run(() => ReadLimited(process.StandardError, MaxErrorChars));

        try
        {
            process.StandardInput.Write(kernelInput);
            process.StandardInput.Close();
        }
        catch (IOException)
        {
            // Kernel may exit early on malformed input.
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

            throw new InvalidInputException($"verification kernel did not finish within {(int)timeout.TotalSeconds} s and was stopped.");
        }

        process.WaitForExit();
        return new KernelRun(process.ExitCode, stdout.GetAwaiter().GetResult(), stderr.GetAwaiter().GetResult());
    }

    private static string ReadLimited(StreamReader reader, int limit)
    {
        StringBuilder builder = new();
        char[] buffer = new char[4096];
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
