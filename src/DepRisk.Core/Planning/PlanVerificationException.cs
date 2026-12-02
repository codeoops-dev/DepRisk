namespace DepRisk.Core.Planning;

/// <summary>
/// A remediation plan failed independent verification (P1–P5, ADR 0041/0042). Mapped to <see cref="ExitCode.PlanVerificationFailed"/> (exit code 2).
/// </summary>
public sealed class PlanVerificationException : Exception
{
    public PlanVerificationException(IReadOnlyList<string> violations)
        : base($"plan verification failed ({violations.Count} violation(s)): {string.Join("; ", violations.Take(5))}")
    {
        Violations = violations;
    }

    public IReadOnlyList<string> Violations { get; }
}
