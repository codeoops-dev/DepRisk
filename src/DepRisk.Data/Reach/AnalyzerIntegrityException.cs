namespace DepRisk.Data.Reach;

/// <summary>
/// A bundled analyzer failed its run-time SHA-256 integrity check (ADR 0034). Treated as an integrity failure (exit 3), never executed.
/// </summary>
public sealed class AnalyzerIntegrityException : Exception
{
    public AnalyzerIntegrityException(string message)
        : base(message)
    {
    }

    public AnalyzerIntegrityException(string message, Exception innerException)
        : base(message, innerException)
    {
    }
}
