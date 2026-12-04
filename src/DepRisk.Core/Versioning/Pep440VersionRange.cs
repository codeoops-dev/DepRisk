namespace DepRisk.Core.Versioning;

/// <summary>
/// A PEP 440 version specifier set (comma-separated clauses such as <c>&gt;=2.28,&lt;3.0</c>, <c>~=2.2.1</c>,
/// <c>==1.4.*</c>, <c>!=2.0.1</c>, <c>===1.0</c>; ADR 0053). Also accepts <c>*</c> or empty string as "any version".
/// </summary>
public sealed class Pep440VersionRange
{
    private readonly List<Clause> _clauses;

    private Pep440VersionRange(List<Clause> clauses) => _clauses = clauses;

    public static bool TryParse(string? text, out Pep440VersionRange? range)
    {
        range = null;

        if (string.IsNullOrWhiteSpace(text))
        {
            return false;
        }

        string trimmed = text.Trim();

        if (trimmed == "*")
        {
            range = new Pep440VersionRange([]);
            return true;
        }

        string[] parts = trimmed.Split(',', StringSplitOptions.TrimEntries);
        List<Clause> clauses = [];

        foreach (string part in parts)
        {
            if (part.Length == 0)
            {
                return false;
            }

            if (part == "*")
            {
                continue;
            }

            if (!TryParseClause(part, out Clause? clause) || clause is null)
            {
                return false;
            }

            clauses.Add(clause);
        }

        range = new Pep440VersionRange(clauses);
        return true;
    }

    public bool Contains(Pep440Version version)
    {
        ArgumentNullException.ThrowIfNull(version);

        foreach (Clause clause in _clauses)
        {
            if (!clause.Matches(version))
            {
                return false;
            }
        }

        return true;
    }

    private static bool TryParseClause(string text, out Clause? clause)
    {
        clause = null;

        string op;
        string rawVersion;

        if (text.StartsWith("===", StringComparison.Ordinal))
        {
            op = "===";
            rawVersion = text[3..].Trim();
            if (rawVersion.Length == 0)
            {
                return false;
            }

            clause = new Clause(op, null, rawVersion, wildcard: false);
            return true;
        }

        if (text.StartsWith("~=", StringComparison.Ordinal)
            || text.StartsWith("==", StringComparison.Ordinal)
            || text.StartsWith("!=", StringComparison.Ordinal)
            || text.StartsWith(">=", StringComparison.Ordinal)
            || text.StartsWith("<=", StringComparison.Ordinal))
        {
            op = text[..2];
            rawVersion = text[2..].Trim();
        }
        else if (text.StartsWith('>') || text.StartsWith('<'))
        {
            op = text[..1];
            rawVersion = text[1..].Trim();
        }
        else
        {
            return false;
        }

        if (rawVersion.Length == 0)
        {
            return false;
        }

        bool wildcard = rawVersion.EndsWith(".*", StringComparison.Ordinal);

        if (wildcard)
        {
            if (op is not ("==" or "!="))
            {
                return false;
            }

            rawVersion = rawVersion[..^2];
        }

        if (!Pep440Version.TryParse(rawVersion, out Pep440Version? parsed) || parsed is null)
        {
            return false;
        }

        if (op == "~=" && parsed.Release.Count < 2)
        {
            return false;
        }

        clause = new Clause(op, parsed, rawVersion, wildcard);
        return true;
    }

    private sealed class Clause
    {
        private readonly string _op;
        private readonly Pep440Version? _target;
        private readonly string _raw;
        private readonly bool _wildcard;

        public Clause(string op, Pep440Version? target, string raw, bool wildcard)
        {
            _op = op;
            _target = target;
            _raw = raw;
            _wildcard = wildcard;
        }

        public bool Matches(Pep440Version candidate) => _op switch
        {
            "===" => string.Equals(candidate.Original, _raw, StringComparison.Ordinal),
            "==" => _wildcard ? MatchesPrefix(candidate, _target!) : candidate.CompareTo(_target!) == 0,
            "!=" => _wildcard ? !MatchesPrefix(candidate, _target!) : candidate.CompareTo(_target!) != 0,
            ">=" => candidate.CompareTo(_target!) >= 0,
            "<=" => candidate.CompareTo(_target!) <= 0,
            ">" => candidate.CompareTo(_target!) > 0,
            "<" => candidate.CompareTo(_target!) < 0,
            "~=" => MatchesCompatible(candidate, _target!),
            _ => false,
        };

        private static bool MatchesPrefix(Pep440Version candidate, Pep440Version prefix)
        {
            if (candidate.Epoch != prefix.Epoch)
            {
                return false;
            }

            for (int i = 0; i < prefix.Release.Count; i++)
            {
                int candPart = i < candidate.Release.Count ? candidate.Release[i] : 0;

                if (candPart != prefix.Release[i])
                {
                    return false;
                }
            }

            return true;
        }

        private static bool MatchesCompatible(Pep440Version candidate, Pep440Version target)
        {
            if (candidate.CompareTo(target) < 0)
            {
                return false;
            }

            if (candidate.Epoch != target.Epoch)
            {
                return false;
            }

            // ~=X.Y.Z means >=X.Y.Z and ==X.Y.* (all release parts except the last must match).
            int prefixLen = target.Release.Count - 1;

            for (int i = 0; i < prefixLen; i++)
            {
                int candPart = i < candidate.Release.Count ? candidate.Release[i] : 0;

                if (candPart != target.Release[i])
                {
                    return false;
                }
            }

            return true;
        }
    }
}
