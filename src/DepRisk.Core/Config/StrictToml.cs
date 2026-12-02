using System.Globalization;
using System.Text;

namespace DepRisk.Core.Config;

/// <summary>
/// A strict, bounded, zero-dependency parser for the TOML 1.0 subset used by <c>deprisk.toml</c> (ADR 0035).
/// Anything outside the subset (inline tables, multiline strings, arrays of tables, dates, inf/nan, hex/octal/binary ints,
/// dotted keys on the left-hand side, duplicate sections or keys) throws <see cref="InvalidInputException"/> with a line number.
/// </summary>
public static class StrictToml
{
    public const int MaxBytes = 1024 * 1024;
    public const int MaxLines = 5000;
    public const int MaxKeys = 1000;
    public const int MaxArrayLength = 1000;

    public static TomlDocument Parse(string text, string sourceName = "deprisk.toml")
    {
        ArgumentNullException.ThrowIfNull(text);

        if (Encoding.UTF8.GetByteCount(text) > MaxBytes)
        {
            throw new InvalidInputException($"{sourceName}: configuration file exceeds the {MaxBytes / 1024} KiB limit.");
        }

        string normalized = text.Replace("\r\n", "\n", StringComparison.Ordinal);

        if (normalized.Contains('\r'))
        {
            throw new InvalidInputException($"{sourceName}: bare CR characters are not allowed.");
        }

        string[] lines = normalized.Split('\n');

        if (lines.Length > MaxLines)
        {
            throw new InvalidInputException($"{sourceName}: configuration file exceeds the {MaxLines} line limit.");
        }

        Dictionary<string, TomlTable> tables = new(StringComparer.Ordinal);
        TomlTable root = new(string.Empty, 1);
        tables[string.Empty] = root;
        TomlTable current = root;
        int totalKeys = 0;

        for (int lineIndex = 0; lineIndex < lines.Length; lineIndex++)
        {
            int lineNo = lineIndex + 1;
            string line = lines[lineIndex];

            CheckControlChars(line, sourceName, lineNo);

            int pos = SkipSpaces(line, 0);

            if (pos >= line.Length || line[pos] == '#')
            {
                continue;
            }

            if (line[pos] == '[')
            {
                if (pos + 1 < line.Length && line[pos + 1] == '[')
                {
                    throw Error(sourceName, lineNo, "arrays of tables ('[[...]]') are not supported in deprisk.toml.");
                }

                string header = ParseTableHeader(line, pos, sourceName, lineNo);

                if (tables.ContainsKey(header))
                {
                    throw Error(sourceName, lineNo, $"duplicate section '[{header}]'.");
                }

                current = new TomlTable(header, lineNo);
                tables[header] = current;
                continue;
            }

            if (++totalKeys > MaxKeys)
            {
                throw Error(sourceName, lineNo, $"configuration file exceeds the {MaxKeys} key limit.");
            }

            (string key, int afterKey) = ParseKey(line, pos, sourceName, lineNo);
            int eq = SkipSpaces(line, afterKey);

            if (eq >= line.Length || line[eq] != '=')
            {
                throw Error(sourceName, lineNo, $"expected '=' after key '{SafeText.Clean(key, 40)}'.");
            }

            if (current.Entries.ContainsKey(key))
            {
                string where = current.Name.Length == 0 ? "top level" : $"section '[{current.Name}]'";
                throw Error(sourceName, lineNo, $"duplicate key '{SafeText.Clean(key, 40)}' in {where}.");
            }

            int valStart = SkipSpaces(line, eq + 1);

            if (valStart >= line.Length || line[valStart] == '#')
            {
                throw Error(sourceName, lineNo, $"missing value for key '{SafeText.Clean(key, 40)}'.");
            }

            TomlValue value;

            if (line[valStart] == '[')
            {
                value = ParseArray(lines, ref lineIndex, valStart, sourceName);
            }
            else
            {
                (value, int afterVal) = ParseScalar(line, valStart, sourceName, lineNo);
                ExpectEndOfLine(line, afterVal, sourceName, lineNo);
            }

            current.Add(key, value, lineNo);
        }

        return new TomlDocument(sourceName, tables);
    }

    private static string ParseTableHeader(string line, int pos, string sourceName, int lineNo)
    {
        pos++; // skip '['
        pos = SkipSpaces(line, pos);
        List<string> segments = [];

        while (true)
        {
            if (pos >= line.Length)
            {
                throw Error(sourceName, lineNo, "unterminated section header (missing ']').");
            }

            (string seg, int next) = ParseBareSegment(line, pos, sourceName, lineNo, "section name");
            segments.Add(seg);
            pos = SkipSpaces(line, next);

            if (pos < line.Length && line[pos] == '.')
            {
                pos = SkipSpaces(line, pos + 1);
                continue;
            }

            if (pos < line.Length && line[pos] == ']')
            {
                pos++;
                break;
            }

            throw Error(sourceName, lineNo, "expected '.' or ']' in section header.");
        }

        ExpectEndOfLine(line, pos, sourceName, lineNo);
        return string.Join('.', segments);
    }

    private static (string Key, int Next) ParseKey(string line, int pos, string sourceName, int lineNo)
    {
        if (line[pos] == '"')
        {
            (string quoted, int next) = ParseBasicString(line, pos, sourceName, lineNo);

            if (quoted.Length == 0)
            {
                throw Error(sourceName, lineNo, "empty key name is not allowed.");
            }

            return (quoted, next);
        }

        (string bare, int after) = ParseBareSegment(line, pos, sourceName, lineNo, "key");
        int peek = SkipSpaces(line, after);

        if (peek < line.Length && line[peek] == '.')
        {
            throw Error(sourceName, lineNo, "dotted keys are not supported; use a [section] header instead.");
        }

        return (bare, after);
    }

    private static (string Segment, int Next) ParseBareSegment(string line, int pos, string sourceName, int lineNo, string what)
    {
        int start = pos;

        while (pos < line.Length && IsBareKeyChar(line[pos]))
        {
            pos++;
        }

        if (pos == start)
        {
            throw Error(sourceName, lineNo, $"invalid {what}.");
        }

        return (line[start..pos], pos);
    }

    private static TomlArray ParseArray(string[] lines, ref int lineIndex, int startPos, string sourceName)
    {
        int startLineNo = lineIndex + 1;
        List<TomlValue> items = [];
        int pos = startPos + 1; // skip '['
        bool expectingValueOrClose = true;

        while (true)
        {
            string line = lines[lineIndex];
            int lineNo = lineIndex + 1;
            CheckControlChars(line, sourceName, lineNo);

            pos = SkipSpaces(line, pos);

            if (pos >= line.Length || line[pos] == '#')
            {
                lineIndex++;

                if (lineIndex >= lines.Length)
                {
                    throw Error(sourceName, startLineNo, "unterminated array (missing ']').");
                }

                pos = 0;
                continue;
            }

            if (line[pos] == ']')
            {
                ExpectEndOfLine(line, pos + 1, sourceName, lineNo);
                return new TomlArray(items, startLineNo);
            }

            if (!expectingValueOrClose)
            {
                if (line[pos] == ',')
                {
                    pos++;
                    expectingValueOrClose = true;
                    continue;
                }

                throw Error(sourceName, lineNo, "expected ',' or ']' in array.");
            }

            if (line[pos] == '[')
            {
                throw Error(sourceName, lineNo, "nested arrays are not supported in deprisk.toml.");
            }

            if (items.Count >= MaxArrayLength)
            {
                throw Error(sourceName, lineNo, $"array exceeds the {MaxArrayLength} element limit.");
            }

            (TomlValue item, int next) = ParseScalar(line, pos, sourceName, lineNo);
            items.Add(item);
            pos = next;
            expectingValueOrClose = false;
        }
    }

    private static (TomlValue Value, int Next) ParseScalar(string line, int pos, string sourceName, int lineNo)
    {
        char c = line[pos];

        if (c == '{')
        {
            throw Error(sourceName, lineNo, "inline tables ('{...}') are not supported in deprisk.toml.");
        }

        if (c == '"')
        {
            if (pos + 2 < line.Length && line[pos + 1] == '"' && line[pos + 2] == '"')
            {
                throw Error(sourceName, lineNo, "multiline strings ('\"\"\"') are not supported in deprisk.toml.");
            }

            (string text, int next) = ParseBasicString(line, pos, sourceName, lineNo);
            return (new TomlString(text, lineNo), next);
        }

        if (c == '\'')
        {
            if (pos + 2 < line.Length && line[pos + 1] == '\'' && line[pos + 2] == '\'')
            {
                throw Error(sourceName, lineNo, "multiline literal strings (\"'''\") are not supported in deprisk.toml.");
            }

            (string text, int next) = ParseLiteralString(line, pos, sourceName, lineNo);
            return (new TomlString(text, lineNo), next);
        }

        int start = pos;

        while (pos < line.Length && line[pos] is not (' ' or '\t' or '#' or ',' or ']'))
        {
            pos++;
        }

        string token = line[start..pos];

        if (token == "true")
        {
            return (new TomlBoolean(true, lineNo), pos);
        }

        if (token == "false")
        {
            return (new TomlBoolean(false, lineNo), pos);
        }

        if (token is "inf" or "+inf" or "-inf" or "nan" or "+nan" or "-nan")
        {
            throw Error(sourceName, lineNo, $"special float value '{token}' is not supported.");
        }

        if (token.Length > 2 && token[0] == '0' && token[1] is 'x' or 'o' or 'b')
        {
            throw Error(sourceName, lineNo, $"non-decimal integer '{SafeText.Clean(token, 40)}' is not supported.");
        }

        if (token.Contains(':', StringComparison.Ordinal) || (token.Length >= 8 && token.Count(ch => ch == '-') >= 2 && char.IsDigit(token[0])))
        {
            throw Error(sourceName, lineNo, $"date/time value '{SafeText.Clean(token, 40)}' is not supported in deprisk.toml.");
        }

        if (token.Contains('.', StringComparison.Ordinal) || token.Contains('e', StringComparison.Ordinal) || token.Contains('E', StringComparison.Ordinal))
        {
            double parsed = ParseFloat(token, sourceName, lineNo);
            return (new TomlFloat(parsed, lineNo), pos);
        }

        string cleanDigits = ValidateDecimalInteger(token, sourceName, lineNo);
        return (new TomlInteger(cleanDigits, lineNo), pos);
    }

    private static (string Value, int Next) ParseBasicString(string line, int pos, string sourceName, int lineNo)
    {
        pos++; // skip opening '"'
        StringBuilder sb = new();

        while (pos < line.Length)
        {
            char c = line[pos++];

            if (c == '"')
            {
                return (sb.ToString(), pos);
            }

            if (c != '\\')
            {
                sb.Append(c);
                continue;
            }

            if (pos >= line.Length)
            {
                throw Error(sourceName, lineNo, "unterminated escape sequence in string.");
            }

            char esc = line[pos++];

            switch (esc)
            {
                case '"': sb.Append('"'); break;
                case '\\': sb.Append('\\'); break;
                case 'b': sb.Append('\b'); break;
                case 'f': sb.Append('\f'); break;
                case 'n': sb.Append('\n'); break;
                case 'r': sb.Append('\r'); break;
                case 't': sb.Append('\t'); break;
                case 'u':
                    sb.Append(ParseUnicodeEscape(line, ref pos, 4, sourceName, lineNo));
                    break;
                case 'U':
                    sb.Append(ParseUnicodeEscape(line, ref pos, 8, sourceName, lineNo));
                    break;
                default:
                    throw Error(sourceName, lineNo, $"invalid escape sequence '\\{esc}' in string.");
            }
        }

        throw Error(sourceName, lineNo, "unterminated basic string (missing '\"').");
    }

    private static string ParseUnicodeEscape(string line, ref int pos, int hexDigits, string sourceName, int lineNo)
    {
        if (pos + hexDigits > line.Length)
        {
            throw Error(sourceName, lineNo, "incomplete Unicode escape sequence in string.");
        }

        string hex = line.Substring(pos, hexDigits);
        pos += hexDigits;

        if (!int.TryParse(hex, NumberStyles.AllowHexSpecifier, CultureInfo.InvariantCulture, out int codePoint)
            || !Rune.TryCreate(codePoint, out Rune rune))
        {
            throw Error(sourceName, lineNo, $"invalid Unicode scalar value '\\{(hexDigits == 4 ? 'u' : 'U')}{hex}'.");
        }

        return rune.ToString();
    }

    private static (string Value, int Next) ParseLiteralString(string line, int pos, string sourceName, int lineNo)
    {
        pos++; // skip opening '\''
        int start = pos;

        while (pos < line.Length)
        {
            if (line[pos] == '\'')
            {
                return (line[start..pos], pos + 1);
            }

            pos++;
        }

        throw Error(sourceName, lineNo, "unterminated literal string (missing \"'\").");
    }

    private static string ValidateDecimalInteger(string token, string sourceName, int lineNo)
    {
        int i = 0;
        StringBuilder clean = new(token.Length);

        if (i < token.Length && token[i] is '+' or '-')
        {
            clean.Append(token[i]);
            i++;
        }

        int digitsStart = i;

        if (digitsStart >= token.Length)
        {
            throw Error(sourceName, lineNo, $"invalid value '{SafeText.Clean(token, 40)}'.");
        }

        if (token[digitsStart] == '0' && digitsStart + 1 < token.Length)
        {
            throw Error(sourceName, lineNo, $"leading zeros are not allowed in integer '{SafeText.Clean(token, 40)}'.");
        }

        bool lastWasUnderscore = false;

        for (; i < token.Length; i++)
        {
            char c = token[i];

            if (c is >= '0' and <= '9')
            {
                clean.Append(c);
                lastWasUnderscore = false;
            }
            else if (c == '_' && i > digitsStart && !lastWasUnderscore && i + 1 < token.Length)
            {
                lastWasUnderscore = true;
            }
            else
            {
                throw Error(sourceName, lineNo, $"invalid value '{SafeText.Clean(token, 40)}'.");
            }
        }

        string result = clean.ToString();

        if (!long.TryParse(result, NumberStyles.AllowLeadingSign, CultureInfo.InvariantCulture, out _)
            && !ulong.TryParse(result, NumberStyles.AllowLeadingSign, CultureInfo.InvariantCulture, out _))
        {
            throw Error(sourceName, lineNo, $"integer '{SafeText.Clean(token, 40)}' is out of 64-bit range.");
        }

        return result;
    }

    private static double ParseFloat(string token, string sourceName, int lineNo)
    {
        // Strip valid '_' separators between digits only.
        StringBuilder clean = new(token.Length);

        for (int i = 0; i < token.Length; i++)
        {
            char c = token[i];

            if (c == '_')
            {
                if (i == 0 || i + 1 >= token.Length || !char.IsAsciiDigit(token[i - 1]) || !char.IsAsciiDigit(token[i + 1]))
                {
                    throw Error(sourceName, lineNo, $"invalid float '{SafeText.Clean(token, 40)}'.");
                }

                continue;
            }

            clean.Append(c);
        }

        string normalized = clean.ToString();

        if (!double.TryParse(normalized, NumberStyles.AllowLeadingSign | NumberStyles.AllowDecimalPoint | NumberStyles.AllowExponent, CultureInfo.InvariantCulture, out double value)
            || !double.IsFinite(value))
        {
            throw Error(sourceName, lineNo, $"invalid float '{SafeText.Clean(token, 40)}'.");
        }

        return value;
    }

    private static void CheckControlChars(string line, string sourceName, int lineNo)
    {
        foreach (char c in line)
        {
            if ((c < 0x20 && c != '\t') || c == 0x7F)
            {
                throw Error(sourceName, lineNo, "control characters are not allowed in deprisk.toml.");
            }
        }
    }

    private static void ExpectEndOfLine(string line, int pos, string sourceName, int lineNo)
    {
        pos = SkipSpaces(line, pos);

        if (pos < line.Length && line[pos] != '#')
        {
            throw Error(sourceName, lineNo, $"unexpected trailing text '{SafeText.Clean(line[pos..], 40)}'.");
        }
    }

    private static int SkipSpaces(string line, int pos)
    {
        while (pos < line.Length && line[pos] is ' ' or '\t')
        {
            pos++;
        }

        return pos;
    }

    private static bool IsBareKeyChar(char c) =>
        c is (>= 'A' and <= 'Z') or (>= 'a' and <= 'z') or (>= '0' and <= '9') or '_' or '-';

    private static InvalidInputException Error(string sourceName, int lineNo, string message) =>
        new($"{sourceName}:{lineNo}: {message}");
}

public sealed class TomlDocument
{
    public TomlDocument(string sourceName, IReadOnlyDictionary<string, TomlTable> tables)
    {
        SourceName = sourceName;
        Tables = tables;
    }

    public string SourceName { get; }

    public IReadOnlyDictionary<string, TomlTable> Tables { get; }

    public TomlTable Root => Tables[string.Empty];
}

public sealed class TomlTable
{
    private readonly Dictionary<string, TomlEntry> _entries = new(StringComparer.Ordinal);

    public TomlTable(string name, int lineNumber)
    {
        Name = name;
        LineNumber = lineNumber;
    }

    public string Name { get; }

    public int LineNumber { get; }

    public IReadOnlyDictionary<string, TomlEntry> Entries => _entries;

    internal void Add(string key, TomlValue value, int lineNumber) =>
        _entries[key] = new TomlEntry(key, value, lineNumber);
}

public sealed record TomlEntry(string Key, TomlValue Value, int LineNumber);

public abstract record TomlValue(int LineNumber);

public sealed record TomlString(string Value, int LineNumber) : TomlValue(LineNumber);

public sealed record TomlBoolean(bool Value, int LineNumber) : TomlValue(LineNumber);

public sealed record TomlInteger(string Raw, int LineNumber) : TomlValue(LineNumber)
{
    public bool TryGetInt32(out int value) =>
        int.TryParse(Raw, NumberStyles.AllowLeadingSign, CultureInfo.InvariantCulture, out value);

    public bool TryGetUInt64(out ulong value) =>
        ulong.TryParse(Raw, NumberStyles.AllowLeadingSign, CultureInfo.InvariantCulture, out value);
}

public sealed record TomlFloat(double Value, int LineNumber) : TomlValue(LineNumber);

public sealed record TomlArray(IReadOnlyList<TomlValue> Items, int LineNumber) : TomlValue(LineNumber);
