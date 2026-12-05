namespace DepRisk.Core.Reach;

/// <summary>The languages of symbol maps and of the analyzer.</summary>
public static class SymbolLanguages
{
    public const string CSharp = "csharp";
    public const string JavaScript = "javascript";
    public const string Python = "python";
    public const string Java = "java";
    public const string Rust = "rust";
    public const string Go = "go";
    public const string Php = "php";

    public static bool IsKnown(string? language) => language is CSharp or JavaScript or Python or Java or Rust or Go or Php;

    public static string DisplayName(string language) =>
        language switch
        {
            CSharp => "C# (NuGet)",
            JavaScript => "JavaScript and TypeScript (npm)",
            Python => "Python (PyPI)",
            Java => "Java (Maven)",
            Rust => "Rust (Cargo)",
            Go => "Go (Go Modules)",
            Php => "PHP (Composer)",
            _ => language,
        };
}

/// <summary>
/// The syntax of a C# symbol in a symbol map and in the analyzer protocol: dotted identifiers (ASCII letters, digits, and
/// underscore, not starting with a digit), at least a type and a member, where the last part may also be <c>*</c> (any member,
/// including constructors) or <c>#ctor</c> (the constructors). The same rule is enforced by the analyzer.
/// </summary>
public static class SymbolSyntax
{
    public const int MaxLength = 512;

    public static bool IsValid(string? symbol)
    {
        if (string.IsNullOrEmpty(symbol) || symbol.Length > MaxLength)
        {
            return false;
        }

        string[] parts = symbol.Split('.');

        if (parts.Length < 2)
        {
            return false;
        }

        string last = parts[^1];

        return (IsIdentifier(last) || last is "*" or "#ctor") && parts[..^1].All(IsIdentifier);
    }

    private static bool IsIdentifier(string part) =>
        part.Length > 0
        && (char.IsAsciiLetter(part[0]) || part[0] == '_')
        && part.All(c => char.IsAsciiLetterOrDigit(c) || c == '_');

    // ---- JavaScript and TypeScript (ADR 0019, ADR 0020) ----------------------------------------------------------------------

    /// <summary>
    /// A JavaScript package specifier as an npm package name, possibly with a subpath: <c>lodash</c>, <c>@scope/pkg</c>,
    /// <c>lodash/fp</c>. Never relative or absolute.
    /// </summary>
    public static bool IsValidJsPackage(string? package) =>
        !string.IsNullOrEmpty(package)
        && package.Length <= 214
        && package[0] is not ('.' or '/')
        && !package.Contains("..", StringComparison.Ordinal)
        && !package.Contains("//", StringComparison.Ordinal)
        && !package.EndsWith('/')
        && package.All(c => char.IsAsciiLetterOrDigit(c) || c is '.' or '_' or '-' or '@' or '/' or '~');

    /// <summary>
    /// The member path of a JavaScript symbol: <c>*</c> (any use of the package), or identifiers separated by dots (ASCII letters,
    /// digits, <c>_</c> and <c>$</c>, not starting with a digit), the last of which may be <c>*</c> (any member, and constructing
    /// the type): <c>template</c>, <c>Parser.parse</c>, <c>Parser.*</c>, <c>default</c>.
    /// </summary>
    public static bool IsValidJsPath(string? path)
    {
        if (string.IsNullOrEmpty(path) || path.Length > MaxLength)
        {
            return false;
        }

        if (path == "*")
        {
            return true;
        }

        string[] parts = path.Split('.');
        string[] identifiers = parts[^1] == "*" ? parts[..^1] : parts;

        return identifiers.Length > 0 && identifiers.All(IsJsIdentifier);
    }

    /// <summary>
    /// The full symbol the analyzer is asked about for an entry of a symbol map. <paramref name="symbol"/> is either a path relative
    /// to the entry's package (<c>Parser.parse</c>) or a full <c>specifier::path</c> whose specifier is the package or a subpath of
    /// it (<c>lodash/fp::map</c>): an entry cannot name symbols of another package. Null if it is neither.
    /// </summary>
    public static string? ComposeJs(string package, string? symbol)
    {
        if (!IsValidJsPackage(package) || string.IsNullOrEmpty(symbol))
        {
            return null;
        }

        int split = symbol.IndexOf("::", StringComparison.Ordinal);

        if (split < 0)
        {
            return IsValidJsPath(symbol) ? $"{package}::{symbol}" : null;
        }

        string specifier = symbol[..split];
        bool within = specifier.Equals(package, StringComparison.Ordinal) || specifier.StartsWith(package + "/", StringComparison.Ordinal);

        return within && IsValidJsPackage(specifier) && IsValidJsPath(symbol[(split + 2)..]) && symbol.Length <= MaxLength ? symbol : null;
    }

    /// <summary>A JavaScript function id as the analyzer reports it: <c>path/to/file.js::name</c>, <c>path/to/file.ts::Class.method</c>, or <c>path/to/file.js::*</c>.</summary>
    public static bool IsValidJsFunctionId(string? id)
    {
        if (string.IsNullOrEmpty(id) || id.Length > MaxLength || id.Any(char.IsControl))
        {
            return false;
        }

        int split = id.IndexOf("::", StringComparison.Ordinal);

        return split > 0 && split < id.Length - 2;
    }

    /// <summary>
    /// A Python symbol: dotted ASCII identifiers (<c>module.func</c>, <c>pkg.sub.Class.method</c>, <c>module.*</c>, <c>pkg.Class.*</c>),
    /// at least two parts, last part may be <c>*</c>. Same rule as <c>analyzers/reach/src/py.rs</c> (ADR 0061).
    /// </summary>
    public static bool IsValidPython(string? symbol)
    {
        if (string.IsNullOrEmpty(symbol) || symbol.Length > MaxLength)
        {
            return false;
        }

        string[] parts = symbol.Split('.');

        if (parts.Length < 2)
        {
            return false;
        }

        string last = parts[^1];

        return (IsIdentifier(last) || last == "*") && parts[..^1].All(IsIdentifier);
    }

    /// <summary>A Python function id as the analyzer reports it: <c>path/to/file.py::name</c>, <c>path/to/file.py::Class.method</c>, or <c>path/to/file.py::*</c>.</summary>
    public static bool IsValidPythonFunctionId(string? id) => IsValidJsFunctionId(id);

    /// <summary>A Rust symbol: <c>::</c>-separated ASCII identifiers (<c>crate::func</c>, <c>regex::Regex::new</c>, <c>hyper::*</c>), ADR 0065.</summary>
    public static bool IsValidRust(string? symbol)
    {
        if (string.IsNullOrEmpty(symbol) || symbol.Length > MaxLength)
        {
            return false;
        }

        string[] parts = symbol.Split("::", StringSplitOptions.None);
        if (parts.Length < 2)
        {
            return false;
        }

        string last = parts[^1];
        return (IsIdentifier(last) || last == "*") && parts[..^1].All(IsIdentifier);
    }

    /// <summary>A Go symbol: <c>&lt;import/path&gt;.&lt;Symbol&gt;</c> or <c>&lt;import/path&gt;.*</c>, ADR 0065.</summary>
    public static bool IsValidGo(string? symbol)
    {
        if (string.IsNullOrEmpty(symbol) || symbol.Length > MaxLength)
        {
            return false;
        }

        int dot = symbol.LastIndexOf('.');
        if (dot <= 0 || dot >= symbol.Length - 1)
        {
            return false;
        }

        string owner = symbol[..dot];
        string member = symbol[(dot + 1)..];
        if (owner.Contains("..", StringComparison.Ordinal) || owner.StartsWith('/') || owner.EndsWith('/')
            || !owner.All(c => char.IsAsciiLetterOrDigit(c) || c is '/' or '.' or '-' or '_'))
        {
            return false;
        }

        return IsIdentifier(member) || member == "*";
    }

    /// <summary>A PHP symbol: <c>Namespace\Class::method</c>, <c>Namespace\Class::*</c>, <c>Namespace\func</c>, or <c>Namespace\*</c>, ADR 0065.</summary>
    public static bool IsValidPhp(string? symbol)
    {
        if (string.IsNullOrEmpty(symbol) || symbol.Length > MaxLength)
        {
            return false;
        }

        string clean = symbol.TrimStart('\\');
        string owner;
        string member;
        int sep = clean.LastIndexOf("::", StringComparison.Ordinal);
        if (sep > 0)
        {
            owner = clean[..sep];
            member = clean[(sep + 2)..];
        }
        else
        {
            int slash = clean.LastIndexOf('\\');
            if (slash <= 0)
            {
                return false;
            }

            owner = clean[..slash];
            member = clean[(slash + 1)..];
        }

        string[] ownerParts = owner.Split('\\');
        return ownerParts.Length > 0 && ownerParts.All(IsIdentifier) && (IsIdentifier(member) || member == "*");
    }

    private static bool IsJsIdentifier(string part) =>
        part.Length > 0
        && (char.IsAsciiLetter(part[0]) || part[0] is '_' or '$')
        && part.All(c => char.IsAsciiLetterOrDigit(c) || c is '_' or '$');
}
