using System.Globalization;
using System.Text;
using System.Text.RegularExpressions;

namespace DepRisk.Core.Versioning;

/// <summary>
/// A Python PEP 440 version: <c>[N!]N(.N)*[{a|b|rc}N][.postN][.devN][+local]</c> (ADR 0053).
/// Implements exact PEP 440 normalization and total ordering without external dependencies:
/// epoch, trailing-zero-normalized release tuple, then <c>dev &lt; a &lt; b &lt; rc &lt; final &lt; post</c>,
/// with pre-release post/dev sub-ordering (<c>a1.dev0 &lt; a1 &lt; a1.post0 &lt; a2</c>). Local segments (<c>+...</c>)
/// are ignored in public version comparisons per PEP 440.
/// </summary>
public sealed partial class Pep440Version : IComparable<Pep440Version>, IEquatable<Pep440Version>
{
    private readonly int[] _trimmedRelease;

    private Pep440Version(
        int epoch,
        int[] release,
        string? preKind,
        int? preNumber,
        int? postNumber,
        int? devNumber,
        string? local,
        string original)
    {
        Epoch = epoch;
        Release = release;
        PreKind = preKind;
        PreNumber = preNumber;
        PostNumber = postNumber;
        DevNumber = devNumber;
        Local = local;
        Original = original;

        int len = release.Length;
        while (len > 1 && release[len - 1] == 0)
        {
            len--;
        }

        _trimmedRelease = release[..len];
    }

    public int Epoch { get; }

    public IReadOnlyList<int> Release { get; }

    /// <summary>Normalized pre-release tag (<c>"a"</c>, <c>"b"</c>, or <c>"rc"</c>), or null.</summary>
    public string? PreKind { get; }

    public int? PreNumber { get; }

    public int? PostNumber { get; }

    public int? DevNumber { get; }

    public string? Local { get; }

    public string Original { get; }

    public bool IsPrerelease => PreKind is not null || DevNumber is not null;

    public static bool TryParse(string? text, out Pep440Version? version)
    {
        version = null;

        if (string.IsNullOrWhiteSpace(text))
        {
            return false;
        }

        string trimmed = text.Trim();

        if (trimmed.Length > 256)
        {
            return false;
        }

        Match match = Pep440Regex().Match(trimmed);

        if (!match.Success)
        {
            return false;
        }

        int epoch = 0;
        Group epochGroup = match.Groups["epoch"];

        if (epochGroup.Success && !int.TryParse(epochGroup.Value, NumberStyles.None, CultureInfo.InvariantCulture, out epoch))
        {
            return false;
        }

        string[] releaseParts = match.Groups["release"].Value.Split('.');

        if (releaseParts.Length == 0 || releaseParts.Length > 16)
        {
            return false;
        }

        int[] release = new int[releaseParts.Length];

        for (int i = 0; i < releaseParts.Length; i++)
        {
            if (!int.TryParse(releaseParts[i], NumberStyles.None, CultureInfo.InvariantCulture, out release[i]))
            {
                return false;
            }
        }

        string? preKind = null;
        int? preNumber = null;

        if (match.Groups["pre_l"].Success)
        {
            preKind = NormalizePreKind(match.Groups["pre_l"].Value);
            string numText = match.Groups["pre_n"].Value;

            if (numText.Length == 0)
            {
                preNumber = 0;
            }
            else if (int.TryParse(numText, NumberStyles.None, CultureInfo.InvariantCulture, out int n))
            {
                preNumber = n;
            }
            else
            {
                return false;
            }
        }

        int? postNumber = null;

        if (match.Groups["post_n1"].Success)
        {
            if (!int.TryParse(match.Groups["post_n1"].Value, NumberStyles.None, CultureInfo.InvariantCulture, out int n))
            {
                return false;
            }

            postNumber = n;
        }
        else if (match.Groups["post_l"].Success)
        {
            string numText = match.Groups["post_n2"].Value;

            if (numText.Length == 0)
            {
                postNumber = 0;
            }
            else if (int.TryParse(numText, NumberStyles.None, CultureInfo.InvariantCulture, out int n))
            {
                postNumber = n;
            }
            else
            {
                return false;
            }
        }

        int? devNumber = null;

        if (match.Groups["dev_l"].Success)
        {
            string numText = match.Groups["dev_n"].Value;

            if (numText.Length == 0)
            {
                devNumber = 0;
            }
            else if (int.TryParse(numText, NumberStyles.None, CultureInfo.InvariantCulture, out int n))
            {
                devNumber = n;
            }
            else
            {
                return false;
            }
        }

        string? local = match.Groups["local"].Success ? match.Groups["local"].Value.ToLowerInvariant() : null;

        version = new Pep440Version(epoch, release, preKind, preNumber, postNumber, devNumber, local, trimmed);
        return true;
    }

    public static Pep440Version Parse(string text) =>
        TryParse(text, out Pep440Version? version) && version is not null
            ? version
            : throw new FormatException($"'{text}' is not a valid PEP 440 version.");

    /// <summary>
    /// Projects this PEP 440 version into a <see cref="NuGetVersion"/> for shared APIs that expect a 4-part SemVer-like value.
    /// Exact PEP 440 comparisons in <c>AdvisoryIndex</c> and <c>HypergraphBuilder</c> use <see cref="Pep440Version"/> directly.
    /// </summary>
    public NuGetVersion ToNuGetProjection()
    {
        int major = Release.Count > 0 ? Release[0] : 0;
        int minor = Release.Count > 1 ? Release[1] : 0;
        int patch = Release.Count > 2 ? Release[2] : 0;
        int revision = Release.Count > 3 ? Release[3] : 0;

        StringBuilder sb = new();
        sb.Append(major).Append('.').Append(minor).Append('.').Append(patch);

        if (revision != 0)
        {
            sb.Append('.').Append(revision);
        }

        List<string> labels = [];

        if (PreKind is not null)
        {
            labels.Add($"{PreKind}{PreNumber ?? 0}");
        }

        if (PostNumber is not null)
        {
            labels.Add($"post{PostNumber.Value}");
        }

        if (DevNumber is not null)
        {
            labels.Add($"dev{DevNumber.Value}");
        }

        if (labels.Count > 0)
        {
            sb.Append('-').Append(string.Join('.', labels));
        }

        return NuGetVersion.Parse(sb.ToString());
    }

    /// <summary>PEP 440 canonical string form (e.g. <c>2.31.0</c>, <c>1!2.0a1.post2.dev3</c>).</summary>
    public override string ToString()
    {
        StringBuilder sb = new();

        if (Epoch != 0)
        {
            sb.Append(Epoch.ToString(CultureInfo.InvariantCulture)).Append('!');
        }

        for (int i = 0; i < Release.Count; i++)
        {
            if (i > 0)
            {
                sb.Append('.');
            }

            sb.Append(Release[i].ToString(CultureInfo.InvariantCulture));
        }

        if (PreKind is not null)
        {
            sb.Append(PreKind).Append((PreNumber ?? 0).ToString(CultureInfo.InvariantCulture));
        }

        if (PostNumber is not null)
        {
            sb.Append(".post").Append(PostNumber.Value.ToString(CultureInfo.InvariantCulture));
        }

        if (DevNumber is not null)
        {
            sb.Append(".dev").Append(DevNumber.Value.ToString(CultureInfo.InvariantCulture));
        }

        if (Local is not null)
        {
            sb.Append('+').Append(Local);
        }

        return sb.ToString();
    }

    public int CompareTo(Pep440Version? other)
    {
        if (other is null)
        {
            return 1;
        }

        int cmp = Epoch.CompareTo(other.Epoch);

        if (cmp != 0)
        {
            return cmp;
        }

        int maxLen = Math.Max(_trimmedRelease.Length, other._trimmedRelease.Length);

        for (int i = 0; i < maxLen; i++)
        {
            int a = i < _trimmedRelease.Length ? _trimmedRelease[i] : 0;
            int b = i < other._trimmedRelease.Length ? other._trimmedRelease[i] : 0;
            cmp = a.CompareTo(b);

            if (cmp != 0)
            {
                return cmp;
            }
        }

        // PEP 440 ordering key for (pre, post, dev):
        // - Final + dev only (1.0.dev0) sorts BEFORE any pre-release (1.0a0).
        // - Pre-release: (a=1, b=2, rc=3), then preNumber, then post/dev.
        // - Final (no pre, no dev): rank 4, then post (none=-1, postN=N), then dev (if post+dev).
        cmp = StageRank().CompareTo(other.StageRank());

        if (cmp != 0)
        {
            return cmp;
        }

        cmp = (PreNumber ?? -1).CompareTo(other.PreNumber ?? -1);

        if (cmp != 0)
        {
            return cmp;
        }

        cmp = (PostNumber ?? -1).CompareTo(other.PostNumber ?? -1);

        if (cmp != 0)
        {
            return cmp;
        }

        // Within the same (pre, post), a .devN sorts BEFORE the non-dev release (e.g. 1.0a1.dev0 < 1.0a1).
        int devA = DevNumber ?? int.MaxValue;
        int devB = other.DevNumber ?? int.MaxValue;
        return devA.CompareTo(devB);
    }

    private int StageRank()
    {
        if (PreKind is null && PostNumber is null && DevNumber is not null)
        {
            return 0; // pure dev release of final: 1.0.dev0 < 1.0a0
        }

        return PreKind switch
        {
            "a" => 1,
            "b" => 2,
            "rc" => 3,
            _ => 4, // final or final.postN
        };
    }

    public bool Equals(Pep440Version? other) => other is not null && CompareTo(other) == 0;

    public override bool Equals(object? obj) => obj is Pep440Version other && Equals(other);

    public override int GetHashCode()
    {
        HashCode hash = new();
        hash.Add(Epoch);

        foreach (int part in _trimmedRelease)
        {
            hash.Add(part);
        }

        hash.Add(StageRank());
        hash.Add(PreNumber ?? -1);
        hash.Add(PostNumber ?? -1);
        hash.Add(DevNumber ?? int.MaxValue);
        return hash.ToHashCode();
    }

    private static string NormalizePreKind(string raw) => raw.ToLowerInvariant() switch
    {
        "a" or "alpha" => "a",
        "b" or "beta" => "b",
        _ => "rc",
    };

    // Standard PEP 440 grammar (Appendix B) with optional leading 'v'.
    [GeneratedRegex(
        @"^v?(?:(?<epoch>[0-9]+)!)?(?<release>[0-9]+(?:\.[0-9]+)*)(?:[-_.]?(?<pre_l>alpha|beta|preview|pre|rc|a|b|c)[-_.]?(?<pre_n>[0-9]*))?(?:(?:-(?<post_n1>[0-9]+))|(?:[-_.]?(?<post_l>post|rev|r)[-_.]?(?<post_n2>[0-9]*)))?(?:[-_.]?(?<dev_l>dev)[-_.]?(?<dev_n>[0-9]*))?(?:\+(?<local>[a-z0-9]+(?:[-_.][a-z0-9]+)*))?$",
        RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex Pep440Regex();
}
