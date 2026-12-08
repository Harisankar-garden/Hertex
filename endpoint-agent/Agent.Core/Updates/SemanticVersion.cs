using System.Globalization;
using System.Text.RegularExpressions;

namespace EndpointAgent.Core.Updates;

/// <summary>
/// A semantic version (major.minor.patch with an optional prerelease) used to
/// compare the running agent with the published release manifest.
///
/// Build metadata (<c>+commit</c>) is accepted and ignored, as required by
/// SemVer. The running assembly version may have a fourth numeric component
/// (1.2.3.4); it is treated as the patch release 1.2.3.
/// </summary>
public readonly partial record struct SemanticVersion(
    int Major,
    int Minor,
    int Patch,
    string? PreRelease) : IComparable<SemanticVersion>
{
    [GeneratedRegex(
        @"^[vV]?(?<major>\d+)\.(?<minor>\d+)\.(?<patch>\d+)(?:\.\d+)?(?:-(?<pre>[0-9A-Za-z.-]+))?(?:\+[0-9A-Za-z.-]+)?$",
        RegexOptions.CultureInvariant)]
    private static partial Regex VersionPattern();

    /// <summary>Parses a version string. Returns false for null or malformed input.</summary>
    public static bool TryParse(string? value, out SemanticVersion version)
    {
        version = default;
        if (string.IsNullOrWhiteSpace(value))
        {
            return false;
        }

        var match = VersionPattern().Match(value.Trim());
        if (!match.Success)
        {
            return false;
        }

        if (!int.TryParse(match.Groups["major"].Value, NumberStyles.None, CultureInfo.InvariantCulture, out var major) ||
            !int.TryParse(match.Groups["minor"].Value, NumberStyles.None, CultureInfo.InvariantCulture, out var minor) ||
            !int.TryParse(match.Groups["patch"].Value, NumberStyles.None, CultureInfo.InvariantCulture, out var patch))
        {
            return false;
        }

        var pre = match.Groups["pre"].Success ? match.Groups["pre"].Value : null;
        if (pre is not null)
        {
            foreach (var identifier in pre.Split('.'))
            {
                if (identifier.Length == 0)
                {
                    return false;
                }
            }
        }

        version = new SemanticVersion(major, minor, patch, pre);
        return true;
    }

    /// <summary>Compares two versions using SemVer precedence rules.</summary>
    public int CompareTo(SemanticVersion other)
    {
        var core = Major.CompareTo(other.Major);
        if (core != 0) return core;
        core = Minor.CompareTo(other.Minor);
        if (core != 0) return core;
        core = Patch.CompareTo(other.Patch);
        if (core != 0) return core;

        // A release is newer than any prerelease of the same core version.
        if (PreRelease is null && other.PreRelease is null) return 0;
        if (PreRelease is null) return 1;
        if (other.PreRelease is null) return -1;

        var left = PreRelease.Split('.');
        var right = other.PreRelease.Split('.');
        var length = Math.Min(left.Length, right.Length);
        for (var index = 0; index < length; index += 1)
        {
            var result = CompareIdentifier(left[index], right[index]);
            if (result != 0) return result;
        }

        // Fewer identifiers sort before more when all shared fields are equal.
        return left.Length.CompareTo(right.Length);
    }

    private static int CompareIdentifier(string left, string right)
    {
        var leftNumeric = long.TryParse(left, NumberStyles.None, CultureInfo.InvariantCulture, out var leftValue);
        var rightNumeric = long.TryParse(right, NumberStyles.None, CultureInfo.InvariantCulture, out var rightValue);

        if (leftNumeric && rightNumeric) return leftValue.CompareTo(rightValue);
        if (leftNumeric) return -1; // numeric identifiers sort before alphanumeric
        if (rightNumeric) return 1;
        return string.CompareOrdinal(left, right);
    }

    public static bool operator >(SemanticVersion left, SemanticVersion right) => left.CompareTo(right) > 0;
    public static bool operator <(SemanticVersion left, SemanticVersion right) => left.CompareTo(right) < 0;
    public static bool operator >=(SemanticVersion left, SemanticVersion right) => left.CompareTo(right) >= 0;
    public static bool operator <=(SemanticVersion left, SemanticVersion right) => left.CompareTo(right) <= 0;

    public override string ToString()
    {
        var core = $"{Major}.{Minor}.{Patch}";
        return PreRelease is null ? core : $"{core}-{PreRelease}";
    }
}
