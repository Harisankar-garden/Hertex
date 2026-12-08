using System.Security.Cryptography;

namespace EndpointAgent.Core.Watchdog;

/// <summary>What is wrong with an installed file.</summary>
public enum IntegrityProblem
{
    /// <summary>The manifest itself is missing or does not satisfy the schema.</summary>
    ManifestUnusable,

    /// <summary>The file the manifest pins is not on disk.</summary>
    Missing,

    /// <summary>The file is a different size than the manifest pins.</summary>
    SizeMismatch,

    /// <summary>The file's contents hash to a different value.</summary>
    Modified,

    /// <summary>The file exists but could not be read (locked or denied).</summary>
    Unreadable,
}

/// <summary>One problem found while checking the installed files.</summary>
public sealed record IntegrityFinding(
    string FileName,
    IntegrityProblem Problem,
    string? ExpectedSha256,
    string? ActualSha256,
    string Message)
{
    /// <summary>
    /// Whether the finding means the file was replaced or removed. An
    /// unreadable file is not proof of tampering: a legitimate update can hold
    /// the executable open for a moment.
    /// </summary>
    public bool IsTamper => Problem
        is IntegrityProblem.Missing
        or IntegrityProblem.SizeMismatch
        or IntegrityProblem.Modified;
}

/// <summary>
/// Checks the installed agent binaries against the hashes the installer
/// pinned.
/// </summary>
public static class BinaryIntegrityVerifier
{
    /// <summary>
    /// Verifies every file the manifest pins. Returns one finding per problem;
    /// an empty list means every file matches.
    /// </summary>
    public static IReadOnlyList<IntegrityFinding> Verify(IntegrityManifest manifest, string directory)
    {
        ArgumentNullException.ThrowIfNull(manifest);
        ArgumentException.ThrowIfNullOrWhiteSpace(directory);

        var findings = new List<IntegrityFinding>();
        foreach (var entry in manifest.Files)
        {
            var path = Path.Combine(directory, entry.FileName);
            if (!File.Exists(path))
            {
                findings.Add(new IntegrityFinding(
                    entry.FileName,
                    IntegrityProblem.Missing,
                    entry.Sha256,
                    null,
                    $"{entry.FileName} is missing from the install directory."));
                continue;
            }

            long size;
            try
            {
                size = new FileInfo(path).Length;
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
            {
                findings.Add(new IntegrityFinding(
                    entry.FileName,
                    IntegrityProblem.Unreadable,
                    entry.Sha256,
                    null,
                    $"{entry.FileName} could not be read: {ex.Message}"));
                continue;
            }

            if (size != entry.SizeBytes)
            {
                findings.Add(new IntegrityFinding(
                    entry.FileName,
                    IntegrityProblem.SizeMismatch,
                    entry.Sha256,
                    null,
                    $"{entry.FileName} is {size} bytes but the manifest pins {entry.SizeBytes}."));
                continue;
            }

            string actual;
            try
            {
                actual = ComputeSha256(path);
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
            {
                findings.Add(new IntegrityFinding(
                    entry.FileName,
                    IntegrityProblem.Unreadable,
                    entry.Sha256,
                    null,
                    $"{entry.FileName} could not be hashed: {ex.Message}"));
                continue;
            }

            if (!string.Equals(actual, entry.Sha256, StringComparison.OrdinalIgnoreCase))
            {
                findings.Add(new IntegrityFinding(
                    entry.FileName,
                    IntegrityProblem.Modified,
                    entry.Sha256,
                    actual,
                    $"{entry.FileName} was modified: expected {entry.Sha256}, found {actual}."));
            }
        }

        return findings;
    }

    /// <summary>Computes the SHA-256 of a file as 64 lower-case hex characters.</summary>
    public static string ComputeSha256(string path)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(path);

        using var stream = File.OpenRead(path);
        return Convert.ToHexString(SHA256.HashData(stream)).ToLowerInvariant();
    }

    /// <summary>
    /// Builds a manifest for the given files in a directory. Used by the
    /// publisher and by the tests; the shipped manifest is produced by the
    /// publish scripts so it can be signed with the rest of the payload.
    /// </summary>
    public static IntegrityManifest BuildManifest(string directory, IEnumerable<string> fileNames)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(directory);
        ArgumentNullException.ThrowIfNull(fileNames);

        var entries = new List<IntegrityEntry>();
        foreach (var fileName in fileNames)
        {
            var path = Path.Combine(directory, fileName);
            entries.Add(new IntegrityEntry
            {
                FileName = fileName,
                Sha256 = ComputeSha256(path),
                SizeBytes = new FileInfo(path).Length,
            });
        }

        return IntegrityManifest.Create(entries);
    }
}
