using System.Text.Json;
using System.Text.Json.Serialization;

namespace EndpointAgent.Core.Watchdog;

/// <summary>
/// One shipped file whose hash the installer pinned.
///
/// The watchdog compares the hash of the file on disk with the hash in the
/// manifest. A mismatch means the binary was replaced after it was installed.
/// </summary>
public sealed record IntegrityEntry
{
    /// <summary>Name of the file, relative to the install directory.</summary>
    [JsonPropertyName("file_name")]
    public string FileName { get; init; } = string.Empty;

    /// <summary>Expected SHA-256 of the file, as 64 lower-case hex characters.</summary>
    [JsonPropertyName("sha256")]
    public string Sha256 { get; init; } = string.Empty;

    /// <summary>Expected size of the file in bytes.</summary>
    [JsonPropertyName("size_bytes")]
    public long SizeBytes { get; init; }
}

/// <summary>
/// The manifest of expected file hashes that the publisher writes next to the
/// agent binaries and the installer copies into the install directory.
///
/// The manifest is an integrity baseline, not a signature: it pins what was
/// installed and detects corruption and post-install replacement. It cannot
/// defend against an attacker who can write to the install directory, because
/// such an attacker can replace the manifest as well. The cryptographic
/// version — per-file hashes inside the signed release manifest — is not
/// implemented yet.
/// </summary>
public sealed record IntegrityManifest
{
    /// <summary>Name of the manifest file inside the install directory.</summary>
    public const string FileName = "agent-integrity.json";

    /// <summary>Version of the manifest format this build understands.</summary>
    public const int CurrentVersion = 1;

    /// <summary>Characters that may not appear in a file name.</summary>
    private const string ForbiddenNameCharacters = "<>:\"/\\|?*";

    private static readonly JsonSerializerOptions JsonOptions = new()
    {
        PropertyNameCaseInsensitive = false,
        UnmappedMemberHandling = JsonUnmappedMemberHandling.Disallow,
        WriteIndented = true,
    };

    /// <summary>Version of the manifest format.</summary>
    [JsonPropertyName("version")]
    public int Version { get; init; } = CurrentVersion;

    /// <summary>The files whose hashes are pinned.</summary>
    [JsonPropertyName("files")]
    public IReadOnlyList<IntegrityEntry> Files { get; init; } = [];

    /// <summary>Builds a manifest for the given files.</summary>
    public static IntegrityManifest Create(IEnumerable<IntegrityEntry> files)
    {
        ArgumentNullException.ThrowIfNull(files);
        return new IntegrityManifest { Files = files.ToList() };
    }

    /// <summary>
    /// Loads a manifest. Returns null when the file is missing, unreadable or
    /// does not satisfy the schema — a caller must never treat an unreadable
    /// manifest as "everything is fine".
    /// </summary>
    public static IntegrityManifest? TryLoad(string path)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(path);

        try
        {
            var json = File.ReadAllText(path);
            var manifest = JsonSerializer.Deserialize<IntegrityManifest>(json, JsonOptions);
            return manifest is not null && manifest.IsValid() ? manifest : null;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or JsonException or NotSupportedException)
        {
            return null;
        }
    }

    /// <summary>Writes the manifest to disk.</summary>
    public void Save(string path)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(path);
        ArgumentNullException.ThrowIfNull(Files);

        if (!IsValid())
        {
            throw new InvalidOperationException("Refusing to write an invalid integrity manifest.");
        }

        var json = JsonSerializer.Serialize(this, JsonOptions);
        File.WriteAllText(path, json);
    }

    /// <summary>Checks that the manifest satisfies the schema.</summary>
    public bool IsValid()
    {
        if (Version != CurrentVersion) return false;
        if (Files.Count == 0) return false;

        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (var entry in Files)
        {
            if (!IsValidFileName(entry.FileName)) return false;
            if (!IsValidHash(entry.Sha256)) return false;
            if (entry.SizeBytes <= 0) return false;
            if (!seen.Add(entry.FileName)) return false;
        }

        return true;
    }

    /// <summary>Finds the entry for a file name.</summary>
    public IntegrityEntry? Find(string fileName)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(fileName);
        return Files.FirstOrDefault(entry =>
            string.Equals(entry.FileName, fileName, StringComparison.OrdinalIgnoreCase));
    }

    /// <summary>
    /// A file name must be a plain name: no directory, no traversal, nothing
    /// that could make the verifier read outside the install directory.
    /// </summary>
    private static bool IsValidFileName(string fileName)
    {
        if (string.IsNullOrWhiteSpace(fileName) || fileName.Length > 255) return false;
        if (fileName is "." or "..") return false;
        if (fileName.IndexOfAny(Path.GetInvalidPathChars()) >= 0) return false;
        if (fileName.IndexOfAny(ForbiddenNameCharacters.ToCharArray()) >= 0) return false;
        if (fileName.Any(char.IsControl)) return false;
        return true;
    }

    private static bool IsValidHash(string hash)
    {
        if (hash.Length != 64) return false;
        foreach (var c in hash)
        {
            var valid = c is >= '0' and <= '9' or >= 'a' and <= 'f';
            if (!valid) return false;
        }

        return true;
    }
}
