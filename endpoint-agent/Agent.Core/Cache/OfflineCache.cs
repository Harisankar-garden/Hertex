using System.Security.Cryptography;

namespace EndpointAgent.Core.Cache;

/// <summary>
/// Encrypted offline policy cache. Policies are encrypted at rest with
/// AES-256-GCM using a key sealed to the TPM (or DPAPI on Windows).
/// The cache stores the last-valid policy for offline enforcement.
/// </summary>
public sealed class OfflineCache : IDisposable
{
    private readonly ICacheKeyProvider _keyProvider;
    private readonly string _cacheDirectory;
    private bool _disposed;

    public OfflineCache(ICacheKeyProvider keyProvider, string cacheDirectory)
    {
        _keyProvider = keyProvider ?? throw new ArgumentNullException(nameof(keyProvider));
        ArgumentException.ThrowIfNullOrWhiteSpace(cacheDirectory);
        _cacheDirectory = cacheDirectory;
        Directory.CreateDirectory(cacheDirectory);
    }

    /// <summary>
    /// Stores a policy payload encrypted at rest. Overwrites any previous cache.
    /// </summary>
    public void Store(string policyId, ulong versionEpoch, byte[] payload, byte[]? signature = null)
    {
        ObjectDisposedException.ThrowIf(_disposed, this);
        ArgumentException.ThrowIfNullOrWhiteSpace(policyId);
        ArgumentNullException.ThrowIfNull(payload);

        var key = _keyProvider.GetOrCreateKey();
        var nonce = RandomNumberGenerator.GetBytes(12);
        var ciphertext = new byte[payload.Length];
        var tag = new byte[16];

        using var aes = new AesGcm(key, 16);
        aes.Encrypt(nonce, payload, ciphertext, tag);

        // File format: [12-byte nonce][16-byte tag][ciphertext]
        var filePath = Path.Combine(_cacheDirectory, "policy.cache");
        using var fs = new FileStream(filePath, FileMode.Create, FileAccess.Write);
        fs.Write(nonce);
        fs.Write(tag);
        fs.Write(ciphertext);

        // Store metadata alongside (not encrypted — epoch/id are not secret).
        // The signature is kept so a cached bundle can still be verified
        // against the policy-signing key before it is re-applied at startup.
        var metaPath = Path.Combine(_cacheDirectory, "policy.meta");
        var meta = $"{policyId}\n{versionEpoch}";
        if (signature is { Length: > 0 })
        {
            meta += "\n" + Convert.ToBase64String(signature);
        }

        File.WriteAllText(metaPath, meta);
    }

    /// <summary>
    /// Loads and decrypts the cached policy. Returns null if no cache exists
    /// or decryption fails (tampered/corrupted cache → fail closed).
    /// </summary>
    public CachedPolicy? Load()
    {
        ObjectDisposedException.ThrowIf(_disposed, this);

        var filePath = Path.Combine(_cacheDirectory, "policy.cache");
        var metaPath = Path.Combine(_cacheDirectory, "policy.meta");
        if (!File.Exists(filePath) || !File.Exists(metaPath))
            return null;

        try
        {
            var meta = File.ReadAllLines(metaPath);
            if (meta.Length < 2) return null;
            var policyId = meta[0];
            if (!ulong.TryParse(meta[1], out var epoch)) return null;

            byte[]? signature = null;
            if (meta.Length >= 3 && meta[2].Length > 0)
            {
                signature = Convert.FromBase64String(meta[2]);
            }

            var data = File.ReadAllBytes(filePath);
            if (data.Length < 28) return null; // 12 nonce + 16 tag minimum

            var nonce = data[..12];
            var tag = data[12..28];
            var ciphertext = data[28..];
            var plaintext = new byte[ciphertext.Length];

            var key = _keyProvider.GetOrCreateKey();
            using var aes = new AesGcm(key, 16);
            aes.Decrypt(nonce, ciphertext, tag, plaintext);

            return new CachedPolicy(policyId, epoch, plaintext, signature);
        }
        catch (Exception ex) when (ex is CryptographicException or FormatException)
        {
            // Tampered, corrupted or unreadable metadata — fail closed.
            return null;
        }
    }

    /// <summary>Removes the cached policy (e.g., after crypto-shredding).</summary>
    public void Clear()
    {
        var filePath = Path.Combine(_cacheDirectory, "policy.cache");
        var metaPath = Path.Combine(_cacheDirectory, "policy.meta");
        if (File.Exists(filePath)) File.Delete(filePath);
        if (File.Exists(metaPath)) File.Delete(metaPath);
    }

    public void Dispose()
    {
        if (_disposed) return;
        _disposed = true;
        _keyProvider.Dispose();
    }
}

/// <summary>A decrypted cached policy.</summary>
/// <param name="Signature">
/// The Ed25519 signature the control plane attached, when the cache was
/// written by a version that stores it. A cached bundle without a signature
/// cannot be re-verified and is therefore not re-applied.
/// </param>
public sealed record CachedPolicy(
    string PolicyId,
    ulong VersionEpoch,
    byte[] Payload,
    byte[]? Signature = null);

/// <summary>
/// Provides the AES-256 cache encryption key. In production this is a
/// TPM-sealed key (or DPAPI-protected). For tests, an in-memory provider.
/// </summary>
public interface ICacheKeyProvider : IDisposable
{
    /// <summary>Returns the 32-byte AES-256 key, creating it if needed.</summary>
    byte[] GetOrCreateKey();
}

/// <summary>
/// In-memory key provider for tests and development. The key is ephemeral
/// and lost on process restart (cache becomes unreadable → fail closed).
/// </summary>
public sealed class EphemeralCacheKeyProvider : ICacheKeyProvider
{
    private byte[]? _key;

    public byte[] GetOrCreateKey()
    {
        _key ??= RandomNumberGenerator.GetBytes(32);
        return _key;
    }

    public void Dispose()
    {
        if (_key is not null)
        {
            CryptographicOperations.ZeroMemory(_key);
            _key = null;
        }
    }
}
