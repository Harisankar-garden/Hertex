using EndpointAgent.Core.Cache;

namespace Agent.Tests;

public sealed class OfflineCacheTests : IDisposable
{
    private readonly string _cacheDir;
    private readonly EphemeralCacheKeyProvider _keyProvider = new();
    private readonly OfflineCache _cache;

    public OfflineCacheTests()
    {
        _cacheDir = Path.Combine(Path.GetTempPath(), $"cache-test-{Guid.NewGuid():N}");
        _cache = new OfflineCache(_keyProvider, _cacheDir);
    }

    [Fact]
    public void StoreAndLoad_RoundTrip()
    {
        var payload = "{\"usb\":\"block\",\"network\":\"allow-list\"}"u8.ToArray();
        _cache.Store("baseline", 42, payload);

        var loaded = _cache.Load();
        Assert.NotNull(loaded);
        Assert.Equal("baseline", loaded!.PolicyId);
        Assert.Equal(42UL, loaded.VersionEpoch);
        Assert.Equal(payload, loaded.Payload);
    }

    [Fact]
    public void StoreAndLoad_KeepsTheSignature()
    {
        var payload = "policy"u8.ToArray();
        var signature = new byte[64];
        signature[0] = 0xAB;
        signature[63] = 0xCD;

        _cache.Store("baseline", 7, payload, signature);

        var loaded = _cache.Load();
        Assert.NotNull(loaded);
        Assert.Equal(signature, loaded!.Signature);
    }

    [Fact]
    public void Factory_UsesAnEphemeralKeyOutsideWindows()
    {
        if (OperatingSystem.IsWindows())
        {
            return;
        }

        using var provider = CacheKeyProviderFactory.Create(_cacheDir);
        Assert.IsType<EphemeralCacheKeyProvider>(provider);
    }

    [Fact]
    public void Load_NoCacheExists_ReturnsNull()
    {
        Assert.Null(_cache.Load());
    }

    [Fact]
    public void TamperedCache_ReturnsNull_FailClosed()
    {
        _cache.Store("baseline", 1, "secret-policy"u8.ToArray());

        // Tamper with the ciphertext.
        var filePath = Path.Combine(_cacheDir, "policy.cache");
        var data = File.ReadAllBytes(filePath);
        data[30] ^= 0xFF; // flip a byte in the ciphertext
        File.WriteAllBytes(filePath, data);

        Assert.Null(_cache.Load()); // decryption fails → fail closed
    }

    [Fact]
    public void Clear_RemovesCache()
    {
        _cache.Store("baseline", 1, "data"u8.ToArray());
        _cache.Clear();
        Assert.Null(_cache.Load());
    }

    [Fact]
    public void StoreOverwrite_ReplacesPrevious()
    {
        _cache.Store("v1", 1, "old"u8.ToArray());
        _cache.Store("v2", 2, "new"u8.ToArray());

        var loaded = _cache.Load();
        Assert.NotNull(loaded);
        Assert.Equal("v2", loaded!.PolicyId);
        Assert.Equal(2UL, loaded.VersionEpoch);
        Assert.Equal("new"u8.ToArray(), loaded.Payload);
    }

    [Fact]
    public void DifferentKey_CannotDecrypt()
    {
        _cache.Store("baseline", 1, "secret"u8.ToArray());

        // Create a new cache with a different key provider.
        using var otherKey = new EphemeralCacheKeyProvider();
        using var otherCache = new OfflineCache(otherKey, _cacheDir);

        Assert.Null(otherCache.Load()); // wrong key → fail closed
    }

    public void Dispose()
    {
        _cache.Dispose();
        if (Directory.Exists(_cacheDir))
            Directory.Delete(_cacheDir, recursive: true);
    }
}
