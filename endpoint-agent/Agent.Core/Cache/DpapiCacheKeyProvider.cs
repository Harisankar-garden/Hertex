using System.Runtime.InteropServices;
using System.Security.Cryptography;

namespace EndpointAgent.Core.Cache;

/// <summary>
/// Creates the cache key provider for the host.
///
/// The cache key has to survive a reboot, otherwise the cached policy cannot
/// be decrypted after a restart and an offline endpoint would lose its last
/// known policy. On Windows the key is protected with DPAPI at machine scope
/// (the service runs as LocalSystem); everywhere else the ephemeral provider
/// keeps the existing fail-closed behaviour.
/// </summary>
public static class CacheKeyProviderFactory
{
    /// <summary>Creates the provider for <paramref name="cacheDirectory"/>.</summary>
    public static ICacheKeyProvider Create(string cacheDirectory)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(cacheDirectory);

        if (OperatingSystem.IsWindows())
        {
            return new DpapiCacheKeyProvider(Path.Combine(cacheDirectory, "cache-key.dpapi"));
        }

        return new EphemeralCacheKeyProvider();
    }
}

/// <summary>
/// Stores the AES-256 cache key in a DPAPI-protected file.
///
/// Machine scope is deliberate: the agent runs as a service (LocalSystem) and
/// must be able to read the key before any user signs in. The file itself is
/// created under the agent's cache directory, which the installer restricts to
/// SYSTEM and Administrators.
/// </summary>
public sealed class DpapiCacheKeyProvider : ICacheKeyProvider
{
    private const uint CryptProtectUiForbidden = 0x1;
    private const uint CryptProtectLocalMachine = 0x4;
    private const int KeyLength = 32;

    private readonly string _path;
    private readonly object _gate = new();
    private byte[]? _key;
    private bool _disposed;

    /// <summary>Creates the provider for the key file at <paramref name="path"/>.</summary>
    public DpapiCacheKeyProvider(string path)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(path);
        _path = path;
    }

    /// <inheritdoc />
    public byte[] GetOrCreateKey()
    {
        ObjectDisposedException.ThrowIf(_disposed, this);

        lock (_gate)
        {
            if (_key is not null)
            {
                return _key;
            }

            if (File.Exists(_path))
            {
                var stored = File.ReadAllBytes(_path);
                var unprotected = Unprotect(stored);
                if (unprotected.Length != KeyLength)
                {
                    CryptographicOperations.ZeroMemory(unprotected);
                    throw new CryptographicException(
                        "The cached policy key is not a 256-bit key.");
                }

                _key = unprotected;
                return _key;
            }

            var key = RandomNumberGenerator.GetBytes(KeyLength);
            Directory.CreateDirectory(Path.GetDirectoryName(_path)!);
            var protectedKey = Protect(key);
            try
            {
                File.WriteAllBytes(_path, protectedKey);
            }
            catch
            {
                CryptographicOperations.ZeroMemory(key);
                throw;
            }

            _key = key;
            return _key;
        }
    }

    /// <inheritdoc />
    public void Dispose()
    {
        if (_disposed)
        {
            return;
        }

        _disposed = true;
        if (_key is not null)
        {
            CryptographicOperations.ZeroMemory(_key);
            _key = null;
        }
    }

    private static byte[] Protect(byte[] plaintext)
    {
        var input = new DataBlob();
        var output = new DataBlob();
        try
        {
            input = ToBlob(plaintext);
            if (!CryptProtectData(
                    ref input,
                    "Hertex Agent policy cache key",
                    IntPtr.Zero,
                    IntPtr.Zero,
                    IntPtr.Zero,
                    CryptProtectLocalMachine | CryptProtectUiForbidden,
                    ref output))
            {
                throw new CryptographicException(
                    "CryptProtectData failed with " +
                    $"0x{Marshal.GetLastWin32Error():X8}.");
            }

            return FromBlob(output);
        }
        finally
        {
            // The input blob is ours (AllocHGlobal); the output blob belongs
            // to crypt32 and must be released with LocalFree.
            FreeInputBlob(ref input);
            FreeLocalBlob(ref output);
        }
    }

    private static byte[] Unprotect(byte[] ciphertext)
    {
        var input = new DataBlob();
        var output = new DataBlob();
        try
        {
            input = ToBlob(ciphertext);
            if (!CryptUnprotectData(
                    ref input,
                    IntPtr.Zero,
                    IntPtr.Zero,
                    IntPtr.Zero,
                    IntPtr.Zero,
                    CryptProtectUiForbidden,
                    ref output))
            {
                throw new CryptographicException(
                    "CryptUnprotectData failed with " +
                    $"0x{Marshal.GetLastWin32Error():X8}.");
            }

            return FromBlob(output);
        }
        finally
        {
            FreeInputBlob(ref input);
            FreeLocalBlob(ref output);
        }
    }

    private static DataBlob ToBlob(byte[] data)
    {
        var blob = new DataBlob
        {
            cbData = data.Length,
            pbData = Marshal.AllocHGlobal(data.Length),
        };
        Marshal.Copy(data, 0, blob.pbData, data.Length);
        return blob;
    }

    private static byte[] FromBlob(DataBlob blob)
    {
        var result = new byte[blob.cbData];
        if (blob.cbData > 0)
        {
            Marshal.Copy(blob.pbData, result, 0, blob.cbData);
        }

        return result;
    }

    private static void FreeInputBlob(ref DataBlob blob)
    {
        if (blob.pbData != IntPtr.Zero)
        {
            Marshal.FreeHGlobal(blob.pbData);
            blob.pbData = IntPtr.Zero;
            blob.cbData = 0;
        }
    }

    private static void FreeLocalBlob(ref DataBlob blob)
    {
        if (blob.pbData != IntPtr.Zero)
        {
            // CryptProtectData/CryptUnprotectData allocate the output with
            // LocalAlloc; LocalFree is the matching release.
            LocalFree(blob.pbData);
            blob.pbData = IntPtr.Zero;
            blob.cbData = 0;
        }
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct DataBlob
    {
        public int cbData;
        public IntPtr pbData;
    }

    [DllImport("crypt32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool CryptProtectData(
        ref DataBlob dataIn,
        string? description,
        IntPtr optionalEntropy,
        IntPtr reserved,
        IntPtr promptStruct,
        uint flags,
        ref DataBlob dataOut);

    [DllImport("crypt32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool CryptUnprotectData(
        ref DataBlob dataIn,
        IntPtr description,
        IntPtr optionalEntropy,
        IntPtr reserved,
        IntPtr promptStruct,
        uint flags,
        ref DataBlob dataOut);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern IntPtr LocalFree(IntPtr memory);
}
