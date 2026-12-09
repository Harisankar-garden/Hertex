using System.Reflection;
using EndpointAgent.Core.Tpm.Windows;

namespace Agent.Tests;

/// <summary>
/// Pins the CNG interop signatures the TPM key store depends on.
///
/// The declarations are ordinary P/Invokes, so a wrong signature still
/// compiles and only fails on a real Windows host. These tests catch the two
/// mistakes that made the store crash or silently create a key under the wrong
/// name before it ever ran on hardware.
/// </summary>
public sealed class NcryptInteropTests
{
    private static MethodInfo Extern(string name) =>
        typeof(WindowsNcryptTpmKeyStore).GetMethod(
            name,
            BindingFlags.NonPublic | BindingFlags.Static)
        ?? throw new InvalidOperationException($"missing P/Invoke '{name}'");

    [Fact]
    public void CreatePersistedKey_TakesTheKeyName()
    {
        // SECURITY_STATUS NCryptCreatePersistedKey(hProvider, phKey, pszAlgId,
        // pszKeyName, dwLegacyKeySpec, dwFlags). The key name was missing, so
        // every argument after the algorithm shifted by one.
        var parameters = Extern("NCryptCreatePersistedKey").GetParameters();

        Assert.Equal(6, parameters.Length);
        Assert.Equal("keyName", parameters[3].Name);
        Assert.Equal(typeof(string), parameters[3].ParameterType);
        Assert.Equal("legacyKeySpec", parameters[4].Name);
        Assert.Equal("flags", parameters[5].Name);
    }

    [Fact]
    public void ProviderHandle_IsFreedWithNCryptFreeObject()
    {
        // There is no NCryptFreeStorageProvider export. The provider handle is
        // released with NCryptFreeObject, the same call as a key handle.
        Assert.Null(typeof(WindowsNcryptTpmKeyStore).GetMethod(
            "NCryptFreeStorageProvider",
            BindingFlags.NonPublic | BindingFlags.Static));

        foreach (var name in new[] { "NCryptFreeObject" })
        {
            var free = Extern(name);
            Assert.Single(free.GetParameters());
            Assert.Equal(typeof(IntPtr), free.GetParameters()[0].ParameterType);
        }
    }
}
