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

    [Fact]
    public void FinalizeKey_TakesFlags()
    {
        // SECURITY_STATUS NCryptFinalizeKey(hKey, dwFlags). The old declaration
        // omitted dwFlags, so the TPM key was finalized with whatever garbage
        // was in the second register and failed with NTE_BAD_FLAGS.
        var parameters = Extern("NCryptFinalizeKey").GetParameters();

        Assert.Equal(2, parameters.Length);
        Assert.Equal("flags", parameters[1].Name);
        Assert.Equal(typeof(uint), parameters[1].ParameterType);
    }

    [Fact]
    public void ExportKey_MatchesCngSignature()
    {
        // SECURITY_STATUS NCryptExportKey(hKey, hExportKey, pszBlobType,
        // pParameterList, pbOutput, cbOutput, pcbResult, dwFlags). The old
        // declaration dropped pParameterList and put flags before resultSize,
        // which made NCrypt write the output size into the buffer pointer slot
        // and crash with an access violation.
        var parameters = Extern("NCryptExportKey").GetParameters();

        Assert.Equal(8, parameters.Length);
        Assert.Equal("exportKey", parameters[1].Name);
        Assert.Equal("parameterList", parameters[3].Name);
        Assert.Equal(typeof(IntPtr), parameters[3].ParameterType);
        Assert.Equal("output", parameters[4].Name);
        Assert.Equal(typeof(IntPtr), parameters[4].ParameterType);
        Assert.Equal("outputSize", parameters[5].Name);
        Assert.Equal("resultSize", parameters[6].Name);
        Assert.Equal(typeof(uint).MakeByRefType(), parameters[6].ParameterType);
        Assert.Equal("flags", parameters[7].Name);
        Assert.Equal(typeof(uint), parameters[7].ParameterType);
    }
}
