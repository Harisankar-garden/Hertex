using System.Security.Cryptography;
using EndpointAgent.Core.Tpm;

namespace Agent.Tests;

public sealed class TpmKeyGenerationTests
{
    [Fact]
    public void GenerateEcdsaP256Key_ExposesOnlyPublicKey()
    {
        using var tpm = new SimulatedTpmProvider();

        var key = tpm.GenerateEcdsaP256Key("device-identity");

        Assert.Equal(TpmKeyAlgorithm.EcdsaP256, key.Algorithm);
        Assert.False(key.IsExportable);
        Assert.NotEmpty(key.PublicKey);

        using var publicKey = ECDsa.Create();
        publicKey.ImportSubjectPublicKeyInfo(key.PublicKey, out _);
        Assert.Equal(256, publicKey.KeySize);

        var exportError = Assert.Throws<TpmException>(() => key.ExportPrivateKey());
        Assert.Equal(TpmErrorCode.ExportForbidden, exportError.Code);
    }

    [Fact]
    public void PublicTpmContract_DoesNotExposePrivateKeyOperations()
    {
        var privateKeyMembers = typeof(ITpmProvider)
            .GetMethods()
            .Where(method =>
                method.Name.Contains("Private", StringComparison.OrdinalIgnoreCase) ||
                method.Name.Contains("Export", StringComparison.OrdinalIgnoreCase))
            .ToArray();

        Assert.Empty(privateKeyMembers);
    }

    [Fact]
    public void GenerateEcdsaP256Key_IsIdempotentForSameName()
    {
        using var tpm = new SimulatedTpmProvider();

        var first = tpm.GenerateEcdsaP256Key("device-identity");
        var second = tpm.GenerateEcdsaP256Key("device-identity");

        Assert.Equal(first.PublicKey, second.PublicKey);
    }
}
