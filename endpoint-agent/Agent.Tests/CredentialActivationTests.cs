using System.Security.Cryptography;
using EndpointAgent.Core.Tpm;

namespace Agent.Tests;

public sealed class CredentialActivationTests
{
    [Fact]
    public void ActivateCredential_RecoversSecretInsideSimulatedTpm()
    {
        using var tpm = new SimulatedTpmProvider();
        var key = tpm.GenerateEcdsaP256Key("device-identity");
        var expectedSecret = RandomNumberGenerator.GetBytes(32);
        var credential = tpm.CreateCredential(key.KeyName, expectedSecret);

        var result = tpm.ActivateCredential(new CredentialActivationRequest(
            key.KeyName,
            credential.CredentialBlob,
            credential.EncryptedSecret));

        Assert.Equal(expectedSecret, result.Secret);
        Assert.NotEmpty(result.CertificateInfo);
    }

    [Fact]
    public void ActivateCredential_RejectsCredentialBoundToAnotherKey()
    {
        using var tpm = new SimulatedTpmProvider();
        var firstKey = tpm.GenerateEcdsaP256Key("device-one");
        var secondKey = tpm.GenerateEcdsaP256Key("device-two");
        var credential = tpm.CreateCredential(firstKey.KeyName, RandomNumberGenerator.GetBytes(32));

        var error = Assert.Throws<TpmException>(() =>
            tpm.ActivateCredential(new CredentialActivationRequest(
                secondKey.KeyName,
                credential.CredentialBlob,
                credential.EncryptedSecret)));

        Assert.Equal(TpmErrorCode.CredentialActivationFailed, error.Code);
    }

    [Fact]
    public void ActivateCredential_RejectsTamperedCredentialBlob()
    {
        using var tpm = new SimulatedTpmProvider();
        var key = tpm.GenerateEcdsaP256Key("device-identity");
        var credential = tpm.CreateCredential(key.KeyName, RandomNumberGenerator.GetBytes(32));
        var tampered = credential.CredentialBlob.ToArray();
        tampered[^1] ^= 0x80;

        var error = Assert.Throws<TpmException>(() =>
            tpm.ActivateCredential(new CredentialActivationRequest(
                key.KeyName,
                tampered,
                credential.EncryptedSecret)));

        Assert.Equal(TpmErrorCode.CredentialActivationFailed, error.Code);
    }
}
