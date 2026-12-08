using EndpointAgent.Core.Tpm;

namespace EndpointAgent.Core.Tpm.Windows;

/// <summary>Stores and opens persisted TPM-backed asymmetric keys.</summary>
public interface ITpmKeyStore
{
    /// <summary>Creates or opens a persisted ECDSA P-256 TPM key.</summary>
    TpmKeyReference GenerateEcdsaP256Key(string keyName);

    /// <summary>Opens an existing persisted ECDSA P-256 TPM key.</summary>
    TpmKeyReference GetEcdsaP256Key(string keyName);

    /// <summary>Binds an issued certificate to the persisted TPM key for mTLS.</summary>
    System.Security.Cryptography.X509Certificates.X509Certificate2 AttachCertificate(
        string keyName,
        string certificatePem);
}

/// <summary>Submits raw TPM 2.0 commands through the Windows TBS service.</summary>
public interface ITbsTpmClient
{
    /// <summary>Runs TPM2_ActivateCredential with password authorizations.</summary>
    CredentialActivationResult ActivateCredential(
        uint activateHandle,
        uint endorsementKeyHandle,
        byte[] activateAuthValue,
        byte[] endorsementAuthValue,
        CredentialActivationRequest request);

    /// <summary>Reads an eight-byte unsigned value from an application NV index.</summary>
    ulong ReadNvIndex(ulong index, byte[] ownerAuthValue, byte[] indexAuthValue);

    /// <summary>Atomically advances an NV index only when the value is greater.</summary>
    bool TryWriteNvIndexIfGreater(
        ulong index,
        ulong value,
        byte[] ownerAuthValue,
        byte[] indexAuthValue);
}
