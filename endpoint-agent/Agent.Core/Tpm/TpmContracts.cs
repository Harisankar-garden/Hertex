namespace EndpointAgent.Core.Tpm;

/// <summary>Supported TPM key algorithms.</summary>
public enum TpmKeyAlgorithm
{
    /// <summary>ECDSA with the NIST P-256 curve.</summary>
    EcdsaP256
}

/// <summary>
/// Public metadata for a TPM-resident key. The wrapper deliberately exposes no
/// private-key bytes or private-key export operation.
/// </summary>
public sealed class TpmKeyReference
{
    private readonly byte[] _publicKey;

    internal TpmKeyReference(string keyName, TpmKeyAlgorithm algorithm, byte[] publicKey)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(keyName);
        ArgumentNullException.ThrowIfNull(publicKey);

        if (publicKey.Length == 0)
        {
            throw new ArgumentException("A TPM public key cannot be empty.", nameof(publicKey));
        }

        KeyName = keyName;
        Algorithm = algorithm;
        _publicKey = publicKey.ToArray();
    }

    /// <summary>Stable provider-scoped name of the persisted key.</summary>
    public string KeyName { get; }

    /// <summary>Key algorithm and curve.</summary>
    public TpmKeyAlgorithm Algorithm { get; }

    /// <summary>DER-encoded SubjectPublicKeyInfo for the public key.</summary>
    public byte[] PublicKey => _publicKey.ToArray();

    /// <summary>Always false: TPM private keys are non-exportable.</summary>
    public bool IsExportable => false;

    /// <summary>
    /// Fails closed if a caller attempts to export private key material.
    /// </summary>
    public byte[] ExportPrivateKey()
    {
        throw new TpmException(
            TpmErrorCode.ExportForbidden,
            $"Private key '{KeyName}' is TPM-resident and cannot be exported.");
    }
}

/// <summary>Opaque input to TPM2_ActivateCredential.</summary>
public sealed class CredentialActivationRequest
{
    public CredentialActivationRequest(
        string keyName,
        byte[] credentialBlob,
        byte[] encryptedSecret)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(keyName);
        ArgumentNullException.ThrowIfNull(credentialBlob);
        ArgumentNullException.ThrowIfNull(encryptedSecret);

        if (credentialBlob.Length == 0)
        {
            throw new ArgumentException("The credential blob cannot be empty.", nameof(credentialBlob));
        }

        if (encryptedSecret.Length == 0)
        {
            throw new ArgumentException("The encrypted secret cannot be empty.", nameof(encryptedSecret));
        }

        KeyName = keyName;
        CredentialBlob = credentialBlob.ToArray();
        EncryptedSecret = encryptedSecret.ToArray();
    }

    /// <summary>Name of the TPM-resident AK associated with the challenge.</summary>
    public string KeyName { get; }

    /// <summary>Opaque TPM credential blob.</summary>
    public byte[] CredentialBlob { get; }

    /// <summary>Opaque TPM encrypted seed.</summary>
    public byte[] EncryptedSecret { get; }
}

/// <summary>Result of a successful TPM2_ActivateCredential operation.</summary>
public sealed class CredentialActivationResult
{
    internal CredentialActivationResult(byte[] certificateInfo, byte[] secret)
    {
        CertificateInfo = certificateInfo.ToArray();
        Secret = secret.ToArray();
    }

    /// <summary>Opaque TPM certificate information.</summary>
    public byte[] CertificateInfo { get; }

    /// <summary>Secret recovered by the TPM for server-side verification.</summary>
    public byte[] Secret { get; }
}

/// <summary>Persistent TPM NV storage used by the anti-rollback store.</summary>
public interface ITpmNvStorage
{
    /// <summary>Reads an unsigned 64-bit value from an NV index.</summary>
    ulong ReadNvIndex(ulong index);

    /// <summary>
    /// Atomically writes <paramref name="value"/> only when it is greater than
    /// the value currently stored in the index.
    /// </summary>
    /// <returns><see langword="true"/> when the value advanced; otherwise false.</returns>
    bool TryWriteNvIndexIfGreater(ulong index, ulong value);
}

/// <summary>Hardware-facing TPM operations used by the endpoint agent.</summary>
public interface ITpmProvider : ITpmNvStorage
{
    /// <summary>Creates or opens a persisted, non-exportable ECDSA P-256 key.</summary>
    TpmKeyReference GenerateEcdsaP256Key(string keyName);

    /// <summary>Opens an existing persisted TPM key.</summary>
    TpmKeyReference GetEcdsaP256Key(string keyName);

    /// <summary>Activates an enrollment credential inside the TPM.</summary>
    CredentialActivationResult ActivateCredential(CredentialActivationRequest request);

    /// <summary>
    /// Creates a PKCS#10 CSR signed by the TPM-resident key. The private key
    /// never leaves the TPM; signing happens internally (CNG on Windows,
    /// in-process ECDsa in the simulator).
    /// </summary>
    byte[] CreateCertificateSigningRequest(string keyName, string commonName);

    /// <summary>
    /// Binds an issued device certificate to the TPM-resident key so it can be
    /// presented for mutual TLS. The private key stays inside the TPM.
    /// </summary>
    System.Security.Cryptography.X509Certificates.X509Certificate2 AttachCertificate(
        string keyName,
        string certificatePem);
}
