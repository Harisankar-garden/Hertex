using System.Security.Cryptography;
using Device;
using EndpointAgent.Core.Tpm;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Crypto.Signers;

namespace EndpointAgent.Core.Policy;

/// <summary>
/// Validates incoming policy bundles: Ed25519 signature verification and
/// TPM NV-Index monotonicity (anti-rollback). A policy is accepted only when
/// its signature is valid AND its version_epoch is strictly greater than the
/// last committed epoch in TPM NV storage.
/// </summary>
public sealed class PolicyValidator
{
    private readonly ITpmNvStorage _nvStorage;
    private readonly ulong _nvIndex;
    private readonly byte[] _policySigningPublicKey;

    /// <summary>
    /// Creates a validator bound to a TPM NV index and an org Ed25519 public key.
    /// </summary>
    /// <param name="nvStorage">TPM NV storage for anti-rollback.</param>
    /// <param name="nvIndex">NV index holding the last-applied version_epoch.</param>
    /// <param name="ed25519PublicKey">32-byte Ed25519 public key for signature verification.</param>
    public PolicyValidator(ITpmNvStorage nvStorage, ulong nvIndex, byte[] ed25519PublicKey)
    {
        _nvStorage = nvStorage ?? throw new ArgumentNullException(nameof(nvStorage));
        _nvIndex = nvIndex;
        ArgumentNullException.ThrowIfNull(ed25519PublicKey);
        if (ed25519PublicKey.Length != 32)
            throw new ArgumentException("Ed25519 public key must be 32 bytes.", nameof(ed25519PublicKey));
        _policySigningPublicKey = ed25519PublicKey.ToArray();
    }

    /// <summary>Result of policy validation.</summary>
    public enum ValidationResult
    {
        /// <summary>Policy is valid and newer than the stored epoch.</summary>
        Accepted,
        /// <summary>Ed25519 signature verification failed.</summary>
        InvalidSignature,
        /// <summary>Policy epoch is ≤ the stored NV epoch (rollback attempt).</summary>
        RollbackRejected,
        /// <summary>Policy bundle is malformed (missing fields).</summary>
        Malformed,
    }

    /// <summary>
    /// Validates a policy bundle. Does NOT commit the epoch to NV storage;
    /// call <see cref="CommitEpoch"/> after successful application.
    /// </summary>
    public ValidationResult Validate(PolicyBundle bundle)
    {
        ArgumentNullException.ThrowIfNull(bundle);

        if (string.IsNullOrEmpty(bundle.PolicyId) ||
            bundle.Payload.IsEmpty ||
            bundle.Ed25519Signature.IsEmpty)
        {
            return ValidationResult.Malformed;
        }

        // 1. Verify Ed25519 signature over the payload.
        if (!VerifySignature(bundle.Payload.ToByteArray(), bundle.Ed25519Signature.ToByteArray()))
        {
            return ValidationResult.InvalidSignature;
        }

        // 2. Anti-rollback: reject epoch ≤ stored NV value.
        var storedEpoch = _nvStorage.ReadNvIndex(_nvIndex);
        if (bundle.VersionEpoch <= storedEpoch)
        {
            return ValidationResult.RollbackRejected;
        }

        return ValidationResult.Accepted;
    }

    /// <summary>
    /// Verifies a bundle's signature without the anti-rollback check. Used for
    /// the encrypted offline cache, whose epoch was already committed when the
    /// policy was first applied.
    /// </summary>
    public ValidationResult ValidateSignature(PolicyBundle bundle)
    {
        ArgumentNullException.ThrowIfNull(bundle);

        if (string.IsNullOrEmpty(bundle.PolicyId) ||
            bundle.Payload.IsEmpty ||
            bundle.Ed25519Signature.IsEmpty)
        {
            return ValidationResult.Malformed;
        }

        return VerifySignature(bundle.Payload.ToByteArray(), bundle.Ed25519Signature.ToByteArray())
            ? ValidationResult.Accepted
            : ValidationResult.InvalidSignature;
    }

    /// <summary>
    /// Commits the policy's version_epoch to TPM NV storage after successful
    /// application. Uses the monotonic write (only advances, never rolls back).
    /// </summary>
    public bool CommitEpoch(ulong epoch)
    {
        return _nvStorage.TryWriteNvIndexIfGreater(_nvIndex, epoch);
    }

    /// <summary>Reads the current stored epoch from TPM NV.</summary>
    public ulong CurrentEpoch => _nvStorage.ReadNvIndex(_nvIndex);

    private bool VerifySignature(byte[] payload, byte[] signature)
    {
        if (signature.Length != 64) return false;

        try
        {
            var publicKey = new Ed25519PublicKeyParameters(_policySigningPublicKey, 0);
            var verifier = new Ed25519Signer();
            verifier.Init(false, publicKey);
            verifier.BlockUpdate(payload, 0, payload.Length);
            return verifier.VerifySignature(signature);
        }
        catch (Exception)
        {
            return false;
        }
    }
}
