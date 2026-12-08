using System.Text.Json;
using System.Text.Json.Serialization;
using Device;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Crypto.Signers;

namespace EndpointAgent.Core.Updates;

/// <summary>
/// The canonical manifest payload signed by the control plane. The agent reads
/// the authoritative release values from here, not from the unsigned proto
/// fields that travel alongside it.
/// </summary>
public sealed class UpdateManifestPayload
{
    [JsonPropertyName("org_id")]
    public string? OrgId { get; set; }

    [JsonPropertyName("version")]
    public string? Version { get; set; }

    [JsonPropertyName("download_url")]
    public string? DownloadUrl { get; set; }

    [JsonPropertyName("sha256")]
    public string? Sha256 { get; set; }

    [JsonPropertyName("size_bytes")]
    public ulong SizeBytes { get; set; }

    [JsonPropertyName("released_at_unix")]
    public ulong ReleasedAtUnix { get; set; }

    [JsonPropertyName("mandatory")]
    public bool Mandatory { get; set; }

    [JsonPropertyName("notes")]
    public string? Notes { get; set; }
}

/// <summary>Outcome of verifying one update manifest.</summary>
public sealed record UpdateManifestVerification(
    bool IsValid,
    UpdateManifestPayload? Payload,
    SemanticVersion? Version,
    string? Error)
{
    public static UpdateManifestVerification Invalid(string error) =>
        new(false, null, null, error);
}

/// <summary>
/// Verifies the Ed25519 signature over the canonical manifest payload and
/// checks that the unsigned proto copy agrees with the signed bytes.
///
/// The public key is the same organisation policy-signing key the agent already
/// uses for policy bundles, so no new trust anchor is introduced.
/// </summary>
public sealed class UpdateManifestVerifier
{
    private static readonly JsonSerializerOptions JsonOptions = new()
    {
        PropertyNameCaseInsensitive = false,
    };

    private readonly byte[] _publicKey;

    public UpdateManifestVerifier(byte[] ed25519PublicKey)
    {
        ArgumentNullException.ThrowIfNull(ed25519PublicKey);
        if (ed25519PublicKey.Length != 32)
        {
            throw new ArgumentException(
                "Ed25519 public key must be 32 bytes.", nameof(ed25519PublicKey));
        }
        _publicKey = ed25519PublicKey.ToArray();
    }

    /// <summary>
    /// Verifies the manifest and returns the parsed payload. When
    /// <paramref name="expectedOrgId"/> is supplied the signed org binding must
    /// match it.
    /// </summary>
    public UpdateManifestVerification Verify(UpdateManifest manifest, string? expectedOrgId = null)
    {
        ArgumentNullException.ThrowIfNull(manifest);

        if (manifest.Payload.Length == 0 || manifest.Ed25519Signature.Length != 64)
        {
            return UpdateManifestVerification.Invalid(
                "manifest is missing its signed payload or signature");
        }

        var payloadBytes = manifest.Payload.ToByteArray();
        if (!VerifySignature(payloadBytes, manifest.Ed25519Signature.ToByteArray()))
        {
            return UpdateManifestVerification.Invalid("update manifest signature is invalid");
        }

        UpdateManifestPayload? payload;
        try
        {
            payload = JsonSerializer.Deserialize<UpdateManifestPayload>(payloadBytes, JsonOptions);
        }
        catch (JsonException)
        {
            return UpdateManifestVerification.Invalid("signed manifest payload is not valid JSON");
        }

        if (payload is null ||
            string.IsNullOrWhiteSpace(payload.Version) ||
            string.IsNullOrWhiteSpace(payload.DownloadUrl) ||
            string.IsNullOrWhiteSpace(payload.Sha256))
        {
            return UpdateManifestVerification.Invalid("signed manifest payload is incomplete");
        }

        if (!string.IsNullOrWhiteSpace(expectedOrgId) &&
            !string.Equals(payload.OrgId, expectedOrgId, StringComparison.Ordinal))
        {
            return UpdateManifestVerification.Invalid("manifest belongs to another organisation");
        }

        if (!string.Equals(payload.Version, manifest.Version, StringComparison.Ordinal) ||
            !string.Equals(payload.DownloadUrl, manifest.DownloadUrl, StringComparison.Ordinal) ||
            !string.Equals(payload.Sha256, manifest.Sha256, StringComparison.OrdinalIgnoreCase) ||
            payload.SizeBytes != manifest.SizeBytes ||
            payload.ReleasedAtUnix != manifest.ReleasedAtUnix ||
            payload.Mandatory != manifest.Mandatory ||
            !string.Equals(payload.Notes ?? string.Empty, manifest.Notes ?? string.Empty, StringComparison.Ordinal))
        {
            return UpdateManifestVerification.Invalid(
                "unsigned manifest fields do not match the signed payload");
        }

        if (!SemanticVersion.TryParse(payload.Version, out var version))
        {
            return UpdateManifestVerification.Invalid("signed manifest version is not semver");
        }

        return new UpdateManifestVerification(true, payload, version, null);
    }

    private bool VerifySignature(byte[] payload, byte[] signature)
    {
        try
        {
            var verifier = new Ed25519Signer();
            verifier.Init(false, new Ed25519PublicKeyParameters(_publicKey, 0));
            verifier.BlockUpdate(payload, 0, payload.Length);
            return verifier.VerifySignature(signature);
        }
        catch (Exception)
        {
            // A malformed key or signature must never be treated as valid.
            return false;
        }
    }
}
