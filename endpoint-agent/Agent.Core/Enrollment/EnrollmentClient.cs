using Device;
using EndpointAgent.Core.Tpm;
using EndpointAgent.Core.Transport;
using Grpc.Net.Client;

namespace EndpointAgent.Core.Enrollment;

/// <summary>
/// Bootstrap enrollment client. Generates a non-exportable TPM key, builds a
/// CSR, and calls the control-plane Enroll RPC. On success the device receives
/// an org-scoped mTLS certificate.
/// </summary>
public sealed class EnrollmentClient : IDisposable
{
    private readonly ITpmProvider _tpm;
    private readonly AgentTransportOptions _transportOptions;
    private GrpcChannel? _channel;
    private bool _disposed;

    public EnrollmentClient(ITpmProvider tpm, AgentTransportOptions transportOptions)
    {
        _tpm = tpm ?? throw new ArgumentNullException(nameof(tpm));
        _transportOptions = transportOptions ?? throw new ArgumentNullException(nameof(transportOptions));
    }

    /// <summary>
    /// Enrolls the device using a single-use token. The TPM key is generated
    /// (or opened if it already exists) and a CSR is created from its public
    /// key. The server validates the token, optionally performs TPM
    /// MakeCredential/ActivateCredential attestation, and issues a certificate.
    /// </summary>
    public async Task<EnrollmentResult> EnrollAsync(
        string orgId,
        string jti,
        string keyName,
        CancellationToken cancellationToken = default)
    {
        ObjectDisposedException.ThrowIf(_disposed, this);
        ArgumentException.ThrowIfNullOrWhiteSpace(orgId);
        ArgumentException.ThrowIfNullOrWhiteSpace(jti);
        ArgumentException.ThrowIfNullOrWhiteSpace(keyName);

        var keyRef = _tpm.GenerateEcdsaP256Key(keyName);
        var csrBytes = _tpm.CreateCertificateSigningRequest(keyName, keyName);

        _channel ??= MtlsChannelFactory.Create(_transportOptions);
        var client = new DeviceService.DeviceServiceClient(_channel);

        var request = new EnrollmentRequest
        {
            Jti = jti,
            OrgId = orgId,
            Csr = Google.Protobuf.ByteString.CopyFrom(csrBytes),
            AkPublicKey = Google.Protobuf.ByteString.CopyFrom(keyRef.PublicKey),
        };

        var response = await client.EnrollAsync(
            request,
            deadline: DateTime.UtcNow.Add(_transportOptions.UnaryCallTimeout),
            cancellationToken: cancellationToken);

        var certPem = System.Text.Encoding.UTF8.GetString(response.DeviceCertificate.ToByteArray());

        return new EnrollmentResult(
            certPem,
            response.EnrollmentToken,
            response.VersionEpoch);
    }

    public void Dispose()
    {
        if (_disposed) return;
        _disposed = true;
        _channel?.Dispose();
    }
}
