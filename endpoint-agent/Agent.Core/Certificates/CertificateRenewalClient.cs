using System.Security.Cryptography.X509Certificates;
using System.Text;
using Device;
using EndpointAgent.Core.Tpm;
using EndpointAgent.Core.Transport;
using Google.Protobuf;
using Grpc.Net.Client;

namespace EndpointAgent.Core.Certificates;

/// <summary>Result of a successful certificate renewal.</summary>
public sealed class CertificateRenewalResult
{
    public CertificateRenewalResult(string certificatePem, ulong versionEpoch)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(certificatePem);
        CertificatePem = certificatePem;
        VersionEpoch = versionEpoch;
    }

    /// <summary>PEM-encoded replacement device certificate.</summary>
    public string CertificatePem { get; }

    /// <summary>Current policy epoch reported by the control plane.</summary>
    public ulong VersionEpoch { get; }
}

/// <summary>
/// Renews the device certificate over the existing mTLS identity. The CSR is
/// signed by the same TPM-resident key, so the control plane can verify that
/// the caller still owns the original credential.
/// </summary>
public sealed class CertificateRenewalClient : IDisposable
{
    private readonly ITpmProvider _tpm;
    private readonly AgentTransportOptions _transportOptions;
    private GrpcChannel? _channel;
    private bool _disposed;

    public CertificateRenewalClient(ITpmProvider tpm, AgentTransportOptions transportOptions)
    {
        _tpm = tpm ?? throw new ArgumentNullException(nameof(tpm));
        _transportOptions = transportOptions ?? throw new ArgumentNullException(nameof(transportOptions));
    }

    /// <summary>
    /// Requests a replacement certificate. The caller must persist the result
    /// and swap it into the transport before the old certificate expires.
    /// </summary>
    public async Task<CertificateRenewalResult> RenewAsync(
        string keyName,
        CancellationToken cancellationToken = default)
    {
        ObjectDisposedException.ThrowIf(_disposed, this);
        ArgumentException.ThrowIfNullOrWhiteSpace(keyName);

        var csr = _tpm.CreateCertificateSigningRequest(keyName, keyName);

        _channel ??= MtlsChannelFactory.Create(_transportOptions);
        var client = new DeviceService.DeviceServiceClient(_channel);

        var response = await client.RenewCertificateAsync(
            new RenewCertificateRequest { Csr = ByteString.CopyFrom(csr) },
            deadline: DateTime.UtcNow.Add(_transportOptions.UnaryCallTimeout),
            cancellationToken: cancellationToken);

        var certificatePem = Encoding.UTF8.GetString(response.DeviceCertificate.ToByteArray());
        return new CertificateRenewalResult(certificatePem, response.VersionEpoch);
    }

    /// <summary>
    /// Rebuilds the channel with a new client certificate. Call after a
    /// successful renewal so subsequent renewal attempts use the latest cert.
    /// </summary>
    public void UpdateClientCertificate(X509Certificate2 certificate)
    {
        ArgumentNullException.ThrowIfNull(certificate);
        ObjectDisposedException.ThrowIf(_disposed, this);

        _transportOptions.ClientCertificate = certificate;
        _channel?.Dispose();
        _channel = null;
    }

    public void Dispose()
    {
        if (_disposed)
        {
            return;
        }

        _disposed = true;
        _channel?.Dispose();
    }
}
