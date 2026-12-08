using System.Security.Cryptography;
using EndpointAgent.Core.Transport;
using Google.Protobuf;
using Grpc.Core;
using Grpc.Net.Client;

namespace EndpointAgent.Core.Audit;

/// <summary>
/// Delivers audit events to the control plane over the same mTLS gRPC channel
/// the policy stream uses.
///
/// The server derives the organisation and device from the client certificate.
/// When <see cref="AgentTransportOptions.AllowInsecure"/> is set (development
/// only) the identity is attached as <c>x-org-id</c> / <c>x-device-id</c>
/// metadata because there is no certificate to read it from.
/// </summary>
public sealed class GrpcAuditSink : IAuditSink, IDisposable
{
    private readonly AgentTransportOptions _transportOptions;
    private readonly object _gate = new();
    private GrpcChannel _channel;
    private Device.DeviceService.DeviceServiceClient _client;
    private readonly string _orgId;
    private readonly string _deviceId;
    private readonly bool _attachInsecureIdentity;
    private readonly TimeSpan _timeout;
    private bool _disposed;

    public GrpcAuditSink(AgentTransportOptions transportOptions, string orgId, string deviceId)
    {
        ArgumentNullException.ThrowIfNull(transportOptions);
        ArgumentException.ThrowIfNullOrWhiteSpace(orgId);
        ArgumentException.ThrowIfNullOrWhiteSpace(deviceId);

        _transportOptions = transportOptions;
        _orgId = orgId;
        _deviceId = deviceId;
        _attachInsecureIdentity = transportOptions.AllowInsecure;
        _timeout = transportOptions.UnaryCallTimeout;

        _channel = MtlsChannelFactory.Create(transportOptions);
        _client = new Device.DeviceService.DeviceServiceClient(_channel);
    }

    /// <summary>
    /// Rebuilds the channel with a renewed client certificate. In-flight
    /// submissions may fail and are retried from the local queue.
    /// </summary>
    public void UpdateClientCertificate(System.Security.Cryptography.X509Certificates.X509Certificate2 certificate)
    {
        ArgumentNullException.ThrowIfNull(certificate);

        lock (_gate)
        {
            if (_disposed)
            {
                return;
            }

            var previous = _channel;
            _channel = MtlsChannelFactory.Create(_transportOptions);
            _client = new Device.DeviceService.DeviceServiceClient(_channel);
            previous.Dispose();
        }
    }

    public async Task<bool> SubmitAsync(AuditEvent auditEvent, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(auditEvent);

        var payload = auditEvent.ToPayloadJson();
        var request = new Device.AuditEvent
        {
            EventId = auditEvent.EventId,
            OrgId = _orgId,
            DeviceId = _deviceId,
            TimestampUnix = (ulong)auditEvent.Timestamp.ToUnixTimeSeconds(),
            EventType = auditEvent.EventType,
            PayloadHash = ByteString.CopyFrom(SHA256.HashData(payload)),
            MetadataJson = ByteString.CopyFrom(auditEvent.ToMetadataJson()),
        };

        var headers = new Metadata();
        if (_attachInsecureIdentity)
        {
            headers.Add("x-org-id", _orgId);
            headers.Add("x-device-id", _deviceId);
        }

        var ack = await _client
            .SubmitAuditAsync(
                request,
                headers,
                deadline: DateTime.UtcNow.Add(_timeout),
                cancellationToken: cancellationToken)
            .ConfigureAwait(false);

        return ack.Accepted;
    }

    public void Dispose()
    {
        if (_disposed)
        {
            return;
        }

        lock (_gate)
        {
            if (_disposed)
            {
                return;
            }

            _disposed = true;
            _channel.Dispose();
        }
    }
}
