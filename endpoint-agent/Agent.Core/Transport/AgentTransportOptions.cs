using System.Security.Cryptography.X509Certificates;

namespace EndpointAgent.Core.Transport;

/// <summary>Configuration for the agent's mTLS gRPC transport.</summary>
public sealed class AgentTransportOptions
{
    /// <summary>Control-plane gRPC endpoint (e.g. https://cp.example.com:443).</summary>
    public string ControlPlaneAddress { get; set; } = "https://localhost:50051";

    /// <summary>PEM-encoded CA certificate chain for verifying the server.</summary>
    public string? ServerCaCertificatePem { get; set; }

    /// <summary>
    /// Device certificate with a TPM-bound private key. Takes precedence over
    /// <see cref="ClientCertificatePem"/>; the agent sets this after enrollment
    /// and replaces it in place when the certificate is renewed.
    /// </summary>
    public X509Certificate2? ClientCertificate { get; set; }

    /// <summary>PEM-encoded device client certificate for mTLS.</summary>
    public string? ClientCertificatePem { get; set; }

    /// <summary>PEM-encoded private key for the client certificate.
    /// In production this is a TPM-backed key reference, not raw PEM.</summary>
    public string? ClientKeyPem { get; set; }

    /// <summary>When true, skip server certificate validation (dev/test only).</summary>
    public bool AllowInsecure { get; set; }

    /// <summary>
    /// How the server certificate chain is checked for revocation when
    /// <see cref="ServerCaCertificatePem"/> is configured. The default is
    /// <see cref="X509RevocationMode.NoCheck"/> so an endpoint with no route
    /// to a CRL or OCSP responder still connects; operators with reachable
    /// responders can opt into <see cref="X509RevocationMode.Online"/> or
    /// <see cref="X509RevocationMode.Offline"/>.
    /// </summary>
    public X509RevocationMode ServerCertificateRevocationMode { get; set; } =
        X509RevocationMode.NoCheck;

    /// <summary>Maximum jitter applied to reconnect backoff (default 30s).</summary>
    public TimeSpan ReconnectJitterMax { get; set; } = TimeSpan.FromSeconds(30);

    /// <summary>Base delay before the first reconnect attempt.</summary>
    public TimeSpan ReconnectBaseDelay { get; set; } = TimeSpan.FromSeconds(1);

    /// <summary>Maximum delay between reconnect attempts (exponential cap).</summary>
    public TimeSpan ReconnectMaxDelay { get; set; } = TimeSpan.FromMinutes(5);

    /// <summary>gRPC call deadline for unary RPCs.</summary>
    public TimeSpan UnaryCallTimeout { get; set; } = TimeSpan.FromSeconds(30);
}
