using System.Net.Security;
using System.Security.Cryptography.X509Certificates;
using Grpc.Net.Client;

namespace EndpointAgent.Core.Transport;

/// <summary>
/// Creates gRPC channels with mTLS client authentication. The device certificate
/// is presented on every RPC; the server CA chain is validated unless
/// <see cref="AgentTransportOptions.AllowInsecure"/> is set (dev/test only).
/// </summary>
public static class MtlsChannelFactory
{
    /// <summary>
    /// Creates a <see cref="GrpcChannel"/> configured for mTLS against the
    /// control plane. The caller owns the returned channel and must dispose it.
    /// </summary>
    public static GrpcChannel Create(AgentTransportOptions options)
    {
        ArgumentNullException.ThrowIfNull(options);
        ArgumentException.ThrowIfNullOrWhiteSpace(options.ControlPlaneAddress);

        var handler = new HttpClientHandler();

        if (options.AllowInsecure)
        {
            // Development-only escape hatch. The production path below never
            // accepts a certificate that does not chain to the pinned CA.
            handler.ServerCertificateCustomValidationCallback = static (_, _, _, _) => true;
        }
        else if (!string.IsNullOrWhiteSpace(options.ServerCaCertificatePem))
        {
            // Parse once at construction so a malformed bundle fails loudly
            // instead of on the first RPC.
            _ = LoadPinnedCertificateAuthorities(options.ServerCaCertificatePem);
            handler.ServerCertificateCustomValidationCallback = (_, cert, chain, errors) =>
                ValidateServerCertificate(options, cert, chain, errors);
        }

        if (options.ClientCertificate is not null)
        {
            handler.ClientCertificates.Add(options.ClientCertificate);
            handler.ClientCertificateOptions = ClientCertificateOption.Manual;
        }
        else if (!string.IsNullOrWhiteSpace(options.ClientCertificatePem))
        {
            handler.ClientCertificates.Add(LoadClientCertificate(
                options.ClientCertificatePem,
                options.ClientKeyPem));
            handler.ClientCertificateOptions = ClientCertificateOption.Manual;
        }

        return GrpcChannel.ForAddress(options.ControlPlaneAddress, new GrpcChannelOptions
        {
            HttpHandler = handler,
            MaxReceiveMessageSize = 16 * 1024 * 1024,
            MaxSendMessageSize = 16 * 1024 * 1024,
        });
    }

    /// <summary>
    /// Builds the client certificate from a PEM key pair.
    ///
    /// On Windows the pair is re-imported through a PKCS#12 buffer before it is
    /// handed to SChannel. <see cref="X509Certificate2.CreateFromPem(string,
    /// string)"/> returns an ephemeral key that SChannel refuses to use as a
    /// client certificate (the handshake fails with "the credentials supplied
    /// to the package were not recognized"); the round trip gives the key a
    /// non-ephemeral handle. Other platforms keep the original certificate so
    /// the private key is never lost.
    /// </summary>
    internal static X509Certificate2 LoadClientCertificate(string certificatePem, string? keyPem)
    {
        if (!OperatingSystem.IsWindows())
        {
            return X509Certificate2.CreateFromPem(certificatePem, keyPem);
        }

        using var ephemeral = X509Certificate2.CreateFromPem(certificatePem, keyPem);
        return new X509Certificate2(ephemeral.Export(X509ContentType.Pfx));
    }

    /// <summary>
    /// Validates a server certificate against the pinned CA bundle.
    ///
    /// The chain is built with <see cref="X509ChainTrustMode.CustomRootTrust"/>
    /// so only the configured roots and intermediates can anchor it. A
    /// certificate that the operating system happens to trust through a
    /// public CA is still rejected, and a hostname mismatch is always fatal.
    /// </summary>
    internal static bool ValidateServerCertificate(
        AgentTransportOptions options,
        X509Certificate2? certificate,
        X509Chain? chain,
        SslPolicyErrors errors)
    {
        ArgumentNullException.ThrowIfNull(options);

        if (certificate is null || chain is null)
        {
            return false;
        }

        if ((errors & SslPolicyErrors.RemoteCertificateNameMismatch) != 0)
        {
            return false;
        }

        if ((errors & SslPolicyErrors.RemoteCertificateNotAvailable) != 0)
        {
            return false;
        }

        var pinned = LoadPinnedCertificateAuthorities(options.ServerCaCertificatePem);

        chain.ChainPolicy.TrustMode = X509ChainTrustMode.CustomRootTrust;
        chain.ChainPolicy.CustomTrustStore.AddRange(pinned);
        // Intermediates may be omitted from the presented chain; the pinned
        // bundle can carry them too.
        chain.ChainPolicy.ExtraStore.AddRange(pinned);
        chain.ChainPolicy.RevocationMode = options.ServerCertificateRevocationMode;
        chain.ChainPolicy.VerificationFlags = X509VerificationFlags.NoFlag;
        return chain.Build(certificate);
    }

    /// <summary>
    /// Parses the pinned CA bundle. An empty or unparseable bundle is an
    /// error: silently falling back to the machine trust store would defeat
    /// the pin.
    /// </summary>
    internal static X509Certificate2Collection LoadPinnedCertificateAuthorities(string? pem)
    {
        if (string.IsNullOrWhiteSpace(pem))
        {
            throw new InvalidOperationException(
                "Server certificate pinning is configured but the CA PEM is empty.");
        }

        var pinned = new X509Certificate2Collection();
        pinned.ImportFromPem(pem);
        if (pinned.Count == 0)
        {
            throw new InvalidOperationException(
                "The configured server CA PEM did not contain a certificate.");
        }

        return pinned;
    }
}
