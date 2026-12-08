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
            handler.ServerCertificateCustomValidationCallback =
                HttpClientHandler.DangerousAcceptAnyServerCertificateValidator;
        }
        else if (!string.IsNullOrWhiteSpace(options.ServerCaCertificatePem))
        {
            var caCerts = new X509Certificate2Collection();
            caCerts.ImportFromPem(options.ServerCaCertificatePem);
            handler.ServerCertificateCustomValidationCallback = (_, cert, chain, errors) =>
            {
                if (errors == System.Net.Security.SslPolicyErrors.None)
                    return true;
                if (cert is null || chain is null)
                    return false;

                chain.ChainPolicy.ExtraStore.AddRange(caCerts);
                chain.ChainPolicy.VerificationFlags = X509VerificationFlags.AllowUnknownCertificateAuthority;
                chain.ChainPolicy.RevocationMode = X509RevocationMode.NoCheck;
                return chain.Build(cert);
            };
        }

        if (options.ClientCertificate is not null)
        {
            handler.ClientCertificates.Add(options.ClientCertificate);
            handler.ClientCertificateOptions = ClientCertificateOption.Manual;
        }
        else if (!string.IsNullOrWhiteSpace(options.ClientCertificatePem))
        {
            var clientCert = X509Certificate2.CreateFromPem(
                options.ClientCertificatePem,
                options.ClientKeyPem);
            handler.ClientCertificates.Add(clientCert);
            handler.ClientCertificateOptions = ClientCertificateOption.Manual;
        }

        return GrpcChannel.ForAddress(options.ControlPlaneAddress, new GrpcChannelOptions
        {
            HttpHandler = handler,
            MaxReceiveMessageSize = 16 * 1024 * 1024,
            MaxSendMessageSize = 16 * 1024 * 1024,
        });
    }
}
