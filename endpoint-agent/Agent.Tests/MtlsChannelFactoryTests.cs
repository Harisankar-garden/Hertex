using System.Net.Security;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using EndpointAgent.Core.Transport;

namespace EndpointAgent.Tests;

/// <summary>
/// Server validation must be anchored to the pinned CA bundle, never to the
/// machine trust store, and a hostname mismatch must always fail.
/// </summary>
public sealed class MtlsChannelFactoryTests
{
    [Fact]
    public void Validate_AcceptsACertificateChainingToThePinnedRoot()
    {
        using var pinned = CreateAuthority("CN=Hertex Test Root");
        var options = new AgentTransportOptions
        {
            ServerCaCertificatePem = pinned.ExportCertificatePem(),
        };
        using var chain = new X509Chain();

        Assert.True(MtlsChannelFactory.ValidateServerCertificate(
            options,
            pinned,
            chain,
            SslPolicyErrors.RemoteCertificateChainErrors));
    }

    [Fact]
    public void Validate_RejectsACertificateThatIsNotPinned()
    {
        using var pinned = CreateAuthority("CN=Hertex Test Root");
        using var stranger = CreateAuthority("CN=Public CA Lookalike");
        var options = new AgentTransportOptions
        {
            ServerCaCertificatePem = pinned.ExportCertificatePem(),
        };
        using var chain = new X509Chain();

        // The stranger may even be trusted by the machine; only the pin counts.
        Assert.False(MtlsChannelFactory.ValidateServerCertificate(
            options,
            stranger,
            chain,
            SslPolicyErrors.None));
    }

    [Fact]
    public void Validate_RejectsAHostnameMismatchEvenWhenPinned()
    {
        using var pinned = CreateAuthority("CN=Hertex Test Root");
        var options = new AgentTransportOptions
        {
            ServerCaCertificatePem = pinned.ExportCertificatePem(),
        };
        using var chain = new X509Chain();

        Assert.False(MtlsChannelFactory.ValidateServerCertificate(
            options,
            pinned,
            chain,
            SslPolicyErrors.RemoteCertificateNameMismatch));
    }

    [Fact]
    public void Validate_RejectsAMissingCertificate()
    {
        using var pinned = CreateAuthority("CN=Hertex Test Root");
        var options = new AgentTransportOptions
        {
            ServerCaCertificatePem = pinned.ExportCertificatePem(),
        };
        using var chain = new X509Chain();

        Assert.False(MtlsChannelFactory.ValidateServerCertificate(
            options,
            certificate: null,
            chain,
            SslPolicyErrors.RemoteCertificateNotAvailable));
    }

    [Fact]
    public void LoadPinned_RejectsAnEmptyBundle()
    {
        Assert.Throws<InvalidOperationException>(
            () => MtlsChannelFactory.LoadPinnedCertificateAuthorities("   "));
    }

    [Fact]
    public void LoadPinned_RejectsABundleWithNoCertificate()
    {
        Assert.ThrowsAny<Exception>(
            () => MtlsChannelFactory.LoadPinnedCertificateAuthorities("not a pem"));
    }

    [Fact]
    public void LoadClientCertificate_KeepsThePrivateKey()
    {
        // A client certificate without its private key cannot complete a
        // mutual-TLS handshake. The Windows PKCS#12 round trip must preserve
        // it, and the non-Windows path must return the PEM pair directly.
        using var key = RSA.Create(2048);
        var request = new CertificateRequest(
            "CN=Hertex Device",
            key,
            HashAlgorithmName.SHA256,
            RSASignaturePadding.Pkcs1);
        using var selfSigned = request.CreateSelfSigned(
            DateTimeOffset.UtcNow.AddDays(-1),
            DateTimeOffset.UtcNow.AddDays(1));

        using var loaded = MtlsChannelFactory.LoadClientCertificate(
            selfSigned.ExportCertificatePem(),
            key.ExportPkcs8PrivateKeyPem());

        Assert.True(loaded.HasPrivateKey);
        Assert.Equal("CN=Hertex Device", loaded.Subject);
    }

    private static X509Certificate2 CreateAuthority(string subject)
    {
        using var key = RSA.Create(2048);
        var request = new CertificateRequest(
            subject,
            key,
            HashAlgorithmName.SHA256,
            RSASignaturePadding.Pkcs1);
        request.CertificateExtensions.Add(
            new X509BasicConstraintsExtension(
                certificateAuthority: true,
                hasPathLengthConstraint: false,
                pathLengthConstraint: 0,
                critical: true));
        request.CertificateExtensions.Add(
            new X509SubjectKeyIdentifierExtension(request.PublicKey, critical: false));

        return request.CreateSelfSigned(
            DateTimeOffset.UtcNow.AddDays(-1),
            DateTimeOffset.UtcNow.AddDays(1));
    }
}
