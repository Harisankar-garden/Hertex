using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using EndpointAgent.Core.Identity;

namespace Agent.Tests;

/// <summary>
/// The control plane identifies a device by the <c>device:&lt;id&gt;</c> URI SAN
/// in the certificate it issues. These tests pin the agent side of that
/// contract: the resolvable id must match the server's accepted pattern and
/// must fall back the same way the server does.
/// </summary>
public sealed class DeviceIdentityTests
{
    [Fact]
    public void Resolve_PrefersUriSanDeviceId()
    {
        using var certificate = CreateCertificate(
            "CN=device-cn-ignored",
            san => san.AddUri(new Uri("device:uri-device-01")),
            dnsName: "device-dns-ignored");

        Assert.Equal("uri-device-01", DeviceIdentity.Resolve(certificate, "fallback"));
    }

    [Fact]
    public void Resolve_AcceptsUnderscoresAndDots()
    {
        using var certificate = CreateCertificate(
            "CN=device-cn-ignored",
            san => san.AddUri(new Uri("device:site_01.device")));

        Assert.Equal("site_01.device", DeviceIdentity.Resolve(certificate, "fallback"));
    }

    [Fact]
    public void Resolve_FallsBackToDnsName()
    {
        using var certificate = CreateCertificate(
            "CN=not a device",
            null,
            dnsName: "device-dns-fallback");

        Assert.Equal("dns-fallback", DeviceIdentity.Resolve(certificate, "fallback"));
    }

    [Fact]
    public void Resolve_FallsBackToCanonicalCommonName()
    {
        using var certificate = CreateCertificate("CN=device-cn-fallback", null);

        Assert.Equal("cn-fallback", DeviceIdentity.Resolve(certificate, "fallback"));
    }

    [Fact]
    public void Resolve_RejectsIdsTheControlPlaneWouldReject()
    {
        using var certificate = CreateCertificate(
            "CN=not a device",
            san => san.AddUri(new Uri("device:not valid!")));

        Assert.Equal("fallback", DeviceIdentity.Resolve(certificate, "fallback"));
    }

    [Fact]
    public void Resolve_IgnoresNonDeviceUriSchemes()
    {
        using var certificate = CreateCertificate(
            "CN=device-cn-fallback",
            san => san.AddUri(new Uri("https://example.test/device-other")));

        Assert.Equal("cn-fallback", DeviceIdentity.Resolve(certificate, "fallback"));
    }

    [Fact]
    public void Resolve_UsesFallbackWhenCertificateHasNoIdentity()
    {
        using var certificate = CreateCertificate("CN=not a device", null);

        Assert.Equal("fallback", DeviceIdentity.Resolve(certificate, "fallback"));
    }

    [Fact]
    public void Resolve_RequiresAnArgument()
    {
        using var certificate = CreateCertificate("CN=device-x", null);

        Assert.Throws<ArgumentNullException>(() => DeviceIdentity.Resolve(null!, "fallback"));
        Assert.Throws<ArgumentException>(() => DeviceIdentity.Resolve(certificate, "  "));
    }

    private static X509Certificate2 CreateCertificate(
        string subject,
        Action<SubjectAlternativeNameBuilder>? configureSan,
        string? dnsName = null)
    {
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var request = new CertificateRequest(subject, key, HashAlgorithmName.SHA256);

        if (configureSan is not null || dnsName is not null)
        {
            var san = new SubjectAlternativeNameBuilder();
            configureSan?.Invoke(san);
            if (dnsName is not null)
            {
                san.AddDnsName(dnsName);
            }

            request.CertificateExtensions.Add(san.Build());
        }

        return request.CreateSelfSigned(
            DateTimeOffset.UtcNow.AddMinutes(-5),
            DateTimeOffset.UtcNow.AddHours(1));
    }
}
