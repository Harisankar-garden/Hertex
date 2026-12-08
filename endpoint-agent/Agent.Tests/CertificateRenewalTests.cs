using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using EndpointAgent.Core.Certificates;

namespace Agent.Tests;

public sealed class CertificateRenewalTests
{
    private static X509Certificate2 CreateTestCert(TimeSpan lifetime)
    {
        using var ecdsa = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var subject = new X500DistinguishedName("CN=test-device");
        var request = new CertificateRequest(subject, ecdsa, HashAlgorithmName.SHA256);
        var notBefore = DateTimeOffset.UtcNow.AddDays(-1);
        var notAfter = notBefore + lifetime;
        return request.CreateSelfSigned(notBefore, notAfter);
    }

    [Fact]
    public void ComputeRenewalTime_At70PercentLifetime()
    {
        using var cert = CreateTestCert(TimeSpan.FromDays(7));
        var renewalTime = CertificateRenewalMonitor.ComputeRenewalTime(cert);

        var lifetime = cert.NotAfter.ToUniversalTime() - cert.NotBefore.ToUniversalTime();
        var expected = cert.NotBefore.ToUniversalTime() + TimeSpan.FromTicks((long)(lifetime.Ticks * 0.70));

        Assert.Equal(expected, renewalTime);
    }

    [Fact]
    public void IsRenewalDue_BeforeThreshold_ReturnsFalse()
    {
        using var cert = CreateTestCert(TimeSpan.FromDays(7));
        var monitor = new CertificateRenewalMonitor();
        monitor.SetCertificate(cert);

        // At 50% of lifetime — not yet due.
        var lifetime = cert.NotAfter.ToUniversalTime() - cert.NotBefore.ToUniversalTime();
        var at50Percent = cert.NotBefore.ToUniversalTime() + TimeSpan.FromTicks(lifetime.Ticks / 2);

        Assert.False(monitor.IsRenewalDue(at50Percent));
    }

    [Fact]
    public void IsRenewalDue_AtThreshold_ReturnsTrue()
    {
        using var cert = CreateTestCert(TimeSpan.FromDays(7));
        var monitor = new CertificateRenewalMonitor();
        monitor.SetCertificate(cert);

        var renewalTime = CertificateRenewalMonitor.ComputeRenewalTime(cert);
        Assert.True(monitor.IsRenewalDue(renewalTime));
    }

    [Fact]
    public void IsRenewalDue_AfterExpiry_ReturnsTrue()
    {
        using var cert = CreateTestCert(TimeSpan.FromDays(7));
        var monitor = new CertificateRenewalMonitor();
        monitor.SetCertificate(cert);

        Assert.True(monitor.IsRenewalDue(cert.NotAfter.ToUniversalTime().AddHours(1)));
    }

    [Fact]
    public void IsRenewalDue_NoCertificate_ReturnsFalse()
    {
        var monitor = new CertificateRenewalMonitor();
        Assert.False(monitor.IsRenewalDue(DateTime.UtcNow));
    }

    [Fact]
    public async Task MonitorLoop_TriggersRenewalCallback()
    {
        // Create a cert that is already past 70% lifetime.
        using var ecdsa = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var subject = new X500DistinguishedName("CN=expiring-device");
        var request = new CertificateRequest(subject, ecdsa, HashAlgorithmName.SHA256);
        var notBefore = DateTimeOffset.UtcNow.AddDays(-6);
        var notAfter = DateTimeOffset.UtcNow.AddDays(1); // 7-day cert, 6 days elapsed = 85%
        using var cert = request.CreateSelfSigned(notBefore, notAfter);

        var renewalTriggered = new TaskCompletionSource<bool>();
        var monitor = new CertificateRenewalMonitor(
            renewalCallback: () =>
            {
                renewalTriggered.TrySetResult(true);
                return Task.CompletedTask;
            },
            checkInterval: TimeSpan.FromMilliseconds(50));

        monitor.SetCertificate(cert);
        monitor.Start();

        var completed = await Task.WhenAny(renewalTriggered.Task, Task.Delay(5000));
        await monitor.StopAsync();
        monitor.Dispose();

        Assert.True(completed == renewalTriggered.Task, "Renewal callback was not triggered within 5s");
        Assert.True(await renewalTriggered.Task);
    }

    [Fact]
    public void RenewalThreshold_IsExactly70Percent()
    {
        Assert.Equal(0.70, CertificateRenewalMonitor.RenewalThreshold);
    }
}
