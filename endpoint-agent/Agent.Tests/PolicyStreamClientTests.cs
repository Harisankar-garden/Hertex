using EndpointAgent.Core.Connection;
using EndpointAgent.Core.Transport;

namespace Agent.Tests;

public sealed class PolicyStreamClientTests
{
    [Fact]
    public void ComputeBackoff_FirstAttempt_IncludesJitter()
    {
        var options = new AgentTransportOptions
        {
            ReconnectBaseDelay = TimeSpan.FromSeconds(1),
            ReconnectJitterMax = TimeSpan.FromSeconds(30),
            ReconnectMaxDelay = TimeSpan.FromMinutes(5),
        };

        using var client = new PolicyStreamClient(options, "device-1", _ => { });
        var backoff = client.ComputeBackoff(0);

        // Base 1s + jitter [0, 30s] → total in [1s, 31s].
        Assert.InRange(backoff.TotalSeconds, 1.0, 31.0);
    }

    [Fact]
    public void ComputeBackoff_ExponentialGrowth_CappedAtMax()
    {
        var options = new AgentTransportOptions
        {
            ReconnectBaseDelay = TimeSpan.FromSeconds(1),
            ReconnectJitterMax = TimeSpan.FromSeconds(0),
            ReconnectMaxDelay = TimeSpan.FromSeconds(60),
        };

        using var client = new PolicyStreamClient(options, "device-1", _ => { });

        // attempt 0 → 1s, attempt 1 → 2s, attempt 2 → 4s, ...
        Assert.Equal(1.0, client.ComputeBackoff(0).TotalSeconds, 3);
        Assert.Equal(2.0, client.ComputeBackoff(1).TotalSeconds, 3);
        Assert.Equal(4.0, client.ComputeBackoff(2).TotalSeconds, 3);

        // attempt 10 → 1024s but capped at 60s.
        Assert.Equal(60.0, client.ComputeBackoff(10).TotalSeconds, 3);
        Assert.Equal(60.0, client.ComputeBackoff(20).TotalSeconds, 3);
    }

    [Fact]
    public void ComputeBackoff_JitterIsRandom()
    {
        var options = new AgentTransportOptions
        {
            ReconnectBaseDelay = TimeSpan.FromSeconds(1),
            ReconnectJitterMax = TimeSpan.FromSeconds(30),
            ReconnectMaxDelay = TimeSpan.FromMinutes(5),
        };

        using var client = new PolicyStreamClient(options, "device-1", _ => { });

        var samples = Enumerable.Range(0, 20).Select(_ => client.ComputeBackoff(0).TotalMilliseconds).ToArray();
        // With 30s of jitter, 20 samples should not all be identical.
        Assert.True(samples.Distinct().Count() > 1, "Jitter produced identical backoff values");
    }

    [Fact]
    public void InitialState_IsDisconnected()
    {
        var options = new AgentTransportOptions();
        using var client = new PolicyStreamClient(options, "device-1", _ => { });
        Assert.Equal(PolicyStreamState.Disconnected, client.State);
        Assert.Equal(0UL, client.LastVersionEpoch);
    }

    [Fact]
    public async Task RestartAsync_BeforeStart_UpdatesCertificateWithoutConnecting()
    {
        var options = new AgentTransportOptions();
        using var client = new PolicyStreamClient(options, "device-1", _ => { });
        using var key = System.Security.Cryptography.ECDsa.Create(
            System.Security.Cryptography.ECCurve.NamedCurves.nistP256);
        var request = new System.Security.Cryptography.X509Certificates.CertificateRequest(
            "CN=test-device",
            key,
            System.Security.Cryptography.HashAlgorithmName.SHA256);
        using var certificate = request.CreateSelfSigned(
            DateTimeOffset.UtcNow.AddMinutes(-1),
            DateTimeOffset.UtcNow.AddDays(1));

        await client.RestartAsync(certificate);

        Assert.Same(certificate, options.ClientCertificate);
        Assert.Equal(PolicyStreamState.Disconnected, client.State);
    }

    [Fact]
    public async Task StateChangeCallback_IsInvoked()
    {
        var options = new AgentTransportOptions
        {
            ControlPlaneAddress = "http://127.0.0.1:1", // unreachable, plain HTTP
            AllowInsecure = true,
            ReconnectBaseDelay = TimeSpan.FromMilliseconds(10),
            ReconnectJitterMax = TimeSpan.FromMilliseconds(1),
            ReconnectMaxDelay = TimeSpan.FromMilliseconds(50),
        };

        var states = new List<PolicyStreamState>();
        using var client = new PolicyStreamClient(
            options, "device-1", _ => { },
            onStateChange: s => { lock (states) { states.Add(s); } });

        client.Start();
        await Task.Delay(500);
        await client.StopAsync();

        lock (states)
        {
            Assert.Contains(PolicyStreamState.Connecting, states);
            Assert.Contains(PolicyStreamState.Disconnected, states);
        }
    }
}
