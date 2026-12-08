using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using Device;
using EndpointAgent.Core.Certificates;
using EndpointAgent.Core.Tpm;
using EndpointAgent.Core.Transport;
using Google.Protobuf;
using Grpc.Core;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Hosting.Server;
using Microsoft.AspNetCore.Hosting.Server.Features;
using Microsoft.AspNetCore.Server.Kestrel.Core;
using Microsoft.Extensions.DependencyInjection;

namespace Agent.Tests;

/// <summary>
/// Exercises the renewal RPC and the TPM binding end to end against an
/// in-process gRPC server, so the wire message and the CSR the control plane
/// receives are both covered.
/// </summary>
public sealed class CertificateRenewalClientTests
{
    [Fact]
    public async Task RenewAsync_SendsTpmSignedCsrAndReturnsNewCertificate()
    {
        using var tpm = new SimulatedTpmProvider();
        var key = tpm.GenerateEcdsaP256Key("device-identity");
        var issuedPem = CreateCertificateForTpmKey(tpm, "device-identity");

        var state = new TestRenewalState { CertificatePem = issuedPem, VersionEpoch = 12 };
        await using var app = await StartTestServerAsync(state);

        using var client = new CertificateRenewalClient(
            tpm,
            new AgentTransportOptions { ControlPlaneAddress = GetAddress(app), AllowInsecure = true });

        var result = await client.RenewAsync("device-identity");

        Assert.Equal(issuedPem, result.CertificatePem);
        Assert.Equal(12UL, result.VersionEpoch);
        Assert.NotNull(state.LastCsr);
        Assert.NotEmpty(state.LastCsr!);

        // The CSR must be signed by the existing TPM key and carry its subject.
        var request = System.Security.Cryptography.X509Certificates.CertificateRequest
            .LoadSigningRequest(state.LastCsr!, HashAlgorithmName.SHA256, out _);
        Assert.Equal("CN=device-identity", request.SubjectName.Name);
        Assert.True(key.PublicKey.AsSpan().SequenceEqual(request.PublicKey.ExportSubjectPublicKeyInfo()));
    }

    [Fact]
    public async Task RenewAsync_PropagatesServerFailure()
    {
        using var tpm = new SimulatedTpmProvider();
        tpm.GenerateEcdsaP256Key("device-identity");

        var state = new TestRenewalState { Fail = true };
        await using var app = await StartTestServerAsync(state);

        using var client = new CertificateRenewalClient(
            tpm,
            new AgentTransportOptions { ControlPlaneAddress = GetAddress(app), AllowInsecure = true });

        await Assert.ThrowsAsync<RpcException>(() => client.RenewAsync("device-identity"));
    }

    [Fact]
    public void AttachCertificate_BindsTpmKeyForSigning()
    {
        using var tpm = new SimulatedTpmProvider();
        tpm.GenerateEcdsaP256Key("device-identity");
        var pem = CreateCertificateForTpmKey(tpm, "device-identity");

        using var bound = tpm.AttachCertificate("device-identity", pem);

        Assert.True(bound.HasPrivateKey);
        using var privateKey = bound.GetECDsaPrivateKey();
        Assert.NotNull(privateKey);

        var payload = RandomNumberGenerator.GetBytes(32);
        var signature = privateKey!.SignData(payload, HashAlgorithmName.SHA256);
        using var publicKey = bound.GetECDsaPublicKey();
        Assert.True(publicKey!.VerifyData(payload, signature, HashAlgorithmName.SHA256));
    }

    [Fact]
    public void AttachCertificate_UnknownKeyThrows()
    {
        using var tpm = new SimulatedTpmProvider();
        using var ecdsa = ECDsa.Create(ECCurve.NamedCurves.nistP256);

        Assert.Throws<TpmException>(() => tpm.AttachCertificate("missing", ExportPem(ecdsa)));
    }

    private static string ExportPem(ECDsa key)
    {
        var request = new CertificateRequest("CN=missing", key, HashAlgorithmName.SHA256);
        using var certificate = request.CreateSelfSigned(
            DateTimeOffset.UtcNow.AddMinutes(-1),
            DateTimeOffset.UtcNow.AddDays(1));
        return certificate.ExportCertificatePem();
    }

    /// <summary>
    /// Issues a CA-signed certificate for the TPM key's CSR, mirroring what the
    /// control plane does with the CSR public key.
    /// </summary>
    private static string CreateCertificateForTpmKey(ITpmProvider tpm, string keyName)
    {
        var notBefore = DateTimeOffset.UtcNow.AddMinutes(-5);
        var notAfter = DateTimeOffset.UtcNow.AddDays(7);

        using var caKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var caRequest = new CertificateRequest("CN=Test Device CA", caKey, HashAlgorithmName.SHA256);
        caRequest.CertificateExtensions.Add(
            new X509BasicConstraintsExtension(certificateAuthority: true, hasPathLengthConstraint: false, 0, critical: true));
        using var caCertificate = caRequest.CreateSelfSigned(
            notBefore.AddDays(-1), notAfter.AddDays(1));

        var csr = tpm.CreateCertificateSigningRequest(keyName, keyName);
        var request = CertificateRequest.LoadSigningRequest(csr, HashAlgorithmName.SHA256, out _);

        var serial = RandomNumberGenerator.GetBytes(16);
        using var issued = request.Create(caCertificate, notBefore, notAfter, serial);
        return issued.ExportCertificatePem();
    }

    private static string GetAddress(WebApplication app)
    {
        var server = app.Services.GetRequiredService<IServer>();
        var addresses = server.Features.Get<IServerAddressesFeature>();
        return addresses!.Addresses.First();
    }

    private static async Task<WebApplication> StartTestServerAsync(TestRenewalState state)
    {
        var builder = WebApplication.CreateBuilder();
        builder.WebHost.ConfigureKestrel(k =>
        {
            k.Listen(System.Net.IPAddress.Loopback, 0, o => o.Protocols = HttpProtocols.Http2);
        });
        builder.Services.AddGrpc();
        builder.Services.AddSingleton(state);

        var app = builder.Build();
        app.MapGrpcService<TestRenewalService>();
        await app.StartAsync();
        return app;
    }

    private sealed class TestRenewalState
    {
        public string CertificatePem { get; init; } = string.Empty;
        public ulong VersionEpoch { get; init; }
        public bool Fail { get; init; }
        public byte[]? LastCsr { get; set; }
    }

    private sealed class TestRenewalService : DeviceService.DeviceServiceBase
    {
        private readonly TestRenewalState _state;

        public TestRenewalService(TestRenewalState state) => _state = state;

        public override Task<RenewCertificateResponse> RenewCertificate(
            RenewCertificateRequest request,
            ServerCallContext context)
        {
            if (_state.Fail)
            {
                throw new RpcException(new Status(StatusCode.Unavailable, "control plane unavailable"));
            }

            _state.LastCsr = request.Csr.ToByteArray();
            return Task.FromResult(new RenewCertificateResponse
            {
                DeviceCertificate = ByteString.CopyFromUtf8(_state.CertificatePem),
                VersionEpoch = _state.VersionEpoch,
            });
        }
    }
}
