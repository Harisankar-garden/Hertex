using System.Security.Cryptography;
using Device;
using EndpointAgent.Core.Enrollment;
using EndpointAgent.Core.Tpm;
using EndpointAgent.Core.Transport;
using Grpc.Core;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Hosting.Server;
using Microsoft.AspNetCore.Hosting.Server.Features;
using Microsoft.AspNetCore.Server.Kestrel.Core;
using Microsoft.Extensions.DependencyInjection;

namespace Agent.Tests;

/// <summary>
/// Tests the enrollment client against an in-process gRPC test server.
/// Validates the full bootstrap flow: TPM keygen → CSR → Enroll RPC → cert.
/// </summary>
public sealed class EnrollmentClientTests : IDisposable
{
    private readonly SimulatedTpmProvider _tpm = new();

    [Fact]
    public async Task EnrollAsync_ValidToken_ReturnsCertificate()
    {
        var state = new TestEnrollState();
        await using var app = await StartTestServerAsync(state);
        var address = GetAddress(app);

        var options = new AgentTransportOptions
        {
            ControlPlaneAddress = address,
            AllowInsecure = true,
        };

        using var client = new EnrollmentClient(_tpm, options);
        var result = await client.EnrollAsync(
            orgId: "11111111-1111-4111-8111-111111111111",
            jti: "test-token-001",
            keyName: "device-identity");

        Assert.NotNull(result);
        Assert.NotEmpty(result.DeviceCertificatePem);
        Assert.Contains("BEGIN CERTIFICATE", result.DeviceCertificatePem);
        Assert.Equal(42UL, result.VersionEpoch);

        Assert.Equal("11111111-1111-4111-8111-111111111111", state.LastOrgId);
        Assert.Equal("test-token-001", state.LastJti);
        Assert.NotNull(state.LastCsr);
        Assert.NotEmpty(state.LastCsr!);
        Assert.NotNull(state.LastAkPublicKey);
        Assert.NotEmpty(state.LastAkPublicKey!);
    }

    [Fact]
    public void EnrollAsync_TpmKeyIsNonExportable()
    {
        var keyRef = _tpm.GenerateEcdsaP256Key("enroll-key");
        Assert.False(keyRef.IsExportable);
        Assert.Throws<TpmException>(() => keyRef.ExportPrivateKey());
    }

    [Fact]
    public async Task EnrollAsync_ServerRejectsToken_ThrowsRpcException()
    {
        var state = new TestEnrollState { RejectAll = true };
        await using var app = await StartTestServerAsync(state);
        var address = GetAddress(app);

        var options = new AgentTransportOptions
        {
            ControlPlaneAddress = address,
            AllowInsecure = true,
        };

        using var client = new EnrollmentClient(_tpm, options);
        var ex = await Assert.ThrowsAsync<RpcException>(() =>
            client.EnrollAsync("org-1", "bad-token", "key-1"));

        Assert.Equal(StatusCode.PermissionDenied, ex.StatusCode);
    }

    public void Dispose() => _tpm.Dispose();

    private static string GetAddress(WebApplication app)
    {
        var server = app.Services.GetRequiredService<IServer>();
        var addresses = server.Features.Get<IServerAddressesFeature>();
        return addresses!.Addresses.First();
    }

    private static async Task<WebApplication> StartTestServerAsync(TestEnrollState state)
    {
        var builder = WebApplication.CreateBuilder();
        builder.WebHost.ConfigureKestrel(k =>
        {
            k.Listen(System.Net.IPAddress.Loopback, 0, o => o.Protocols = HttpProtocols.Http2);
        });
        builder.Services.AddGrpc();
        builder.Services.AddSingleton(state);

        var app = builder.Build();
        app.MapGrpcService<TestEnrollService>();
        await app.StartAsync();
        return app;
    }

    private sealed class TestEnrollState
    {
        public bool RejectAll { get; set; }
        public string? LastOrgId { get; set; }
        public string? LastJti { get; set; }
        public byte[]? LastCsr { get; set; }
        public byte[]? LastAkPublicKey { get; set; }
    }

    private sealed class TestEnrollService : DeviceService.DeviceServiceBase
    {
        private readonly TestEnrollState _state;
        public TestEnrollService(TestEnrollState state) => _state = state;

        public override Task<EnrollmentResponse> Enroll(
            EnrollmentRequest request, ServerCallContext context)
        {
            _state.LastOrgId = request.OrgId;
            _state.LastJti = request.Jti;
            _state.LastCsr = request.Csr.ToByteArray();
            _state.LastAkPublicKey = request.AkPublicKey.ToByteArray();

            if (_state.RejectAll)
                throw new RpcException(new Status(StatusCode.PermissionDenied, "token rejected"));

            using var ecdsa = ECDsa.Create(ECCurve.NamedCurves.nistP256);
            var subject = new System.Security.Cryptography.X509Certificates.X500DistinguishedName("CN=test-device");
            var certReq = new System.Security.Cryptography.X509Certificates.CertificateRequest(
                subject, ecdsa, HashAlgorithmName.SHA256);
            using var cert = certReq.CreateSelfSigned(
                DateTimeOffset.UtcNow, DateTimeOffset.UtcNow.AddDays(7));
            var pem = cert.ExportCertificatePem();

            return Task.FromResult(new EnrollmentResponse
            {
                DeviceCertificate = Google.Protobuf.ByteString.CopyFrom(
                    System.Text.Encoding.UTF8.GetBytes(pem)),
                EnrollmentToken = "issued-token",
                VersionEpoch = 42,
            });
        }
    }
}
