using Device;
using EndpointAgent.Core.Audit;
using EndpointAgent.Core.Transport;
using Grpc.Core;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Hosting.Server;
using Microsoft.AspNetCore.Hosting.Server.Features;
using Microsoft.AspNetCore.Server.Kestrel.Core;
using Microsoft.Extensions.DependencyInjection;
using ProtoAuditEvent = Device.AuditEvent;

namespace Agent.Tests;

/// <summary>
/// End-to-end test of <see cref="GrpcAuditSink"/> against an in-process gRPC
/// server: verifies the wire message the control plane actually receives.
/// </summary>
public sealed class GrpcAuditSinkTests
{
    private const string OrgId = "11111111-1111-4111-8111-111111111111";
    private const string DeviceId = "LAPTOP-DEV-042";

    [Fact]
    public async Task SubmitAsync_SendsWellFormedEvent()
    {
        var state = new TestAuditState();
        await using var app = await StartTestServerAsync(state);

        using var sink = new GrpcAuditSink(
            new AgentTransportOptions { ControlPlaneAddress = GetAddress(app), AllowInsecure = true },
            OrgId,
            DeviceId);

        var auditEvent = AuditEvents.StorageDetected(
            "4C530001290814112345",
            "SanDisk Ultra 32GB",
            "pol-2",
            blocked: true);

        Assert.True(await sink.SubmitAsync(auditEvent, CancellationToken.None));

        Assert.Equal(auditEvent.EventId, state.LastEventId);
        Assert.Equal(AuditEvents.UsbStorageDetected, state.LastEventType);
        Assert.Equal(OrgId, state.LastOrgId);
        Assert.Equal(DeviceId, state.LastDeviceId);
        Assert.Equal(auditEvent.Timestamp.ToUnixTimeSeconds(), (long)state.LastTimestampUnix);
        Assert.NotNull(state.LastPayloadHash);
        Assert.Equal(32, state.LastPayloadHash!.Length);

        // Operator context travels as metadata, not as the full payload.
        Assert.NotNull(state.LastMetadataJson);
        using var metadata = System.Text.Json.JsonDocument.Parse(state.LastMetadataJson!);
        Assert.Equal("warning", metadata.RootElement.GetProperty("severity").GetString());
        Assert.Equal("4C530001290814112345", metadata.RootElement.GetProperty("serial_number").GetString());
        Assert.Contains("SanDisk Ultra 32GB", metadata.RootElement.GetProperty("summary").GetString());

        // The action and the policy travel too: the control plane turns them
        // into the console's violations feed.
        Assert.Equal("blocked", metadata.RootElement.GetProperty("action").GetString());
        Assert.Equal("pol-2", metadata.RootElement.GetProperty("policy_id").GetString());
    }

    [Fact]
    public async Task SubmitAsync_ServerRejects_ReturnsFalse()
    {
        var state = new TestAuditState { Accept = false };
        await using var app = await StartTestServerAsync(state);

        using var sink = new GrpcAuditSink(
            new AgentTransportOptions { ControlPlaneAddress = GetAddress(app), AllowInsecure = true },
            OrgId,
            DeviceId);

        Assert.False(await sink.SubmitAsync(AuditEvents.Enrolled(DeviceId, 1), CancellationToken.None));
    }

    private static string GetAddress(WebApplication app)
    {
        var server = app.Services.GetRequiredService<IServer>();
        var addresses = server.Features.Get<IServerAddressesFeature>();
        return addresses!.Addresses.First();
    }

    private static async Task<WebApplication> StartTestServerAsync(TestAuditState state)
    {
        var builder = WebApplication.CreateBuilder();
        builder.WebHost.ConfigureKestrel(k =>
        {
            k.Listen(System.Net.IPAddress.Loopback, 0, o => o.Protocols = HttpProtocols.Http2);
        });
        builder.Services.AddGrpc();
        builder.Services.AddSingleton(state);

        var app = builder.Build();
        app.MapGrpcService<TestAuditService>();
        await app.StartAsync();
        return app;
    }

    private sealed class TestAuditState
    {
        public bool Accept { get; set; } = true;
        public string? LastEventId { get; set; }
        public string? LastEventType { get; set; }
        public string? LastOrgId { get; set; }
        public string? LastDeviceId { get; set; }
        public ulong LastTimestampUnix { get; set; }
        public byte[]? LastPayloadHash { get; set; }
        public byte[]? LastMetadataJson { get; set; }
    }

    private sealed class TestAuditService : DeviceService.DeviceServiceBase
    {
        private readonly TestAuditState _state;

        public TestAuditService(TestAuditState state) => _state = state;

        public override Task<AuditAck> SubmitAudit(
            ProtoAuditEvent request,
            ServerCallContext context)
        {
            _state.LastEventId = request.EventId;
            _state.LastEventType = request.EventType;
            _state.LastOrgId = request.OrgId;
            _state.LastDeviceId = request.DeviceId;
            _state.LastTimestampUnix = request.TimestampUnix;
            _state.LastPayloadHash = request.PayloadHash.ToByteArray();
            _state.LastMetadataJson = request.MetadataJson.ToByteArray();

            return Task.FromResult(new AuditAck
            {
                EventId = request.EventId,
                Accepted = _state.Accept,
                ErrorMessage = _state.Accept ? string.Empty : "rejected by test",
            });
        }
    }
}
