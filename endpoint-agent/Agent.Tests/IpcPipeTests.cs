using System.Buffers.Binary;
using System.IO.Pipes;
using System.Text;
using System.Text.Json;
using EndpointAgent.Core.Ipc;

namespace Agent.Tests;

/// <summary>
/// Covers the local named-pipe protocol between the agent service and the
/// user-session UI.
///
/// The named pipes are real: .NET maps them onto Unix domain sockets on
/// Linux, so the end-to-end exchange runs in the ordinary test gate.
/// </summary>
public sealed class IpcPipeTests
{
    [Fact]
    public async Task Protocol_RoundTripsMessage()
    {
        using var stream = new MemoryStream();
        var message = new IpcMessage
        {
            Command = IpcCommand.GetStatus,
            RequestId = "req-1",
            Payload = "hello",
        };

        await IpcPipeProtocol.WriteAsync(stream, message);
        stream.Position = 0;

        var read = await IpcPipeProtocol.ReadAsync<IpcMessage>(stream);

        Assert.Equal(IpcCommand.GetStatus, read.Command);
        Assert.Equal("req-1", read.RequestId);
        Assert.Equal("hello", read.Payload);
    }

    [Fact]
    public async Task Protocol_RejectsFrameLargerThanTheLimit()
    {
        using var stream = new MemoryStream();
        var header = new byte[sizeof(int)];
        BinaryPrimitives.WriteInt32LittleEndian(header, IpcPipeProtocol.MaxFrameBytes + 1);
        await stream.WriteAsync(header);
        stream.Position = 0;

        var ex = await Assert.ThrowsAsync<IpcProtocolException>(
            () => IpcPipeProtocol.ReadAsync<IpcMessage>(stream));

        Assert.Contains("outside the accepted range", ex.Message, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Protocol_RejectsGarbageBody()
    {
        using var stream = new MemoryStream();
        var body = Encoding.UTF8.GetBytes("this is not json");
        var header = new byte[sizeof(int)];
        BinaryPrimitives.WriteInt32LittleEndian(header, body.Length);
        await stream.WriteAsync(header);
        await stream.WriteAsync(body);
        stream.Position = 0;

        await Assert.ThrowsAsync<IpcProtocolException>(
            () => IpcPipeProtocol.ReadAsync<IpcMessage>(stream));
    }

    [Fact]
    public async Task UserPipe_AnswersAStatusRequest()
    {
        var pipeId = NewPipeId();
        using var host = new SplitPipeIpcHost(pipeId, (message, privilege) => new IpcResponse
        {
            Success = true,
            Data = $"handled:{message.Command}",
            RequestId = message.RequestId,
        });
        host.Start();

        try
        {
            using var client = new NamedPipeIpcClient(
                IpcPipeNames.UserPipeName(pipeId),
                TimeSpan.FromSeconds(10));

            var response = await client.SendAsync(new IpcMessage
            {
                Command = IpcCommand.GetStatus,
                RequestId = "req-42",
            });

            Assert.True(response.Success);
            Assert.Equal("handled:GetStatus", response.Data);
            Assert.Equal("req-42", response.RequestId);
        }
        finally
        {
            await host.StopAsync();
        }
    }

    [Fact]
    public async Task UserPipe_RefusesAnAdminCommand()
    {
        var pipeId = NewPipeId();
        using var host = new SplitPipeIpcHost(pipeId, (message, privilege) => new IpcResponse
        {
            Success = true,
            Data = "should not run",
            RequestId = message.RequestId,
        });
        host.Start();

        try
        {
            using var client = new NamedPipeIpcClient(
                IpcPipeNames.UserPipeName(pipeId),
                TimeSpan.FromSeconds(10));

            var response = await client.SendAsync(new IpcMessage
            {
                Command = IpcCommand.TriggerSync,
                RequestId = "req-7",
            });

            Assert.False(response.Success);
            Assert.Contains("administrator", response.Error!, StringComparison.OrdinalIgnoreCase);
            Assert.Null(response.Data);
        }
        finally
        {
            await host.StopAsync();
        }
    }

    [Fact]
    public async Task UserPipe_RefusesAnUnknownCommand()
    {
        var pipeId = NewPipeId();
        using var host = new SplitPipeIpcHost(pipeId, (message, privilege) => new IpcResponse
        {
            Success = true,
            RequestId = message.RequestId,
        });
        host.Start();

        try
        {
            using var client = new NamedPipeIpcClient(
                IpcPipeNames.UserPipeName(pipeId),
                TimeSpan.FromSeconds(10));

            var response = await client.SendAsync(new IpcMessage
            {
                Command = (IpcCommand)9999,
                RequestId = "req-8",
            });

            Assert.False(response.Success);
            Assert.Contains("Unknown command", response.Error!, StringComparison.Ordinal);
        }
        finally
        {
            await host.StopAsync();
        }
    }

    [Fact]
    public async Task Host_SurvivesAGarbageFrame()
    {
        var pipeId = NewPipeId();
        using var host = new SplitPipeIpcHost(pipeId, (message, privilege) => new IpcResponse
        {
            Success = true,
            Data = "still here",
            RequestId = message.RequestId,
        });
        host.Start();

        try
        {
            await using (var bad = new NamedPipeClientStream(
                ".", IpcPipeNames.UserPipeName(pipeId), PipeDirection.InOut))
            {
                await bad.ConnectAsync(10_000);

                var header = new byte[sizeof(int)];
                BinaryPrimitives.WriteInt32LittleEndian(header, IpcPipeProtocol.MaxFrameBytes + 1);
                await bad.WriteAsync(header);
                await bad.FlushAsync();
            }

            using var client = new NamedPipeIpcClient(
                IpcPipeNames.UserPipeName(pipeId),
                TimeSpan.FromSeconds(10));

            var response = await client.SendAsync(new IpcMessage
            {
                Command = IpcCommand.GetStatus,
                RequestId = "req-9",
            });

            Assert.True(response.Success);
            Assert.Equal("still here", response.Data);
        }
        finally
        {
            await host.StopAsync();
        }
    }

    [Fact]
    public async Task AdminPipe_IsOnlyOfferedOnWindows()
    {
        var pipeId = NewPipeId();
        using var host = new SplitPipeIpcHost(pipeId, (message, privilege) => new IpcResponse
        {
            Success = true,
            Data = $"privilege:{privilege}",
            RequestId = message.RequestId,
        });
        host.Start();

        try
        {
            using var client = new NamedPipeIpcClient(
                IpcPipeNames.AdminPipeName(pipeId),
                TimeSpan.FromSeconds(5));

            if (OperatingSystem.IsWindows())
            {
                // The Windows gate proves the privileged path end to end: the
                // caller's token is inspected before the command runs.
                var response = await client.SendAsync(new IpcMessage
                {
                    Command = IpcCommand.TriggerSync,
                    RequestId = "req-admin",
                });

                Assert.True(response.Success);
                Assert.Contains("privilege:", response.Data!, StringComparison.Ordinal);
            }
            else
            {
                // Elsewhere the privileged pipe is not offered at all rather
                // than handed to every local user.
                await Assert.ThrowsAsync<IpcPipeUnavailableException>(
                    () => client.SendAsync(new IpcMessage
                    {
                        Command = IpcCommand.TriggerSync,
                        RequestId = "req-admin",
                    }));
            }
        }
        finally
        {
            await host.StopAsync();
        }
    }

    [Fact]
    public async Task Client_ReportsAnUnreachableService()
    {
        using var client = new NamedPipeIpcClient(
            IpcPipeNames.UserPipeName(NewPipeId()),
            TimeSpan.FromMilliseconds(300));

        var ex = await Assert.ThrowsAsync<IpcPipeUnavailableException>(
            () => client.SendAsync(new IpcMessage { Command = IpcCommand.GetStatus }));

        Assert.Contains("did not answer", ex.Message, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public async Task StatusPayload_RoundTripsThroughThePipe()
    {
        var pipeId = NewPipeId();
        var status = new AgentStatus
        {
            OrgId = "org-1",
            DeviceId = "device-1",
            AgentVersion = "1.2.3",
            Enrolled = true,
            Connected = true,
            PolicyState = "Applied",
            PolicyVersion = 42,
            LastPolicySyncUtc = DateTimeOffset.UtcNow,
            ActiveAdapters = ["windows-wfp", "windows-appcontrol"],
            PendingAuditEvents = 3,
            ObservedAtUtc = DateTimeOffset.UtcNow,
        };

        using var host = new SplitPipeIpcHost(pipeId, (message, privilege) => new IpcResponse
        {
            Success = true,
            Data = JsonSerializer.Serialize(status, IpcPipeProtocol.JsonOptions),
            RequestId = message.RequestId,
        });
        host.Start();

        try
        {
            using var client = new NamedPipeIpcClient(
                IpcPipeNames.UserPipeName(pipeId),
                TimeSpan.FromSeconds(10));

            var received = await client.GetStatusAsync();

            Assert.Equal("org-1", received.OrgId);
            Assert.Equal("device-1", received.DeviceId);
            Assert.Equal("1.2.3", received.AgentVersion);
            Assert.True(received.Enrolled);
            Assert.True(received.Connected);
            Assert.Equal("Applied", received.PolicyState);
            Assert.Equal(42UL, received.PolicyVersion);
            Assert.Equal(3, received.PendingAuditEvents);
            Assert.Equal(["windows-wfp", "windows-appcontrol"], received.ActiveAdapters);
        }
        finally
        {
            await host.StopAsync();
        }
    }

    [Fact]
    public async Task Client_RefusesAResponseForAnotherRequest()
    {
        var pipeId = NewPipeId();
        using var host = new SplitPipeIpcHost(pipeId, (message, privilege) => new IpcResponse
        {
            Success = true,
            RequestId = "a-different-request",
        });
        host.Start();

        try
        {
            using var client = new NamedPipeIpcClient(
                IpcPipeNames.UserPipeName(pipeId),
                TimeSpan.FromSeconds(10));

            await Assert.ThrowsAsync<IpcProtocolException>(
                () => client.SendAsync(new IpcMessage
                {
                    Command = IpcCommand.GetStatus,
                    RequestId = "req-1",
                }));
        }
        finally
        {
            await host.StopAsync();
        }
    }

    private static string NewPipeId() => $"test-{Guid.NewGuid():n}";
}
