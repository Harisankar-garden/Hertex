using System.Text.Json;
using EndpointAgent.Core.Ipc;

namespace Agent.Tests;

/// <summary>
/// Covers the status the tray host renders and the poller that keeps it
/// fresh.
/// </summary>
public sealed class AgentStatusTests
{
    private static readonly DateTimeOffset Now = new(2026, 3, 1, 12, 0, 0, TimeSpan.Zero);

    [Fact]
    public void Describe_HealthyEndpoint()
    {
        var summary = AgentStatusSummary.Describe(Status(), Now);

        Assert.Equal(AgentStatusLevel.Healthy, summary.Level);
        Assert.Equal("Protected", summary.Headline);
        Assert.Contains("Organisation: org-1", summary.Details);
        Assert.Contains("Policy: Applied (version 42)", summary.Details);
    }

    [Fact]
    public void Describe_EndpointThatIsNotEnrolled()
    {
        var summary = AgentStatusSummary.Describe(Status() with { Enrolled = false }, Now);

        Assert.Equal(AgentStatusLevel.Attention, summary.Level);
        Assert.Equal("Not enrolled", summary.Headline);
    }

    [Fact]
    public void Describe_EndpointThatLostTheControlPlane()
    {
        var summary = AgentStatusSummary.Describe(Status() with { Connected = false }, Now);

        Assert.Equal(AgentStatusLevel.Error, summary.Level);
        Assert.Equal("Not connected", summary.Headline);
    }

    [Fact]
    public void Describe_PolicyThatWasNotApplied()
    {
        var summary = AgentStatusSummary.Describe(Status() with { PolicyState = "Failed" }, Now);

        Assert.Equal(AgentStatusLevel.Attention, summary.Level);
        Assert.Equal("Policy failed", summary.Headline);
    }

    [Fact]
    public void Describe_StalePolicySync()
    {
        var stale = Status() with { LastPolicySyncUtc = Now - TimeSpan.FromMinutes(30) };

        var summary = AgentStatusSummary.Describe(stale, Now);

        Assert.Equal(AgentStatusLevel.Attention, summary.Level);
        Assert.Equal("Policy sync stale", summary.Headline);
    }

    [Fact]
    public void Describe_TooltipFitsTheWindowsLimit()
    {
        var summary = AgentStatusSummary.Describe(
            Status() with { OrgId = new string('o', 200) },
            Now);

        Assert.True(summary.Tooltip.Length <= AgentStatusSummary.MaxTooltipLength);
    }

    [Fact]
    public void Unreachable_ExplainsTheReason()
    {
        var summary = AgentStatusSummary.Unreachable("the pipe could not be opened");

        Assert.Equal(AgentStatusLevel.Error, summary.Level);
        Assert.Contains("the pipe could not be opened", string.Join(" ", summary.Details));
        Assert.True(summary.Tooltip.Length <= AgentStatusSummary.MaxTooltipLength);
    }

    [Fact]
    public void TryParse_RejectsGarbage()
    {
        Assert.False(AgentStatus.TryParse("not json", out var parsed));
        Assert.Null(parsed);
        Assert.False(AgentStatus.TryParse(null, out _));
        Assert.False(AgentStatus.TryParse(string.Empty, out _));
    }

    [Fact]
    public void TryParse_RoundTripsAStatus()
    {
        var json = JsonSerializer.Serialize(Status(), IpcPipeProtocol.JsonOptions);

        Assert.True(AgentStatus.TryParse(json, out var parsed));
        Assert.NotNull(parsed);
        Assert.Equal("org-1", parsed!.OrgId);
        Assert.Equal(42UL, parsed.PolicyVersion);
        Assert.Equal(["windows-wfp"], parsed.ActiveAdapters);
    }

    [Fact]
    public async Task Poller_RefreshReportsTheStatus()
    {
        var client = new FakePipeClient
        {
            Handler = _ => new IpcResponse
            {
                Success = true,
                Data = JsonSerializer.Serialize(Status(), IpcPipeProtocol.JsonOptions),
            },
        };

        await using var poller = new IpcStatusPoller(client, TimeSpan.FromMilliseconds(50));

        var status = await poller.RefreshAsync();

        Assert.Equal("org-1", status.OrgId);
        Assert.Equal(1, client.Calls);
        Assert.Null(poller.LastError);
    }

    [Fact]
    public async Task Poller_ReportsAFailure()
    {
        var client = new FakePipeClient
        {
            Failure = new IpcPipeUnavailableException("the service is stopped"),
        };

        await using var poller = new IpcStatusPoller(client, TimeSpan.FromMilliseconds(50));

        await Assert.ThrowsAsync<IpcPipeUnavailableException>(() => poller.RefreshAsync());

        Assert.NotNull(poller.LastError);
        Assert.Null(poller.LastStatus);
    }

    [Fact]
    public async Task Poller_KeepsPollingUntilItIsCancelled()
    {
        var client = new FakePipeClient
        {
            Handler = _ => new IpcResponse
            {
                Success = true,
                Data = JsonSerializer.Serialize(Status(), IpcPipeProtocol.JsonOptions),
            },
        };

        await using var poller = new IpcStatusPoller(client, TimeSpan.FromMilliseconds(20));
        using var cts = new CancellationTokenSource();

        await poller.StartAsync(cts.Token);

        var deadline = DateTime.UtcNow.AddSeconds(5);
        while (client.Calls < 3 && DateTime.UtcNow < deadline)
        {
            await Task.Delay(20);
        }

        await cts.CancelAsync();

        Assert.True(client.Calls >= 3);
    }

    [Fact]
    public async Task Poller_StopsWhenTheServiceKeepsFailing()
    {
        var client = new FakePipeClient
        {
            Failure = new IpcPipeUnavailableException("the service is stopped"),
        };

        await using var poller = new IpcStatusPoller(client, TimeSpan.FromMilliseconds(20));
        using var cts = new CancellationTokenSource();

        await poller.StartAsync(cts.Token);

        var deadline = DateTime.UtcNow.AddSeconds(5);
        while (client.Calls < 2 && DateTime.UtcNow < deadline)
        {
            await Task.Delay(20);
        }

        await cts.CancelAsync();

        Assert.True(client.Calls >= 2);
        Assert.NotNull(poller.LastError);
    }

    private static AgentStatus Status() => new()
    {
        OrgId = "org-1",
        DeviceId = "device-1",
        AgentVersion = "1.0.0",
        Enrolled = true,
        Connected = true,
        PolicyState = "Applied",
        PolicyVersion = 42,
        LastPolicySyncUtc = Now.AddMinutes(-1),
        ActiveAdapters = ["windows-wfp"],
        PendingAuditEvents = 0,
        ObservedAtUtc = Now,
    };

    private sealed class FakePipeClient : IIpcPipeClient
    {
        public Func<IpcMessage, IpcResponse>? Handler { get; init; }

        public Exception? Failure { get; init; }

        public int Calls { get; private set; }

        public string PipeName => "fake";

        public Task<IpcResponse> SendAsync(
            IpcMessage message,
            CancellationToken cancellationToken = default)
        {
            Calls++;
            if (Failure is not null) throw Failure;
            return Task.FromResult(Handler?.Invoke(message) ?? new IpcResponse { Success = true });
        }

        public void Dispose()
        {
        }
    }
}
