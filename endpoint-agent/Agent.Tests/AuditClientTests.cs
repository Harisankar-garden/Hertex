using EndpointAgent.Core.Audit;
using EndpointAgent.Core.Queue;

namespace Agent.Tests;

public sealed class AuditClientTests : IDisposable
{
    private readonly string _dbPath;
    private readonly EventQueue _queue;
    private readonly FakeSink _sink = new();

    public AuditClientTests()
    {
        _dbPath = Path.Combine(Path.GetTempPath(), $"audit-test-{Guid.NewGuid():N}.db");
        _queue = new EventQueue(_dbPath);
    }

    private AuditClient CreateClient(int batchSize = 50) =>
        new(_queue, _sink, new AuditClientOptions
        {
            BatchSize = batchSize,
            FlushInterval = TimeSpan.FromMilliseconds(25),
        });

    [Fact]
    public async Task RecordAndFlush_DeliversEveryEvent()
    {
        using var client = CreateClient();

        client.Record(AuditEvents.Enrolled("LAPTOP-DEV-042", 1));
        client.Record(AuditEvents.Applied("baseline", 2, ["WFP Network (simulated)"]));

        Assert.Equal(2, client.PendingCount);
        Assert.True(await client.FlushAsync());

        Assert.Equal(2, _sink.Received.Count);
        Assert.Equal(0, client.PendingCount);
        Assert.Equal(2, client.SubmittedCount);
        Assert.Equal(0, client.DroppedCount);
    }

    [Fact]
    public async Task SinkFailure_KeepsEventsQueued()
    {
        using var client = CreateClient();
        _sink.ShouldFail = true;

        client.Record(AuditEvents.Applied("baseline", 3, ["usb"]));

        Assert.False(await client.FlushAsync());
        Assert.Equal(1, client.PendingCount);
        Assert.Equal(0, client.SubmittedCount);
        Assert.Empty(_sink.Received);
    }

    [Fact]
    public async Task Outage_ThenRecovery_DrainsTheBacklog()
    {
        using var client = CreateClient();
        _sink.ShouldFail = true;

        for (var i = 0; i < 5; i++)
        {
            client.Record(AuditEvents.DomainWasBlocked($"blocked-{i}.example"));
        }

        Assert.False(await client.FlushAsync());
        Assert.Equal(5, client.PendingCount);

        // Control plane comes back.
        _sink.ShouldFail = false;
        Assert.True(await client.FlushAsync());

        Assert.Equal(5, _sink.Received.Count);
        Assert.Equal(0, client.PendingCount);
        Assert.Equal(5, client.SubmittedCount);
    }

    [Fact]
    public async Task PartialFailure_RetriesOnlyTheTail()
    {
        using var client = CreateClient();
        _sink.FailAfter = 2;

        for (var i = 0; i < 4; i++)
        {
            client.Record(AuditEvents.DomainWasBlocked($"d{i}.example"));
        }

        Assert.False(await client.FlushAsync());
        Assert.Equal(2, client.SubmittedCount);
        Assert.Equal(2, client.PendingCount);

        _sink.FailAfter = int.MaxValue;
        Assert.True(await client.FlushAsync());
        Assert.Equal(4, client.SubmittedCount);
        Assert.Equal(0, client.PendingCount);
    }

    [Fact]
    public async Task RunLoop_DrainsWithoutManualFlush()
    {
        using var client = CreateClient();
        _sink.Expected = 3;

        using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(10));
        var loop = client.RunAsync(cts.Token);

        client.Record(AuditEvents.Enrolled("LAPTOP-DEV-042", 1));
        client.Record(AuditEvents.Exempt("baseline", 2));
        client.Record(AuditEvents.StorageDetected("4C530001290814112345", "SanDisk Ultra 32GB"));

        await _sink.WaitForExpectedAsync(cts.Token);

        Assert.Equal(3, _sink.Received.Count);
        Assert.Contains(_sink.Received, e => e.EventType == AuditEvents.UsbStorageDetected);
        Assert.Contains(_sink.Received, e => e.SerialNumber == "4C530001290814112345");

        cts.Cancel();
        await loop;
    }

    [Fact]
    public void Payload_RoundTrips()
    {
        var original = AuditEvents.StorageDetected("SN-123", "WD My Passport 2TB");

        var restored = AuditEvent.FromPayloadJson(original.ToPayloadJson());

        Assert.Equal(original.EventId, restored.EventId);
        Assert.Equal(original.EventType, restored.EventType);
        Assert.Equal(original.Target, restored.Target);
        Assert.Equal(original.SerialNumber, restored.SerialNumber);
        Assert.Equal(original.Summary, restored.Summary);
        Assert.Equal(original.Timestamp.ToUnixTimeSeconds(), restored.Timestamp.ToUnixTimeSeconds());
    }

    [Fact]
    public void EventIdsAreUnique()
    {
        var first = AuditEvents.Enrolled("A", 1);
        var second = AuditEvents.Enrolled("A", 1);

        Assert.NotEqual(first.EventId, second.EventId);
        Assert.StartsWith("evt-", first.EventId, StringComparison.Ordinal);
    }

    [Theory]
    [InlineData("domain.blocked", EventQueue.Priority.Warning)]
    [InlineData("application.blocked", EventQueue.Priority.Warning)]
    [InlineData("policy.rejected", EventQueue.Priority.Warning)]
    [InlineData("policy.apply_failed", EventQueue.Priority.Warning)]
    [InlineData("tamper.binary_hash_mismatch", EventQueue.Priority.Critical)]
    [InlineData("policy.applied", EventQueue.Priority.Info)]
    [InlineData("usb.storage_detected", EventQueue.Priority.Info)]
    public void Priority_MapsByEventType(string eventType, EventQueue.Priority expected)
    {
        Assert.Equal(expected, AuditClient.PriorityFor(eventType));
    }

    [Fact]
    public async Task ConcurrentRecordAndFlush_LosesNothing()
    {
        using var client = CreateClient(batchSize: 10);

        // The service records from the policy-stream callback while the flush
        // loop drains on another thread; SqliteConnection is not thread-safe.
        using var stop = new CancellationTokenSource();
        var flusher = Task.Run(async () =>
        {
            while (!stop.IsCancellationRequested)
            {
                await client.FlushAsync(stop.Token);
                await Task.Delay(1, stop.Token);
            }
        });

        var writers = Enumerable.Range(0, 8).Select(w => Task.Run(() =>
        {
            for (var i = 0; i < 50; i++)
            {
                client.Record(AuditEvents.DomainWasBlocked($"w{w}-{i}.example"));
            }
        })).ToArray();

        await Task.WhenAll(writers);

        stop.Cancel();
        try
        {
            await flusher;
        }
        catch (OperationCanceledException)
        {
            // Expected when the flusher is stopped.
        }

        for (var i = 0; i < 100 && client.PendingCount > 0; i++)
        {
            Assert.True(await client.FlushAsync());
        }

        Assert.Equal(400, client.SubmittedCount);
        Assert.Equal(0, client.DroppedCount);
        Assert.Equal(0, client.PendingCount);
    }

    [Fact]
    public void Record_AfterDispose_Throws()
    {
        var client = CreateClient();
        client.Dispose();

        Assert.Throws<ObjectDisposedException>(() => client.Record(AuditEvents.Enrolled("A", 1)));
    }

    public void Dispose()
    {
        _queue.Dispose();
        try
        {
            if (File.Exists(_dbPath))
            {
                File.Delete(_dbPath);
            }
        }
        catch (IOException)
        {
            // Best effort on Windows file locking.
        }
    }

    private sealed class FakeSink : IAuditSink
    {
        private readonly TaskCompletionSource _reached =
            new(TaskCreationOptions.RunContinuationsAsynchronously);
        private readonly object _gate = new();
        private readonly List<AuditEvent> _received = new();
        private int _attempts;

        /// <summary>When true every submission fails.</summary>
        public bool ShouldFail { get; set; }

        /// <summary>Number of successful submissions before failures begin.</summary>
        public int FailAfter { get; set; } = int.MaxValue;

        /// <summary>Completes once this many events have been accepted.</summary>
        public int Expected { get; set; } = int.MaxValue;

        public IReadOnlyList<AuditEvent> Received
        {
            get
            {
                lock (_gate)
                {
                    return _received.ToList();
                }
            }
        }

        public Task<bool> SubmitAsync(AuditEvent auditEvent, CancellationToken cancellationToken)
        {
            if (ShouldFail)
            {
                return Task.FromResult(false);
            }

            lock (_gate)
            {
                if (_attempts >= FailAfter)
                {
                    return Task.FromResult(false);
                }

                _attempts++;
                _received.Add(auditEvent);
                if (_received.Count >= Expected)
                {
                    _reached.TrySetResult();
                }
            }

            return Task.FromResult(true);
        }

        public Task WaitForExpectedAsync(CancellationToken cancellationToken) =>
            _reached.Task.WaitAsync(cancellationToken);
    }
}
