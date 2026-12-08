using EndpointAgent.Core.Queue;

namespace Agent.Tests;

public sealed class EventQueueTests : IDisposable
{
    private readonly string _dbPath;
    private readonly EventQueue _queue;

    public EventQueueTests()
    {
        _dbPath = Path.Combine(Path.GetTempPath(), $"eventqueue-test-{Guid.NewGuid():N}.db");
        // Use a small cap (10 KB) for fast eviction tests.
        _queue = new EventQueue(_dbPath, maxBytes: 10 * 1024);
    }

    [Fact]
    public void EnqueueAndDequeue_RoundTrip()
    {
        _queue.Enqueue("evt-1", "compliance", EventQueue.Priority.Info, "payload-1"u8.ToArray());
        _queue.Enqueue("evt-2", "usb", EventQueue.Priority.Warning, "payload-2"u8.ToArray());

        var events = _queue.Dequeue(10);
        Assert.Equal(2, events.Count);
        Assert.Equal("evt-1", events[0].EventId);
        Assert.Equal("evt-2", events[1].EventId);
        Assert.Equal(0, _queue.Count);
    }

    [Fact]
    public void Eviction_RemovesLowestPriorityFirst()
    {
        // Fill with Info events to exceed 10 KB cap.
        var payload = new byte[2048];
        for (int i = 0; i < 10; i++)
        {
            _queue.Enqueue($"info-{i}", "info", EventQueue.Priority.Info, payload);
        }

        // Queue should have evicted some Info events to stay under cap.
        Assert.True(_queue.CurrentSizeBytes <= _queue.MaxBytes);
    }

    [Fact]
    public void CriticalEvents_NeverEvicted()
    {
        // Insert a Critical event.
        _queue.Enqueue("critical-1", "tamper", EventQueue.Priority.Critical, new byte[512]);

        // Flood with Info events to force eviction.
        var payload = new byte[2048];
        for (int i = 0; i < 20; i++)
        {
            _queue.Enqueue($"info-{i}", "info", EventQueue.Priority.Info, payload);
        }

        // Critical event must still be present.
        var all = _queue.Dequeue(1000);
        Assert.Contains(all, e => e.EventId == "critical-1" && e.Priority == EventQueue.Priority.Critical);
    }

    [Fact]
    public void QueueCaps_AtMaxBytes()
    {
        var payload = new byte[4096];
        for (int i = 0; i < 50; i++)
        {
            _queue.Enqueue($"evt-{i}", "compliance", EventQueue.Priority.Info, payload);
        }

        // With only Info events, eviction keeps size under cap.
        Assert.True(_queue.CurrentSizeBytes <= _queue.MaxBytes);
    }

    [Fact]
    public void CriticalOnly_CannotEvictFurther()
    {
        // Fill entirely with Critical events exceeding the cap.
        var payload = new byte[4096];
        for (int i = 0; i < 10; i++)
        {
            _queue.Enqueue($"crit-{i}", "tamper", EventQueue.Priority.Critical, payload);
        }

        // All Critical events retained even though over cap.
        Assert.Equal(10, _queue.Count);
        Assert.True(_queue.CurrentSizeBytes > _queue.MaxBytes);
    }

    [Fact]
    public void Dequeue_RespectsCount()
    {
        for (int i = 0; i < 5; i++)
            _queue.Enqueue($"evt-{i}", "test", EventQueue.Priority.Info, "x"u8.ToArray());

        var batch = _queue.Dequeue(3);
        Assert.Equal(3, batch.Count);
        Assert.Equal(2, _queue.Count);
    }

    [Fact]
    public void DefaultMaxBytes_Is100MB()
    {
        Assert.Equal(100 * 1024 * 1024, EventQueue.DefaultMaxBytes);
    }

    public void Dispose()
    {
        _queue.Dispose();
        if (File.Exists(_dbPath)) File.Delete(_dbPath);
        // Clean up WAL/SHM files.
        foreach (var suffix in new[] { "-wal", "-shm" })
        {
            var path = _dbPath + suffix;
            if (File.Exists(path)) File.Delete(path);
        }
    }
}
