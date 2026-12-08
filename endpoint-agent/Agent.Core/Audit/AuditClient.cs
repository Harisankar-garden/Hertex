using System.Text.Json;
using EndpointAgent.Core.Queue;

namespace EndpointAgent.Core.Audit;

/// <summary>Batching and retry configuration for <see cref="AuditClient"/>.</summary>
public sealed class AuditClientOptions
{
    /// <summary>Maximum events drained from the queue per flush.</summary>
    public int BatchSize { get; set; } = 100;

    /// <summary>How often the background loop attempts a flush.</summary>
    public TimeSpan FlushInterval { get; set; } = TimeSpan.FromSeconds(15);
}

/// <summary>
/// Buffers audit events in a bounded SQLite queue and delivers them to the
/// control plane.
///
/// Delivery is **at-least-once**: events are drained from the queue, submitted
/// in order, and re-queued from the first failure onward. The server treats
/// <c>event_id</c> as the identity of a record, so a retry cannot create a
/// duplicate logical event. When the control plane is unreachable the queue
/// grows and is drained on the next successful flush — the agent never blocks
/// enforcement on telemetry.
/// </summary>
public sealed class AuditClient : IDisposable
{
    private readonly EventQueue _queue;
    private readonly IAuditSink _sink;
    private readonly AuditClientOptions _options;
    private readonly SemaphoreSlim _flushGate = new(1, 1);

    private long _dropped;
    private long _submitted;
    private bool _disposed;

    public AuditClient(EventQueue queue, IAuditSink sink, AuditClientOptions? options = null)
    {
        _queue = queue ?? throw new ArgumentNullException(nameof(queue));
        _sink = sink ?? throw new ArgumentNullException(nameof(sink));
        _options = options ?? new AuditClientOptions();

        if (_options.BatchSize <= 0)
        {
            throw new ArgumentOutOfRangeException(nameof(options), "BatchSize must be positive.");
        }

        if (_options.FlushInterval <= TimeSpan.Zero)
        {
            throw new ArgumentOutOfRangeException(nameof(options), "FlushInterval must be positive.");
        }
    }

    /// <summary>Events still waiting in the offline queue.</summary>
    public long PendingCount => _queue.Count;

    /// <summary>Events successfully accepted by the control plane.</summary>
    public long SubmittedCount => Interlocked.Read(ref _submitted);

    /// <summary>Events discarded because the queue could not accept them.</summary>
    public long DroppedCount => Interlocked.Read(ref _dropped);

    /// <summary>
    /// Records an event. Never throws and never blocks enforcement: a queue
    /// failure increments <see cref="DroppedCount"/> instead.
    /// </summary>
    public void Record(AuditEvent auditEvent)
    {
        ArgumentNullException.ThrowIfNull(auditEvent);
        ObjectDisposedException.ThrowIf(_disposed, this);

        try
        {
            _queue.Enqueue(
                auditEvent.EventId,
                auditEvent.EventType,
                PriorityFor(auditEvent.EventType),
                auditEvent.ToPayloadJson());
        }
        catch (Exception ex) when (
            ex is Microsoft.Data.Sqlite.SqliteException
            or ObjectDisposedException
            or InvalidOperationException)
        {
            Interlocked.Increment(ref _dropped);
        }
    }

    /// <summary>
    /// Drains one batch. Returns false when delivery failed, leaving the
    /// remaining events queued for the next attempt.
    /// </summary>
    public async Task<bool> FlushAsync(CancellationToken cancellationToken = default)
    {
        ObjectDisposedException.ThrowIf(_disposed, this);

        await _flushGate.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            var batch = _queue.Dequeue(_options.BatchSize);
            if (batch.Count == 0)
            {
                return true;
            }

            var records = new List<AuditEvent>(batch.Count);
            foreach (var queued in batch)
            {
                try
                {
                    records.Add(AuditEvent.FromPayloadJson(queued.Payload));
                }
                catch (JsonException)
                {
                    // Corrupt row: drop it rather than wedging the queue.
                    Interlocked.Increment(ref _dropped);
                }
            }

            for (var index = 0; index < records.Count; index++)
            {
                if (cancellationToken.IsCancellationRequested)
                {
                    Requeue(records, index);
                    cancellationToken.ThrowIfCancellationRequested();
                }

                try
                {
                    if (await _sink.SubmitAsync(records[index], cancellationToken).ConfigureAwait(false))
                    {
                        Interlocked.Increment(ref _submitted);
                        continue;
                    }
                }
                catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
                {
                    Requeue(records, index);
                    throw;
                }
                catch (Exception)
                {
                    // Recoverable transport failure — retry the whole tail.
                }

                Requeue(records, index);
                return false;
            }

            return true;
        }
        finally
        {
            _flushGate.Release();
        }
    }

    /// <summary>Runs the flush loop until cancelled.</summary>
    public async Task RunAsync(CancellationToken cancellationToken)
    {
        while (!cancellationToken.IsCancellationRequested)
        {
            try
            {
                await FlushAsync(cancellationToken).ConfigureAwait(false);
            }
            catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
            {
                break;
            }
            catch (Exception)
            {
                // Never let telemetry kill the service loop.
            }

            try
            {
                await Task.Delay(_options.FlushInterval, cancellationToken).ConfigureAwait(false);
            }
            catch (OperationCanceledException)
            {
                break;
            }
        }
    }

    /// <summary>
    /// Maps an event type to a retention priority. Security-relevant events
    /// survive eviction longer than routine lifecycle events.
    /// </summary>
    public static EventQueue.Priority PriorityFor(string eventType)
    {
        var type = eventType.ToLowerInvariant();

        if (type.Contains("tamper", StringComparison.Ordinal) ||
            type.Contains("integrity", StringComparison.Ordinal))
        {
            return EventQueue.Priority.Critical;
        }

        if (type.Contains("blocked", StringComparison.Ordinal) ||
            type.Contains("denied", StringComparison.Ordinal) ||
            type.Contains("violation", StringComparison.Ordinal) ||
            type.Contains("rejected", StringComparison.Ordinal) ||
            type.Contains("failed", StringComparison.Ordinal))
        {
            return EventQueue.Priority.Warning;
        }

        return EventQueue.Priority.Info;
    }

    private void Requeue(IReadOnlyList<AuditEvent> records, int from)
    {
        for (var index = from; index < records.Count; index++)
        {
            Record(records[index]);
        }
    }

    public void Dispose()
    {
        if (_disposed)
        {
            return;
        }

        _disposed = true;
        _flushGate.Dispose();
        _queue.Dispose();
    }
}
