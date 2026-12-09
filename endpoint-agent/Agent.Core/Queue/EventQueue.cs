using Microsoft.Data.Sqlite;

namespace EndpointAgent.Core.Queue;

/// <summary>
/// SQLite WAL-mode bounded event queue for offline telemetry. Hard cap at
/// 100 MB with priority retention: Critical tamper/security alerts are never
/// evicted by lower-priority events.
/// </summary>
public sealed class EventQueue : IDisposable
{
    /// <summary>Default hard cap: 100 MB.</summary>
    public const long DefaultMaxBytes = 100 * 1024 * 1024;

    private readonly SqliteConnection _db;
    private readonly long _maxBytes;

    // A SqliteConnection is not thread-safe. The service records events from
    // the policy-stream callback while the flush loop drains the queue on a
    // background task, so every access is serialised through this gate.
    private readonly object _gate = new();
    private bool _disposed;

    public EventQueue(string databasePath, long? maxBytes = null)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(databasePath);
        _maxBytes = maxBytes ?? DefaultMaxBytes;

        var dir = Path.GetDirectoryName(databasePath);
        if (!string.IsNullOrEmpty(dir)) Directory.CreateDirectory(dir);

        // Pooling is disabled deliberately. The agent keeps one long-lived
        // connection, and a pooled connection survives Dispose and keeps the
        // database file handle open, so on Windows the file cannot be deleted
        // or replaced after the queue is disposed.
        _db = new SqliteConnection($"Data Source={databasePath};Pooling=False");
        _db.Open();

        using var pragma = _db.CreateCommand();
        pragma.CommandText = "PRAGMA journal_mode=WAL; PRAGMA synchronous=NORMAL;";
        pragma.ExecuteNonQuery();

        using var create = _db.CreateCommand();
        create.CommandText = """
            CREATE TABLE IF NOT EXISTS events (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                event_id TEXT NOT NULL,
                event_type TEXT NOT NULL,
                priority INTEGER NOT NULL DEFAULT 0,
                payload BLOB NOT NULL,
                created_at TEXT NOT NULL DEFAULT (datetime('now')),
                size_bytes INTEGER NOT NULL
            );
            CREATE INDEX IF NOT EXISTS idx_events_priority ON events(priority DESC, id ASC);
            """;
        create.ExecuteNonQuery();
    }

    /// <summary>Event priority levels.</summary>
    public enum Priority
    {
        /// <summary>Informational logs — evicted first under pressure.</summary>
        Info = 0,
        /// <summary>Warning events.</summary>
        Warning = 1,
        /// <summary>Security alerts.</summary>
        Alert = 2,
        /// <summary>Critical tamper/security events — never evicted.</summary>
        Critical = 3,
    }

    /// <summary>
    /// Enqueues an event. If the queue exceeds the size cap, evicts the
    /// lowest-priority oldest events first. Critical events are never evicted.
    /// </summary>
    public void Enqueue(string eventId, string eventType, Priority priority, byte[] payload)
    {
        ObjectDisposedException.ThrowIf(_disposed, this);
        ArgumentException.ThrowIfNullOrWhiteSpace(eventId);
        ArgumentException.ThrowIfNullOrWhiteSpace(eventType);
        ArgumentNullException.ThrowIfNull(payload);

        var size = payload.Length + eventId.Length + eventType.Length + 64; // overhead estimate

        lock (_gate)
        {
            ObjectDisposedException.ThrowIf(_disposed, this);

            using var insert = _db.CreateCommand();
            insert.CommandText = """
                INSERT INTO events (event_id, event_type, priority, payload, size_bytes)
                VALUES ($id, $type, $priority, $payload, $size)
                """;
            insert.Parameters.AddWithValue("$id", eventId);
            insert.Parameters.AddWithValue("$type", eventType);
            insert.Parameters.AddWithValue("$priority", (int)priority);
            insert.Parameters.AddWithValue("$payload", payload);
            insert.Parameters.AddWithValue("$size", size);
            insert.ExecuteNonQuery();

            EvictIfNeeded();
        }
    }

    /// <summary>Dequeues up to <paramref name="count"/> events (oldest first).</summary>
    public List<QueuedEvent> Dequeue(int count = 100)
    {
        ObjectDisposedException.ThrowIf(_disposed, this);
        var results = new List<QueuedEvent>();

        lock (_gate)
        {
            ObjectDisposedException.ThrowIf(_disposed, this);

            using var select = _db.CreateCommand();
            select.CommandText = "SELECT id, event_id, event_type, priority, payload FROM events ORDER BY id ASC LIMIT $limit";
            select.Parameters.AddWithValue("$limit", count);

            var ids = new List<long>();
            using (var reader = select.ExecuteReader())
            {
                while (reader.Read())
                {
                    ids.Add(reader.GetInt64(0));
                    results.Add(new QueuedEvent(
                        reader.GetString(1),
                        reader.GetString(2),
                        (Priority)reader.GetInt32(3),
                        (byte[])reader.GetValue(4)));
                }
            }

            if (ids.Count > 0)
            {
                using var delete = _db.CreateCommand();
                delete.CommandText = $"DELETE FROM events WHERE id IN ({string.Join(",", ids)})";
                delete.ExecuteNonQuery();
            }
        }

        return results;
    }

    /// <summary>Current total size of queued events in bytes (approximate).</summary>
    public long CurrentSizeBytes
    {
        get
        {
            lock (_gate)
            {
                ObjectDisposedException.ThrowIf(_disposed, this);
                using var cmd = _db.CreateCommand();
                cmd.CommandText = "SELECT COALESCE(SUM(size_bytes), 0) FROM events";
                return (long)cmd.ExecuteScalar()!;
            }
        }
    }

    /// <summary>Number of events currently queued.</summary>
    public long Count
    {
        get
        {
            lock (_gate)
            {
                ObjectDisposedException.ThrowIf(_disposed, this);
                using var cmd = _db.CreateCommand();
                cmd.CommandText = "SELECT COUNT(*) FROM events";
                return (long)cmd.ExecuteScalar()!;
            }
        }
    }

    /// <summary>The configured hard cap in bytes.</summary>
    public long MaxBytes => _maxBytes;

    private void EvictIfNeeded()
    {
        while (CurrentSizeBytes > _maxBytes)
        {
            // Evict the oldest lowest-priority event that is NOT Critical.
            using var cmd = _db.CreateCommand();
            cmd.CommandText = """
                DELETE FROM events WHERE id = (
                    SELECT id FROM events
                    WHERE priority < 3
                    ORDER BY priority ASC, id ASC
                    LIMIT 1
                )
                """;
            var affected = cmd.ExecuteNonQuery();
            if (affected == 0)
            {
                // Only Critical events remain — cannot evict further.
                break;
            }
        }
    }

    public void Dispose()
    {
        lock (_gate)
        {
            if (_disposed) return;
            _disposed = true;
            _db.Dispose();
        }
    }
}

/// <summary>A dequeued event ready for transmission.</summary>
public sealed record QueuedEvent(string EventId, string EventType, EventQueue.Priority Priority, byte[] Payload);
