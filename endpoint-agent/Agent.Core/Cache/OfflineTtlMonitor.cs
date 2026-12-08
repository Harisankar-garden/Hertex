namespace EndpointAgent.Core.Cache;

/// <summary>
/// Tracks offline duration using a monotonic clock (GetTickCount64) anchored
/// to the last successful server sync. Wall-clock rollback cannot extend the
/// offline window. On TTL expiry, enforcement fails closed.
/// </summary>
public sealed class OfflineTtlMonitor
{
    /// <summary>Default offline TTL: 14 days.</summary>
    public static readonly TimeSpan DefaultTtl = TimeSpan.FromDays(14);

    /// <summary>Minimum configurable TTL: 1 day.</summary>
    public static readonly TimeSpan MinTtl = TimeSpan.FromDays(1);

    /// <summary>Maximum configurable TTL: 30 days.</summary>
    public static readonly TimeSpan MaxTtl = TimeSpan.FromDays(30);

    private readonly IMonotonicClock _clock;
    private readonly TimeSpan _ttl;
    private long _lastSyncTicks;
    private bool _hasSynced;

    public OfflineTtlMonitor(IMonotonicClock clock, TimeSpan? ttl = null)
    {
        _clock = clock ?? throw new ArgumentNullException(nameof(clock));
        _ttl = ttl ?? DefaultTtl;

        if (_ttl < MinTtl || _ttl > MaxTtl)
            throw new ArgumentOutOfRangeException(nameof(ttl), "TTL must be between 1 and 30 days.");
    }

    /// <summary>The configured offline TTL.</summary>
    public TimeSpan Ttl => _ttl;

    /// <summary>Whether the device has ever synced with the server.</summary>
    public bool HasSynced => _hasSynced;

    /// <summary>
    /// Records a successful server sync. Resets the offline timer anchor to
    /// the current monotonic tick count.
    /// </summary>
    public void RecordSync()
    {
        _lastSyncTicks = _clock.ElapsedMilliseconds;
        _hasSynced = true;
    }

    /// <summary>
    /// Returns the elapsed offline duration since the last sync.
    /// Returns TimeSpan.Zero if no sync has occurred yet.
    /// </summary>
    public TimeSpan OfflineDuration
    {
        get
        {
            if (!_hasSynced) return TimeSpan.Zero;
            var elapsed = _clock.ElapsedMilliseconds - _lastSyncTicks;
            return TimeSpan.FromMilliseconds(Math.Max(0, elapsed));
        }
    }

    /// <summary>
    /// Whether the offline TTL has expired. When true, enforcement must
    /// fail closed (retain all active blocks, reject new allowances).
    /// </summary>
    public bool IsExpired => _hasSynced && OfflineDuration >= _ttl;

    /// <summary>
    /// Whether enforcement should fail closed. True when TTL expired.
    /// A device that has never synced is NOT expired (it enforces the
    /// last-known policy or a restrictive default).
    /// </summary>
    public bool ShouldFailClosed => IsExpired;
}
