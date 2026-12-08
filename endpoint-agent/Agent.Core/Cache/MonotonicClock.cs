namespace EndpointAgent.Core.Cache;

/// <summary>
/// Abstraction over the OS monotonic clock. On Windows this wraps
/// GetTickCount64 (milliseconds since boot, unaffected by wall-clock changes).
/// For testing, a controllable fake is provided.
/// </summary>
public interface IMonotonicClock
{
    /// <summary>Milliseconds elapsed since an arbitrary fixed point (boot).</summary>
    long ElapsedMilliseconds { get; }
}

/// <summary>
/// Production monotonic clock using Environment.TickCount64 (.NET 8),
/// which maps to GetTickCount64 on Windows and clock_gettime(CLOCK_MONOTONIC)
/// on Linux. Unaffected by system clock adjustments.
/// </summary>
public sealed class SystemMonotonicClock : IMonotonicClock
{
    public long ElapsedMilliseconds => Environment.TickCount64;
}

/// <summary>
/// Controllable fake clock for unit tests. Allows simulating time passage
/// and clock rollback scenarios.
/// </summary>
public sealed class FakeMonotonicClock : IMonotonicClock
{
    private long _ticks;

    public FakeMonotonicClock(long initialTicks = 0) => _ticks = initialTicks;

    public long ElapsedMilliseconds => _ticks;

    /// <summary>Advance the monotonic clock by the given milliseconds.</summary>
    public void Advance(long milliseconds)
    {
        if (milliseconds < 0)
            throw new ArgumentOutOfRangeException(nameof(milliseconds), "Monotonic clock cannot go backwards.");
        _ticks += milliseconds;
    }

    /// <summary>Set the clock to an absolute value (for test setup).</summary>
    public void Set(long ticks) => _ticks = ticks;
}
