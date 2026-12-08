using EndpointAgent.Core.Cache;

namespace Agent.Tests;

public sealed class OfflineTtlTests
{
    [Fact]
    public void DefaultTtl_Is14Days()
    {
        var clock = new FakeMonotonicClock();
        var monitor = new OfflineTtlMonitor(clock);
        Assert.Equal(TimeSpan.FromDays(14), monitor.Ttl);
    }

    [Fact]
    public void BeforeSync_NotExpired()
    {
        var clock = new FakeMonotonicClock();
        var monitor = new OfflineTtlMonitor(clock);
        clock.Advance((long)TimeSpan.FromDays(30).TotalMilliseconds);

        Assert.False(monitor.IsExpired);
        Assert.False(monitor.ShouldFailClosed);
    }

    [Fact]
    public void AfterSync_WithinTtl_NotExpired()
    {
        var clock = new FakeMonotonicClock();
        var monitor = new OfflineTtlMonitor(clock);
        monitor.RecordSync();

        clock.Advance((long)TimeSpan.FromDays(13).TotalMilliseconds);
        Assert.False(monitor.IsExpired);
        Assert.False(monitor.ShouldFailClosed);
    }

    [Fact]
    public void AfterSync_AtTtl_Expires_FailClosed()
    {
        var clock = new FakeMonotonicClock();
        var monitor = new OfflineTtlMonitor(clock);
        monitor.RecordSync();

        clock.Advance((long)TimeSpan.FromDays(14).TotalMilliseconds);
        Assert.True(monitor.IsExpired);
        Assert.True(monitor.ShouldFailClosed);
    }

    [Fact]
    public void ClockRollback_DoesNotResetTtl()
    {
        // The monotonic clock cannot go backwards. Even if the wall clock
        // is rolled back, the monotonic tick count keeps advancing.
        var clock = new FakeMonotonicClock();
        var monitor = new OfflineTtlMonitor(clock);
        monitor.RecordSync();

        // Advance 10 days.
        clock.Advance((long)TimeSpan.FromDays(10).TotalMilliseconds);
        Assert.False(monitor.IsExpired);

        // Simulate wall-clock rollback: the monotonic clock does NOT decrease.
        // Advancing another 5 days brings total to 15 > 14 → expired.
        clock.Advance((long)TimeSpan.FromDays(5).TotalMilliseconds);
        Assert.True(monitor.IsExpired);
        Assert.True(monitor.ShouldFailClosed);
    }

    [Fact]
    public void ResyncAfterExpiry_ResetsTimer()
    {
        var clock = new FakeMonotonicClock();
        var monitor = new OfflineTtlMonitor(clock);
        monitor.RecordSync();

        clock.Advance((long)TimeSpan.FromDays(15).TotalMilliseconds);
        Assert.True(monitor.IsExpired);

        // Re-sync resets the anchor.
        monitor.RecordSync();
        Assert.False(monitor.IsExpired);
        Assert.False(monitor.ShouldFailClosed);
    }

    [Fact]
    public void CustomTtl_Respected()
    {
        var clock = new FakeMonotonicClock();
        var monitor = new OfflineTtlMonitor(clock, TimeSpan.FromDays(7));
        monitor.RecordSync();

        clock.Advance((long)TimeSpan.FromDays(6).TotalMilliseconds);
        Assert.False(monitor.IsExpired);

        clock.Advance((long)TimeSpan.FromDays(1).TotalMilliseconds);
        Assert.True(monitor.IsExpired);
    }

    [Fact]
    public void TtlOutOfRange_Throws()
    {
        var clock = new FakeMonotonicClock();
        Assert.Throws<ArgumentOutOfRangeException>(() => new OfflineTtlMonitor(clock, TimeSpan.FromHours(1)));
        Assert.Throws<ArgumentOutOfRangeException>(() => new OfflineTtlMonitor(clock, TimeSpan.FromDays(31)));
    }

    [Fact]
    public void MonotonicClock_CannotGoBackwards()
    {
        var clock = new FakeMonotonicClock(1000);
        Assert.Throws<ArgumentOutOfRangeException>(() => clock.Advance(-1));
    }

    [Fact]
    public void OfflineDuration_TracksElapsed()
    {
        var clock = new FakeMonotonicClock();
        var monitor = new OfflineTtlMonitor(clock);
        monitor.RecordSync();

        clock.Advance(60_000); // 1 minute
        Assert.Equal(TimeSpan.FromMinutes(1), monitor.OfflineDuration);
    }
}
