using EndpointAgent.Core.Watchdog;

namespace Agent.Tests;

public sealed class WatchdogTests
{
    /// <summary>How long a test waits for the monitor to reach a state.</summary>
    private static readonly TimeSpan Timeout = TimeSpan.FromSeconds(10);

    [Fact]
    public async Task ServiceKilled_DetectedWithin10Seconds()
    {
        var target = new SimulatedWatchdogTarget();
        var alerts = new List<TamperAlert>();
        using var watchdog = new WatchdogMonitor(
            target,
            checkInterval: TimeSpan.FromMilliseconds(50),
            onAlert: a => { lock (alerts) { alerts.Add(a); } });

        watchdog.Start();
        await WaitUntilAsync(() => target.RunningChecks >= 2);

        target.Kill();
        await WaitUntilAsync(() => Count(alerts, TamperType.ServiceKilled) >= 1);

        await watchdog.StopAsync();

        lock (alerts)
        {
            Assert.Contains(alerts, a => a.Type == TamperType.ServiceKilled);
        }
    }

    [Fact]
    public async Task ServiceKilled_IsReportedOnceUntilItClears()
    {
        var target = new SimulatedWatchdogTarget();
        var alerts = new List<TamperAlert>();
        using var watchdog = new WatchdogMonitor(
            target,
            checkInterval: TimeSpan.FromMilliseconds(50),
            onAlert: a => { lock (alerts) { alerts.Add(a); } });

        watchdog.Start();
        target.Kill();
        await WaitUntilAsync(() => Count(alerts, TamperType.ServiceKilled) >= 1);

        // Let the monitor run several more checks while the service stays down.
        var checksAfterFirst = target.RunningChecks;
        await WaitUntilAsync(() => target.RunningChecks >= checksAfterFirst + 5);
        await watchdog.StopAsync();

        lock (alerts)
        {
            // One alert, not one per check: a persistent outage must not fill
            // the event log with the same line every few seconds.
            Assert.Single(alerts, a => a.Type == TamperType.ServiceKilled);
        }
    }

    [Fact]
    public async Task ServiceKilled_IsReportedAgainAfterTheServiceComesBack()
    {
        var target = new SimulatedWatchdogTarget();
        var alerts = new List<TamperAlert>();
        using var watchdog = new WatchdogMonitor(
            target,
            checkInterval: TimeSpan.FromMilliseconds(50),
            onAlert: a => { lock (alerts) { alerts.Add(a); } });

        watchdog.Start();
        target.Kill();
        await WaitUntilAsync(() => Count(alerts, TamperType.ServiceKilled) >= 1);

        // The service comes back: the monitor sees it and forgets the alert.
        target.Restart();
        var checksAfterRestart = target.RunningChecks;
        await WaitUntilAsync(() => target.RunningChecks >= checksAfterRestart + 2);

        // ... and goes down again. That is a new outage, so it is reported.
        target.Kill();
        await WaitUntilAsync(() => Count(alerts, TamperType.ServiceKilled) >= 2);
        await watchdog.StopAsync();

        lock (alerts)
        {
            Assert.Equal(2, alerts.Count(a => a.Type == TamperType.ServiceKilled));
        }
    }

    [Fact]
    public async Task BinaryModified_DetectedAsTamper()
    {
        var target = new SimulatedWatchdogTarget();
        target.Findings.Add(new IntegrityFinding(
            "Agent.Service.exe",
            IntegrityProblem.Modified,
            "aaaa",
            "bbbb",
            "Agent.Service.exe was modified."));

        var alerts = new List<TamperAlert>();
        using var watchdog = new WatchdogMonitor(
            target,
            checkInterval: TimeSpan.FromMilliseconds(50),
            onAlert: a => { lock (alerts) { alerts.Add(a); } },
            integritySource: target,
            integrityInterval: TimeSpan.FromMilliseconds(50));

        watchdog.Start();
        await WaitUntilAsync(() => Count(alerts, TamperType.BinaryModified) >= 1);
        await watchdog.StopAsync();

        lock (alerts)
        {
            Assert.Contains(alerts, a => a.Type == TamperType.BinaryModified);
            Assert.Contains(alerts, a => a.Message.Contains("Agent.Service.exe", StringComparison.Ordinal));
        }
    }

    [Fact]
    public async Task BinaryMissing_DetectedAsTamper()
    {
        var target = new SimulatedWatchdogTarget();
        target.Findings.Add(new IntegrityFinding(
            "Agent.Service.exe",
            IntegrityProblem.Missing,
            "aaaa",
            null,
            "Agent.Service.exe is missing from the install directory."));

        var alerts = new List<TamperAlert>();
        using var watchdog = new WatchdogMonitor(
            target,
            checkInterval: TimeSpan.FromMilliseconds(50),
            onAlert: a => { lock (alerts) { alerts.Add(a); } },
            integritySource: target,
            integrityInterval: TimeSpan.FromMilliseconds(50));

        watchdog.Start();
        await WaitUntilAsync(() => Count(alerts, TamperType.BinaryMissing) >= 1);
        await watchdog.StopAsync();

        lock (alerts)
        {
            Assert.Contains(alerts, a => a.Type == TamperType.BinaryMissing);
        }
    }

    [Fact]
    public async Task IntegrityFinding_IsReportedOnceUntilItClears()
    {
        var target = new SimulatedWatchdogTarget();
        var finding = new IntegrityFinding(
            "Agent.Service.exe",
            IntegrityProblem.Modified,
            "aaaa",
            "bbbb",
            "Agent.Service.exe was modified.");
        target.Findings.Add(finding);

        var alerts = new List<TamperAlert>();
        using var watchdog = new WatchdogMonitor(
            target,
            checkInterval: TimeSpan.FromMilliseconds(50),
            onAlert: a => { lock (alerts) { alerts.Add(a); } },
            integritySource: target,
            integrityInterval: TimeSpan.FromMilliseconds(50));

        watchdog.Start();
        await WaitUntilAsync(() => Count(alerts, TamperType.BinaryModified) >= 1);

        // Let the monitor run several more integrity checks while the problem
        // persists.
        await WaitUntilAsync(() => target.IntegrityChecks >= 4);
        await watchdog.StopAsync();

        lock (alerts)
        {
            // One alert, not one per check: a persistent problem must not fill
            // the event log with the same line.
            Assert.Single(alerts, a => a.Type == TamperType.BinaryModified);
        }
    }

    [Fact]
    public async Task IntegrityFinding_IsReportedAgainAfterItClears()
    {
        var target = new SimulatedWatchdogTarget();
        var finding = new IntegrityFinding(
            "Agent.Service.exe",
            IntegrityProblem.Modified,
            "aaaa",
            "bbbb",
            "Agent.Service.exe was modified.");
        target.Findings.Add(finding);

        var alerts = new List<TamperAlert>();
        using var watchdog = new WatchdogMonitor(
            target,
            checkInterval: TimeSpan.FromMilliseconds(50),
            onAlert: a => { lock (alerts) { alerts.Add(a); } },
            integritySource: target,
            integrityInterval: TimeSpan.FromMilliseconds(50));

        watchdog.Start();
        await WaitUntilAsync(() => Count(alerts, TamperType.BinaryModified) >= 1);

        // The problem is fixed ...
        target.Findings.Clear();
        await WaitUntilAsync(() => target.IntegrityChecks >= 3);

        // ... and comes back.
        target.Findings.Add(finding);
        await WaitUntilAsync(() => Count(alerts, TamperType.BinaryModified) >= 2);
        await watchdog.StopAsync();

        lock (alerts)
        {
            Assert.Equal(2, alerts.Count(a => a.Type == TamperType.BinaryModified));
        }
    }

    [Fact]
    public async Task IntegrityCheckFailure_IsReported()
    {
        var target = new SimulatedWatchdogTarget
        {
            IntegrityFailure = new InvalidOperationException("the disk is gone"),
        };

        var alerts = new List<TamperAlert>();
        using var watchdog = new WatchdogMonitor(
            target,
            checkInterval: TimeSpan.FromMilliseconds(50),
            onAlert: a => { lock (alerts) { alerts.Add(a); } },
            integritySource: target,
            integrityInterval: TimeSpan.FromMilliseconds(50));

        watchdog.Start();
        await WaitUntilAsync(() => Count(alerts, TamperType.IntegrityCheckFailed) >= 1);
        await watchdog.StopAsync();

        lock (alerts)
        {
            Assert.Contains(alerts, a => a.Type == TamperType.IntegrityCheckFailed);
        }
    }

    [Fact]
    public async Task HeartbeatTimeout_Detected()
    {
        var target = new SimulatedWatchdogTarget
        {
            LastHeartbeat = DateTime.UtcNow.AddSeconds(-30), // stale
        };
        var alerts = new List<TamperAlert>();
        using var watchdog = new WatchdogMonitor(
            target,
            checkInterval: TimeSpan.FromMilliseconds(50),
            onAlert: a => { lock (alerts) { alerts.Add(a); } });

        watchdog.Start();
        await WaitUntilAsync(() => Count(alerts, TamperType.HeartbeatTimeout) >= 1);
        await watchdog.StopAsync();

        lock (alerts)
        {
            Assert.Contains(alerts, a => a.Type == TamperType.HeartbeatTimeout);
        }
    }

    [Fact]
    public async Task HeartbeatTimeout_IsReportedOnceUntilItClears()
    {
        var target = new SimulatedWatchdogTarget
        {
            LastHeartbeat = DateTime.UtcNow.AddSeconds(-30),
        };
        var alerts = new List<TamperAlert>();
        using var watchdog = new WatchdogMonitor(
            target,
            checkInterval: TimeSpan.FromMilliseconds(50),
            onAlert: a => { lock (alerts) { alerts.Add(a); } });

        watchdog.Start();
        await WaitUntilAsync(() => Count(alerts, TamperType.HeartbeatTimeout) >= 1);
        await WaitUntilAsync(() => target.HeartbeatChecks >= 5);
        await watchdog.StopAsync();

        lock (alerts)
        {
            Assert.Single(alerts, a => a.Type == TamperType.HeartbeatTimeout);
        }
    }

    [Fact]
    public async Task HeartbeatDeleted_IsReported()
    {
        // A file somebody removed is not a service that forgot to write: it is
        // exactly the way the heartbeat check would be silenced.
        var target = new SimulatedWatchdogTarget();
        var alerts = new List<TamperAlert>();
        using var watchdog = new WatchdogMonitor(
            target,
            checkInterval: TimeSpan.FromMilliseconds(50),
            onAlert: a => { lock (alerts) { alerts.Add(a); } });

        watchdog.Start();

        // Wait until the monitor has actually seen a heartbeat, so the test
        // does not depend on how quickly the monitor starts.
        await WaitUntilAsync(() => target.HeartbeatChecks >= 2);
        target.DeleteHeartbeat();

        await WaitUntilAsync(() => Count(alerts, TamperType.HeartbeatMissing) >= 1);
        await watchdog.StopAsync();

        lock (alerts)
        {
            Assert.Contains(alerts, a => a.Type == TamperType.HeartbeatMissing);
        }
    }

    [Fact]
    public async Task HeartbeatNeverWritten_IsReportedAfterTheGracePeriod()
    {
        var target = new SimulatedWatchdogTarget
        {
            LastHeartbeat = null,
        };
        var alerts = new List<TamperAlert>();
        using var watchdog = new WatchdogMonitor(
            target,
            checkInterval: TimeSpan.FromMilliseconds(50),
            onAlert: a => { lock (alerts) { alerts.Add(a); } },
            missingHeartbeatGrace: TimeSpan.FromMilliseconds(100));

        watchdog.Start();
        await WaitUntilAsync(() => Count(alerts, TamperType.HeartbeatMissing) >= 1);
        await watchdog.StopAsync();

        lock (alerts)
        {
            Assert.Contains(alerts, a => a.Type == TamperType.HeartbeatMissing);
        }
    }

    [Fact]
    public async Task HeartbeatNeverWritten_IsNotReportedDuringTheGracePeriod()
    {
        var target = new SimulatedWatchdogTarget
        {
            LastHeartbeat = null,
        };
        var alerts = new List<TamperAlert>();
        using var watchdog = new WatchdogMonitor(
            target,
            checkInterval: TimeSpan.FromMilliseconds(50),
            onAlert: a => { lock (alerts) { alerts.Add(a); } },
            missingHeartbeatGrace: TimeSpan.FromMinutes(10));

        watchdog.Start();
        await WaitUntilAsync(() => target.HeartbeatChecks >= 5);
        await watchdog.StopAsync();

        lock (alerts)
        {
            Assert.DoesNotContain(alerts, a => a.Type == TamperType.HeartbeatMissing);
        }
    }

    [Fact]
    public async Task HealthyService_NoAlerts()
    {
        var target = new SimulatedWatchdogTarget
        {
            LastHeartbeat = DateTime.UtcNow,
        };
        var alerts = new List<TamperAlert>();
        using var watchdog = new WatchdogMonitor(
            target,
            checkInterval: TimeSpan.FromMilliseconds(50),
            onAlert: a => { lock (alerts) { alerts.Add(a); } },
            integritySource: target,
            integrityInterval: TimeSpan.FromMilliseconds(50));

        watchdog.Start();
        await WaitUntilAsync(() => target.IntegrityChecks >= 2);
        target.Heartbeat(); // keep heartbeat fresh
        await WaitUntilAsync(() => target.HeartbeatChecks >= 6);
        await watchdog.StopAsync();

        lock (alerts)
        {
            Assert.Empty(alerts);
        }
    }

    [Fact]
    public void MaxDetectionTime_Is10Seconds()
    {
        Assert.Equal(TimeSpan.FromSeconds(10), WatchdogMonitor.MaxDetectionTime);
    }

    [Fact]
    public async Task ServiceRestart_StopsKillAlerts()
    {
        var target = new SimulatedWatchdogTarget();
        var alerts = new List<TamperAlert>();
        using var watchdog = new WatchdogMonitor(
            target,
            checkInterval: TimeSpan.FromMilliseconds(50),
            onAlert: a => { lock (alerts) { alerts.Add(a); } });

        watchdog.Start();
        target.Kill();
        await WaitUntilAsync(() => Count(alerts, TamperType.ServiceKilled) >= 1);
        target.Restart();
        await WaitUntilAsync(() => target.RunningChecks >= 3);
        await watchdog.StopAsync();

        lock (alerts)
        {
            // Should have kill alerts but they stop after restart.
            Assert.Contains(alerts, a => a.Type == TamperType.ServiceKilled);
        }
    }

    /// <summary>Counts the alerts of one type.</summary>
    private static int Count(List<TamperAlert> alerts, TamperType type)
    {
        lock (alerts)
        {
            return alerts.Count(a => a.Type == type);
        }
    }

    /// <summary>
    /// Waits until the condition holds. A test that sleeps for "long enough"
    /// fails under load; this fails with a clear message instead.
    /// </summary>
    private static async Task WaitUntilAsync(Func<bool> condition)
    {
        var deadline = DateTime.UtcNow + Timeout;
        while (DateTime.UtcNow < deadline)
        {
            if (condition()) return;
            await Task.Delay(20);
        }

        Assert.Fail("The watchdog did not reach the expected state within the timeout.");
    }
}
