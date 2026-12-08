namespace EndpointAgent.Core.Watchdog;

/// <summary>
/// Independent watchdog that monitors the Agent.Service process.
///
/// Detects: service kill (< 10s), a stale heartbeat (the process is alive but
/// not doing its job), a heartbeat that disappeared, and a binary that was
/// replaced on disk (tamper). Emits tamper alerts independently of the main
/// agent.
///
/// In production this runs as a separate Windows service with SCM recovery
/// (sc failure EndpointAgent.Watchdog reset= 86400 actions= restart/5000).
/// </summary>
public sealed class WatchdogMonitor : IDisposable
{
    /// <summary>Maximum time to detect a service kill.</summary>
    public static readonly TimeSpan MaxDetectionTime = TimeSpan.FromSeconds(10);

    /// <summary>
    /// How long the watchdog waits for the first heartbeat before it complains
    /// about a missing one. The service writes the heartbeat as soon as its
    /// host starts, but SCM can report the service as running a moment before
    /// that happens, and a freshly installed agent needs a moment to enroll.
    /// </summary>
    public static readonly TimeSpan MissingHeartbeatGrace = TimeSpan.FromSeconds(30);

    private readonly IWatchdogTarget _target;
    private readonly TimeSpan _checkInterval;
    private readonly Action<TamperAlert>? _onAlert;
    private readonly IIntegritySource? _integritySource;
    private readonly TimeSpan _integrityInterval;
    private readonly TimeSpan _missingHeartbeatGrace;
    private CancellationTokenSource? _cts;
    private Task? _monitorTask;
    private bool _disposed;

    /// <summary>Creates the monitor.</summary>
    /// <param name="target">The supervised service.</param>
    /// <param name="checkInterval">How often liveness and heartbeat are checked.</param>
    /// <param name="onAlert">Called for every alert the monitor raises.</param>
    /// <param name="integritySource">
    /// Optional source of file-integrity findings. Hashing the installed
    /// binaries is expensive, so it runs on its own, much slower, cadence.
    /// </param>
    /// <param name="integrityInterval">How often the integrity check runs.</param>
    /// <param name="missingHeartbeatGrace">
    /// How long the watchdog waits for the first heartbeat before it reports a
    /// missing one.
    /// </param>
    public WatchdogMonitor(
        IWatchdogTarget target,
        TimeSpan? checkInterval = null,
        Action<TamperAlert>? onAlert = null,
        IIntegritySource? integritySource = null,
        TimeSpan? integrityInterval = null,
        TimeSpan? missingHeartbeatGrace = null)
    {
        _target = target ?? throw new ArgumentNullException(nameof(target));
        _checkInterval = checkInterval ?? TimeSpan.FromSeconds(2);
        _onAlert = onAlert;
        _integritySource = integritySource;
        _integrityInterval = integrityInterval ?? TimeSpan.FromMinutes(5);
        _missingHeartbeatGrace = missingHeartbeatGrace ?? MissingHeartbeatGrace;
    }

    /// <summary>Whether the monitored service is currently running.</summary>
    public bool IsServiceRunning => _target.IsRunning;

    /// <summary>Starts the watchdog monitoring loop.</summary>
    public void Start()
    {
        ObjectDisposedException.ThrowIf(_disposed, this);
        if (_monitorTask is not null) return;
        _cts = new CancellationTokenSource();
        _monitorTask = MonitorLoopAsync(_cts.Token);
    }

    /// <summary>Stops the watchdog.</summary>
    public async Task StopAsync()
    {
        if (_cts is null) return;
        await _cts.CancelAsync();
        if (_monitorTask is not null)
        {
            try { await _monitorTask; }
            catch (OperationCanceledException) { }
        }
    }

    private async Task MonitorLoopAsync(CancellationToken ct)
    {
        // Alerts that were already reported. An alert is reported once, and
        // again only after it has cleared, so a persistent problem does not
        // fill the event log with the same line every few seconds.
        var reported = new HashSet<string>(StringComparer.Ordinal);

        // The integrity findings have their own set: a finding that clears is
        // forgotten, so it is reported again if it comes back.
        var reportedFindings = new HashSet<string>(StringComparer.Ordinal);

        var nextIntegrityCheck = DateTimeOffset.MinValue;
        DateTimeOffset? runningSince = null;
        var sawHeartbeat = false;

        while (!ct.IsCancellationRequested)
        {
            try { await Task.Delay(_checkInterval, ct); }
            catch (OperationCanceledException) { break; }

            // Check 1: Service process alive?
            if (!_target.IsRunning)
            {
                runningSince = null;
                EmitOnce(
                    reported,
                    "service-killed",
                    TamperType.ServiceKilled,
                    "Agent.Service process is not running");
                continue;
            }

            runningSince ??= DateTimeOffset.UtcNow;

            // The service is back: forget the kill alert so a later outage is
            // reported again.
            reported.Remove("service-killed");

            // Check 2: Heartbeat freshness. A service that is alive but has
            // stopped writing its heartbeat is wedged, not healthy.
            var lastHeartbeat = _target.LastHeartbeat;
            if (lastHeartbeat.HasValue)
            {
                sawHeartbeat = true;
                reported.Remove("heartbeat-missing");

                if (DateTime.UtcNow - lastHeartbeat.Value > MaxDetectionTime)
                {
                    EmitOnce(
                        reported,
                        "heartbeat-stale",
                        TamperType.HeartbeatTimeout,
                        $"Agent.Service heartbeat stale (> {MaxDetectionTime.TotalSeconds}s)");
                }
                else
                {
                    reported.Remove("heartbeat-stale");
                }
            }
            else if (sawHeartbeat)
            {
                // The heartbeat file was there and is gone now. That is not a
                // service that forgot to write: it is a file somebody removed,
                // and leaving it that way would silence the check above.
                EmitOnce(
                    reported,
                    "heartbeat-missing",
                    TamperType.HeartbeatMissing,
                    "The Agent.Service heartbeat file disappeared.");
            }
            else if (DateTimeOffset.UtcNow - runningSince.Value > _missingHeartbeatGrace)
            {
                // The service has been running for a while and has never
                // written a heartbeat.
                EmitOnce(
                    reported,
                    "heartbeat-missing",
                    TamperType.HeartbeatMissing,
                    "Agent.Service has not written a heartbeat.");
            }

            // Check 3: Binary integrity. This hashes the installed files, so it
            // runs on its own, slower, cadence.
            if (_integritySource is not null && DateTimeOffset.UtcNow >= nextIntegrityCheck)
            {
                nextIntegrityCheck = DateTimeOffset.UtcNow + _integrityInterval;
                CheckIntegrity(reportedFindings);
            }
        }
    }

    private void CheckIntegrity(HashSet<string> reported)
    {
        IReadOnlyList<IntegrityFinding> findings;
        try
        {
            findings = _integritySource!.CheckIntegrity();
        }
        catch (Exception ex)
        {
            EmitAlert(new TamperAlert(
                TamperType.IntegrityCheckFailed,
                $"The integrity check could not run: {ex.Message}",
                DateTime.UtcNow));
            return;
        }

        var current = new HashSet<string>(StringComparer.Ordinal);
        foreach (var finding in findings)
        {
            var key = FindingKey(finding);
            current.Add(key);
            if (reported.Add(key))
            {
                EmitAlert(new TamperAlert(
                    TamperTypeFor(finding),
                    finding.Message,
                    DateTime.UtcNow));
            }
        }

        // A finding that has cleared is forgotten, so it is reported again if
        // it comes back.
        reported.IntersectWith(current);
    }

    /// <summary>
    /// Raises an alert the first time the condition is seen. The same
    /// condition is not raised again until it has cleared.
    /// </summary>
    private void EmitOnce(
        HashSet<string> reported,
        string key,
        TamperType type,
        string message)
    {
        if (reported.Add(key))
        {
            EmitAlert(new TamperAlert(type, message, DateTime.UtcNow));
        }
    }

    private static string FindingKey(IntegrityFinding finding) =>
        $"{finding.FileName}|{finding.Problem}";

    private static TamperType TamperTypeFor(IntegrityFinding finding) => finding.Problem switch
    {
        IntegrityProblem.Missing => TamperType.BinaryMissing,
        IntegrityProblem.SizeMismatch => TamperType.BinarySizeMismatch,
        IntegrityProblem.Modified => TamperType.BinaryModified,
        IntegrityProblem.Unreadable => TamperType.BinaryUnreadable,
        _ => TamperType.IntegrityCheckFailed,
    };

    private void EmitAlert(TamperAlert alert) => _onAlert?.Invoke(alert);

    /// <inheritdoc />
    public void Dispose()
    {
        if (_disposed) return;
        _disposed = true;
        _cts?.Cancel();
        _cts?.Dispose();
    }
}

/// <summary>Abstraction over the monitored Agent.Service process.</summary>
public interface IWatchdogTarget
{
    /// <summary>Whether the service process is currently running.</summary>
    bool IsRunning { get; }

    /// <summary>
    /// Last heartbeat timestamp from the service, or null when there is no
    /// heartbeat to read (the file is missing or unreadable).
    /// </summary>
    DateTime? LastHeartbeat { get; }
}

/// <summary>
/// A source of file-integrity findings for the installed agent binaries.
/// </summary>
public interface IIntegritySource
{
    /// <summary>
    /// Checks the installed files and returns the problems found. An empty
    /// list means every file matches the hashes the installer pinned.
    /// </summary>
    IReadOnlyList<IntegrityFinding> CheckIntegrity();
}

/// <summary>Tamper alert types.</summary>
public enum TamperType
{
    /// <summary>The supervised service stopped.</summary>
    ServiceKilled,

    /// <summary>A monitored binary no longer hashes to the expected value.</summary>
    BinaryModified,

    /// <summary>The supervised service stopped writing its heartbeat.</summary>
    HeartbeatTimeout,

    /// <summary>
    /// The heartbeat file is gone, or was never written even though the
    /// service has been running for a while.
    /// </summary>
    HeartbeatMissing,

    /// <summary>A monitored binary is missing from the install directory.</summary>
    BinaryMissing,

    /// <summary>A monitored binary has a different size than expected.</summary>
    BinarySizeMismatch,

    /// <summary>A monitored binary could not be read.</summary>
    BinaryUnreadable,

    /// <summary>The integrity check itself failed.</summary>
    IntegrityCheckFailed,
}

/// <summary>A tamper alert emitted by the watchdog.</summary>
public sealed record TamperAlert(TamperType Type, string Message, DateTime DetectedAtUtc);

/// <summary>
/// Simulated watchdog target for testing. Allows controlling service state and
/// heartbeat to verify detection logic.
///
/// The read counters exist so a test can wait until the monitor has actually
/// observed a state, instead of guessing how long a sleep has to be. A test
/// that sleeps for "long enough" is a test that fails under load.
/// </summary>
public sealed class SimulatedWatchdogTarget : IWatchdogTarget, IIntegritySource
{
    private bool _isRunning = true;
    private DateTime? _lastHeartbeat = DateTime.UtcNow;

    /// <summary>Whether the simulated service is running.</summary>
    public bool IsRunning
    {
        get
        {
            RunningChecks++;
            return _isRunning;
        }
        set => _isRunning = value;
    }

    /// <summary>Last heartbeat the simulated service wrote.</summary>
    public DateTime? LastHeartbeat
    {
        get
        {
            HeartbeatChecks++;
            return _lastHeartbeat;
        }
        set => _lastHeartbeat = value;
    }

    /// <summary>How many times the monitor asked whether the service is running.</summary>
    public int RunningChecks { get; private set; }

    /// <summary>How many times the monitor read the heartbeat.</summary>
    public int HeartbeatChecks { get; private set; }

    /// <summary>The findings the simulated integrity source reports.</summary>
    public List<IntegrityFinding> Findings { get; } = [];

    /// <summary>Whether the integrity check throws instead of reporting.</summary>
    public Exception? IntegrityFailure { get; set; }

    /// <summary>How many times the integrity check ran.</summary>
    public int IntegrityChecks { get; private set; }

    /// <summary>Simulate killing the service.</summary>
    public void Kill() => IsRunning = false;

    /// <summary>Simulate restarting the service.</summary>
    public void Restart() => IsRunning = true;

    /// <summary>Send a heartbeat.</summary>
    public void Heartbeat() => LastHeartbeat = DateTime.UtcNow;

    /// <summary>Simulate the heartbeat file being deleted.</summary>
    public void DeleteHeartbeat() => LastHeartbeat = null;

    /// <inheritdoc />
    public IReadOnlyList<IntegrityFinding> CheckIntegrity()
    {
        IntegrityChecks++;
        if (IntegrityFailure is not null) throw IntegrityFailure;
        return Findings.ToList();
    }
}
