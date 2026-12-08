using System.ComponentModel;
using System.Runtime.Versioning;
using System.ServiceProcess;
using EndpointAgent.Core.Watchdog;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;

namespace EndpointAgent.Watchdog;

/// <summary>
/// Keeps the main agent service running and notices when it is tampered with.
///
/// SCM recovery already restarts the service after a crash, but a crash loop
/// can exhaust SCM's recovery window or leave a service that exited cleanly
/// stopped; this loop independently asks SCM to start it again.
///
/// On top of that it runs the watchdog monitor, which reports:
/// <list type="bullet">
///   <item><description>the service stopped,</description></item>
///   <item><description>the service stopped writing its heartbeat (it is alive but wedged), and</description></item>
///   <item><description>a monitored binary no longer matches the hash the installer pinned.</description></item>
/// </list>
///
/// The watchdog never inspects or mutates the agent's configuration, so a
/// compromise of the main service cannot use it to gain privileges.
/// </summary>
public sealed class WatchdogWorker : BackgroundService
{
    private static readonly TimeSpan CheckInterval = TimeSpan.FromSeconds(30);
    private static readonly TimeSpan StartTimeout = TimeSpan.FromSeconds(15);

    /// <summary>How often liveness and heartbeat are checked.</summary>
    private static readonly TimeSpan LivenessInterval = TimeSpan.FromSeconds(5);

    /// <summary>How often the installed binaries are hashed and compared.</summary>
    private static readonly TimeSpan IntegrityInterval = TimeSpan.FromMinutes(5);

    private readonly ILogger<WatchdogWorker> _logger;

    /// <summary>Creates the worker.</summary>
    public WatchdogWorker(ILogger<WatchdogWorker> logger)
    {
        _logger = logger;
    }

    /// <inheritdoc />
    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        if (!OperatingSystem.IsWindows())
        {
            _logger.LogInformation(
                "SCM supervision is Windows-only; watchdog idling (supervised service: {Service}).",
                WatchdogIdentity.SupervisedService);
            await DelayUntilCancelled(stoppingToken).ConfigureAwait(false);
            return;
        }

        _logger.LogInformation(
            "Watching {Service} every {Interval}; integrity checks every {IntegrityInterval}.",
            WatchdogIdentity.SupervisedService,
            LivenessInterval,
            IntegrityInterval);

        var target = new ServiceWatchdogTarget(
            WatchdogIdentity.SupervisedService,
            AppContext.BaseDirectory);

        using var monitor = new WatchdogMonitor(
            target,
            checkInterval: LivenessInterval,
            onAlert: OnAlert,
            integritySource: target,
            integrityInterval: IntegrityInterval);
        monitor.Start();

        using var timer = new PeriodicTimer(CheckInterval);
        EnsureSupervisedServiceRunning();
        try
        {
            while (await timer.WaitForNextTickAsync(stoppingToken).ConfigureAwait(false))
            {
                EnsureSupervisedServiceRunning();
            }
        }
        catch (OperationCanceledException) when (stoppingToken.IsCancellationRequested)
        {
            // Normal service shutdown.
        }
        finally
        {
            await monitor.StopAsync().ConfigureAwait(false);
        }
    }

    /// <summary>
    /// Reports an alert. Every alert is an error: the watchdog exists to make
    /// a silent compromise loud, and the Application event log is the channel
    /// an operator already watches.
    /// </summary>
    private void OnAlert(TamperAlert alert)
    {
        _logger.LogError(
            "Watchdog alert [{Type}]: {Message}",
            alert.Type,
            alert.Message);
    }

    /// <summary>
    /// Starts the supervised service when it is stopped, and does nothing when
    /// it is already running or starting. Errors are logged, never thrown: a
    /// transient SCM failure must not take the watchdog down with it.
    /// </summary>
    [SupportedOSPlatform("windows")]
    private void EnsureSupervisedServiceRunning()
    {
        var name = WatchdogIdentity.SupervisedService;
        try
        {
            using var controller = new ServiceController(name);
            if (controller.Status is ServiceControllerStatus.Running
                or ServiceControllerStatus.StartPending)
            {
                return;
            }

            _logger.LogWarning("{Service} is {Status}; asking SCM to start it.", name, controller.Status);
            controller.Start();
            controller.WaitForStatus(ServiceControllerStatus.Running, StartTimeout);
            _logger.LogInformation("{Service} is now {Status}.", name, controller.Status);
        }
        catch (InvalidOperationException ex)
        {
            _logger.LogError(ex, "Could not open or start {Service}.", name);
        }
        catch (Win32Exception ex)
        {
            _logger.LogError(ex, "SCM rejected the request for {Service}.", name);
        }
        catch (System.TimeoutException ex)
        {
            _logger.LogError(ex, "{Service} did not reach Running within {Timeout}.", name, StartTimeout);
        }
    }

    private static async Task DelayUntilCancelled(CancellationToken token)
    {
        try
        {
            await Task.Delay(Timeout.Infinite, token).ConfigureAwait(false);
        }
        catch (OperationCanceledException)
        {
            // Normal shutdown.
        }
    }
}
