using EndpointAgent.Core.Watchdog;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;

namespace EndpointAgent.Service;

/// <summary>
/// Writes the heartbeat the independent watchdog reads.
///
/// The watchdog can see that the service process exists, but not that it is
/// still doing its job. The heartbeat closes that gap: a service that is alive
/// but has stopped writing its heartbeat is wedged, and the watchdog reports
/// that as a tamper alert.
///
/// This runs as its own hosted service rather than inside <see cref="AgentWorker"/>
/// so it starts with the host, before enrollment. A service that hangs while
/// enrolling then shows up as a stale heartbeat instead of as no heartbeat at
/// all. A heartbeat that cannot be written is logged and never stops the agent
/// from enforcing policy.
/// </summary>
public sealed class AgentHeartbeatService : BackgroundService
{
    /// <summary>How often the heartbeat is written.</summary>
    private static readonly TimeSpan Interval = TimeSpan.FromSeconds(5);

    private readonly AgentRuntimeState _state;
    private readonly ILogger<AgentHeartbeatService> _logger;
    private readonly string _path;

    /// <summary>Creates the heartbeat writer.</summary>
    public AgentHeartbeatService(
        AgentRuntimeState state,
        ILogger<AgentHeartbeatService> logger)
    {
        _state = state ?? throw new ArgumentNullException(nameof(state));
        _logger = logger;
        _path = Path.Combine(AppContext.BaseDirectory, AgentHeartbeat.FileName);
    }

    /// <inheritdoc />
    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        while (!stoppingToken.IsCancellationRequested)
        {
            try
            {
                var status = _state.Snapshot();
                AgentHeartbeatFile.Write(
                    _path,
                    AgentHeartbeat.Describe(status.Enrolled, status.Connected),
                    $"policy {status.PolicyVersion} ({status.PolicyState})");
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
            {
                // A heartbeat that cannot be written is worth knowing about,
                // but it must not stop the agent from enforcing policy.
                _logger.LogWarning(ex, "The heartbeat file could not be written.");
            }

            try
            {
                await Task.Delay(Interval, stoppingToken).ConfigureAwait(false);
            }
            catch (OperationCanceledException)
            {
                return;
            }
        }
    }
}
