using System.Text.Json;
using EndpointAgent.Core.Ipc;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;

namespace EndpointAgent.Service;

/// <summary>
/// Hosts the local named pipes the user-session UI talks to.
///
/// The service runs as SYSTEM in session 0 and the UI runs in the signed-in
/// user's session, so the pipe is the only channel between them. The user
/// pipe answers read-only status questions; the admin pipe (Windows only)
/// carries privileged operations after the caller's token is checked.
/// </summary>
public sealed class IpcHostService : BackgroundService
{
    private readonly AgentRuntimeState _state;
    private readonly ILogger<IpcHostService> _logger;
    private SplitPipeIpcHost? _host;

    /// <summary>Creates the host service.</summary>
    public IpcHostService(AgentRuntimeState state, ILogger<IpcHostService> logger)
    {
        _state = state ?? throw new ArgumentNullException(nameof(state));
        _logger = logger ?? throw new ArgumentNullException(nameof(logger));
    }

    /// <inheritdoc />
    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        var pipeId = IpcPipeNames.ResolvePipeId();
        _host = new SplitPipeIpcHost(
            pipeId,
            Handle,
            onError: ex => _logger.LogWarning(ex, "An IPC request could not be served."));

        try
        {
            _host.Start(stoppingToken);
        }
        catch (Exception ex)
        {
            // The pipes are how the user-session UI sees the agent. They are
            // not an enforcement control, so a failure here must not stop the
            // agent from enforcing policy — but it is loud, because the UI
            // will show the endpoint as unreachable.
            _logger.LogError(
                ex,
                "The agent IPC pipes could not be opened; the status UI will not be able to reach the agent.");
            return;
        }

        _logger.LogInformation(
            "Agent IPC pipes listening: user '{UserPipe}', admin '{AdminPipe}'.",
            _host.UserPipeName,
            _host.AdminPipeName);

        try
        {
            await Task.Delay(Timeout.Infinite, stoppingToken).ConfigureAwait(false);
        }
        catch (OperationCanceledException)
        {
            // Normal shutdown.
        }
        finally
        {
            await _host.StopAsync().ConfigureAwait(false);
        }
    }

    private IpcResponse Handle(IpcMessage message, CallerPrivilege privilege)
    {
        switch (message.Command)
        {
            case IpcCommand.GetStatus:
            case IpcCommand.GetDetailedStatus:
            {
                var status = _state.Snapshot();
                return Ok(message, JsonSerializer.Serialize(status, IpcPipeProtocol.JsonOptions));
            }

            case IpcCommand.GetLastSyncTime:
            {
                var status = _state.Snapshot();
                return Ok(message, status.LastPolicySyncUtc?.ToString("O") ?? string.Empty);
            }

            case IpcCommand.SubmitApprovalRequest:
                return Fail(message, "Approval requests are not enabled in this build.");

            case IpcCommand.TriggerSync:
            {
                var sync = _state.RequestSync();
                if (sync is null)
                {
                    return Fail(message, "The agent is not ready to sync yet.");
                }

                _ = sync.ContinueWith(
                    task => _logger.LogError(task.Exception, "A manually requested policy sync failed."),
                    CancellationToken.None,
                    TaskContinuationOptions.OnlyOnFaulted,
                    TaskScheduler.Default);

                return Ok(message, "sync requested");
            }

            case IpcCommand.RunDiagnostics:
                return Ok(message, JsonSerializer.Serialize(_state.Snapshot(), IpcPipeProtocol.JsonOptions));

            default:
                return Fail(message, $"Unknown command '{message.Command}'.");
        }
    }

    private static IpcResponse Ok(IpcMessage message, string? data) => new()
    {
        Success = true,
        Data = data,
        RequestId = message.RequestId,
    };

    private static IpcResponse Fail(IpcMessage message, string error) => new()
    {
        Success = false,
        Error = error,
        RequestId = message.RequestId,
    };
}
