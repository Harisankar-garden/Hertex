namespace EndpointAgent.Core.Ipc;

/// <summary>
/// Polls the agent service's status pipe on a fixed interval and reports what
/// it finds.
///
/// The poller owns the retry cadence so the UI only has to render: a service
/// that is restarting produces errors instead of a stale "protected" badge.
/// </summary>
public sealed class IpcStatusPoller : IAsyncDisposable
{
    private readonly IIpcPipeClient _client;
    private readonly TimeSpan _interval;
    private readonly Action<AgentStatus>? _onStatus;
    private readonly Action<Exception>? _onError;
    private readonly SemaphoreSlim _gate = new(1, 1);
    private CancellationTokenSource? _cts;
    private Task? _loop;
    private bool _disposed;

    /// <summary>Creates a poller for the given client.</summary>
    public IpcStatusPoller(
        IIpcPipeClient client,
        TimeSpan interval,
        Action<AgentStatus>? onStatus = null,
        Action<Exception>? onError = null)
    {
        ArgumentNullException.ThrowIfNull(client);
        if (interval <= TimeSpan.Zero) throw new ArgumentOutOfRangeException(nameof(interval));

        _client = client;
        _interval = interval;
        _onStatus = onStatus;
        _onError = onError;
    }

    /// <summary>The most recent status the service reported, if any.</summary>
    public AgentStatus? LastStatus { get; private set; }

    /// <summary>The most recent failure, if any.</summary>
    public Exception? LastError { get; private set; }

    /// <summary>Starts the polling loop.</summary>
    public Task StartAsync(CancellationToken cancellationToken = default)
    {
        ObjectDisposedException.ThrowIf(_disposed, this);
        if (_loop is not null) return Task.CompletedTask;

        _cts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        _loop = RunLoopAsync(_cts.Token);
        return Task.CompletedTask;
    }

    /// <summary>
    /// Fetches the status once. Rethrows whatever the client raised so the
    /// caller can tell success from failure.
    /// </summary>
    public async Task<AgentStatus> RefreshAsync(CancellationToken cancellationToken = default)
    {
        ObjectDisposedException.ThrowIf(_disposed, this);

        await _gate.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            var status = await _client.GetStatusAsync(cancellationToken).ConfigureAwait(false);
            LastStatus = status;
            LastError = null;
            _onStatus?.Invoke(status);
            return status;
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            LastError = ex;
            _onError?.Invoke(ex);
            throw;
        }
        finally
        {
            _gate.Release();
        }
    }

    private async Task RunLoopAsync(CancellationToken cancellationToken)
    {
        while (!cancellationToken.IsCancellationRequested)
        {
            try
            {
                await RefreshAsync(cancellationToken).ConfigureAwait(false);
            }
            catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
            {
                return;
            }
            catch (Exception)
            {
                // The failure was already reported through the callback; keep
                // polling so the tray recovers when the service comes back.
            }

            try
            {
                await Task.Delay(_interval, cancellationToken).ConfigureAwait(false);
            }
            catch (OperationCanceledException)
            {
                return;
            }
        }
    }

    /// <inheritdoc />
    public async ValueTask DisposeAsync()
    {
        if (_disposed) return;
        _disposed = true;

        if (_cts is not null)
        {
            await _cts.CancelAsync().ConfigureAwait(false);
            _cts.Dispose();
            _cts = null;
        }

        if (_loop is not null)
        {
            try
            {
                await _loop.ConfigureAwait(false);
            }
            catch (OperationCanceledException)
            {
                // Expected on shutdown.
            }

            _loop = null;
        }

        _gate.Dispose();
    }
}
