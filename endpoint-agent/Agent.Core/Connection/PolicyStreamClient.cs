using System.Security.Cryptography.X509Certificates;
using Device;
using EndpointAgent.Core.Transport;
using Grpc.Core;
using Grpc.Net.Client;

namespace EndpointAgent.Core.Connection;

/// <summary>
/// Maintains a persistent server-streaming gRPC connection to the control
/// plane's StreamPolicies RPC. On disconnect, reconnects with exponential
/// backoff plus random jitter (0–30s) to prevent thundering-herd storms.
/// </summary>
public sealed class PolicyStreamClient : IDisposable
{
    private readonly AgentTransportOptions _options;
    private readonly string _deviceId;
    private readonly Action<PolicyBundle> _onBundle;
    private readonly Action<PolicyStreamState>? _onStateChange;
    private readonly Random _jitterRng = new();
    private readonly SemaphoreSlim _restartGate = new(1, 1);

    private GrpcChannel? _channel;
    private CancellationTokenSource? _cts;
    private Task? _runTask;
    private PolicyStreamState _state = PolicyStreamState.Disconnected;
    private ulong _lastVersionEpoch;
    private bool _disposed;

    public PolicyStreamClient(
        AgentTransportOptions options,
        string deviceId,
        Action<PolicyBundle> onBundle,
        Action<PolicyStreamState>? onStateChange = null)
    {
        _options = options ?? throw new ArgumentNullException(nameof(options));
        ArgumentException.ThrowIfNullOrWhiteSpace(deviceId);
        _deviceId = deviceId;
        _onBundle = onBundle ?? throw new ArgumentNullException(nameof(onBundle));
        _onStateChange = onStateChange;
    }

    /// <summary>Current connection state.</summary>
    public PolicyStreamState State => _state;

    /// <summary>Last version epoch received from the server.</summary>
    public ulong LastVersionEpoch => _lastVersionEpoch;

    /// <summary>Starts the persistent stream loop in the background.</summary>
    public void Start(ulong initialEpoch = 0)
    {
        ObjectDisposedException.ThrowIf(_disposed, this);
        if (_runTask is not null) return;

        _lastVersionEpoch = initialEpoch;
        _cts = new CancellationTokenSource();
        _runTask = RunLoopAsync(_cts.Token);
    }

    /// <summary>
    /// Swaps in a renewed client certificate and restarts the stream so the new
    /// credential is presented immediately. No-op until <see cref="Start"/> has
    /// been called.
    /// </summary>
    public async Task RestartAsync(X509Certificate2? clientCertificate = null)
    {
        if (clientCertificate is not null)
        {
            _options.ClientCertificate = clientCertificate;
        }

        await _restartGate.WaitAsync().ConfigureAwait(false);
        try
        {
            if (_runTask is null) return;

            await StopAsync().ConfigureAwait(false);
            _cts?.Dispose();
            _cts = null;
            _runTask = null;
            _channel?.Dispose();
            _channel = null;

            if (!_disposed)
            {
                Start(_lastVersionEpoch);
            }
        }
        finally
        {
            _restartGate.Release();
        }
    }

    /// <summary>Stops the stream and waits for the background loop to exit.</summary>
    public async Task StopAsync()
    {
        if (_cts is null) return;
        await _cts.CancelAsync();
        if (_runTask is not null)
        {
            try { await _runTask; }
            catch (OperationCanceledException) { }
        }
        SetState(PolicyStreamState.Disconnected);
    }

    private async Task RunLoopAsync(CancellationToken ct)
    {
        var attempt = 0;
        while (!ct.IsCancellationRequested)
        {
            try
            {
                SetState(PolicyStreamState.Connecting);
                _channel ??= MtlsChannelFactory.Create(_options);
                var client = new DeviceService.DeviceServiceClient(_channel);

                var request = new PolicyStreamRequest
                {
                    DeviceId = _deviceId,
                    LastVersionEpoch = _lastVersionEpoch,
                };

                using var call = client.StreamPolicies(request, cancellationToken: ct);
                SetState(PolicyStreamState.Connected);
                attempt = 0;

                await foreach (var bundle in call.ResponseStream.ReadAllAsync(ct))
                {
                    _onBundle(bundle);
                    if (bundle.VersionEpoch > _lastVersionEpoch)
                        _lastVersionEpoch = bundle.VersionEpoch;
                }
            }
            catch (OperationCanceledException) when (ct.IsCancellationRequested)
            {
                break;
            }
            catch (RpcException)
            {
                // Stream lost — fall through to reconnect.
            }
            catch (IOException)
            {
                // Transport error — fall through to reconnect.
            }
            catch (HttpRequestException)
            {
                // HTTP/2 transport error — fall through to reconnect.
            }

            if (ct.IsCancellationRequested) break;

            SetState(PolicyStreamState.Reconnecting);
            _channel?.Dispose();
            _channel = null;

            var delay = ComputeBackoff(attempt);
            attempt++;
            try { await Task.Delay(delay, ct); }
            catch (OperationCanceledException) { break; }
        }
    }

    /// <summary>
    /// Exponential backoff capped at ReconnectMaxDelay, plus uniform random
    /// jitter in [0, ReconnectJitterMax].
    /// </summary>
    public TimeSpan ComputeBackoff(int attempt)
    {
        var baseMs = _options.ReconnectBaseDelay.TotalMilliseconds * Math.Pow(2, Math.Min(attempt, 10));
        var cappedMs = Math.Min(baseMs, _options.ReconnectMaxDelay.TotalMilliseconds);
        var jitterMs = _jitterRng.NextDouble() * _options.ReconnectJitterMax.TotalMilliseconds;
        return TimeSpan.FromMilliseconds(cappedMs + jitterMs);
    }

    private void SetState(PolicyStreamState state)
    {
        _state = state;
        _onStateChange?.Invoke(state);
    }

    public void Dispose()
    {
        if (_disposed) return;
        _disposed = true;
        _cts?.Cancel();
        _cts?.Dispose();
        _channel?.Dispose();
        _restartGate.Dispose();
    }
}
