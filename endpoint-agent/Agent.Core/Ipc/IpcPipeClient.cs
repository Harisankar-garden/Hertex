using System.IO.Pipes;

namespace EndpointAgent.Core.Ipc;

/// <summary>Client for one of the agent service's local named pipes.</summary>
public interface IIpcPipeClient : IDisposable
{
    /// <summary>Name of the pipe this client talks to.</summary>
    string PipeName { get; }

    /// <summary>Sends one request and waits for the matching response.</summary>
    Task<IpcResponse> SendAsync(IpcMessage message, CancellationToken cancellationToken = default);
}

/// <summary>Raised when the agent service cannot be reached over its pipe.</summary>
public sealed class IpcPipeUnavailableException : Exception
{
    /// <summary>Creates the exception with a message.</summary>
    public IpcPipeUnavailableException(string message)
        : base(message)
    {
    }

    /// <summary>Creates the exception with a message and an inner cause.</summary>
    public IpcPipeUnavailableException(string message, Exception innerException)
        : base(message, innerException)
    {
    }
}

/// <summary>Raised when the agent service refuses a command.</summary>
public sealed class IpcCommandFailedException : Exception
{
    /// <summary>Creates the exception with a message.</summary>
    public IpcCommandFailedException(string message)
        : base(message)
    {
    }
}

/// <summary>
/// Named-pipe client for the local agent service.
///
/// The UI runs in the signed-in user's session while the service runs as
/// SYSTEM in session 0, so the pipe is the only channel between them. Every
/// call is bounded by a timeout: the UI must never hang because the service
/// is wedged.
/// </summary>
public sealed class NamedPipeIpcClient : IIpcPipeClient
{
    /// <summary>How many times a request is attempted before it is failed.</summary>
    private const int MaxAttempts = 2;

    private static readonly TimeSpan RetryDelay = TimeSpan.FromMilliseconds(150);

    private readonly TimeSpan _timeout;
    private bool _disposed;

    /// <summary>Creates a client for the named pipe.</summary>
    public NamedPipeIpcClient(string pipeName, TimeSpan? timeout = null)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(pipeName);
        PipeName = pipeName;
        _timeout = timeout ?? TimeSpan.FromSeconds(5);
    }

    /// <inheritdoc />
    public string PipeName { get; }

    /// <inheritdoc />
    public async Task<IpcResponse> SendAsync(
        IpcMessage message,
        CancellationToken cancellationToken = default)
    {
        ObjectDisposedException.ThrowIf(_disposed, this);
        ArgumentNullException.ThrowIfNull(message);

        using var deadline = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        deadline.CancelAfter(_timeout);

        for (var attempt = 1; attempt <= MaxAttempts; attempt++)
        {
            try
            {
                await using var pipe = new NamedPipeClientStream(
                    ".", PipeName, PipeDirection.InOut, PipeOptions.Asynchronous);

                await pipe.ConnectAsync((int)Math.Max(1, _timeout.TotalMilliseconds), cancellationToken)
                    .ConfigureAwait(false);

                await IpcPipeProtocol.WriteAsync(pipe, message, deadline.Token).ConfigureAwait(false);
                var response = await IpcPipeProtocol.ReadAsync<IpcResponse>(pipe, deadline.Token)
                    .ConfigureAwait(false);

                if (message.RequestId is not null &&
                    response.RequestId is not null &&
                    !string.Equals(message.RequestId, response.RequestId, StringComparison.Ordinal))
                {
                    throw new IpcProtocolException(
                        $"IPC response carried request id '{response.RequestId}' but '{message.RequestId}' was sent.");
                }

                return response;
            }
            catch (OperationCanceledException) when (!cancellationToken.IsCancellationRequested)
            {
                throw new IpcPipeUnavailableException(
                    $"The agent service did not answer on pipe '{PipeName}' within {_timeout.TotalSeconds:0.#}s.",
                    new TimeoutException());
            }
            catch (TimeoutException ex)
            {
                throw new IpcPipeUnavailableException(
                    $"The agent service did not answer on pipe '{PipeName}' within {_timeout.TotalSeconds:0.#}s.",
                    ex);
            }
            catch (UnauthorizedAccessException ex)
            {
                throw new IpcPipeUnavailableException(
                    $"Access to the agent service pipe '{PipeName}' was denied: {ex.Message}",
                    ex);
            }
            catch (IOException) when (attempt < MaxAttempts)
            {
                // The service recycles the pipe instance after every request,
                // so a connection can break between the connect and the first
                // read. One retry hides that race without hiding a service
                // that is genuinely gone (that fails with a timeout instead).
                await Task.Delay(RetryDelay, cancellationToken).ConfigureAwait(false);
            }
            catch (IOException ex)
            {
                throw new IpcPipeUnavailableException(
                    $"The agent service pipe '{PipeName}' could not be used: {ex.Message}",
                    ex);
            }
        }

        throw new IpcPipeUnavailableException(
            $"The agent service pipe '{PipeName}' could not be used.");
    }

    /// <inheritdoc />
    public void Dispose() => _disposed = true;
}

/// <summary>Convenience wrappers over the commands the UI uses.</summary>
public static class IpcClientExtensions
{
    /// <summary>Fetches the agent's runtime status.</summary>
    public static async Task<AgentStatus> GetStatusAsync(
        this IIpcPipeClient client,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(client);

        var response = await client
            .SendAsync(NewRequest(IpcCommand.GetStatus), cancellationToken)
            .ConfigureAwait(false);

        if (!response.Success)
        {
            throw new IpcCommandFailedException(response.Error ?? "The agent service refused the status request.");
        }

        if (!AgentStatus.TryParse(response.Data, out var status) || status is null)
        {
            throw new IpcProtocolException("The agent service returned an unreadable status payload.");
        }

        return status;
    }

    /// <summary>Asks the agent service to re-open its policy stream.</summary>
    public static async Task TriggerSyncAsync(
        this IIpcPipeClient client,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(client);

        var response = await client
            .SendAsync(NewRequest(IpcCommand.TriggerSync), cancellationToken)
            .ConfigureAwait(false);

        if (!response.Success)
        {
            throw new IpcCommandFailedException(response.Error ?? "The agent service refused the sync request.");
        }
    }

    private static IpcMessage NewRequest(IpcCommand command) => new()
    {
        Command = command,
        RequestId = Guid.NewGuid().ToString("n"),
    };
}
