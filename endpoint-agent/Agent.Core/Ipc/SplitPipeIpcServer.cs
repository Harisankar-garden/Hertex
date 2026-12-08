namespace EndpointAgent.Core.Ipc;

/// <summary>
/// Split Named Pipe IPC server. Exposes two pipes:
/// - agent_user_{id}: read-only status + approval requests (Authenticated Users)
/// - agent_admin_{id}: privileged ops (SYSTEM + Administrators, SID-verified)
///
/// On Windows, the admin pipe calls ImpersonateNamedPipeClient and verifies
/// the caller's token membership in BUILTIN\Administrators before executing
/// privileged commands. On non-Windows, a simulated privilege check is used.
/// </summary>
public sealed class SplitPipeIpcServer : IDisposable
{
    private readonly string _pipeId;
    private readonly Func<IpcMessage, CallerPrivilege, IpcResponse> _handler;
    private readonly RateLimiter _userRateLimiter;
    private bool _disposed;

    public SplitPipeIpcServer(
        string pipeId,
        Func<IpcMessage, CallerPrivilege, IpcResponse> handler,
        int userRequestsPerSecond = 10)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(pipeId);
        _pipeId = pipeId;
        _handler = handler ?? throw new ArgumentNullException(nameof(handler));
        _userRateLimiter = new RateLimiter(userRequestsPerSecond);
    }

    /// <summary>User pipe name.</summary>
    public string UserPipeName => IpcPipeNames.UserPipeName(_pipeId);

    /// <summary>Admin pipe name.</summary>
    public string AdminPipeName => IpcPipeNames.AdminPipeName(_pipeId);

    /// <summary>
    /// Processes a request on the user pipe. Enforces:
    /// - Command must be user-allowed
    /// - Payload schema validation (max 4 KB)
    /// - Rate limiting
    /// </summary>
    public IpcResponse HandleUserRequest(IpcMessage message)
    {
        ObjectDisposedException.ThrowIf(_disposed, this);
        ArgumentNullException.ThrowIfNull(message);

        // Rate limit.
        if (!_userRateLimiter.TryAcquire())
        {
            return new IpcResponse { Success = false, Error = "Rate limit exceeded", RequestId = message.RequestId };
        }

        // Schema validation.
        var schemaError = message.Validate();
        if (schemaError is not null)
        {
            return new IpcResponse { Success = false, Error = schemaError, RequestId = message.RequestId };
        }

        // Access control: standard user on user pipe.
        var accessError = IpcAccessControl.CheckAccess(message.Command, CallerPrivilege.StandardUser);
        if (accessError is not null)
        {
            return new IpcResponse { Success = false, Error = accessError, RequestId = message.RequestId };
        }

        return _handler(message, CallerPrivilege.StandardUser);
    }

    /// <summary>
    /// Processes a request on the admin pipe. The caller's privilege must
    /// be verified (ImpersonateNamedPipeClient + CheckTokenMembership on
    /// Windows) before calling this method.
    /// </summary>
    public IpcResponse HandleAdminRequest(IpcMessage message, CallerPrivilege verifiedPrivilege)
    {
        ObjectDisposedException.ThrowIf(_disposed, this);
        ArgumentNullException.ThrowIfNull(message);

        if (verifiedPrivilege == CallerPrivilege.StandardUser)
        {
            return new IpcResponse
            {
                Success = false,
                Error = "Admin pipe requires SYSTEM or Administrators membership",
                RequestId = message.RequestId,
            };
        }

        var schemaError = message.Validate();
        if (schemaError is not null)
        {
            return new IpcResponse { Success = false, Error = schemaError, RequestId = message.RequestId };
        }

        var accessError = IpcAccessControl.CheckAccess(message.Command, verifiedPrivilege);
        if (accessError is not null)
        {
            return new IpcResponse { Success = false, Error = accessError, RequestId = message.RequestId };
        }

        return _handler(message, verifiedPrivilege);
    }

    public void Dispose()
    {
        if (_disposed) return;
        _disposed = true;
    }
}

/// <summary>Simple token-bucket rate limiter for the user pipe.</summary>
internal sealed class RateLimiter
{
    private readonly int _maxPerSecond;
    private int _count;
    private long _windowStartTicks;

    public RateLimiter(int maxPerSecond)
    {
        _maxPerSecond = maxPerSecond;
        _windowStartTicks = Environment.TickCount64;
    }

    public bool TryAcquire()
    {
        var now = Environment.TickCount64;
        if (now - _windowStartTicks >= 1000)
        {
            _count = 0;
            _windowStartTicks = now;
        }

        if (_count >= _maxPerSecond) return false;
        _count++;
        return true;
    }
}
