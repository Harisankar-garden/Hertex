using System.IO.Pipes;
using System.Security.AccessControl;
using System.Security.Principal;

namespace EndpointAgent.Core.Ipc;

/// <summary>
/// Serves the agent service's two local named pipes.
///
/// - the user pipe is readable and writable by every authenticated user and
///   only answers read-only status commands plus approval requests;
/// - the admin pipe is restricted to SYSTEM and BUILTIN\Administrators by the
///   pipe's DACL, and the caller's token is checked before a privileged
///   command runs.
///
/// A broken or hostile local peer must not take the pipes down: a failed
/// exchange is reported and the host goes back to waiting for the next
/// connection.
/// </summary>
public sealed class SplitPipeIpcHost : IDisposable
{
    /// <summary>How long the host waits before retrying after a failed exchange.</summary>
    private static readonly TimeSpan FailureBackoff = TimeSpan.FromMilliseconds(250);

    private readonly SplitPipeIpcServer _server;
    private readonly Action<Exception>? _onError;
    private readonly List<Task> _loops = [];
    private CancellationTokenSource? _cts;
    private bool _disposed;

    /// <summary>Creates a host for the given pipe id and request handler.</summary>
    public SplitPipeIpcHost(
        string pipeId,
        Func<IpcMessage, CallerPrivilege, IpcResponse> handler,
        int userRequestsPerSecond = 10,
        Action<Exception>? onError = null)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(pipeId);
        _server = new SplitPipeIpcServer(pipeId, handler, userRequestsPerSecond);
        _onError = onError;
    }

    /// <summary>Name of the read-only pipe every signed-in user may use.</summary>
    public string UserPipeName => _server.UserPipeName;

    /// <summary>Name of the privileged pipe (SYSTEM and Administrators only).</summary>
    public string AdminPipeName => _server.AdminPipeName;

    /// <summary>Whether the admin pipe is offered on this platform.</summary>
    public static bool SupportsAdminPipe => OperatingSystem.IsWindows();

    /// <summary>Starts listening on both pipes.</summary>
    public void Start(CancellationToken cancellationToken = default)
    {
        ObjectDisposedException.ThrowIf(_disposed, this);
        if (_loops.Count > 0) return;

        _cts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        _loops.Add(ServeAsync(admin: false, _cts.Token));
        if (SupportsAdminPipe)
        {
            _loops.Add(ServeAsync(admin: true, _cts.Token));
        }
    }

    /// <summary>Stops listening and waits for the accept loops to exit.</summary>
    public async Task StopAsync()
    {
        if (_cts is null) return;

        await _cts.CancelAsync().ConfigureAwait(false);
        foreach (var loop in _loops)
        {
            try
            {
                await loop.ConfigureAwait(false);
            }
            catch (OperationCanceledException)
            {
                // Expected on shutdown.
            }
        }

        _loops.Clear();
        _cts.Dispose();
        _cts = null;
    }

    private async Task ServeAsync(bool admin, CancellationToken cancellationToken)
    {
        var pipeName = admin ? AdminPipeName : UserPipeName;

        while (!cancellationToken.IsCancellationRequested)
        {
            NamedPipeServerStream? server = null;
            try
            {
                server = CreateServer(pipeName, admin);
                await server.WaitForConnectionAsync(cancellationToken).ConfigureAwait(false);

                var request = await IpcPipeProtocol
                    .ReadAsync<IpcMessage>(server, cancellationToken)
                    .ConfigureAwait(false);

                var response = admin
                    ? _server.HandleAdminRequest(request, ProbePrivilege(server))
                    : _server.HandleUserRequest(request);

                await IpcPipeProtocol
                    .WriteAsync(server, response, cancellationToken)
                    .ConfigureAwait(false);
            }
            catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
            {
                break;
            }
            catch (Exception ex)
            {
                _onError?.Invoke(ex);

                // Back off before trying again: a pipe that cannot be created
                // at all (a name another instance already owns, for example)
                // must not turn into a hot loop.
                try
                {
                    await Task.Delay(FailureBackoff, cancellationToken).ConfigureAwait(false);
                }
                catch (OperationCanceledException)
                {
                    break;
                }
            }
            finally
            {
                server?.Dispose();
            }
        }
    }

    private static NamedPipeServerStream CreateServer(string pipeName, bool admin)
    {
        const int bufferSize = 4096;

        if (OperatingSystem.IsWindows())
        {
            var security = new PipeSecurity();
            security.SetAccessRuleProtection(isProtected: true, preserveInheritance: false);

            security.AddAccessRule(new PipeAccessRule(
                new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null),
                PipeAccessRights.FullControl,
                AccessControlType.Allow));

            security.AddAccessRule(new PipeAccessRule(
                new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null),
                PipeAccessRights.FullControl,
                AccessControlType.Allow));

            if (!admin)
            {
                // Signed-in users need the status pipe; the request layer
                // still refuses every privileged command on it.
                security.AddAccessRule(new PipeAccessRule(
                    new SecurityIdentifier(WellKnownSidType.AuthenticatedUserSid, null),
                    PipeAccessRights.ReadWrite,
                    AccessControlType.Allow));
            }

            return NamedPipeServerStreamAcl.Create(
                pipeName,
                PipeDirection.InOut,
                NamedPipeServerStream.MaxAllowedServerInstances,
                PipeTransmissionMode.Byte,
                PipeOptions.Asynchronous,
                bufferSize,
                bufferSize,
                security);
        }

        // The agent ships as a Windows product. Elsewhere the named pipe is a
        // Unix domain socket with no per-SID ACL, so the privileged pipe is
        // not offered rather than being handed to every local user.
        if (admin)
        {
            throw new PlatformNotSupportedException(
                "The admin pipe is only available on Windows.");
        }

        return new NamedPipeServerStream(
            pipeName,
            PipeDirection.InOut,
            NamedPipeServerStream.MaxAllowedServerInstances,
            PipeTransmissionMode.Byte,
            PipeOptions.Asynchronous,
            bufferSize,
            bufferSize);
    }

    /// <summary>
    /// Determines the caller's privilege by impersonating the connected client
    /// and inspecting its token.
    /// </summary>
    private static CallerPrivilege ProbePrivilege(NamedPipeServerStream server)
    {
        if (!OperatingSystem.IsWindows()) return CallerPrivilege.StandardUser;

        var privilege = CallerPrivilege.StandardUser;
        try
        {
            server.RunAsClient(() => privilege = CallerPrivilegeProbe.Current());
        }
        catch (Exception)
        {
            // The client disconnected before the token could be inspected, or
            // impersonation was refused. Treat it as an unprivileged caller.
            return CallerPrivilege.StandardUser;
        }

        return privilege;
    }

    /// <inheritdoc />
    public void Dispose()
    {
        if (_disposed) return;
        _disposed = true;

        try
        {
            _cts?.Cancel();
        }
        catch (ObjectDisposedException)
        {
            // Already torn down.
        }

        _server.Dispose();
    }
}

/// <summary>
/// Reads the privilege level of the current thread's identity token.
///
/// The check runs inside <c>NamedPipeServerStream.RunAsClient</c>, so the
/// identity is the pipe client's, not the service's.
/// </summary>
public static class CallerPrivilegeProbe
{
    /// <summary>Returns the privilege level of the current identity.</summary>
    public static CallerPrivilege Current()
    {
        if (!OperatingSystem.IsWindows()) return CallerPrivilege.StandardUser;

        using var identity = WindowsIdentity.GetCurrent();
        var sid = identity.User;
        if (sid is not null && sid.IsWellKnown(WellKnownSidType.LocalSystemSid))
        {
            return CallerPrivilege.System;
        }

        var principal = new WindowsPrincipal(identity);
        return principal.IsInRole(WindowsBuiltInRole.Administrator)
            ? CallerPrivilege.Administrator
            : CallerPrivilege.StandardUser;
    }
}
