namespace EndpointAgent.Core.Ipc;

/// <summary>
/// IPC command identifiers. User pipe supports only read-only status commands;
/// admin pipe supports privileged operations after SID verification.
/// </summary>
public enum IpcCommand
{
    // User pipe (Authenticated Users, read-only + approval requests)
    GetStatus,
    GetLastSyncTime,
    SubmitApprovalRequest,

    // Admin pipe (SYSTEM + BUILTIN\Administrators only)
    TriggerSync,
    RunDiagnostics,
    GetDetailedStatus,
}

/// <summary>
/// Strictly schema-validated IPC message. Max payload 4 KB.
/// </summary>
public sealed class IpcMessage
{
    public const int MaxPayloadBytes = 4096;

    public IpcCommand Command { get; init; }
    public string? Payload { get; init; }
    public string? RequestId { get; init; }

    /// <summary>Validates the message schema. Returns null if valid, else error.</summary>
    public string? Validate()
    {
        if (Payload is not null && System.Text.Encoding.UTF8.GetByteCount(Payload) > MaxPayloadBytes)
            return $"Payload exceeds {MaxPayloadBytes} bytes";
        return null;
    }
}

/// <summary>IPC response from the agent service.</summary>
public sealed class IpcResponse
{
    public bool Success { get; init; }
    public string? Data { get; init; }
    public string? Error { get; init; }
    public string? RequestId { get; init; }
}

/// <summary>
/// Determines whether a command is permitted on the user pipe.
/// </summary>
public static class IpcAccessControl
{
    private static readonly HashSet<IpcCommand> UserAllowed =
    [
        IpcCommand.GetStatus,
        IpcCommand.GetLastSyncTime,
        IpcCommand.SubmitApprovalRequest,
    ];

    private static readonly HashSet<IpcCommand> AdminAllowed =
    [
        IpcCommand.GetStatus,
        IpcCommand.GetLastSyncTime,
        IpcCommand.SubmitApprovalRequest,
        IpcCommand.TriggerSync,
        IpcCommand.RunDiagnostics,
        IpcCommand.GetDetailedStatus,
    ];

    /// <summary>Returns true if the command is allowed on the user pipe.</summary>
    public static bool IsUserCommand(IpcCommand command) => UserAllowed.Contains(command);

    /// <summary>Returns true if the command is allowed on the admin pipe.</summary>
    public static bool IsAdminCommand(IpcCommand command) => AdminAllowed.Contains(command);

    /// <summary>
    /// Validates that a caller with the given privilege level can execute
    /// the command. Standard users are denied admin commands.
    /// </summary>
    public static string? CheckAccess(IpcCommand command, CallerPrivilege privilege)
    {
        // A frame can carry any 32-bit value; an undefined one is never a
        // command, whatever the caller's privilege.
        if (!Enum.IsDefined(command))
        {
            return $"Unknown command '{(int)command}'";
        }

        return privilege switch
        {
            CallerPrivilege.StandardUser when !IsUserCommand(command) =>
                $"Command '{command}' requires administrator privileges",
            CallerPrivilege.Administrator when !IsAdminCommand(command) =>
                $"Unknown command '{command}'",
            CallerPrivilege.System when !IsAdminCommand(command) =>
                $"Unknown command '{command}'",
            _ => null,
        };
    }
}

/// <summary>Caller privilege level (determined by SID/token check on Windows).</summary>
public enum CallerPrivilege
{
    /// <summary>Standard user (Medium IL, Authenticated Users).</summary>
    StandardUser,
    /// <summary>Member of BUILTIN\Administrators (verified via CheckTokenMembership).</summary>
    Administrator,
    /// <summary>NT AUTHORITY\SYSTEM.</summary>
    System,
}
