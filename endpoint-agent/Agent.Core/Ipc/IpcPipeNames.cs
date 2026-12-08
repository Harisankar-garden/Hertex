namespace EndpointAgent.Core.Ipc;

/// <summary>
/// Names of the local named pipes the agent service exposes to the
/// user-session UI.
///
/// One agent service runs per endpoint, so the pipe id is a fixed
/// installation-wide identifier rather than a per-organisation one. The
/// environment variable exists so a developer can run a second agent instance
/// (with its own state directory) next to the installed one.
/// </summary>
public static class IpcPipeNames
{
    /// <summary>Pipe id used by the shipped installation.</summary>
    public const string DefaultPipeId = "endpointagent";

    /// <summary>Environment variable that overrides <see cref="DefaultPipeId"/>.</summary>
    public const string PipeIdEnvironmentVariable = "ENDPOINT_IPC_PIPE_ID";

    /// <summary>Preferred environment variable that overrides <see cref="DefaultPipeId"/>.</summary>
    public const string HertexPipeIdEnvironmentVariable = "HERTEX_IPC_PIPE_ID";

    /// <summary>Name of the read-only pipe every signed-in user may use.</summary>
    public static string UserPipeName(string pipeId)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(pipeId);
        return $"endpoint_user_{pipeId}";
    }

    /// <summary>Name of the privileged pipe (SYSTEM and Administrators only).</summary>
    public static string AdminPipeName(string pipeId)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(pipeId);
        return $"endpoint_admin_{pipeId}";
    }

    /// <summary>
    /// Resolves the pipe id from the environment, falling back to the
    /// installation default.
    /// </summary>
    public static string ResolvePipeId()
    {
        var configured = Environment.GetEnvironmentVariable(PipeIdEnvironmentVariable);
        return string.IsNullOrWhiteSpace(configured) ? DefaultPipeId : configured.Trim();
    }
}
