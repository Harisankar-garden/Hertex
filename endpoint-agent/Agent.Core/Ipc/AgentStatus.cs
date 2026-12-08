using System.Text.Json;

namespace EndpointAgent.Core.Ipc;

/// <summary>
/// Point-in-time snapshot of the agent service's runtime state, served over
/// the user pipe and rendered by the tray host.
/// </summary>
public sealed record AgentStatus
{
    /// <summary>Organisation the endpoint is enrolled in.</summary>
    public string OrgId { get; init; } = string.Empty;

    /// <summary>Device identifier (the agent's key name).</summary>
    public string DeviceId { get; init; } = string.Empty;

    /// <summary>Version of the running agent.</summary>
    public string AgentVersion { get; init; } = string.Empty;

    /// <summary>Whether the endpoint holds a valid device identity.</summary>
    public bool Enrolled { get; init; }

    /// <summary>Whether the policy stream is currently connected.</summary>
    public bool Connected { get; init; }

    /// <summary>Outcome of the last policy application ("Applied", "Exempt", ...).</summary>
    public string PolicyState { get; init; } = "Unknown";

    /// <summary>Version epoch of the last policy bundle the agent applied.</summary>
    public ulong PolicyVersion { get; init; }

    /// <summary>When the agent last received a policy bundle.</summary>
    public DateTimeOffset? LastPolicySyncUtc { get; init; }

    /// <summary>Enforcement adapters that were active for the last policy.</summary>
    public IReadOnlyList<string> ActiveAdapters { get; init; } = [];

    /// <summary>Audit events still waiting to be delivered to the control plane.</summary>
    public long PendingAuditEvents { get; init; }

    /// <summary>When the service produced this snapshot.</summary>
    public DateTimeOffset ObservedAtUtc { get; init; }

    /// <summary>
    /// Parses a status payload. Returns false when the payload is absent or
    /// malformed, so a caller can show "unknown" instead of a wrong status.
    /// </summary>
    public static bool TryParse(string? json, out AgentStatus? status)
    {
        status = null;
        if (string.IsNullOrWhiteSpace(json)) return false;

        try
        {
            var parsed = JsonSerializer.Deserialize<AgentStatus>(json, IpcPipeProtocol.JsonOptions);
            if (parsed is null) return false;
            status = parsed;
            return true;
        }
        catch (JsonException)
        {
            return false;
        }
    }
}

/// <summary>How healthy the endpoint looks from the user's point of view.</summary>
public enum AgentStatusLevel
{
    /// <summary>The agent could not be reached at all.</summary>
    Unknown,

    /// <summary>Enrolled, connected, and enforcing the last policy.</summary>
    Healthy,

    /// <summary>Working, but something needs attention.</summary>
    Attention,

    /// <summary>Not enforcing anything.</summary>
    Error,
}

/// <summary>
/// Rendering-ready view of an <see cref="AgentStatus"/>. The tray host shows
/// this; the rules live here so they can be unit-tested without a UI.
/// </summary>
public sealed record AgentStatusSummary(
    AgentStatusLevel Level,
    string Headline,
    string Tooltip,
    IReadOnlyList<string> Details)
{
    /// <summary>Maximum length Windows accepts for a tray tooltip.</summary>
    public const int MaxTooltipLength = 63;

    /// <summary>How long a policy sync may stay silent before it is stale.</summary>
    public static TimeSpan StaleSyncThreshold { get; } = TimeSpan.FromMinutes(15);

    /// <summary>Builds the summary shown by the tray host.</summary>
    public static AgentStatusSummary Describe(AgentStatus status, DateTimeOffset now)
    {
        ArgumentNullException.ThrowIfNull(status);

        var level = AgentStatusLevel.Healthy;
        var headline = "Protected";

        if (!status.Enrolled)
        {
            level = AgentStatusLevel.Attention;
            headline = "Not enrolled";
        }
        else if (!status.Connected)
        {
            level = AgentStatusLevel.Error;
            headline = "Not connected";
        }
        else if (!string.Equals(status.PolicyState, "Applied", StringComparison.OrdinalIgnoreCase))
        {
            level = AgentStatusLevel.Attention;
            headline = $"Policy {status.PolicyState.ToLowerInvariant()}";
        }
        else if (IsStale(status.LastPolicySyncUtc, now))
        {
            level = AgentStatusLevel.Attention;
            headline = "Policy sync stale";
        }

        var details = new List<string>();
        if (!string.IsNullOrWhiteSpace(status.OrgId)) details.Add($"Organisation: {status.OrgId}");
        if (!string.IsNullOrWhiteSpace(status.DeviceId)) details.Add($"Device: {status.DeviceId}");
        if (!string.IsNullOrWhiteSpace(status.AgentVersion)) details.Add($"Agent version: {status.AgentVersion}");
        details.Add($"Policy: {status.PolicyState} (version {status.PolicyVersion})");
        details.Add(status.LastPolicySyncUtc is null
            ? "Last policy sync: never"
            : $"Last policy sync: {FormatAge(status.LastPolicySyncUtc.Value, now)} ago");
        details.Add(status.ActiveAdapters.Count == 0
            ? "Enforcement: none active"
            : $"Enforcement: {string.Join(", ", status.ActiveAdapters)}");
        details.Add($"Queued audit events: {status.PendingAuditEvents}");

        var tooltip = Truncate($"Endpoint Security Agent — {headline}", MaxTooltipLength);
        return new AgentStatusSummary(level, headline, tooltip, details);
    }

    /// <summary>
    /// Summary shown when the agent service could not be reached. The pipe is
    /// the only channel to the service, so an unreachable pipe means the
    /// service is stopped, restarting, or installed differently.
    /// </summary>
    public static AgentStatusSummary Unreachable(string reason)
    {
        var details = new List<string> { "Reason: " + reason };
        return new AgentStatusSummary(
            AgentStatusLevel.Error,
            "Agent service unreachable",
            Truncate("Endpoint Security Agent — service unreachable", MaxTooltipLength),
            details);
    }

    private static bool IsStale(DateTimeOffset? lastSync, DateTimeOffset now)
    {
        if (lastSync is null) return true;
        return now - lastSync.Value > StaleSyncThreshold;
    }

    private static string FormatAge(DateTimeOffset then, DateTimeOffset now)
    {
        var age = now - then;
        if (age < TimeSpan.Zero) return "just now";
        if (age < TimeSpan.FromMinutes(1)) return "less than a minute";
        if (age < TimeSpan.FromHours(1)) return $"{(int)age.TotalMinutes} minute(s)";
        if (age < TimeSpan.FromDays(1)) return $"{(int)age.TotalHours} hour(s)";
        return $"{(int)age.TotalDays} day(s)";
    }

    private static string Truncate(string value, int maxLength) =>
        value.Length <= maxLength ? value : value[..maxLength];
}
