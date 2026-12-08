using System.Text.Json;
using System.Text.Json.Serialization;

namespace EndpointAgent.Core.Watchdog;

/// <summary>
/// A heartbeat the agent service writes so the watchdog can tell a running
/// service from a wedged one.
/// </summary>
public sealed record AgentHeartbeat
{
    /// <summary>Name of the heartbeat file inside the install directory.</summary>
    public const string FileName = "agent-heartbeat.json";

    /// <summary>When the service wrote the heartbeat.</summary>
    [JsonPropertyName("written_at_utc")]
    public DateTimeOffset WrittenAtUtc { get; init; }

    /// <summary>What the service was doing ("Running", "Enrolling", ...).</summary>
    [JsonPropertyName("state")]
    public string State { get; init; } = string.Empty;

    /// <summary>Optional detail, such as the last policy version.</summary>
    [JsonPropertyName("detail")]
    public string? Detail { get; init; }

    /// <summary>
    /// Describes what the agent is doing, given whether it holds a device
    /// identity and whether its policy stream is connected.
    ///
    /// The watchdog only needs to know that the service is making progress,
    /// but the state is worth having in the file when an operator reads it.
    /// </summary>
    public static string Describe(bool enrolled, bool connected)
    {
        if (!enrolled) return "Enrolling";
        return connected ? "Running" : "Degraded";
    }
}

/// <summary>
/// Reads and writes the agent's heartbeat file.
///
/// The file is written atomically (a temporary file that is moved into place),
/// so the watchdog never reads a half-written heartbeat.
/// </summary>
public static class AgentHeartbeatFile
{
    private static readonly JsonSerializerOptions JsonOptions = new()
    {
        PropertyNameCaseInsensitive = false,
        UnmappedMemberHandling = JsonUnmappedMemberHandling.Disallow,
    };

    /// <summary>Writes a heartbeat for the current time.</summary>
    public static AgentHeartbeat Write(string path, string state, string? detail = null)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(path);

        var heartbeat = new AgentHeartbeat
        {
            WrittenAtUtc = DateTimeOffset.UtcNow,
            State = state ?? string.Empty,
            Detail = detail,
        };

        var json = JsonSerializer.Serialize(heartbeat, JsonOptions);
        var temporary = path + ".tmp";
        File.WriteAllText(temporary, json);
        File.Move(temporary, path, overwrite: true);
        return heartbeat;
    }

    /// <summary>
    /// Reads a heartbeat. Returns null when the file is missing or unreadable —
    /// which the watchdog reports as "no heartbeat", not as "everything is
    /// fine".
    /// </summary>
    public static AgentHeartbeat? TryRead(string path)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(path);

        try
        {
            // The file is replaced (not written in place), so the reader has
            // to allow the writer to swap it while it is being read. Without
            // FileShare.Delete the replace fails on Windows whenever the
            // watchdog happens to be reading.
            using var stream = new FileStream(
                path,
                FileMode.Open,
                FileAccess.Read,
                FileShare.ReadWrite | FileShare.Delete);
            using var reader = new StreamReader(stream);
            var json = reader.ReadToEnd();
            return JsonSerializer.Deserialize<AgentHeartbeat>(json, JsonOptions);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or JsonException or NotSupportedException)
        {
            return null;
        }
    }
}
