using System.Text.Json;
using System.Text.Json.Serialization;

namespace EndpointAgent.Core.Audit;

/// <summary>
/// One audit record produced by the agent.
///
/// The control plane stores the event id, type, timestamp and a SHA-256 digest
/// of the full payload, which is what makes the record verifiable in the
/// immutable chain. Everything else (<see cref="Target"/>,
/// <see cref="Summary"/>, <see cref="SerialNumber"/>) is context for operators
/// and is hashed but not interpreted by the server.
/// </summary>
public sealed record AuditEvent
{
    private static readonly JsonSerializerOptions SerializerOptions = new()
    {
        WriteIndented = false,
        DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull,
    };

    /// <summary>Unique event id (stable across retries).</summary>
    [JsonPropertyName("event_id")]
    public required string EventId { get; init; }

    /// <summary>Dotted event type, for example <c>usb.storage_detected</c>.</summary>
    [JsonPropertyName("event_type")]
    public required string EventType { get; init; }

    /// <summary>When the event happened, in UTC.</summary>
    [JsonPropertyName("timestamp")]
    public required DateTimeOffset Timestamp { get; init; }

    /// <summary>Domain, process, serial, or policy id the event is about.</summary>
    [JsonPropertyName("target")]
    public string? Target { get; init; }

    /// <summary>One-line operator-facing explanation.</summary>
    [JsonPropertyName("summary")]
    public string? Summary { get; init; }

    /// <summary>Declared severity (<c>info</c>, <c>warning</c>, <c>critical</c>).</summary>
    [JsonPropertyName("severity")]
    public string? Severity { get; init; }

    /// <summary>Hardware serial for storage events.</summary>
    [JsonPropertyName("serial_number")]
    public string? SerialNumber { get; init; }

    /// <summary>
    /// What the endpoint did: <c>blocked</c> or <c>allowed</c>.
    /// </summary>
    /// <remarks>
    /// Only enforcement events carry this. The control plane uses it to decide
    /// which column of the violations feed a row belongs in, so a device that
    /// was merely permitted must never be counted as a violation.
    /// </remarks>
    [JsonPropertyName("action")]
    public string? Action { get; init; }

    /// <summary>
    /// Identifier of the policy that produced the event, when there was one.
    /// </summary>
    /// <remarks>
    /// The console uses this to point an administrator at the rule that needs
    /// changing rather than making them guess which policy is responsible.
    /// </remarks>
    [JsonPropertyName("policy_id")]
    public string? PolicyId { get; init; }

    /// <summary>Serialises the event for the offline queue.</summary>
    public byte[] ToPayloadJson() => JsonSerializer.SerializeToUtf8Bytes(this, SerializerOptions);

    /// <summary>
    /// Operator context carried alongside the event. The control plane stores
    /// this in the audit record's metadata column so the console can show the
    /// summary, severity and target without ever receiving the full payload.
    /// </summary>
    public byte[] ToMetadataJson() => JsonSerializer.SerializeToUtf8Bytes(
        new
        {
            severity = Severity,
            summary = Summary,
            target = Target,
            serial_number = SerialNumber,
            action = Action,
            policy_id = PolicyId,
        },
        SerializerOptions);

    /// <summary>Rehydrates an event previously stored by <see cref="ToPayloadJson"/>.</summary>
    /// <exception cref="JsonException">The stored payload is corrupt.</exception>
    public static AuditEvent FromPayloadJson(byte[] payload)
    {
        ArgumentNullException.ThrowIfNull(payload);
        return JsonSerializer.Deserialize<AuditEvent>(payload, SerializerOptions)
            ?? throw new JsonException("audit payload decoded to null");
    }
}
