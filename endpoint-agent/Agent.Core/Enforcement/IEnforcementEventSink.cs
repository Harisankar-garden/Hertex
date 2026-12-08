using EndpointAgent.Core.Audit;

namespace EndpointAgent.Core.Enforcement;

/// <summary>
/// Sink for enforcement events raised by the platform adapters (Phase 3.3).
///
/// Adapters report what they blocked (or detected) through this interface so
/// the audit pipeline can turn it into an immutable audit record. The sink is
/// deliberately tiny: the agent wires it to the offline/online audit queue at
/// startup, and tests substitute their own collector.
/// </summary>
public interface IEnforcementEventSink
{
    /// <summary>Records one enforcement event.</summary>
    /// <remarks>
    /// Implementations must not throw. An adapter that raises an event must not
    /// fail the surrounding policy transaction because the audit queue was
    /// temporarily unavailable.
    /// </remarks>
    void Emit(AuditEvent auditEvent);
}

/// <summary>
/// Discards every enforcement event. Used when no audit sink is configured
/// (for example in unit tests or a console run without a control plane).
/// </summary>
public sealed class NullEnforcementEventSink : IEnforcementEventSink
{
    /// <summary>Shared instance; the type is stateless.</summary>
    public static NullEnforcementEventSink Instance { get; } = new();

    private NullEnforcementEventSink()
    {
    }

    /// <inheritdoc />
    public void Emit(AuditEvent auditEvent)
    {
    }
}
