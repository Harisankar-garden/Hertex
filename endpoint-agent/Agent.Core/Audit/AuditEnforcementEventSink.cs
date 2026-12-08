namespace EndpointAgent.Core.Audit;

/// <summary>
/// Routes enforcement events into the offline audit queue.
///
/// The enforcement adapters report what they blocked or detected through
/// <see cref="Enforcement.IEnforcementEventSink"/>. This adapter turns those
/// events into queued audit records so a blocked domain, application or USB
/// device shows up in the console's Audit Log.
///
/// The sink never throws and never blocks enforcement: <see cref="AuditClient.Record"/>
/// already swallows queue failures, and this type adds a second guard so a
/// broken telemetry path can never fail a policy apply.
/// </summary>
public sealed class AuditEnforcementEventSink : Enforcement.IEnforcementEventSink
{
    private readonly AuditClient _audit;

    /// <summary>Creates the sink over an audit client.</summary>
    /// <param name="audit">The audit client that owns the offline queue.</param>
    public AuditEnforcementEventSink(AuditClient audit)
    {
        _audit = audit ?? throw new ArgumentNullException(nameof(audit));
    }

    /// <inheritdoc />
    public void Emit(AuditEvent auditEvent)
    {
        if (auditEvent is null)
        {
            return;
        }

        try
        {
            _audit.Record(auditEvent);
        }
        catch (Exception)
        {
            // Telemetry is best effort. A blocked connection must stay blocked
            // even when the audit queue is unavailable.
        }
    }
}
