namespace EndpointAgent.Core.Audit;

/// <summary>
/// Transport that delivers one audit event to the control plane.
/// Implementations must return <c>false</c> (rather than throw) for a
/// recoverable rejection so the caller can retry later.
/// </summary>
public interface IAuditSink
{
    /// <summary>Submits one event. Returns true when the control plane accepted it.</summary>
    Task<bool> SubmitAsync(AuditEvent auditEvent, CancellationToken cancellationToken);
}
