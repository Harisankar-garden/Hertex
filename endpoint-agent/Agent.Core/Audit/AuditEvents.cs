namespace EndpointAgent.Core.Audit;

/// <summary>
/// Factory helpers for the events the service emits. Keeping the event type
/// strings in one place means the control plane's severity mapping and the
/// portal's badges stay in sync.
/// </summary>
public static class AuditEvents
{
    // Lifecycle
    public const string AgentEnrolled = "agent.enrolled";
    public const string PolicyApplied = "policy.applied";
    public const string PolicyRejected = "policy.rejected";
    public const string PolicyExempt = "policy.exempt";
    public const string PolicyApplyFailed = "policy.apply_failed";
    public const string CertificateRenewed = "certificate.renewed";
    public const string CertificateRenewalFailed = "certificate.renewal_failed";

    // Enforcement (emitted by the Windows adapters once Phase 2 lands)
    public const string UsbStorageDetected = "usb.storage_detected";
    public const string DomainBlocked = "domain.blocked";
    public const string ApplicationBlocked = "application.blocked";

    // The action an endpoint took. The control plane turns these into the
    // rows of the console's violations feed, so the values are part of the
    // contract between the agent and the server.
    public const string ActionBlocked = "blocked";
    public const string ActionAllowed = "allowed";

    /// <summary>The device completed enrollment.</summary>
    public static AuditEvent Enrolled(string deviceId, ulong versionEpoch) =>
        Create(
            AgentEnrolled,
            target: deviceId,
            summary: $"Device {deviceId} enrolled at policy epoch {versionEpoch}.",
            severity: "info");

    /// <summary>A policy bundle was verified and committed.</summary>
    public static AuditEvent Applied(string policyId, ulong versionEpoch, IReadOnlyList<string> adapters) =>
        Create(
            PolicyApplied,
            target: policyId,
            summary: $"Policy {policyId} epoch {versionEpoch} applied to {adapters.Count} adapters.",
            severity: "info");

    /// <summary>A policy bundle failed verification or anti-rollback.</summary>
    public static AuditEvent Rejected(string policyId, ulong versionEpoch, string? reason) =>
        Create(
            PolicyRejected,
            target: policyId,
            summary: $"Policy {policyId} epoch {versionEpoch} rejected: {reason ?? "unknown reason"}.",
            severity: "warning");

    /// <summary>The endpoint is exempt, so enforcement was skipped.</summary>
    public static AuditEvent Exempt(string policyId, ulong versionEpoch) =>
        Create(
            PolicyExempt,
            target: policyId,
            summary: $"Policy {policyId} epoch {versionEpoch} skipped: device is unrestricted.",
            severity: "warning");

    /// <summary>An adapter failed and the change was rolled back.</summary>
    public static AuditEvent ApplyFailed(string policyId, ulong versionEpoch, string? reason) =>
        Create(
            PolicyApplyFailed,
            target: policyId,
            summary: $"Policy {policyId} epoch {versionEpoch} failed to apply: {reason ?? "unknown error"}.",
            severity: "critical");

    /// <summary>The device certificate was renewed before expiry.</summary>
    public static AuditEvent Renewed(string deviceId, DateTimeOffset newNotAfter) =>
        Create(
            CertificateRenewed,
            target: deviceId,
            summary: $"Device certificate renewed; valid until {newNotAfter:u}.",
            severity: "info");

    /// <summary>Automatic certificate renewal failed and will be retried.</summary>
    public static AuditEvent RenewalFailed(string deviceId, string? reason) =>
        Create(
            CertificateRenewalFailed,
            target: deviceId,
            summary: $"Device certificate renewal failed: {reason ?? "unknown error"}.",
            severity: "critical");

    /// <summary>An unknown storage device was plugged in.</summary>
    /// <param name="serialNumber">Serial number of the device, or its instance id.</param>
    /// <param name="description">Human-readable device description.</param>
    /// <param name="policyId">Policy that decided the outcome, when there was one.</param>
    /// <param name="blocked">
    /// True when the endpoint blocked the device, false when it merely permitted
    /// it. A device that is permitted is not a violation, so the two cases must
    /// not be reported the same way.
    /// </param>
    public static AuditEvent StorageDetected(
        string serialNumber,
        string? description = null,
        string? policyId = null,
        bool blocked = true)
    {
        var action = blocked ? ActionBlocked : ActionAllowed;
        var severity = blocked ? "warning" : "info";
        var summary = string.IsNullOrWhiteSpace(description)
            ? $"Storage device {serialNumber} {(blocked ? "blocked" : "detected")}."
            : $"Storage device {serialNumber} {(blocked ? "blocked" : "detected")} ({description}).";

        return Create(
            UsbStorageDetected,
            target: serialNumber,
            summary: summary,
            severity: severity,
            serialNumber: serialNumber,
            action: action,
            policyId: policyId);
    }

    /// <summary>A domain was blocked by policy.</summary>
    /// <param name="domain">The domain that was blocked.</param>
    /// <param name="policyId">Policy that decided the outcome, when there was one.</param>
    public static AuditEvent DomainWasBlocked(string domain, string? policyId = null) =>
        Create(
            DomainBlocked,
            target: domain,
            summary: $"Blocked connection to {domain}.",
            severity: "warning",
            action: ActionBlocked,
            policyId: policyId);

    /// <summary>An application launch was blocked by policy.</summary>
    /// <param name="process">The executable that was blocked.</param>
    /// <param name="policyId">Policy that decided the outcome, when there was one.</param>
    public static AuditEvent ApplicationWasBlocked(string process, string? policyId = null) =>
        Create(
            ApplicationBlocked,
            target: process,
            summary: $"Blocked application {process}.",
            severity: "warning",
            action: ActionBlocked,
            policyId: policyId);

    private static AuditEvent Create(
        string eventType,
        string target,
        string summary,
        string severity,
        string? serialNumber = null,
        string? action = null,
        string? policyId = null) =>
        new()
        {
            EventId = $"evt-{Guid.NewGuid():N}",
            EventType = eventType,
            Timestamp = DateTimeOffset.UtcNow,
            Target = target,
            Summary = summary,
            Severity = severity,
            SerialNumber = serialNumber,
            Action = action,
            PolicyId = policyId,
        };
}
