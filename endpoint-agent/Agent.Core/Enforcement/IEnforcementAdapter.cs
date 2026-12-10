namespace EndpointAgent.Core.Enforcement;

/// <summary>
/// An enforcement adapter applies a specific security control (network,
/// USB, application control). Each adapter supports the transactional
/// Dry-Run → Apply → Rollback pattern.
/// </summary>
public interface IEnforcementAdapter
{
    /// <summary>Human-readable adapter name (e.g. "WFP Network", "USB Storage").</summary>
    string Name { get; }

    /// <summary>
    /// Removes the controls this adapter installed, even when the process that
    /// applies it is not the process that installed them.
    ///
    /// This is the uninstall path (<c>Agent.Service.exe --cleanup</c>). It is
    /// deliberately separate from <see cref="Rollback"/>: rollback restores
    /// the state captured by an <see cref="Apply"/> in this process and is
    /// idempotent, while cleanup has to find and remove a policy a previous
    /// service instance left behind.
    /// </summary>
    void Cleanup() => Rollback(new PolicyDocument { Exempt = true });

    /// <summary>
    /// Validates that the policy can be applied without actually changing
    /// system state. Returns null on success, or an error message on failure.
    /// </summary>
    string? DryRun(PolicyDocument policy);

    /// <summary>
    /// Applies the policy to the system. Called only after ALL adapters
    /// pass dry-run. Throws on failure (triggers rollback of prior adapters).
    /// </summary>
    void Apply(PolicyDocument policy);

    /// <summary>
    /// Rolls back a previously applied policy. Called when a later adapter
    /// fails during the commit phase. Must be best-effort and idempotent.
    /// </summary>
    void Rollback(PolicyDocument policy);
}

/// <summary>
/// Canonical policy document parsed from the signed payload. Contains the
/// enforcement rules for each adapter.
/// </summary>
public sealed class PolicyDocument
{
    /// <summary>
    /// When true the endpoint is exempt from enforcement (an administrator
    /// workstation). Every adapter must skip its rules so the machine can never
    /// be locked out.
    /// </summary>
    public bool Exempt { get; init; }

    /// <summary>Fallback for unlisted domains; the product default is "block".</summary>
    public string DefaultDomainAction { get; init; } = "block";

    /// <summary>Network allow-list: permitted outbound destinations.</summary>
    public IReadOnlyList<NetworkRule> NetworkRules { get; init; } = [];

    /// <summary>Domains the endpoint may reach.</summary>
    public IReadOnlyList<string> AllowedDomains { get; init; } = [];

    /// <summary>Domains the endpoint must not reach.</summary>
    public IReadOnlyList<string> BlockedDomains { get; init; } = [];

    /// <summary>USB/removable storage policy.</summary>
    public UsbPolicy Usb { get; init; } = new();

    /// <summary>Application control policy.</summary>
    public AppControlPolicy AppControl { get; init; } = new();

    /// <summary>
    /// Control-plane connectivity endpoints that must ALWAYS be permitted
    /// regardless of policy (prevents lockout).
    /// </summary>
    public IReadOnlyList<string> ControlPlaneEndpoints { get; init; } = [];

    /// <summary>
    /// Identifier of the policy this document came from.
    /// </summary>
    /// <remarks>
    /// The adapters put this on every enforcement event so a violation in the
    /// console can name the policy that caused it, and an administrator can be
    /// pointed straight at the rule that needs changing.
    /// </remarks>
    public string? PolicyId { get; init; }
}

/// <summary>A network allow-list rule.</summary>
public sealed record NetworkRule(string Destination, int Port, string Protocol)
{
    /// <summary>
    /// True when the rule came from a domain rule that also allows its
    /// sub-domains. WFP matches addresses, not names, so the decoder expands
    /// the rule across the web ports and the adapter resolves the host at
    /// apply time; the flag is kept so the rule can be reported faithfully and
    /// so a future DNS-aware enforcer can apply the suffix semantics.
    /// </summary>
    public bool IncludeSubdomains { get; init; }
}

/// <summary>USB/removable storage enforcement policy.</summary>
public sealed class UsbPolicy
{
    /// <summary>When true, all removable storage is write-protected.</summary>
    public bool WriteProtect { get; init; }

    /// <summary>When true, all removable storage is blocked/ejected.</summary>
    public bool BlockAll { get; init; }

    /// <summary>Allowed VID-PID pairs (e.g. "0951:1666"). Empty = allow none if BlockAll.</summary>
    public IReadOnlyList<string> AllowedVidPid { get; init; } = [];

    /// <summary>
    /// Approved device serial numbers. A device is allowed when its VID-PID is
    /// listed OR its serial number is listed, which lets an operator approve
    /// one specific unit without opening the model to every device of that type.
    /// Empty = no serial-based exceptions.
    /// </summary>
    public IReadOnlyList<string> AllowedSerials { get; init; } = [];
}

/// <summary>Application control (WDAC/AppLocker) policy.</summary>
public sealed class AppControlPolicy
{
    /// <summary>When true, enforce application allow-listing.</summary>
    public bool Enabled { get; init; }

    /// <summary>Allowed publisher rules.</summary>
    public IReadOnlyList<string> AllowedPublishers { get; init; } = [];

    /// <summary>Allowed file hash rules (SHA-256).</summary>
    public IReadOnlyList<string> AllowedHashes { get; init; } = [];

    /// <summary>Executables explicitly permitted by the rule document.</summary>
    public IReadOnlyList<string> AllowedProcesses { get; init; } = [];

    /// <summary>Executables explicitly blocked by the rule document.</summary>
    public IReadOnlyList<string> BlockedProcesses { get; init; } = [];

    /// <summary>When true, run in audit-only mode (log but don't block).</summary>
    public bool AuditOnly { get; init; }
}
