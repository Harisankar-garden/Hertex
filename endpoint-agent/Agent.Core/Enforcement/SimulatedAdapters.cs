using EndpointAgent.Core.Audit;

namespace EndpointAgent.Core.Enforcement;

/// <summary>
/// Simulated enforcement adapters for testing and cross-platform development.
/// Track applied state in memory; no actual OS changes are made.
/// </summary>
public sealed class SimulatedNetworkAdapter : IEnforcementAdapter
{
    private readonly IEnforcementEventSink _events;

    /// <summary>Creates the simulated network adapter.</summary>
    /// <param name="events">
    /// Receives the blocked-domain events. Defaults to a sink that discards
    /// them.
    /// </param>
    public SimulatedNetworkAdapter(IEnforcementEventSink? events = null)
    {
        _events = events ?? NullEnforcementEventSink.Instance;
    }

    public string Name => "WFP Network (simulated)";
    public List<NetworkRule> AppliedRules { get; private set; } = [];
    public bool DryRunShouldFail { get; set; }
    public bool ApplyShouldFail { get; set; }
    public int RollbackCount { get; private set; }

    public string? DryRun(PolicyDocument policy)
    {
        if (DryRunShouldFail) return "Simulated dry-run failure";
        // Always-allow: control-plane endpoints must be present.
        if (policy.ControlPlaneEndpoints.Count == 0)
            return "Policy must specify control-plane endpoints to prevent lockout";
        return null;
    }

    public void Apply(PolicyDocument policy)
    {
        if (ApplyShouldFail) throw new InvalidOperationException("Simulated apply failure");
        AppliedRules = policy.NetworkRules.ToList();

        // Mirror the real adapter so the enforcement event path is exercised
        // on every platform, not only on Windows.
        foreach (var domain in policy.BlockedDomains)
        {
            try
            {
                _events.Emit(AuditEvents.DomainWasBlocked(domain, policy.PolicyId));
            }
            catch (Exception)
            {
                // The audit sink is best effort.
            }
        }
    }

    public void Rollback(PolicyDocument policy)
    {
        RollbackCount++;
        AppliedRules = [];
    }
}

/// <summary>Simulated USB/removable storage adapter.</summary>
public sealed class SimulatedUsbAdapter : IEnforcementAdapter
{
    public string Name => "USB Storage (simulated)";
    public UsbPolicy? AppliedPolicy { get; private set; }
    public bool DryRunShouldFail { get; set; }
    public bool ApplyShouldFail { get; set; }
    public int RollbackCount { get; private set; }

    public string? DryRun(PolicyDocument policy)
    {
        if (DryRunShouldFail) return "Simulated USB dry-run failure";
        return null;
    }

    public void Apply(PolicyDocument policy)
    {
        if (ApplyShouldFail) throw new InvalidOperationException("Simulated USB apply failure");
        AppliedPolicy = policy.Usb;
    }

    public void Rollback(PolicyDocument policy)
    {
        RollbackCount++;
        AppliedPolicy = null;
    }
}

/// <summary>Simulated WDAC/AppLocker adapter.</summary>
public sealed class SimulatedAppControlAdapter : IEnforcementAdapter
{
    public string Name => "WDAC/AppLocker (simulated)";
    public AppControlPolicy? AppliedPolicy { get; private set; }
    public bool DryRunShouldFail { get; set; }
    public bool ApplyShouldFail { get; set; }
    public int RollbackCount { get; private set; }

    public string? DryRun(PolicyDocument policy)
    {
        if (DryRunShouldFail) return "Simulated AppControl dry-run failure";
        return null;
    }

    public void Apply(PolicyDocument policy)
    {
        if (ApplyShouldFail) throw new InvalidOperationException("Simulated AppControl apply failure");
        AppliedPolicy = policy.AppControl;
    }

    public void Rollback(PolicyDocument policy)
    {
        RollbackCount++;
        AppliedPolicy = null;
    }
}
