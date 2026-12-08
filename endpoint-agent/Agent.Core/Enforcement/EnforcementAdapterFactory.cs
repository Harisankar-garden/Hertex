namespace EndpointAgent.Core.Enforcement;

/// <summary>
/// Selects the enforcement adapters for the current host.
///
/// Order matters: the network adapter runs first so the always-allow
/// control-plane rules are in place before any blocking rule is installed.
///
/// On Windows the real adapters enforce the policy: the Windows Filtering
/// Platform for the network, the device-installation and disk-attribute APIs
/// for removable storage, and Windows Defender Application Control for the
/// applications. Everywhere else the simulators run instead, which exercises
/// the full Dry-Run → Commit → Rollback pipeline without touching the
/// operating system.
///
/// The simulator is never used as a silent fallback on Windows. If the WFP
/// engine cannot be opened (for example because the agent is not elevated),
/// the real adapter reports the failure and the policy is rejected. Failing
/// open would be far worse than failing loudly.
/// </summary>
public static class EnforcementAdapterFactory
{
    /// <summary>Creates the ordered adapter set for this host.</summary>
    /// <param name="events">
    /// Receives the enforcement events the adapters raise. Defaults to a sink
    /// that discards them.
    /// </param>
    public static IReadOnlyList<IEnforcementAdapter> Create(IEnforcementEventSink? events = null)
    {
        var sink = events ?? NullEnforcementEventSink.Instance;

        return
        [
            CreateNetworkAdapter(sink),
            CreateUsbAdapter(sink),
            CreateAppControlAdapter(sink),
        ];
    }

    /// <summary>
    /// Picks the network adapter for the host: the real WFP adapter on
    /// Windows, the simulator everywhere else.
    /// </summary>
    private static IEnforcementAdapter CreateNetworkAdapter(IEnforcementEventSink events) =>
        OperatingSystem.IsWindows()
            ? new WindowsWfpAdapter(events: events)
            : new SimulatedNetworkAdapter(events);

    /// <summary>
    /// Picks the removable-storage adapter for the host: the real adapter on
    /// Windows, the simulator everywhere else.
    /// </summary>
    private static IEnforcementAdapter CreateUsbAdapter(IEnforcementEventSink events) =>
        OperatingSystem.IsWindows()
            ? new WindowsUsbAdapter(events: events)
            : new SimulatedUsbAdapter();

    /// <summary>
    /// Picks the application-control adapter for the host: the real WDAC
    /// adapter on Windows, the simulator everywhere else.
    /// </summary>
    private static IEnforcementAdapter CreateAppControlAdapter(IEnforcementEventSink events) =>
        OperatingSystem.IsWindows()
            ? new WindowsAppControlAdapter(events: events)
            : new SimulatedAppControlAdapter();
}
