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
    /// <summary>
    /// Creates a teardown session that removes every enforcement control the
    /// agent may have installed. It is used by the uninstaller
    /// (<c>Agent.Service.exe --cleanup</c>) so removing the product does not
    /// leave a machine with a dangling network deny, blocked USB ports or an
    /// application-control policy.
    /// </summary>
    /// <param name="events">
    /// Receives the enforcement events the adapters raise. Defaults to a sink
    /// that discards them.
    /// </param>
    public static CleanupSession CreateCleanupSession(IEnforcementEventSink? events = null) =>
        new(Create(events));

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

/// <summary>
/// Removes every enforcement control the agent installed.
///
/// The session runs the adapters' <see cref="IEnforcementAdapter.Rollback"/>
/// path with an exempt policy, which is the same path a policy change uses:
/// the WFP sub-layer is deleted by key, the agent's WDAC policy is removed and
/// removable devices are restored. Every adapter is torn down even when an
/// earlier one fails, and the failures are returned instead of thrown so the
/// uninstaller can report them and still delete the service.
/// </summary>
public sealed class CleanupSession : IDisposable
{
    private readonly IReadOnlyList<IEnforcementAdapter> _adapters;

    internal CleanupSession(IReadOnlyList<IEnforcementAdapter> adapters)
    {
        ArgumentNullException.ThrowIfNull(adapters);
        _adapters = adapters;
    }

    /// <summary>
    /// Tears down every adapter. Returns one message per adapter that failed;
    /// an empty list means the teardown was clean.
    /// </summary>
    public IReadOnlyList<string> RollbackAll()
    {
        var failures = new List<string>();
        foreach (var adapter in _adapters)
        {
            try
            {
                // Cleanup, not Rollback: the uninstaller runs in a fresh
                // process, so there is no in-memory apply to roll back. The
                // default interface implementation falls back to Rollback for
                // adapters that do not override it.
                adapter.Cleanup();
            }
            catch (Exception ex)
            {
                failures.Add($"{adapter.Name}: {ex.Message}");
            }
        }

        return failures;
    }

    /// <inheritdoc />
    public void Dispose()
    {
        foreach (var adapter in _adapters)
        {
            (adapter as IDisposable)?.Dispose();
        }
    }
}
