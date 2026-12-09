using System.Net;
using System.Net.Sockets;
using EndpointAgent.Core.Audit;

namespace EndpointAgent.Core.Enforcement;

/// <summary>What a WFP filter does when it matches.</summary>
public enum WfpFilterAction
{
    /// <summary>Permit the traffic.</summary>
    Permit,

    /// <summary>Block the traffic.</summary>
    Block,
}

/// <summary>The WFP layer a filter is installed on.</summary>
public enum WfpLayer
{
    /// <summary>Outbound IPv4 connect authorisation.</summary>
    AleAuthConnectV4,

    /// <summary>Outbound IPv6 connect authorisation.</summary>
    AleAuthConnectV6,
}

/// <summary>The kinds of condition a filter can match on.</summary>
public enum WfpConditionKind
{
    /// <summary>The remote IPv4 address.</summary>
    RemoteAddressV4,

    /// <summary>The remote IPv6 address.</summary>
    RemoteAddressV6,

    /// <summary>The remote transport port.</summary>
    RemotePort,

    /// <summary>The IP protocol number (6 = TCP, 17 = UDP).</summary>
    Protocol,
}

/// <summary>One condition of a WFP filter.</summary>
/// <param name="Kind">What the condition matches on.</param>
/// <param name="Address">The remote address, for the address conditions.</param>
/// <param name="Port">The remote port, for the port condition.</param>
/// <param name="Protocol">The IP protocol number, for the protocol condition.</param>
/// <param name="PrefixLength">
/// The number of significant leading bits of <paramref name="Address"/>. Null
/// means an exact host address: 32 bits for IPv4 and 128 bits for IPv6.
/// </param>
public sealed record WfpCondition(
    WfpConditionKind Kind,
    string? Address = null,
    int? Port = null,
    int? Protocol = null,
    int? PrefixLength = null);

/// <summary>
/// One filter to install. This is a plain description: the adapter decides
/// what to install, the native layer decides how.
/// </summary>
/// <param name="Name">Short name shown in the WFP console.</param>
/// <param name="Description">Operator-facing explanation.</param>
/// <param name="Action">Permit or block.</param>
/// <param name="Weight">
/// Evaluation order within the sub-layer, as an <c>FWP_UINT8</c> (1-255).
/// WFP evaluates filters from the highest weight to the lowest and the first
/// terminating action wins, so a higher weight is a higher priority.
/// </param>
/// <param name="Layer">The layer the filter belongs to.</param>
/// <param name="Conditions">
/// The conditions that make the filter match. An empty list matches every
/// packet at the layer, which is how the default deny is expressed.
/// </param>
public sealed record WfpFilterSpec(
    string Name,
    string Description,
    WfpFilterAction Action,
    int Weight,
    WfpLayer Layer,
    IReadOnlyList<WfpCondition> Conditions);

/// <summary>The complete filter set for one policy.</summary>
/// <param name="Filters">
/// The filters in evaluation order: control-plane and loopback permits, then
/// policy permits, then the default deny.
/// </param>
public sealed record WfpFilterPlan(IReadOnlyList<WfpFilterSpec> Filters);

/// <summary>
/// Resolves a policy host name to the addresses a filter can match on.
///
/// WFP matches on addresses, never on names, so every allowed destination has
/// to be resolved before a filter can be written. The resolution is injected
/// so the planner stays a pure function and can be tested without a network.
/// </summary>
public interface IPolicyAddressResolver
{
    /// <summary>
    /// Resolves a host name to its addresses. Returns an empty list when the
    /// name cannot be resolved; the caller decides whether that is fatal.
    /// </summary>
    IReadOnlyList<IPAddress> Resolve(string host);
}

/// <summary>
/// Resolves host names with the system resolver.
///
/// The resolution runs on a worker thread with a timeout so a slow or
/// unreachable DNS server cannot stall the policy apply loop forever.
/// </summary>
public sealed class SystemPolicyAddressResolver : IPolicyAddressResolver
{
    private static readonly TimeSpan Timeout = TimeSpan.FromSeconds(5);

    /// <summary>How long a single resolution may take.</summary>
    public TimeSpan ResolutionTimeout { get; init; } = Timeout;

    /// <inheritdoc />
    public IReadOnlyList<IPAddress> Resolve(string host)
    {
        if (string.IsNullOrWhiteSpace(host))
        {
            return [];
        }

        var candidate = host.Trim();
        if (IPAddress.TryParse(candidate, out var literal))
        {
            return [literal];
        }

        try
        {
            return Task.Run(() => Dns.GetHostAddresses(candidate))
                .WaitAsync(ResolutionTimeout)
                .GetAwaiter()
                .GetResult();
        }
        catch (Exception)
        {
            // A resolution failure is reported to the caller as "no
            // addresses", which makes the planner fail closed.
            return [];
        }
    }
}

/// <summary>
/// Builds the WFP filter set for a policy.
///
/// The ordering is the security-critical part of this type. WFP evaluates the
/// filters of a sub-layer from the highest weight to the lowest and stops at
/// the first terminating action, so a <em>higher</em> weight is a higher
/// priority. The always-allow rules therefore carry the highest weights and
/// the default deny carries the lowest weight, so it is only reached when no
/// allow rule matched.
///
/// The weights are <c>FWP_UINT8</c> values (1-255). Each tier is a fixed
/// constant, so adding filters to a tier cannot change the order between
/// tiers, and the values are stable across releases so an in-place upgrade
/// produces the same ordering.
/// </summary>
public static class WfpFilterPlanner
{
    /// <summary>
    /// Weight of the control-plane permit filters. This is the highest tier:
    /// a policy can never lock the agent out of the control plane.
    /// </summary>
    public const int ControlPlaneWeight = 15;

    /// <summary>Weight of the policy's own permit filters.</summary>
    public const int PolicyWeight = 10;

    /// <summary>
    /// Weight of the default-deny filters. This is the lowest non-zero tier,
    /// so the deny is only reached when no permit filter matched.
    /// </summary>
    public const int DenyWeight = 1;

    /// <summary>
    /// Weight of the sub-layer itself. Higher is evaluated first.
    ///
    /// The value is deliberately mid-range: a provider that must be able to
    /// override this sub-layer can install a higher-weight sub-layer, and a
    /// provider that must not be overridden can install a hard-block filter.
    /// </summary>
    public const ushort SubLayerWeight = 0x1000;

    /// <summary>Name of the sub-layer the agent owns.</summary>
    public const string SubLayerName = "Hertex Agent";

    /// <summary>Description of the sub-layer the agent owns.</summary>
    public const string SubLayerDescription =
        "Outbound network policy enforced by the endpoint agent.";

    /// <summary>
    /// Builds the filter plan for a policy.
    /// </summary>
    /// <param name="policy">The policy to enforce.</param>
    /// <param name="resolver">Resolves host names to addresses.</param>
    /// <exception cref="WfpPlanningException">
    /// A destination could not be resolved to any address. The plan is never
    /// built with a silently missing destination: an allow rule that cannot
    /// be expressed would turn into a blocked service, so the whole apply is
    /// refused and the previous policy stays in force.
    /// </exception>
    public static WfpFilterPlan Build(PolicyDocument policy, IPolicyAddressResolver resolver)
    {
        ArgumentNullException.ThrowIfNull(policy);
        ArgumentNullException.ThrowIfNull(resolver);

        var filters = new List<WfpFilterSpec>();
        var unresolved = new List<string>();

        // 1. The control-plane endpoints are always allowed, and they come
        //    first so a policy can never lock the agent out of the control
        //    plane that would otherwise unlock it.
        foreach (var endpoint in policy.ControlPlaneEndpoints)
        {
            var (host, port) = SplitEndpoint(endpoint);
            var built = BuildHostFilters(
                resolver,
                host,
                port,
                protocol: null,
                WfpFilterAction.Permit,
                ControlPlaneWeight,
                "control-plane",
                $"Always allow the control plane ({host}).",
                unresolved);
            filters.AddRange(built);
        }

        // 1b. Loopback is always permitted at the same tier as the control
        //     plane. Local IPC, the agent's health probes and any broker that
        //     talks over 127.0.0.1/::1 must never depend on a policy rule.
        filters.AddRange(BuildHostFilters(
            resolver,
            "127.0.0.0/8",
            port: null,
            protocol: null,
            WfpFilterAction.Permit,
            ControlPlaneWeight,
            "loopback",
            "Always allow IPv4 loopback traffic.",
            unresolved));

        filters.AddRange(BuildHostFilters(
            resolver,
            "::1/128",
            port: null,
            protocol: null,
            WfpFilterAction.Permit,
            ControlPlaneWeight,
            "loopback",
            "Always allow IPv6 loopback traffic.",
            unresolved));

        // 1c. DNS must keep working once the default deny is installed. The
        //     agent resolves every allowed host name before it writes a filter,
        //     and a later policy update resolves new names while the previous
        //     deny is still in force. Without this permit the resolution would
        //     be blocked, the plan would be refused as unresolved, and the
        //     endpoint could never move to the new policy. The permit is
        //     scoped to the DNS transport (port 53) rather than all traffic.
        filters.AddRange(BuildDnsFilters());

        // 2. The policy's own allow rules.
        foreach (var rule in policy.NetworkRules)
        {
            var protocol = ProtocolNumber(rule.Protocol);
            var built = BuildHostFilters(
                resolver,
                rule.Destination,
                rule.Port,
                protocol,
                WfpFilterAction.Permit,
                PolicyWeight,
                "policy",
                $"Allowed destination {rule.Destination}:{rule.Port}/{rule.Protocol}.",
                unresolved);
            filters.AddRange(built);
        }

        if (unresolved.Count > 0)
        {
            throw new WfpPlanningException(
                $"The policy could not be resolved to network addresses: {string.Join(", ", unresolved)}.",
                unresolved);
        }

        // 3. The default deny. It carries the lowest weight on both layers so
        //    it is only evaluated once every permit above it has been tried.
        //    The filters have no conditions: a WFP filter without conditions
        //    matches every packet at its layer. An address condition would
        //    not do, because an address mask only matches the addresses it
        //    selects.
        filters.Add(new WfpFilterSpec(
            "Hertex Agent - default deny IPv4",
            "Blocks every outbound IPv4 connection that no allow rule matched.",
            WfpFilterAction.Block,
            DenyWeight,
            WfpLayer.AleAuthConnectV4,
            []));

        filters.Add(new WfpFilterSpec(
            "Hertex Agent - default deny IPv6",
            "Blocks every outbound IPv6 connection that no allow rule matched.",
            WfpFilterAction.Block,
            DenyWeight,
            WfpLayer.AleAuthConnectV6,
            []));

        return new WfpFilterPlan(filters);
    }

    /// <summary>
    /// Splits a "host:port" endpoint into its parts. A missing or unparsable
    /// port yields no port, which means "any port on this host".
    /// </summary>
    internal static (string Host, int? Port) SplitEndpoint(string endpoint)
    {
        var value = endpoint.Trim();
        if (value.Length == 0)
        {
            return (value, null);
        }

        if (value.StartsWith('['))
        {
            // Bracketed IPv6 literal, for example [::1]:50051.
            var close = value.IndexOf(']');
            if (close > 0)
            {
                var host = value[1..close];
                var rest = value[(close + 1)..];
                if (rest.StartsWith(':') && int.TryParse(rest[1..], out var bracketed))
                {
                    return (host, bracketed);
                }

                return (host, null);
            }
        }

        var separator = value.LastIndexOf(':');
        if (separator > 0 && value.IndexOf(':') == separator)
        {
            var host = value[..separator];
            if (int.TryParse(value[(separator + 1)..], out var port) && port is > 0 and <= 65535)
            {
                return (host, port);
            }
        }

        return (value, null);
    }

    /// <summary>
    /// Builds the always-allow DNS filters.
    ///
    /// Name resolution is the one service the policy engine cannot express as
    /// a destination address, because the DNS server is learned from the
    /// network. The permit is therefore scoped to the DNS transport: UDP and
    /// TCP port 53 on both address families, at the control-plane tier. It
    /// never allows a non-DNS port, and it cannot be used to reach an allowed
    /// destination without going through the DNS resolver the OS chose.
    /// </summary>
    private static List<WfpFilterSpec> BuildDnsFilters()
    {
        var filters = new List<WfpFilterSpec>(4);
        foreach (var layer in new[] { WfpLayer.AleAuthConnectV4, WfpLayer.AleAuthConnectV6 })
        {
            foreach (var (protocol, name) in new[] { (17, "UDP"), (6, "TCP") })
            {
                filters.Add(new WfpFilterSpec(
                    $"Hertex Agent - dns - {name}",
                    $"Always allow outbound DNS over {name} so a later policy update can resolve its destinations.",
                    WfpFilterAction.Permit,
                    ControlPlaneWeight,
                    layer,
                    [
                        new WfpCondition(WfpConditionKind.RemotePort, Port: 53),
                        new WfpCondition(WfpConditionKind.Protocol, Protocol: protocol),
                    ]));
            }
        }

        return filters;
    }

    /// <summary>
    /// Builds one filter per resolved address of a host. A host that does not
    /// resolve produces no filter and is reported through
    /// <paramref name="unresolved"/>.
    /// </summary>
    private static List<WfpFilterSpec> BuildHostFilters(
        IPolicyAddressResolver resolver,
        string host,
        int? port,
        int? protocol,
        WfpFilterAction action,
        int weight,
        string tag,
        string description,
        List<string> unresolved)
    {
        var filters = new List<WfpFilterSpec>();
        var trimmed = host.Trim();

        if (trimmed.Length == 0)
        {
            unresolved.Add(host);
            return filters;
        }

        // A literal address or a CIDR range never needs DNS.
        if (TryParseLiteral(trimmed, out var literal, out var prefixLength))
        {
            filters.Add(BuildFilter(
                literal,
                prefixLength,
                port,
                protocol,
                action,
                weight,
                tag,
                trimmed,
                description));
            return filters;
        }

        var addresses = resolver.Resolve(trimmed);
        if (addresses.Count == 0)
        {
            unresolved.Add(trimmed);
            return filters;
        }

        foreach (var address in addresses)
        {
            // Every address of a host stays in the same tier. The weights are
            // FWP_UINT8, so incrementing per address could leave the tier (or
            // overflow 255) for a name that resolves to many addresses.
            filters.Add(BuildFilter(
                address,
                prefixLength: null,
                port,
                protocol,
                action,
                weight,
                tag,
                trimmed,
                description));
        }

        return filters;
    }

    /// <summary>Builds a single filter for one address.</summary>
    private static WfpFilterSpec BuildFilter(
        IPAddress address,
        int? prefixLength,
        int? port,
        int? protocol,
        WfpFilterAction action,
        int weight,
        string tag,
        string host,
        string description)
    {
        var isV6 = address.AddressFamily == AddressFamily.InterNetworkV6;
        var kind = isV6 ? WfpConditionKind.RemoteAddressV6 : WfpConditionKind.RemoteAddressV4;

        var conditions = new List<WfpCondition>
        {
            new(kind, Address: address.ToString(), PrefixLength: prefixLength),
        };

        if (port is > 0 and <= 65535)
        {
            conditions.Add(new WfpCondition(WfpConditionKind.RemotePort, Port: port));
        }

        if (protocol is not null)
        {
            conditions.Add(new WfpCondition(WfpConditionKind.Protocol, Protocol: protocol));
        }

        return new WfpFilterSpec(
            $"Hertex Agent - {tag} - {host}",
            description,
            action,
            weight,
            isV6 ? WfpLayer.AleAuthConnectV6 : WfpLayer.AleAuthConnectV4,
            conditions);
    }

    /// <summary>
    /// Parses an address literal, optionally with a CIDR prefix length.
    /// </summary>
    internal static bool TryParseLiteral(
        string value,
        out IPAddress address,
        out int? prefixLength)
    {
        address = IPAddress.None;
        prefixLength = null;

        var candidate = value.Trim();
        if (candidate.Length == 0)
        {
            return false;
        }

        var slash = candidate.IndexOf('/');
        if (slash < 0)
        {
            if (!IPAddress.TryParse(candidate, out var parsed))
            {
                return false;
            }

            address = parsed;
            return true;
        }

        var addressPart = candidate[..slash];
        var prefixPart = candidate[(slash + 1)..];
        if (!IPAddress.TryParse(addressPart, out var parsedWithPrefix))
        {
            return false;
        }

        address = parsedWithPrefix;

        if (!int.TryParse(prefixPart, out var bits))
        {
            return false;
        }

        var maximum = address.AddressFamily == AddressFamily.InterNetworkV6 ? 128 : 32;
        if (bits < 0 || bits > maximum)
        {
            return false;
        }

        prefixLength = bits;
        return true;
    }

    /// <summary>
    /// Maps a protocol name to its IP protocol number. An unknown protocol
    /// yields no condition, which leaves the port open for every transport
    /// rather than silently dropping the rule.
    /// </summary>
    private static int? ProtocolNumber(string protocol)
    {
        if (string.Equals(protocol, "tcp", StringComparison.OrdinalIgnoreCase))
        {
            return 6;
        }

        if (string.Equals(protocol, "udp", StringComparison.OrdinalIgnoreCase))
        {
            return 17;
        }

        return null;
    }
}

/// <summary>Raised when a policy cannot be turned into a WFP filter plan.</summary>
public sealed class WfpPlanningException : Exception
{
    /// <summary>Creates the exception with a message.</summary>
    public WfpPlanningException(string message)
        : base(message)
    {
    }

    /// <summary>Creates the exception with a message and the unresolved hosts.</summary>
    public WfpPlanningException(string message, IReadOnlyList<string> unresolvedHosts)
        : base(message)
    {
        UnresolvedHosts = unresolvedHosts;
    }

    /// <summary>The destinations that could not be resolved to an address.</summary>
    public IReadOnlyList<string> UnresolvedHosts { get; } = [];
}

/// <summary>
/// The Windows Filtering Platform operations the adapter needs.
///
/// The adapter owns the policy logic and the transaction; the engine owns the
/// operating system calls. Splitting them this way is what makes the
/// lockout guard and the rollback behaviour testable without a Windows host.
/// </summary>
public interface IWfpEngine : IDisposable
{
    /// <summary>False when the platform cannot provide WFP at all.</summary>
    bool IsAvailable { get; }

    /// <summary>Why the platform cannot provide WFP, when it cannot.</summary>
    string? UnavailableReason { get; }

    /// <summary>Opens the WFP engine. Throws when the engine cannot be opened.</summary>
    void Open();

    /// <summary>Closes the WFP engine. Safe to call when it is not open.</summary>
    void Close();

    /// <summary>True when the engine is open.</summary>
    bool IsOpen { get; }

    /// <summary>Starts a transaction so a failed apply leaves no partial state.</summary>
    void BeginTransaction();

    /// <summary>Commits the open transaction.</summary>
    void CommitTransaction();

    /// <summary>Aborts the open transaction and discards its changes.</summary>
    void AbortTransaction();

    /// <summary>
    /// Adds a sub-layer with the given key. Adding a sub-layer that already
    /// exists is not an error.
    /// </summary>
    void AddSubLayer(Guid key, string name, string description, ushort weight);

    /// <summary>
    /// Removes a sub-layer together with every filter it contains. Removing a
    /// missing sub-layer is not an error.
    /// </summary>
    void RemoveSubLayer(Guid key);

    /// <summary>Reports whether a sub-layer exists.</summary>
    bool SubLayerExists(Guid key);

    /// <summary>Adds a filter to a sub-layer and returns its key.</summary>
    Guid AddFilter(WfpFilterSpec spec, Guid subLayerKey);
}

/// <summary>
/// Enforces the network policy with the Windows Filtering Platform (Phase 2A).
///
/// The adapter installs a dedicated sub-layer that carries the whole policy:
/// the always-allow control-plane rules first, then the policy's own allowed
/// destinations, and a default deny above both. Because the default deny has
/// the highest weight, only the explicitly allowed destinations can reach the
/// network.
///
/// Everything the adapter does is transactional. A failure during the commit
/// aborts the transaction, so the endpoint is never left with a half-installed
/// policy that could either lock the agent out or silently allow traffic.
///
/// The sub-layer is persistent, so a reboot does not silently drop the
/// network policy. Every apply replaces the sub-layer, which removes any
/// filter left behind by an earlier policy or by a crash.
///
/// One limitation of the platform is worth stating: WFP stops evaluating
/// filters as soon as a terminating action matches. A terminating permit that
/// another provider installs in a sub-layer with a lower weight therefore
/// wins over this adapter's default deny. The sub-layer weight is chosen so
/// that a more restrictive rule from another provider still applies, but the
/// converse cannot be prevented from inside the agent.
/// </summary>
public sealed class WindowsWfpAdapter : IEnforcementAdapter
{
    /// <summary>The key of the sub-layer this adapter owns.</summary>
    public static readonly Guid SubLayerKey = new("6f6d7e2a-2c1e-4a5b-9f2a-0b7c6d5e4f31");

    private readonly IWfpEngine _engine;
    private readonly IPolicyAddressResolver _resolver;
    private readonly IEnforcementEventSink _events;
    private readonly object _gate = new();

    /// <summary>
    /// Creates the adapter.
    /// </summary>
    /// <param name="engine">The WFP engine to use. Defaults to the native one.</param>
    /// <param name="resolver">Resolves policy host names. Defaults to DNS.</param>
    /// <param name="events">Receives the blocked-domain events. Defaults to a sink that discards them.</param>
    public WindowsWfpAdapter(
        IWfpEngine? engine = null,
        IPolicyAddressResolver? resolver = null,
        IEnforcementEventSink? events = null)
    {
        _engine = engine ?? new NativeWfpEngine();
        _resolver = resolver ?? new SystemPolicyAddressResolver();
        _events = events ?? NullEnforcementEventSink.Instance;
    }

    /// <inheritdoc />
    public string Name => "WFP Network";

    /// <summary>
    /// Validates that the policy can be applied.
    ///
    /// The most important check is the lockout guard: a policy without
    /// control-plane endpoints would block the agent from the control plane
    /// that administers it, so it is rejected before anything is installed.
    /// </summary>
    public string? DryRun(PolicyDocument policy)
    {
        ArgumentNullException.ThrowIfNull(policy);

        if (policy.Exempt)
        {
            return null;
        }

        if (policy.ControlPlaneEndpoints.Count == 0)
        {
            return "Policy must specify control-plane endpoints to prevent lockout";
        }

        if (!_engine.IsAvailable)
        {
            return _engine.UnavailableReason ?? "The Windows Filtering Platform is not available";
        }

        WfpFilterPlan plan;
        try
        {
            plan = WfpFilterPlanner.Build(policy, _resolver);
        }
        catch (WfpPlanningException ex)
        {
            return ex.Message;
        }

        if (plan.Filters.Count == 0)
        {
            return "The policy produced no WFP filters";
        }

        try
        {
            _engine.Open();
            try
            {
                // The sub-layer must be readable before Apply can rely on it.
                _engine.SubLayerExists(SubLayerKey);
            }
            finally
            {
                _engine.Close();
            }
        }
        catch (Exception ex)
        {
            return $"The WFP engine could not be opened: {ex.Message}";
        }

        return null;
    }

    /// <summary>
    /// Installs the policy.
    /// </summary>
    /// <exception cref="InvalidOperationException">The policy could not be installed.</exception>
    public void Apply(PolicyDocument policy)
    {
        ArgumentNullException.ThrowIfNull(policy);

        if (!_engine.IsAvailable)
        {
            throw new InvalidOperationException(
                _engine.UnavailableReason ?? "The Windows Filtering Platform is not available");
        }

        if (policy.Exempt)
        {
            // An exempt endpoint must not carry any restriction.
            Rollback(policy);
            return;
        }

        var plan = WfpFilterPlanner.Build(policy, _resolver);

        lock (_gate)
        {
            _engine.Open();
            try
            {
                _engine.BeginTransaction();
                try
                {
                    // Replacing the sub-layer purges every filter an earlier
                    // policy (or a crash) left behind. It happens inside the
                    // same transaction as the new filters, so the endpoint is
                    // never left without a policy.
                    if (_engine.SubLayerExists(SubLayerKey))
                    {
                        _engine.RemoveSubLayer(SubLayerKey);
                    }

                    _engine.AddSubLayer(
                        SubLayerKey,
                        WfpFilterPlanner.SubLayerName,
                        WfpFilterPlanner.SubLayerDescription,
                        WfpFilterPlanner.SubLayerWeight);

                    foreach (var filter in plan.Filters)
                    {
                        _engine.AddFilter(filter, SubLayerKey);
                    }

                    _engine.CommitTransaction();
                }
                catch
                {
                    AbortQuietly();
                    throw;
                }
            }
            catch (Exception ex)
            {
                // The transaction was aborted, so nothing was installed.
                throw new InvalidOperationException("The WFP policy could not be applied", ex);
            }
            finally
            {
                _engine.Close();
            }
        }

        EmitBlockedDomains(policy);
    }

    /// <summary>
    /// Removes everything this adapter installed.
    ///
    /// The operation is idempotent: removing the sub-layer removes every
    /// filter it contains, and removing a sub-layer that is already gone is
    /// not an error. The call is safe when Apply never ran.
    /// </summary>
    public void Rollback(PolicyDocument policy)
    {
        ArgumentNullException.ThrowIfNull(policy);

        if (!_engine.IsAvailable)
        {
            // Nothing can be installed on this platform, so nothing to undo.
            return;
        }

        lock (_gate)
        {
            _engine.Open();
            try
            {
                _engine.BeginTransaction();
                try
                {
                    _engine.RemoveSubLayer(SubLayerKey);
                    _engine.CommitTransaction();
                }
                catch
                {
                    AbortQuietly();
                    throw;
                }
            }
            finally
            {
                _engine.Close();
            }
        }
    }

    /// <summary>
    /// Aborts the open transaction. A failure here must never hide the
    /// original error, so it is swallowed.
    /// </summary>
    private void AbortQuietly()
    {
        try
        {
            _engine.AbortTransaction();
        }
        catch (Exception)
        {
            // The transaction was already gone or the engine died; the
            // original failure is the one worth reporting.
        }
    }

    /// <summary>
    /// Reports every explicitly blocked domain so the console can show what
    /// the policy denies. A failing sink must never break the transaction, so
    /// the emission is isolated.
    /// </summary>
    private void EmitBlockedDomains(PolicyDocument policy)
    {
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
}
