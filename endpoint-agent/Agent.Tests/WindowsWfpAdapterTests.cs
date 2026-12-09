using System.Net;
using System.Reflection;
using System.Runtime.InteropServices;
using EndpointAgent.Core.Audit;
using EndpointAgent.Core.Enforcement;

namespace Agent.Tests;

/// <summary>
/// Tests for the Windows Filtering Platform adapter.
///
/// The adapter is split into a pure planner and an engine interface so the
/// security-relevant behaviour (ordering, lockout guard, transactional
/// replace, rollback) can be verified on any operating system. The native
/// interop layer is pinned separately by <see cref="WfpInteropTests"/>.
/// </summary>
public sealed class WindowsWfpAdapterTests
{
    private sealed class FakeEngine : IWfpEngine
    {
        public bool IsAvailable { get; set; } = true;
        public string? UnavailableReason { get; set; }
        public bool IsOpen { get; private set; }
        public int OpenCount { get; private set; }
        public int CloseCount { get; private set; }
        public int BeginCount { get; private set; }
        public int CommitCount { get; private set; }
        public int AbortCount { get; private set; }

        public bool SubLayerPresent { get; private set; }
        public Guid SubLayerKey { get; private set; }
        public ushort SubLayerWeight { get; private set; }
        public List<WfpFilterSpec> Filters { get; } = [];
        public List<Guid> RemovedSubLayers { get; } = [];

        public bool FailOnAddFilter { get; set; }
        public bool FailOnCommit { get; set; }
        public bool FailOnOpen { get; set; }

        public void Open()
        {
            OpenCount++;
            if (FailOnOpen)
            {
                throw new InvalidOperationException("engine unavailable");
            }

            IsOpen = true;
        }

        public void Close()
        {
            CloseCount++;
            IsOpen = false;
        }

        public void BeginTransaction() => BeginCount++;

        public void CommitTransaction()
        {
            if (FailOnCommit)
            {
                throw new InvalidOperationException("commit failed");
            }

            CommitCount++;
        }

        public void AbortTransaction() => AbortCount++;

        public void AddSubLayer(Guid key, string name, string description, ushort weight)
        {
            SubLayerKey = key;
            SubLayerPresent = true;
            SubLayerWeight = weight;
            Filters.Clear();
        }

        public void RemoveSubLayer(Guid key)
        {
            RemovedSubLayers.Add(key);
            SubLayerPresent = false;
            Filters.Clear();
        }

        public bool SubLayerExists(Guid key) => SubLayerPresent && SubLayerKey == key;

        public Guid AddFilter(WfpFilterSpec spec, Guid subLayerKey)
        {
            if (FailOnAddFilter)
            {
                throw new InvalidOperationException("filter rejected");
            }

            Filters.Add(spec);
            return Guid.NewGuid();
        }

        public void Dispose() => Close();
    }

    private sealed class StaticResolver : IPolicyAddressResolver
    {
        private readonly Dictionary<string, IReadOnlyList<IPAddress>> _answers;

        public StaticResolver(Dictionary<string, IReadOnlyList<IPAddress>> answers)
        {
            _answers = answers;
        }

        public IReadOnlyList<IPAddress> Resolve(string host) =>
            _answers.TryGetValue(host, out var addresses) ? addresses : [];
    }

    private sealed class CollectingSink : IEnforcementEventSink
    {
        public List<AuditEvent> Events { get; } = [];

        public void Emit(AuditEvent auditEvent) => Events.Add(auditEvent);
    }

    private static PolicyDocument MakePolicy(params NetworkRule[] rules) => new()
    {
        NetworkRules = [.. rules],
        ControlPlaneEndpoints = ["cp.example.com:443"],
    };

    private static StaticResolver ResolverFor(params (string Host, string Address)[] answers)
    {
        var map = new Dictionary<string, IReadOnlyList<IPAddress>>(StringComparer.OrdinalIgnoreCase);
        foreach (var (host, address) in answers)
        {
            map[host] = [IPAddress.Parse(address)];
        }

        return new StaticResolver(map);
    }

    [Fact]
    public void Planner_PutsControlPlanePermitsBeforePolicyPermitsAndDeny()
    {
        var policy = MakePolicy(new NetworkRule("github.com", 443, "tcp"));
        var resolver = ResolverFor(("cp.example.com", "10.0.0.1"), ("github.com", "10.0.0.2"));

        var plan = WfpFilterPlanner.Build(policy, resolver);

        // Control-plane, loopback v4, loopback v6, DNS (v4/v6 × UDP/TCP),
        // policy, deny v4, deny v6.
        Assert.Equal(10, plan.Filters.Count);

        var control = plan.Filters.Single(
            f => f.Name.Contains("control-plane", StringComparison.Ordinal));
        var allowed = plan.Filters.Single(
            f => f.Name.Contains("- policy -", StringComparison.Ordinal));
        var loopbackV4 = plan.Filters.Single(
            f => f.Name.Contains("loopback", StringComparison.Ordinal)
                 && f.Layer == WfpLayer.AleAuthConnectV4);
        var loopbackV6 = plan.Filters.Single(
            f => f.Name.Contains("loopback", StringComparison.Ordinal)
                 && f.Layer == WfpLayer.AleAuthConnectV6);
        var denyV4 = plan.Filters.Single(
            f => f.Layer == WfpLayer.AleAuthConnectV4 && f.Action == WfpFilterAction.Block);
        var denyV6 = plan.Filters.Single(
            f => f.Layer == WfpLayer.AleAuthConnectV6 && f.Action == WfpFilterAction.Block);

        Assert.Equal(WfpFilterAction.Permit, control.Action);
        Assert.Equal(WfpFilterAction.Permit, allowed.Action);
        Assert.Equal(WfpFilterAction.Permit, loopbackV4.Action);
        Assert.Equal(WfpFilterAction.Permit, loopbackV6.Action);
        Assert.Equal(WfpFilterAction.Block, denyV4.Action);
        Assert.Equal(WfpFilterAction.Block, denyV6.Action);

        // WFP evaluates filters from the highest weight to the lowest and the
        // first terminating action wins, so the permits must be strictly above
        // the deny. Control-plane and loopback permits outrank policy permits;
        // the two default-deny filters share a tier.
        Assert.True(control.Weight > allowed.Weight);
        Assert.True(allowed.Weight > denyV4.Weight);
        Assert.Equal(control.Weight, loopbackV4.Weight);
        Assert.Equal(control.Weight, loopbackV6.Weight);
        Assert.Equal(denyV4.Weight, denyV6.Weight);
        Assert.Equal(WfpFilterPlanner.ControlPlaneWeight, control.Weight);
        Assert.Equal(WfpFilterPlanner.PolicyWeight, allowed.Weight);
        Assert.Equal(WfpFilterPlanner.DenyWeight, denyV4.Weight);

        // The weights must fit the FWP_UINT8 range the native layer writes.
        Assert.InRange(control.Weight, 1, 255);
        Assert.InRange(allowed.Weight, 1, 255);
        Assert.InRange(denyV4.Weight, 1, 255);
        Assert.InRange(loopbackV4.Weight, 1, 255);
    }

    [Fact]
    public void Planner_AlwaysAllowsLoopbackAtTheControlPlaneTier()
    {
        var resolver = ResolverFor(("cp.example.com", "10.0.0.1"));
        var policy = MakePolicy();

        var plan = WfpFilterPlanner.Build(policy, resolver);

        var loopbackV4 = plan.Filters.Single(
            f => f.Layer == WfpLayer.AleAuthConnectV4
                 && f.Name.Contains("loopback", StringComparison.Ordinal));
        var loopbackV6 = plan.Filters.Single(
            f => f.Layer == WfpLayer.AleAuthConnectV6
                 && f.Name.Contains("loopback", StringComparison.Ordinal));

        Assert.Equal(WfpFilterAction.Permit, loopbackV4.Action);
        Assert.Equal(WfpFilterAction.Permit, loopbackV6.Action);
        Assert.Equal(WfpFilterPlanner.ControlPlaneWeight, loopbackV4.Weight);
        Assert.Equal(WfpFilterPlanner.ControlPlaneWeight, loopbackV6.Weight);

        var v4Address = Assert.Single(loopbackV4.Conditions);
        Assert.Equal(WfpConditionKind.RemoteAddressV4, v4Address.Kind);
        Assert.Equal("127.0.0.0", v4Address.Address);
        Assert.Equal(8, v4Address.PrefixLength);

        var v6Address = Assert.Single(loopbackV6.Conditions);
        Assert.Equal(WfpConditionKind.RemoteAddressV6, v6Address.Kind);
        Assert.Equal("::1", v6Address.Address);
        Assert.Equal(128, v6Address.PrefixLength);
    }

    [Fact]
    public void Planner_AlwaysAllowsDnsAtTheControlPlaneTier()
    {
        // Once the default deny is installed, a later policy update still has
        // to resolve the host names it allows. Without an explicit DNS permit
        // that resolution would be blocked and the update would fail closed.
        var plan = WfpFilterPlanner.Build(MakePolicy(), ResolverFor(("cp.example.com", "10.0.0.1")));

        var dns = plan.Filters
            .Where(f => f.Name.Contains("dns", StringComparison.Ordinal))
            .ToList();

        Assert.Equal(4, dns.Count);
        Assert.All(dns, f => Assert.Equal(WfpFilterPlanner.ControlPlaneWeight, f.Weight));
        Assert.All(dns, f => Assert.Equal(WfpFilterAction.Permit, f.Action));

        foreach (var layer in new[] { WfpLayer.AleAuthConnectV4, WfpLayer.AleAuthConnectV6 })
        {
            foreach (var protocol in new[] { 6, 17 })
            {
                var filter = Assert.Single(dns, f =>
                    f.Layer == layer
                    && f.Conditions.Any(c => c.Kind == WfpConditionKind.Protocol && c.Protocol == protocol));

                var port = Assert.Single(filter.Conditions, c => c.Kind == WfpConditionKind.RemotePort);
                Assert.Equal(53, port.Port);
            }
        }
    }

    [Fact]
    public void Planner_KeepsEveryResolvedAddressInItsTier()
    {
        // A name that resolves to hundreds of addresses must not walk the
        // weight out of the FWP_UINT8 tier (or overflow 255).
        var addresses = Enumerable.Range(0, 300)
            .Select(i => IPAddress.Parse($"10.0.{i / 256}.{i % 256}"))
            .ToList();
        var resolver = new StaticResolver(
            new Dictionary<string, IReadOnlyList<IPAddress>>(StringComparer.OrdinalIgnoreCase)
            {
                ["cp.example.com"] = [IPAddress.Parse("10.0.0.1")],
                ["many.example.com"] = addresses,
            });

        var plan = WfpFilterPlanner.Build(
            MakePolicy(new NetworkRule("many.example.com", 443, "tcp")),
            resolver);

        var policyFilters = plan.Filters
            .Where(f => f.Name.Contains("- policy -", StringComparison.Ordinal))
            .ToList();

        Assert.Equal(300, policyFilters.Count);
        Assert.All(
            policyFilters,
            f => Assert.Equal(WfpFilterPlanner.PolicyWeight, f.Weight));
    }

    [Fact]
    public void Planner_DenyFiltersMatchEveryPacketAtTheirLayer()
    {
        var policy = MakePolicy(new NetworkRule("github.com", 443, "tcp"));
        var resolver = ResolverFor(("cp.example.com", "10.0.0.1"), ("github.com", "10.0.0.2"));

        var plan = WfpFilterPlanner.Build(policy, resolver);

        var denyV4 = plan.Filters.Single(f => f.Layer == WfpLayer.AleAuthConnectV4 && f.Action == WfpFilterAction.Block);
        var denyV6 = plan.Filters.Single(f => f.Layer == WfpLayer.AleAuthConnectV6 && f.Action == WfpFilterAction.Block);

        // A WFP filter without conditions matches every packet at its layer.
        // An address condition would only match the addresses it selects.
        Assert.Empty(denyV4.Conditions);
        Assert.Empty(denyV6.Conditions);
    }

    [Fact]
    public void Planner_ControlPlaneEndpointWithoutPortAllowsAnyPort()
    {
        var policy = new PolicyDocument
        {
            ControlPlaneEndpoints = ["cp.example.com"],
        };
        var resolver = ResolverFor(("cp.example.com", "10.0.0.1"));

        var plan = WfpFilterPlanner.Build(policy, resolver);

        var control = plan.Filters[0];
        Assert.DoesNotContain(control.Conditions, c => c.Kind == WfpConditionKind.RemotePort);
        Assert.Contains(control.Conditions, c => c.Kind == WfpConditionKind.RemoteAddressV4);
    }

    [Fact]
    public void Planner_SplitsEndpointIntoHostAndPort()
    {
        Assert.Equal(("cp.example.com", 443), WfpFilterPlanner.SplitEndpoint("cp.example.com:443"));
        Assert.Equal(("cp.example.com", (int?)null), WfpFilterPlanner.SplitEndpoint("cp.example.com"));
        Assert.Equal(("::1", 50051), WfpFilterPlanner.SplitEndpoint("[::1]:50051"));
        Assert.Equal(("::1", (int?)null), WfpFilterPlanner.SplitEndpoint("[::1]"));
    }

    [Fact]
    public void Planner_AddsProtocolAndPortConditionsForPolicyRules()
    {
        var policy = MakePolicy(new NetworkRule("github.com", 443, "tcp"));
        var resolver = ResolverFor(("cp.example.com", "10.0.0.1"), ("github.com", "10.0.0.2"));

        var plan = WfpFilterPlanner.Build(policy, resolver);

        var allowed = plan.Filters.Single(
            f => f.Name.Contains("- policy -", StringComparison.Ordinal));
        Assert.Contains(allowed.Conditions, c => c.Kind == WfpConditionKind.RemotePort && c.Port == 443);
        Assert.Contains(allowed.Conditions, c => c.Kind == WfpConditionKind.Protocol && c.Protocol == 6);
    }

    [Fact]
    public void Planner_UnknownProtocolDoesNotNarrowTheRule()
    {
        var policy = MakePolicy(new NetworkRule("github.com", 443, "quic"));
        var resolver = ResolverFor(("cp.example.com", "10.0.0.1"), ("github.com", "10.0.0.2"));

        var plan = WfpFilterPlanner.Build(policy, resolver);

        var allowed = plan.Filters.Single(
            f => f.Name.Contains("- policy -", StringComparison.Ordinal));
        Assert.DoesNotContain(allowed.Conditions, c => c.Kind == WfpConditionKind.Protocol);
        Assert.Contains(allowed.Conditions, c => c.Kind == WfpConditionKind.RemotePort && c.Port == 443);
    }

    [Fact]
    public void Planner_CidrDestinationKeepsItsPrefixLength()
    {
        var policy = MakePolicy(new NetworkRule("10.0.0.0/8", 443, "tcp"));
        var resolver = ResolverFor(("cp.example.com", "10.0.0.1"));

        var plan = WfpFilterPlanner.Build(policy, resolver);

        var cidr = plan.Filters.Single(f => f.Name.Contains("10.0.0.0/8", StringComparison.Ordinal));
        var address = cidr.Conditions.Single(c => c.Kind == WfpConditionKind.RemoteAddressV4);
        Assert.Equal(8, address.PrefixLength);
    }

    [Fact]
    public void Planner_UnresolvableDestinationFailsTheWholePlan()
    {
        var policy = MakePolicy(new NetworkRule("missing.example.com", 443, "tcp"));
        var resolver = ResolverFor(("cp.example.com", "10.0.0.1"));

        var error = Assert.Throws<WfpPlanningException>(
            () => WfpFilterPlanner.Build(policy, resolver));

        Assert.Contains("missing.example.com", error.Message, StringComparison.Ordinal);
        Assert.Contains("missing.example.com", error.UnresolvedHosts);
    }

    [Fact]
    public void DryRun_RejectsPolicyWithoutControlPlaneEndpoints()
    {
        var engine = new FakeEngine();
        var adapter = new WindowsWfpAdapter(engine, ResolverFor());

        var error = adapter.DryRun(new PolicyDocument
        {
            NetworkRules = [new NetworkRule("github.com", 443, "tcp")],
        });

        Assert.NotNull(error);
        Assert.Contains("lockout", error, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public void DryRun_ReportsUnresolvableDestination()
    {
        var engine = new FakeEngine();
        var adapter = new WindowsWfpAdapter(engine, ResolverFor(("cp.example.com", "10.0.0.1")));

        var error = adapter.DryRun(MakePolicy(new NetworkRule("missing.example.com", 443, "tcp")));

        Assert.NotNull(error);
        Assert.Contains("missing.example.com", error, StringComparison.Ordinal);
    }

    [Fact]
    public void DryRun_ReportsUnavailablePlatform()
    {
        var engine = new FakeEngine
        {
            IsAvailable = false,
            UnavailableReason = "WFP is not available here",
        };
        var adapter = new WindowsWfpAdapter(engine, ResolverFor());

        var error = adapter.DryRun(MakePolicy());

        Assert.Equal("WFP is not available here", error);
    }

    [Fact]
    public void DryRun_AcceptsAValidPolicy()
    {
        var engine = new FakeEngine();
        var adapter = new WindowsWfpAdapter(
            engine,
            ResolverFor(("cp.example.com", "10.0.0.1"), ("github.com", "10.0.0.2")));

        Assert.Null(adapter.DryRun(MakePolicy(new NetworkRule("github.com", 443, "tcp"))));
    }

    [Fact]
    public void Apply_InstallsSubLayerAndFiltersInOneTransaction()
    {
        var engine = new FakeEngine();
        var adapter = new WindowsWfpAdapter(
            engine,
            ResolverFor(("cp.example.com", "10.0.0.1"), ("github.com", "10.0.0.2")));

        adapter.Apply(MakePolicy(new NetworkRule("github.com", 443, "tcp")));

        Assert.Equal(1, engine.BeginCount);
        Assert.Equal(1, engine.CommitCount);
        Assert.Equal(0, engine.AbortCount);
        Assert.True(engine.SubLayerPresent);
        Assert.Equal(WindowsWfpAdapter.SubLayerKey, engine.SubLayerKey);
        Assert.Equal(WfpFilterPlanner.SubLayerWeight, engine.SubLayerWeight);
        Assert.Equal(10, engine.Filters.Count);
    }

    [Fact]
    public void Apply_ReplacesTheSubLayerSoStaleFiltersCannotSurvive()
    {
        var engine = new FakeEngine();
        var adapter = new WindowsWfpAdapter(
            engine,
            ResolverFor(("cp.example.com", "10.0.0.1"), ("github.com", "10.0.0.2")));

        // An earlier policy left a sub-layer behind.
        engine.AddSubLayer(WindowsWfpAdapter.SubLayerKey, "old", "old", 1);

        adapter.Apply(MakePolicy(new NetworkRule("github.com", 443, "tcp")));

        Assert.Contains(WindowsWfpAdapter.SubLayerKey, engine.RemovedSubLayers);
        Assert.Equal(10, engine.Filters.Count);
        Assert.Equal(1, engine.CommitCount);
    }

    [Fact]
    public void Apply_FailureAbortsTheTransactionAndInstallsNothing()
    {
        var engine = new FakeEngine { FailOnAddFilter = true };
        var adapter = new WindowsWfpAdapter(
            engine,
            ResolverFor(("cp.example.com", "10.0.0.1"), ("github.com", "10.0.0.2")));

        Assert.Throws<InvalidOperationException>(
            () => adapter.Apply(MakePolicy(new NetworkRule("github.com", 443, "tcp"))));

        Assert.Equal(1, engine.BeginCount);
        Assert.Equal(1, engine.AbortCount);
        Assert.Equal(0, engine.CommitCount);
    }

    [Fact]
    public void Apply_CommitFailureAbortsTheTransaction()
    {
        var engine = new FakeEngine { FailOnCommit = true };
        var adapter = new WindowsWfpAdapter(
            engine,
            ResolverFor(("cp.example.com", "10.0.0.1"), ("github.com", "10.0.0.2")));

        Assert.Throws<InvalidOperationException>(
            () => adapter.Apply(MakePolicy(new NetworkRule("github.com", 443, "tcp"))));

        Assert.Equal(1, engine.AbortCount);
        Assert.Equal(0, engine.CommitCount);
    }

    [Fact]
    public void Apply_UnavailablePlatformThrows()
    {
        var engine = new FakeEngine { IsAvailable = false, UnavailableReason = "not Windows" };
        var adapter = new WindowsWfpAdapter(engine, ResolverFor());

        Assert.Throws<InvalidOperationException>(() => adapter.Apply(MakePolicy()));
    }

    [Fact]
    public void Apply_ExemptPolicyRemovesEveryRestriction()
    {
        var engine = new FakeEngine();
        var adapter = new WindowsWfpAdapter(engine, ResolverFor());

        adapter.Apply(new PolicyDocument { Exempt = true });

        Assert.Contains(WindowsWfpAdapter.SubLayerKey, engine.RemovedSubLayers);
        Assert.Empty(engine.Filters);
    }

    [Fact]
    public void Rollback_RemovesTheSubLayerAndIsIdempotent()
    {
        var engine = new FakeEngine();
        var adapter = new WindowsWfpAdapter(
            engine,
            ResolverFor(("cp.example.com", "10.0.0.1"), ("github.com", "10.0.0.2")));

        adapter.Apply(MakePolicy(new NetworkRule("github.com", 443, "tcp")));
        adapter.Rollback(MakePolicy());
        adapter.Rollback(MakePolicy());

        Assert.False(engine.SubLayerPresent);
        Assert.Empty(engine.Filters);
        // Apply only removes a sub-layer that already existed, so the two
        // rollbacks are the only removals. Rollback is idempotent by design.
        Assert.Equal(2, engine.RemovedSubLayers.Count);
    }

    [Fact]
    public void Rollback_OpensTheEngineEvenAfterApplyClosedIt()
    {
        var engine = new FakeEngine();
        var adapter = new WindowsWfpAdapter(
            engine,
            ResolverFor(("cp.example.com", "10.0.0.1"), ("github.com", "10.0.0.2")));

        adapter.Apply(MakePolicy(new NetworkRule("github.com", 443, "tcp")));
        var opensAfterApply = engine.OpenCount;

        adapter.Rollback(MakePolicy());

        Assert.True(engine.OpenCount > opensAfterApply);
    }

    [Fact]
    public void Apply_EmitsBlockedDomainEvents()
    {
        var engine = new FakeEngine();
        var sink = new CollectingSink();
        var adapter = new WindowsWfpAdapter(
            engine,
            ResolverFor(("cp.example.com", "10.0.0.1"), ("github.com", "10.0.0.2")),
            sink);

        var policy = new PolicyDocument
        {
            NetworkRules = [new NetworkRule("github.com", 443, "tcp")],
            ControlPlaneEndpoints = ["cp.example.com:443"],
            BlockedDomains = ["evil.example.com"],
        };

        adapter.Apply(policy);

        var emitted = Assert.Single(sink.Events);
        Assert.Equal(AuditEvents.DomainBlocked, emitted.EventType);
        Assert.Equal("evil.example.com", emitted.Target);
    }

    [Fact]
    public void Apply_AFailingAuditSinkDoesNotBreakTheApply()
    {
        var engine = new FakeEngine();
        var adapter = new WindowsWfpAdapter(
            engine,
            ResolverFor(("cp.example.com", "10.0.0.1")),
            new ThrowingSink());

        var policy = new PolicyDocument
        {
            ControlPlaneEndpoints = ["cp.example.com:443"],
            BlockedDomains = ["evil.example.com"],
        };

        adapter.Apply(policy);

        Assert.Equal(1, engine.CommitCount);
    }

    private sealed class ThrowingSink : IEnforcementEventSink
    {
        public void Emit(AuditEvent auditEvent) => throw new InvalidOperationException("sink is down");
    }
}

/// <summary>
/// Pins the Windows Filtering Platform interop layer against the Windows SDK.
///
/// The structure layouts below are the x64 layouts produced by the SDK
/// headers (<c>fwptypes.h</c> and <c>fwpmtypes.h</c>). They are asserted here
/// so a mistake in the interop layer is caught on a Linux build instead of on
/// a customer endpoint.
/// </summary>
public sealed class WfpInteropTests
{
    [Fact]
    public void DisplayData_MatchesTheSdkLayout()
    {
        Assert.Equal(16, Marshal.SizeOf<FwpmDisplayData0>());
        Assert.Equal(0, Marshal.OffsetOf<FwpmDisplayData0>(nameof(FwpmDisplayData0.Name)));
        Assert.Equal(8, Marshal.OffsetOf<FwpmDisplayData0>(nameof(FwpmDisplayData0.Description)));
    }

    [Fact]
    public void ByteBlob_MatchesTheSdkLayout()
    {
        Assert.Equal(16, Marshal.SizeOf<FwpByteBlob>());
        Assert.Equal(0, Marshal.OffsetOf<FwpByteBlob>(nameof(FwpByteBlob.Size)));
        Assert.Equal(8, Marshal.OffsetOf<FwpByteBlob>(nameof(FwpByteBlob.Data)));
    }

    [Fact]
    public void V4AddrAndMask_MatchesTheSdkLayout()
    {
        Assert.Equal(8, Marshal.SizeOf<FwpV4AddrAndMask>());
        Assert.Equal(0, Marshal.OffsetOf<FwpV4AddrAndMask>(nameof(FwpV4AddrAndMask.Addr)));
        Assert.Equal(4, Marshal.OffsetOf<FwpV4AddrAndMask>(nameof(FwpV4AddrAndMask.Mask)));
    }

    [Fact]
    public void FreeMemory_TakesTheAddressOfThePointer()
    {
        // The SDK declares FwpmFreeMemory0(void **p). It frees *p and nulls
        // it, so the managed signature must take the pointer by reference.
        // Passing it by value would make WFP treat the first eight bytes of
        // the returned structure as a pointer and free an arbitrary address.
        var method = typeof(WfpNative).GetMethod(
            nameof(WfpNative.FwpmFreeMemory0),
            BindingFlags.Public | BindingFlags.Static);

        Assert.NotNull(method);
        Assert.Equal(typeof(void), method!.ReturnType);
        var parameter = Assert.Single(method.GetParameters());
        Assert.Equal(typeof(IntPtr).MakeByRefType(), parameter.ParameterType);
    }

    [Fact]
    public void SubLayerRead_UsesTheSdkEntryPoint()
    {
        // The SDK exports FwpmSubLayerGetByKey0. A declaration named
        // FwpmSubLayerByKey0 compiles but throws EntryPointNotFoundException on
        // the first policy apply, which only shows up on a real Windows host.
        var method = typeof(WfpNative).GetMethod(
            nameof(WfpNative.FwpmSubLayerGetByKey0),
            BindingFlags.Public | BindingFlags.Static);

        Assert.NotNull(method);
        var entry = method!.GetCustomAttribute<DllImportAttribute>();
        Assert.NotNull(entry);
        Assert.Equal("FwpmSubLayerGetByKey0", entry!.EntryPoint);
        Assert.Equal("fwpuclnt.dll", entry.Value);
    }

    [Fact]
    public void V4Address_IsConvertedToHostOrder()
    {
        // FWP_V4_ADDR_AND_MASK stores the address in host order: the
        // dotted-quad read as a normal 32-bit integer. IPAddress returns
        // big-endian bytes, so a naive BitConverter read would byte-swap it.
        Assert.Equal(0x0A000001u, NativeWfpEngine.ToHostOrderV4([10, 0, 0, 1]));
        Assert.Equal(0x7F000000u, NativeWfpEngine.ToHostOrderV4([127, 0, 0, 0]));
        Assert.Equal(0xC0A80101u, NativeWfpEngine.ToHostOrderV4([192, 168, 1, 1]));
        Assert.Equal(0xFFFFFFFFu, NativeWfpEngine.ToHostOrderV4([255, 255, 255, 255]));
    }

    [Fact]
    public void V6AddrAndMask_MatchesTheSdkLayout()
    {
        Assert.Equal(17, Marshal.SizeOf<FwpV6AddrAndMask>());
        Assert.Equal(0, Marshal.OffsetOf<FwpV6AddrAndMask>(nameof(FwpV6AddrAndMask.Address)));
        Assert.Equal(16, Marshal.OffsetOf<FwpV6AddrAndMask>(nameof(FwpV6AddrAndMask.PrefixLength)));
    }

    [Fact]
    public void Value0_MatchesTheSdkLayout()
    {
        Assert.Equal(16, Marshal.SizeOf<FwpValue0>());
        Assert.Equal(0, Marshal.OffsetOf<FwpValue0>(nameof(FwpValue0.Type)));
        Assert.Equal(8, Marshal.OffsetOf<FwpValue0>(nameof(FwpValue0.Value)));
    }

    [Fact]
    public void ConditionValue0_MatchesTheSdkLayout()
    {
        Assert.Equal(16, Marshal.SizeOf<FwpConditionValue0>());
        Assert.Equal(0, Marshal.OffsetOf<FwpConditionValue0>(nameof(FwpConditionValue0.Type)));
        Assert.Equal(8, Marshal.OffsetOf<FwpConditionValue0>(nameof(FwpConditionValue0.Value)));
    }

    [Fact]
    public void Action0_MatchesTheSdkLayout()
    {
        Assert.Equal(20, Marshal.SizeOf<FwpmAction0>());
        Assert.Equal(0, Marshal.OffsetOf<FwpmAction0>(nameof(FwpmAction0.Type)));
        Assert.Equal(4, Marshal.OffsetOf<FwpmAction0>(nameof(FwpmAction0.Action)));
    }

    [Fact]
    public void FilterCondition0_MatchesTheSdkLayout()
    {
        Assert.Equal(40, Marshal.SizeOf<FwpmFilterCondition0>());
        Assert.Equal(0, Marshal.OffsetOf<FwpmFilterCondition0>(nameof(FwpmFilterCondition0.FieldKey)));
        Assert.Equal(16, Marshal.OffsetOf<FwpmFilterCondition0>(nameof(FwpmFilterCondition0.MatchType)));
        Assert.Equal(24, Marshal.OffsetOf<FwpmFilterCondition0>(nameof(FwpmFilterCondition0.ConditionValue)));
    }

    [Fact]
    public void SubLayer0_MatchesTheSdkLayout()
    {
        Assert.Equal(72, Marshal.SizeOf<FwpmSubLayer0>());
        Assert.Equal(0, Marshal.OffsetOf<FwpmSubLayer0>(nameof(FwpmSubLayer0.SubLayerKey)));
        Assert.Equal(16, Marshal.OffsetOf<FwpmSubLayer0>(nameof(FwpmSubLayer0.DisplayData)));
        Assert.Equal(32, Marshal.OffsetOf<FwpmSubLayer0>(nameof(FwpmSubLayer0.Flags)));
        Assert.Equal(40, Marshal.OffsetOf<FwpmSubLayer0>(nameof(FwpmSubLayer0.ProviderKey)));
        Assert.Equal(48, Marshal.OffsetOf<FwpmSubLayer0>(nameof(FwpmSubLayer0.ProviderData)));
        Assert.Equal(64, Marshal.OffsetOf<FwpmSubLayer0>(nameof(FwpmSubLayer0.Weight)));
    }

    [Fact]
    public void Session0_MatchesTheSdkLayout()
    {
        Assert.Equal(72, Marshal.SizeOf<FwpmSession0>());
        Assert.Equal(0, Marshal.OffsetOf<FwpmSession0>(nameof(FwpmSession0.SessionKey)));
        Assert.Equal(16, Marshal.OffsetOf<FwpmSession0>(nameof(FwpmSession0.DisplayData)));
        Assert.Equal(32, Marshal.OffsetOf<FwpmSession0>(nameof(FwpmSession0.Flags)));
        Assert.Equal(36, Marshal.OffsetOf<FwpmSession0>(nameof(FwpmSession0.TxnWaitTimeoutInMSec)));
        Assert.Equal(40, Marshal.OffsetOf<FwpmSession0>(nameof(FwpmSession0.ProcessId)));
        Assert.Equal(48, Marshal.OffsetOf<FwpmSession0>(nameof(FwpmSession0.Sid)));
        Assert.Equal(56, Marshal.OffsetOf<FwpmSession0>(nameof(FwpmSession0.Username)));
        Assert.Equal(64, Marshal.OffsetOf<FwpmSession0>(nameof(FwpmSession0.KernelMode)));
    }

    [Fact]
    public void Filter0_MatchesTheSdkLayout()
    {
        Assert.Equal(200, Marshal.SizeOf<FwpmFilter0>());
        Assert.Equal(0, Marshal.OffsetOf<FwpmFilter0>(nameof(FwpmFilter0.FilterKey)));
        Assert.Equal(16, Marshal.OffsetOf<FwpmFilter0>(nameof(FwpmFilter0.DisplayData)));
        Assert.Equal(32, Marshal.OffsetOf<FwpmFilter0>(nameof(FwpmFilter0.Flags)));
        Assert.Equal(40, Marshal.OffsetOf<FwpmFilter0>(nameof(FwpmFilter0.ProviderKey)));
        Assert.Equal(48, Marshal.OffsetOf<FwpmFilter0>(nameof(FwpmFilter0.ProviderData)));
        Assert.Equal(64, Marshal.OffsetOf<FwpmFilter0>(nameof(FwpmFilter0.LayerKey)));
        Assert.Equal(80, Marshal.OffsetOf<FwpmFilter0>(nameof(FwpmFilter0.SubLayerKey)));
        Assert.Equal(96, Marshal.OffsetOf<FwpmFilter0>(nameof(FwpmFilter0.Weight)));
        Assert.Equal(112, Marshal.OffsetOf<FwpmFilter0>(nameof(FwpmFilter0.NumFilterConditions)));
        Assert.Equal(120, Marshal.OffsetOf<FwpmFilter0>(nameof(FwpmFilter0.FilterCondition)));
        Assert.Equal(128, Marshal.OffsetOf<FwpmFilter0>(nameof(FwpmFilter0.Action)));
        Assert.Equal(152, Marshal.OffsetOf<FwpmFilter0>(nameof(FwpmFilter0.Context)));
        Assert.Equal(168, Marshal.OffsetOf<FwpmFilter0>(nameof(FwpmFilter0.Reserved)));
        Assert.Equal(176, Marshal.OffsetOf<FwpmFilter0>(nameof(FwpmFilter0.FilterId)));
        Assert.Equal(184, Marshal.OffsetOf<FwpmFilter0>(nameof(FwpmFilter0.EffectiveWeight)));
    }

    [Fact]
    public void Constants_MatchTheSdkHeaders()
    {
        Assert.Equal(1u, Wfp.DataTypeUInt8);
        Assert.Equal(2u, Wfp.DataTypeUInt16);
        Assert.Equal(3u, Wfp.DataTypeUInt32);
        Assert.Equal(0x100u, Wfp.DataTypeV4AddrMask);
        Assert.Equal(0x101u, Wfp.DataTypeV6AddrMask);
        Assert.Equal(0u, Wfp.MatchEqual);
        Assert.Equal(0x00001001u, Wfp.ActionBlock);
        Assert.Equal(0x00001002u, Wfp.ActionPermit);
        Assert.Equal(0x0001, Wfp.SubLayerFlagPersistent);
        Assert.Equal(10u, Wfp.RpcAuthnWinNt);
        Assert.Equal(0x80320007u, Wfp.FwpSubLayerNotFound);
        Assert.Equal(0x80320009u, Wfp.FwpAlreadyExists);
    }

    [Fact]
    public void Guids_MatchTheSdkHeaders()
    {
        Assert.Equal(new Guid("c38d57d1-05a7-4c33-904f-7fbceee60e82"), Wfp.LayerAleAuthConnectV4);
        Assert.Equal(new Guid("4a72393b-319f-44bc-84c3-ba54dcb3b6b4"), Wfp.LayerAleAuthConnectV6);
        Assert.Equal(new Guid("b235ae9a-1d64-49b8-a44c-5ff3d9095045"), Wfp.ConditionIpRemoteAddress);
        Assert.Equal(new Guid("c35a604d-d22b-4e1a-91b4-68f674ee674b"), Wfp.ConditionIpRemotePort);
        Assert.Equal(new Guid("3971ef2b-623e-4f9a-8cb1-6e79b806b9a7"), Wfp.ConditionIpProtocol);
    }

    [Fact]
    public void SubLayerKey_IsStableAcrossRuns()
    {
        // The sub-layer key identifies the agent's policy in the operating
        // system, so it must never change between releases.
        Assert.Equal(
            new Guid("6f6d7e2a-2c1e-4a5b-9f2a-0b7c6d5e4f31"),
            WindowsWfpAdapter.SubLayerKey);
    }
}
