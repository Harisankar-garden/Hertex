using System.Reflection;
using EndpointAgent.Core.Audit;
using EndpointAgent.Core.Enforcement;
using EventQueue = EndpointAgent.Core.Queue.EventQueue;

namespace Agent.Tests;

/// <summary>
/// Tests for the adapter selection and the enforcement event path.
/// </summary>
public sealed class EnforcementAdapterFactoryTests
{
    [Fact]
    public void Create_ReturnsTheNetworkAdapterFirst()
    {
        var adapters = EnforcementAdapterFactory.Create();

        Assert.Equal(3, adapters.Count);
        // The network adapter runs first so the always-allow control-plane
        // rules are installed before anything can block the agent.
        Assert.Contains("WFP Network", adapters[0].Name, StringComparison.Ordinal);
    }

    [Fact]
    public void Create_SelectsTheRealAdapterOnWindowsAndTheSimulatorElsewhere()
    {
        var adapters = EnforcementAdapterFactory.Create();

        var expected = OperatingSystem.IsWindows()
            ? typeof(WindowsWfpAdapter)
            : typeof(SimulatedNetworkAdapter);

        Assert.IsType(expected, adapters[0]);
    }

    [Fact]
    public void Create_SelectsTheRealUsbAdapterOnWindowsAndTheSimulatorElsewhere()
    {
        var adapters = EnforcementAdapterFactory.Create();

        var expected = OperatingSystem.IsWindows()
            ? typeof(WindowsUsbAdapter)
            : typeof(SimulatedUsbAdapter);

        Assert.IsType(expected, adapters[1]);
    }

    [Fact]
    public void Create_SelectsTheRealAppControlAdapterOnWindowsAndTheSimulatorElsewhere()
    {
        var adapters = EnforcementAdapterFactory.Create();

        var expected = OperatingSystem.IsWindows()
            ? typeof(WindowsAppControlAdapter)
            : typeof(SimulatedAppControlAdapter);

        Assert.IsType(expected, adapters[2]);
    }

    [Fact]
    public void Create_PassesTheEventSinkToTheNetworkAdapter()
    {
        var sink = new CollectingSink();

        var adapters = EnforcementAdapterFactory.Create(sink);

        // The wiring is inspected rather than exercised: calling Apply on the
        // real adapter would install a default-deny firewall policy on the
        // machine running the tests.
        Assert.Same(sink, EventSinkOf(adapters[0]));
    }

    [Fact]
    public void Create_PassesTheEventSinkToTheRealEnforcementAdapters()
    {
        var sink = new CollectingSink();

        var adapters = EnforcementAdapterFactory.Create(sink);

        // The wiring is inspected rather than exercised: calling Apply on the
        // real adapters would block removable storage and install an
        // application-control policy on the machine running the tests.
        if (OperatingSystem.IsWindows())
        {
            Assert.Same(sink, EventSinkOf(adapters[1]));
            Assert.Same(sink, EventSinkOf(adapters[2]));
        }
    }

    [Fact]
    public void SimulatedNetworkAdapter_ReportsBlockedDomainsToTheSink()
    {
        var sink = new CollectingSink();
        var adapter = new SimulatedNetworkAdapter(sink);

        adapter.Apply(new PolicyDocument
        {
            ControlPlaneEndpoints = ["cp.example.com:443"],
            BlockedDomains = ["evil.example.com"],
        });

        var emitted = Assert.Single(sink.Events);
        Assert.Equal(AuditEvents.DomainBlocked, emitted.EventType);
        Assert.Equal("evil.example.com", emitted.Target);
    }

    [Fact]
    public void SimulatedNetworkAdapter_WithoutASinkDiscardsEvents()
    {
        var adapter = new SimulatedNetworkAdapter();

        // Must not throw when no sink is configured.
        adapter.Apply(new PolicyDocument
        {
            ControlPlaneEndpoints = ["cp.example.com:443"],
            BlockedDomains = ["evil.example.com"],
        });
    }

    [Fact]
    public void CleanupSession_RollsBackEveryAdapterAndReportsFailures()
    {
        // The uninstaller tears down WFP, WDAC and USB in one pass. One
        // adapter failing must not stop the others, and the failure must be
        // reported so the operator can see what was left behind.
        var rolledBack = new List<string>();
        var adapters = new IEnforcementAdapter[]
        {
            new RecordingAdapter("network", rolledBack),
            new RecordingAdapter("appcontrol", rolledBack) { ThrowOnRollback = true },
            new RecordingAdapter("usb", rolledBack),
        };

        using var session = new CleanupSession(adapters);
        var failures = session.RollbackAll();

        Assert.Equal(["network", "appcontrol", "usb"], rolledBack);
        var failure = Assert.Single(failures);
        Assert.Contains("appcontrol", failure, StringComparison.Ordinal);
    }

    /// <summary>
    /// Reads the event sink an adapter was constructed with. The field is
    /// private on purpose; the test only needs to prove that the factory
    /// wired the sink through, and reading it avoids installing a real
    /// firewall policy just to observe an event.
    /// </summary>
    private static IEnforcementEventSink EventSinkOf(IEnforcementAdapter adapter)
    {
        var field = adapter.GetType()
            .GetField("_events", BindingFlags.Instance | BindingFlags.NonPublic);
        Assert.NotNull(field);

        var value = field.GetValue(adapter);
        Assert.NotNull(value);
        return Assert.IsAssignableFrom<IEnforcementEventSink>(value);
    }

    private sealed class CollectingSink : IEnforcementEventSink
    {
        public List<AuditEvent> Events { get; } = [];

        public void Emit(AuditEvent auditEvent) => Events.Add(auditEvent);
    }

    private sealed class RecordingAdapter : IEnforcementAdapter
    {
        private readonly List<string> _log;

        public RecordingAdapter(string name, List<string> log)
        {
            Name = name;
            _log = log;
        }

        public string Name { get; }

        public bool ThrowOnRollback { get; init; }

        public string? DryRun(PolicyDocument policy) => null;

        public void Apply(PolicyDocument policy)
        {
        }

        public void Rollback(PolicyDocument policy)
        {
            _log.Add(Name);
            if (ThrowOnRollback)
            {
                throw new InvalidOperationException("rollback exploded");
            }
        }
    }
}

/// <summary>
/// Tests for the bridge between the enforcement adapters and the audit queue.
/// </summary>
public sealed class AuditEnforcementEventSinkTests
{
    [Fact]
    public void Emit_QueuesTheEventForDelivery()
    {
        using var queue = new EventQueue(":memory:");
        using var audit = new AuditClient(queue, new DiscardAuditSink());

        var sink = new AuditEnforcementEventSink(audit);
        sink.Emit(AuditEvents.DomainWasBlocked("evil.example.com"));

        Assert.Equal(1, audit.PendingCount);
    }

    [Fact]
    public void Emit_NeverThrows()
    {
        // A sink over a disposed audit client must not break enforcement.
        var queue = new EventQueue(":memory:");
        var audit = new AuditClient(queue, new DiscardAuditSink());
        var sink = new AuditEnforcementEventSink(audit);
        audit.Dispose();

        sink.Emit(AuditEvents.DomainWasBlocked("evil.example.com"));
    }

    [Fact]
    public void Emit_IgnoresANullEvent()
    {
        using var queue = new EventQueue(":memory:");
        using var audit = new AuditClient(queue, new DiscardAuditSink());

        var sink = new AuditEnforcementEventSink(audit);
        sink.Emit(null!);

        Assert.Equal(0, audit.PendingCount);
    }

    private sealed class DiscardAuditSink : IAuditSink
    {
        public Task<bool> SubmitAsync(AuditEvent auditEvent, CancellationToken cancellationToken = default) =>
            Task.FromResult(true);
    }
}
