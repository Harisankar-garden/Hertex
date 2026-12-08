using System.Text;
using System.Text.Json;
using Device;
using EndpointAgent.Core.Audit;
using EndpointAgent.Core.Enforcement;
using EndpointAgent.Core.Policy;
using AgentAuditEvent = EndpointAgent.Core.Audit.AuditEvent;

namespace Agent.Tests;

/// <summary>
/// Covers the contract the agent and the control plane share for enforcement
/// events.
///
/// The control plane projects an enforcement event onto the console's
/// violations feed using three things: the event type, the action the endpoint
/// took, and the policy that made the decision. If any of the three is wrong,
/// the console either counts a permitted device as a violation or cannot point
/// an administrator at the rule that needs changing.
/// </summary>
public sealed class ViolationProjectionTests
{
    private sealed class CollectingSink : IEnforcementEventSink
    {
        public List<AgentAuditEvent> Events { get; } = [];

        public void Emit(AgentAuditEvent auditEvent) => Events.Add(auditEvent);
    }

    private static Dictionary<string, JsonElement> Metadata(AgentAuditEvent auditEvent)
    {
        using var document = JsonDocument.Parse(auditEvent.ToMetadataJson());
        var result = new Dictionary<string, JsonElement>();
        foreach (var property in document.RootElement.EnumerateObject())
        {
            result[property.Name] = property.Value.Clone();
        }

        return result;
    }

    // ---- the audit event factories -------------------------------------------

    [Fact]
    public void DomainWasBlocked_CarriesTheActionAndThePolicy()
    {
        var auditEvent = AuditEvents.DomainWasBlocked("github.com", "pol-1");

        Assert.Equal(AuditEvents.ActionBlocked, auditEvent.Action);
        Assert.Equal("pol-1", auditEvent.PolicyId);
        Assert.Equal("github.com", auditEvent.Target);
    }

    [Fact]
    public void ApplicationWasBlocked_CarriesTheActionAndThePolicy()
    {
        var auditEvent = AuditEvents.ApplicationWasBlocked("evil.exe", "pol-1");

        Assert.Equal(AuditEvents.ActionBlocked, auditEvent.Action);
        Assert.Equal("pol-1", auditEvent.PolicyId);
        Assert.Equal("evil.exe", auditEvent.Target);
    }

    [Fact]
    public void StorageDetected_ReportsABlockedDeviceAsBlocked()
    {
        var auditEvent = AuditEvents.StorageDetected("SN-123", "Generic USB Flash Disk", "pol-2", blocked: true);

        Assert.Equal(AuditEvents.ActionBlocked, auditEvent.Action);
        Assert.Equal("pol-2", auditEvent.PolicyId);
        Assert.Equal("warning", auditEvent.Severity);
    }

    [Fact]
    public void StorageDetected_ReportsAPermittedDeviceAsAllowed()
    {
        // A device the policy allows is not a violation, and the control plane
        // must not count it as one.
        var auditEvent = AuditEvents.StorageDetected("SN-456", "Generic USB Flash Disk", "pol-2", blocked: false);

        Assert.Equal(AuditEvents.ActionAllowed, auditEvent.Action);
        Assert.Equal("info", auditEvent.Severity);
    }

    [Fact]
    public void ToMetadataJson_CarriesTheActionAndThePolicy()
    {
        var auditEvent = AuditEvents.DomainWasBlocked("github.com", "pol-1");

        var metadata = Metadata(auditEvent);

        Assert.Equal(AuditEvents.ActionBlocked, metadata["action"].GetString());
        Assert.Equal("pol-1", metadata["policy_id"].GetString());
        Assert.Equal("github.com", metadata["target"].GetString());
    }

    [Fact]
    public void ToMetadataJson_OmitsTheActionWhenThereIsNone()
    {
        var auditEvent = AuditEvents.Enrolled("laptop-1", 4);

        var metadata = Metadata(auditEvent);

        Assert.False(metadata.ContainsKey("action"));
        Assert.False(metadata.ContainsKey("policy_id"));
    }

    // ---- the decoded policy --------------------------------------------------

    [Fact]
    public void Decode_CarriesThePolicyIdOntoTheDocument()
    {
        var bundle = new PolicyBundle
        {
            PolicyId = "device-rules",
            VersionEpoch = 3,
            Payload = Google.Protobuf.ByteString.CopyFrom(Encoding.UTF8.GetBytes("""
                { "rules": { "domains": [] } }
                """)),
        };

        var document = PolicyBundleDecoder.Decode(bundle);

        Assert.Equal("device-rules", document.PolicyId);
    }

    // ---- the adapters --------------------------------------------------------

    [Fact]
    public void TheSimulatedNetworkAdapter_NamesThePolicyOnTheEvent()
    {
        var sink = new CollectingSink();
        var adapter = new SimulatedNetworkAdapter(sink);
        adapter.Apply(new PolicyDocument
        {
            PolicyId = "pol-1",
            ControlPlaneEndpoints = ["control.example.com"],
            BlockedDomains = ["github.com"],
        });

        var auditEvent = Assert.Single(sink.Events);
        Assert.Equal("pol-1", auditEvent.PolicyId);
        Assert.Equal(AuditEvents.ActionBlocked, auditEvent.Action);
    }

    [Fact]
    public void TheUsbAdapter_ReportsABlockedDeviceAsBlocked()
    {
        var engine = new StubUsbEngine();
        engine.Devices.Add(new UsbDeviceInfo("usb#1", "1234:5678", "SERIAL-2", "Generic USB Flash Disk", true));

        var sink = new CollectingSink();
        var adapter = new WindowsUsbAdapter(engine, sink);
        adapter.Apply(new PolicyDocument
        {
            PolicyId = "pol-2",
            Usb = new UsbPolicy { BlockAll = true },
        });

        var auditEvent = Assert.Single(sink.Events);
        Assert.Equal(AuditEvents.ActionBlocked, auditEvent.Action);
        Assert.Equal("pol-2", auditEvent.PolicyId);
    }

    [Fact]
    public void TheUsbAdapter_ReportsAPermittedDeviceAsAllowed()
    {
        // The policy does not block removable storage, so the device is
        // permitted. The console must see that as a detection, not a violation.
        var engine = new StubUsbEngine();
        engine.Devices.Add(new UsbDeviceInfo("usb#1", "1234:5678", "SERIAL-2", "Generic USB Flash Disk", true));

        var sink = new CollectingSink();
        var adapter = new WindowsUsbAdapter(engine, sink);
        adapter.Apply(new PolicyDocument
        {
            PolicyId = "pol-2",
            Usb = new UsbPolicy { BlockAll = false },
        });

        var auditEvent = Assert.Single(sink.Events);
        Assert.Equal(AuditEvents.ActionAllowed, auditEvent.Action);
        Assert.Equal("pol-2", auditEvent.PolicyId);
    }

    private sealed class StubUsbEngine : IUsbEnforcementEngine
    {
        public List<UsbDeviceInfo> Devices { get; } = [];

        public bool IsAvailable => true;

        public string? UnavailableReason => null;

        public IReadOnlyList<UsbDeviceInfo> EnumerateDevices() => Devices;

        public UsbDeviceState GetState(string instanceId) => new(false, false);

        public void BlockDevice(string instanceId)
        {
        }

        public void WriteProtectDevice(string instanceId)
        {
        }

        public void RestoreAll()
        {
        }

        public void Dispose()
        {
        }
    }
}
