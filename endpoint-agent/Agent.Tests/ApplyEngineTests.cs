using EndpointAgent.Core.Enforcement;

namespace Agent.Tests;

public sealed class ApplyEngineTests
{
    private static PolicyDocument MakePolicy() => new()
    {
        NetworkRules = [new NetworkRule("10.0.0.0/8", 443, "TCP")],
        Usb = new UsbPolicy { WriteProtect = true },
        AppControl = new AppControlPolicy { Enabled = true, AuditOnly = true },
        ControlPlaneEndpoints = ["cp.example.com:443"],
    };

    [Fact]
    public void AllAdaptersPass_Committed()
    {
        var net = new SimulatedNetworkAdapter();
        var usb = new SimulatedUsbAdapter();
        var app = new SimulatedAppControlAdapter();
        var engine = new ApplyEngine([net, usb, app]);

        var outcome = engine.Apply(MakePolicy());

        Assert.Equal(ApplyEngine.ApplyResult.Committed, outcome.Result);
        Assert.Null(outcome.FailedAdapter);
        Assert.Equal(3, outcome.AppliedAdapters.Count);
        Assert.Empty(outcome.RolledBackAdapters);
        Assert.NotEmpty(net.AppliedRules);
        Assert.NotNull(usb.AppliedPolicy);
        Assert.NotNull(app.AppliedPolicy);
    }

    [Fact]
    public void DryRunFailure_NoChangesMade()
    {
        var net = new SimulatedNetworkAdapter();
        var usb = new SimulatedUsbAdapter { DryRunShouldFail = true };
        var app = new SimulatedAppControlAdapter();
        var engine = new ApplyEngine([net, usb, app]);

        var outcome = engine.Apply(MakePolicy());

        Assert.Equal(ApplyEngine.ApplyResult.DryRunFailed, outcome.Result);
        Assert.Equal("USB Storage (simulated)", outcome.FailedAdapter);
        Assert.Empty(outcome.AppliedAdapters);
        // No adapter should have been applied.
        Assert.Empty(net.AppliedRules);
        Assert.Null(usb.AppliedPolicy);
        Assert.Null(app.AppliedPolicy);
    }

    [Fact]
    public void CommitFailure_RollsBackPriorAdapters()
    {
        var net = new SimulatedNetworkAdapter();
        var usb = new SimulatedUsbAdapter();
        var app = new SimulatedAppControlAdapter { ApplyShouldFail = true };
        var engine = new ApplyEngine([net, usb, app]);

        var outcome = engine.Apply(MakePolicy());

        Assert.Equal(ApplyEngine.ApplyResult.RolledBack, outcome.Result);
        Assert.Equal("WDAC/AppLocker (simulated)", outcome.FailedAdapter);
        // Network and USB were applied then rolled back.
        Assert.Equal(2, outcome.AppliedAdapters.Count);
        Assert.Equal(2, outcome.RolledBackAdapters.Count);
        Assert.Equal(1, net.RollbackCount);
        Assert.Equal(1, usb.RollbackCount);
        Assert.Equal(0, app.RollbackCount); // failed adapter not rolled back
        // State is clean after rollback.
        Assert.Empty(net.AppliedRules);
        Assert.Null(usb.AppliedPolicy);
    }

    [Fact]
    public void RollbackOrder_IsReverse()
    {
        var net = new SimulatedNetworkAdapter();
        var usb = new SimulatedUsbAdapter { ApplyShouldFail = true };
        var app = new SimulatedAppControlAdapter();
        var engine = new ApplyEngine([net, usb, app]);

        var outcome = engine.Apply(MakePolicy());

        Assert.Equal(ApplyEngine.ApplyResult.RolledBack, outcome.Result);
        // Only net was applied before usb failed.
        Assert.Single(outcome.AppliedAdapters);
        Assert.Equal("WFP Network (simulated)", outcome.AppliedAdapters[0]);
        Assert.Equal(1, net.RollbackCount);
    }

    [Fact]
    public void ControlPlaneLockout_DryRunRejects()
    {
        var net = new SimulatedNetworkAdapter();
        var engine = new ApplyEngine([net]);

        // Policy with no control-plane endpoints → dry-run fails.
        var policy = new PolicyDocument
        {
            NetworkRules = [new NetworkRule("0.0.0.0/0", 0, "ANY")],
            ControlPlaneEndpoints = [], // missing!
        };

        var outcome = engine.Apply(policy);
        Assert.Equal(ApplyEngine.ApplyResult.DryRunFailed, outcome.Result);
        Assert.Contains("lockout", outcome.ErrorMessage!);
    }

    [Fact]
    public void FirstAdapterDryRunFails_NoOtherAdapterTouched()
    {
        var net = new SimulatedNetworkAdapter { DryRunShouldFail = true };
        var usb = new SimulatedUsbAdapter();
        var engine = new ApplyEngine([net, usb]);

        var outcome = engine.Apply(MakePolicy());

        Assert.Equal(ApplyEngine.ApplyResult.DryRunFailed, outcome.Result);
        Assert.Equal(0, usb.RollbackCount);
        Assert.Null(usb.AppliedPolicy);
    }

    [Fact]
    public void SingleAdapter_Commits()
    {
        var net = new SimulatedNetworkAdapter();
        var engine = new ApplyEngine([net]);

        var outcome = engine.Apply(MakePolicy());
        Assert.Equal(ApplyEngine.ApplyResult.Committed, outcome.Result);
    }

    [Fact]
    public void EmptyAdapters_Throws()
    {
        Assert.Throws<ArgumentException>(() => new ApplyEngine([]));
    }
}
