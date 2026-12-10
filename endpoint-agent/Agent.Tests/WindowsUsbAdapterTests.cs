using System.Runtime.InteropServices;
using EndpointAgent.Core.Audit;
using EndpointAgent.Core.Enforcement;

namespace Agent.Tests;

/// <summary>
/// Tests for the Windows removable-storage adapter.
///
/// The adapter is split into a pure planner and an engine interface so the
/// security-relevant behaviour (the allow/deny decision, the removable-media
/// guard, the transactional apply, the rollback, the audit trail) can be
/// verified on any operating system. The native interop layer is pinned
/// separately by <see cref="UsbInteropTests"/>.
/// </summary>
public sealed class WindowsUsbAdapterTests
{
    private sealed class FakeEngine : IUsbEnforcementEngine
    {
        public bool IsAvailable { get; set; } = true;
        public string? UnavailableReason { get; set; }
        public List<UsbDeviceInfo> Devices { get; } = [];
        public HashSet<string> Blocked { get; } = [];
        public HashSet<string> WriteProtected { get; } = [];
        public int RestoreAllCount { get; private set; }

        public bool FailOnEnumerate { get; set; }
        public bool FailOnRestore { get; set; }
        public string? FailOnBlockInstanceId { get; set; }

        public IReadOnlyList<UsbDeviceInfo> EnumerateDevices()
        {
            if (FailOnEnumerate)
            {
                throw new InvalidOperationException("enumeration failed");
            }

            return Devices;
        }

        public UsbDeviceState GetState(string instanceId) =>
            new(Blocked.Contains(instanceId), WriteProtected.Contains(instanceId));

        public void BlockDevice(string instanceId)
        {
            if (FailOnBlockInstanceId is not null &&
                FailOnBlockInstanceId == instanceId)
            {
                throw new InvalidOperationException("block failed");
            }

            Blocked.Add(instanceId);
        }

        public void WriteProtectDevice(string instanceId) => WriteProtected.Add(instanceId);

        public void RestoreAll()
        {
            RestoreAllCount++;
            if (FailOnRestore)
            {
                throw new InvalidOperationException("restore failed");
            }

            Blocked.Clear();
            WriteProtected.Clear();
        }

        public void Dispose()
        {
        }
    }

    private sealed class CollectingSink : IEnforcementEventSink
    {
        public List<AuditEvent> Events { get; } = [];

        public void Emit(AuditEvent auditEvent) => Events.Add(auditEvent);
    }

    private sealed class ThrowingSink : IEnforcementEventSink
    {
        public void Emit(AuditEvent auditEvent) =>
            throw new InvalidOperationException("the audit queue is unavailable");
    }

    private static UsbDeviceInfo Device(
        string instanceId,
        string? vidPid = null,
        string? serial = null,
        string? description = null,
        bool removable = true) =>
        new(instanceId, vidPid, serial, description, removable);

    private static PolicyDocument Document(UsbPolicy? usb = null, bool exempt = false) =>
        new()
        {
            Exempt = exempt,
            Usb = usb ?? new UsbPolicy(),
        };

    // ---- the allow-list normaliser -------------------------------------------

    [Theory]
    [InlineData("0951:1666", "0951:1666")]
    [InlineData("AB12:CD34", "ab12:cd34")]
    [InlineData("  0951:1666  ", "0951:1666")]
    [InlineData("abcd:1234", "abcd:1234")]
    public void TryNormalizeVidPid_AcceptsTheCanonicalForm(string input, string expected)
    {
        Assert.True(UsbPolicyPlanner.TryNormalizeVidPid(input, out var normalized));
        Assert.Equal(expected, normalized);
    }

    [Theory]
    [InlineData(null)]
    [InlineData("")]
    [InlineData("   ")]
    [InlineData("0951:166")]
    [InlineData("0951:16666")]
    [InlineData("09511666")]
    [InlineData("0951-1666")]
    [InlineData("0951;1666")]
    [InlineData("zzzz:1666")]
    [InlineData("0951:zzzz")]
    public void TryNormalizeVidPid_RejectsEverythingElse(string? input)
    {
        Assert.False(UsbPolicyPlanner.TryNormalizeVidPid(input, out var normalized));
        Assert.Equal(string.Empty, normalized);
    }

    [Fact]
    public void TryNormalizeVidPid_LowerCasesTheResult()
    {
        Assert.True(UsbPolicyPlanner.TryNormalizeVidPid("AB12:CD34", out var normalized));
        Assert.Equal("ab12:cd34", normalized);
    }

    // ---- the planner ----------------------------------------------------------

    [Fact]
    public void Build_RefusesAMalformedVendorProductId()
    {
        var policy = new UsbPolicy { AllowedVidPid = ["0951:1666", "not-a-pair"] };

        var exception = Assert.Throws<UsbPlanningException>(() => UsbPolicyPlanner.Build(policy));
        Assert.Contains("not-a-pair", exception.Message, StringComparison.Ordinal);
    }

    [Fact]
    public void Build_RefusesAnEmptySerialNumber()
    {
        var policy = new UsbPolicy { AllowedSerials = ["   "] };

        var exception = Assert.Throws<UsbPlanningException>(() => UsbPolicyPlanner.Build(policy));
        Assert.Contains("serial", exception.Message, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public void Build_NormalisesSortsAndDeduplicatesTheAllowList()
    {
        var policy = new UsbPolicy
        {
            AllowedVidPid = ["1666:0951", "0951:1666", "0951:1666"],
            AllowedSerials = ["SERIAL-B", "serial-a", "SERIAL-B"],
        };

        var plan = UsbPolicyPlanner.Build(policy);

        Assert.Equal(["0951:1666", "1666:0951"], plan.AllowedVidPid);
        Assert.Equal(["serial-a", "SERIAL-B"], plan.AllowedSerials);
    }

    [Fact]
    public void Build_KeepsThePolicyFlags()
    {
        var plan = UsbPolicyPlanner.Build(new UsbPolicy { BlockAll = true, WriteProtect = true });

        Assert.True(plan.BlockAll);
        Assert.True(plan.WriteProtect);
    }

    // ---- the decision ---------------------------------------------------------

    [Fact]
    public void Decide_AllowsADeviceOnTheVendorProductAllowList()
    {
        var plan = UsbPolicyPlanner.Build(new UsbPolicy
        {
            BlockAll = true,
            AllowedVidPid = ["0951:1666"],
        });

        var decision = UsbPolicyPlanner.Decide(plan, Device("usb#1", "0951:1666"));

        Assert.True(decision.Allowed);
        Assert.True(decision.ExplicitlyAllowed);
        Assert.False(decision.Blocked);
    }

    [Fact]
    public void Decide_AllowsADeviceOnTheSerialAllowList()
    {
        var plan = UsbPolicyPlanner.Build(new UsbPolicy
        {
            BlockAll = true,
            AllowedSerials = ["ABC123"],
        });

        var decision = UsbPolicyPlanner.Decide(plan, Device("usb#1", "0951:1666", "ABC123"));

        Assert.True(decision.Allowed);
        Assert.True(decision.ExplicitlyAllowed);
        Assert.False(decision.Blocked);
    }

    [Fact]
    public void Decide_BlocksADeviceThatIsNotOnTheAllowList()
    {
        var plan = UsbPolicyPlanner.Build(new UsbPolicy
        {
            BlockAll = true,
            AllowedVidPid = ["0951:1666"],
        });

        var decision = UsbPolicyPlanner.Decide(plan, Device("usb#2", "1234:5678"));

        Assert.False(decision.Allowed);
        Assert.False(decision.ExplicitlyAllowed);
        Assert.True(decision.Blocked);
    }

    [Fact]
    public void Decide_AllowsEveryDeviceWhenThePolicyDoesNotBlock()
    {
        var plan = UsbPolicyPlanner.Build(new UsbPolicy());

        var decision = UsbPolicyPlanner.Decide(plan, Device("usb#2", "1234:5678"));

        Assert.True(decision.Allowed);
        Assert.False(decision.ExplicitlyAllowed);
        Assert.False(decision.Blocked);
    }

    [Fact]
    public void Decide_MatchesTheVendorProductIdCaseInsensitively()
    {
        var plan = UsbPolicyPlanner.Build(new UsbPolicy
        {
            BlockAll = true,
            AllowedVidPid = ["0951:1666"],
        });

        var decision = UsbPolicyPlanner.Decide(plan, Device("usb#1", "0951:1666"));

        Assert.True(decision.ExplicitlyAllowed);
    }

    [Fact]
    public void Decide_MatchesTheSerialNumberCaseInsensitively()
    {
        var plan = UsbPolicyPlanner.Build(new UsbPolicy
        {
            BlockAll = true,
            AllowedSerials = ["abc123"],
        });

        var decision = UsbPolicyPlanner.Decide(plan, Device("usb#1", null, "ABC123"));

        Assert.True(decision.ExplicitlyAllowed);
    }

    [Fact]
    public void Decide_WriteProtectsTheAllowedDevices()
    {
        var plan = UsbPolicyPlanner.Build(new UsbPolicy
        {
            WriteProtect = true,
            AllowedVidPid = ["0951:1666"],
        });

        var decision = UsbPolicyPlanner.Decide(plan, Device("usb#1", "0951:1666"));

        Assert.True(decision.WriteProtected);
        Assert.False(decision.Blocked);
    }

    [Fact]
    public void Decide_NeverWriteProtectsABlockedDevice()
    {
        var plan = UsbPolicyPlanner.Build(new UsbPolicy
        {
            BlockAll = true,
            WriteProtect = true,
            AllowedVidPid = ["0951:1666"],
        });

        var decision = UsbPolicyPlanner.Decide(plan, Device("usb#2", "1234:5678"));

        Assert.True(decision.Blocked);
        Assert.False(decision.WriteProtected);
    }

    [Fact]
    public void Decide_DoesNotMatchADeviceWithoutAVendorProductId()
    {
        var plan = UsbPolicyPlanner.Build(new UsbPolicy
        {
            BlockAll = true,
            AllowedVidPid = ["0951:1666"],
        });

        var decision = UsbPolicyPlanner.Decide(plan, Device("usb#1"));

        Assert.False(decision.ExplicitlyAllowed);
        Assert.True(decision.Blocked);
    }

    // ---- the dry run ----------------------------------------------------------

    [Fact]
    public void DryRun_AcceptsAValidPolicy()
    {
        var engine = new FakeEngine();
        var adapter = new WindowsUsbAdapter(engine);

        Assert.Null(adapter.DryRun(Document(new UsbPolicy
        {
            BlockAll = true,
            AllowedVidPid = ["0951:1666"],
        })));
    }

    [Fact]
    public void DryRun_RefusesAMalformedVendorProductId()
    {
        var adapter = new WindowsUsbAdapter(new FakeEngine());

        var error = adapter.DryRun(Document(new UsbPolicy { AllowedVidPid = ["oops"] }));

        Assert.NotNull(error);
        Assert.Contains("oops", error, StringComparison.Ordinal);
    }

    [Fact]
    public void DryRun_ReportsAnUnavailableEngine()
    {
        var engine = new FakeEngine
        {
            IsAvailable = false,
            UnavailableReason = "the platform cannot enforce removable-storage rules",
        };

        var adapter = new WindowsUsbAdapter(engine);

        var error = adapter.DryRun(Document(new UsbPolicy { BlockAll = true }));

        Assert.Equal("the platform cannot enforce removable-storage rules", error);
    }

    [Fact]
    public void DryRun_ReportsADeviceThatIsNotRemovable()
    {
        var engine = new FakeEngine();
        engine.Devices.Add(Device("disk#0", removable: false));

        var adapter = new WindowsUsbAdapter(engine);

        var error = adapter.DryRun(Document(new UsbPolicy { BlockAll = true }));

        Assert.NotNull(error);
        Assert.Contains("disk#0", error, StringComparison.Ordinal);
    }

    [Fact]
    public void DryRun_ReportsAFailedEnumeration()
    {
        var engine = new FakeEngine { FailOnEnumerate = true };
        var adapter = new WindowsUsbAdapter(engine);

        var error = adapter.DryRun(Document(new UsbPolicy { BlockAll = true }));

        Assert.NotNull(error);
        Assert.Contains("enumeration failed", error, StringComparison.Ordinal);
    }

    [Fact]
    public void DryRun_ChangesNothing()
    {
        var engine = new FakeEngine();
        engine.Devices.Add(Device("usb#1", "0951:1666"));

        var adapter = new WindowsUsbAdapter(engine);
        adapter.DryRun(Document(new UsbPolicy { BlockAll = true }));

        Assert.Empty(engine.Blocked);
        Assert.Empty(engine.WriteProtected);
    }

    [Fact]
    public void DryRun_AcceptsAnExemptDocument()
    {
        var engine = new FakeEngine { IsAvailable = false };
        var adapter = new WindowsUsbAdapter(engine);

        Assert.Null(adapter.DryRun(Document(exempt: true)));
    }

    // ---- the apply ------------------------------------------------------------

    [Fact]
    public void Apply_BlocksTheDevicesThatAreNotOnTheAllowList()
    {
        var engine = new FakeEngine();
        engine.Devices.Add(Device("usb#1", "0951:1666"));
        engine.Devices.Add(Device("usb#2", "1234:5678"));

        var adapter = new WindowsUsbAdapter(engine);
        adapter.Apply(Document(new UsbPolicy
        {
            BlockAll = true,
            AllowedVidPid = ["0951:1666"],
        }));

        Assert.Equal(["usb#2"], engine.Blocked.OrderBy(value => value, StringComparer.Ordinal));
    }

    [Fact]
    public void Apply_WriteProtectsTheAllowedDevices()
    {
        var engine = new FakeEngine();
        engine.Devices.Add(Device("usb#1", "0951:1666"));
        engine.Devices.Add(Device("usb#2", "1234:5678"));

        var adapter = new WindowsUsbAdapter(engine);
        adapter.Apply(Document(new UsbPolicy
        {
            WriteProtect = true,
            AllowedVidPid = ["0951:1666"],
        }));

        Assert.Equal(["usb#1", "usb#2"], engine.WriteProtected.OrderBy(value => value, StringComparer.Ordinal));
        Assert.Empty(engine.Blocked);
    }

    [Fact]
    public void Apply_ReportsEveryDeviceThatIsNotOnTheAllowList()
    {
        var engine = new FakeEngine();
        engine.Devices.Add(Device("usb#1", "0951:1666"));
        engine.Devices.Add(Device("usb#2", "1234:5678", "SERIAL-2", "Generic USB Flash Disk"));

        var sink = new CollectingSink();
        var adapter = new WindowsUsbAdapter(engine, sink);
        adapter.Apply(Document(new UsbPolicy
        {
            BlockAll = true,
            AllowedVidPid = ["0951:1666"],
        }));

        var detected = Assert.Single(sink.Events);
        Assert.Equal(AuditEvents.UsbStorageDetected, detected.EventType);
        Assert.Equal("SERIAL-2", detected.SerialNumber);
        Assert.Equal("SERIAL-2", detected.Target);
        Assert.Contains("Generic USB Flash Disk", detected.Summary!, StringComparison.Ordinal);
    }

    [Fact]
    public void Apply_DoesNotReportTheDevicesOnTheAllowList()
    {
        var engine = new FakeEngine();
        engine.Devices.Add(Device("usb#1", "0951:1666"));

        var sink = new CollectingSink();
        var adapter = new WindowsUsbAdapter(engine, sink);
        adapter.Apply(Document(new UsbPolicy
        {
            BlockAll = true,
            AllowedVidPid = ["0951:1666"],
        }));

        Assert.Empty(sink.Events);
    }

    [Fact]
    public void Apply_FallsBackToTheInstanceIdWhenTheDeviceHasNoSerialNumber()
    {
        var engine = new FakeEngine();
        engine.Devices.Add(Device("usb#7", "1234:5678"));

        var sink = new CollectingSink();
        var adapter = new WindowsUsbAdapter(engine, sink);
        adapter.Apply(Document(new UsbPolicy { BlockAll = true }));

        var detected = Assert.Single(sink.Events);
        Assert.Equal("usb#7", detected.Target);
    }

    [Fact]
    public void Apply_KeepsGoingWhenTheAuditSinkFails()
    {
        var engine = new FakeEngine();
        engine.Devices.Add(Device("usb#2", "1234:5678"));

        var adapter = new WindowsUsbAdapter(engine, new ThrowingSink());
        adapter.Apply(Document(new UsbPolicy { BlockAll = true }));

        Assert.Equal(["usb#2"], engine.Blocked);
    }

    [Fact]
    public void Apply_RollsBackThePreviousPolicyBeforeApplyingTheNewOne()
    {
        var engine = new FakeEngine();
        engine.Devices.Add(Device("usb#2", "1234:5678"));

        var adapter = new WindowsUsbAdapter(engine);

        adapter.Apply(Document(new UsbPolicy { BlockAll = true }));
        Assert.Equal(["usb#2"], engine.Blocked);

        adapter.Apply(Document(new UsbPolicy { WriteProtect = true }));

        Assert.Empty(engine.Blocked);
        Assert.Equal(["usb#2"], engine.WriteProtected);
    }

    [Fact]
    public void Apply_ThrowsWhenTheEngineIsUnavailable()
    {
        var engine = new FakeEngine
        {
            IsAvailable = false,
            UnavailableReason = "the platform cannot enforce removable-storage rules",
        };

        var adapter = new WindowsUsbAdapter(engine);

        var exception = Assert.Throws<InvalidOperationException>(
            () => adapter.Apply(Document(new UsbPolicy { BlockAll = true })));
        Assert.Contains("the platform cannot enforce removable-storage rules", exception.Message, StringComparison.Ordinal);
    }

    [Fact]
    public void Apply_AnExemptDocumentSucceedsEvenWhenTheEngineIsUnavailable()
    {
        // Nothing is enforced on an exempt endpoint, so there is nothing to
        // fail open about.
        var engine = new FakeEngine { IsAvailable = false };
        var adapter = new WindowsUsbAdapter(engine);

        adapter.Apply(Document(exempt: true));

        Assert.Empty(engine.Blocked);
    }

    [Fact]
    public void Apply_RestoresThePriorStateForAnExemptDocument()
    {
        var engine = new FakeEngine();
        engine.Devices.Add(Device("usb#2", "1234:5678"));

        var adapter = new WindowsUsbAdapter(engine);
        adapter.Apply(Document(new UsbPolicy { BlockAll = true }));
        Assert.NotEmpty(engine.Blocked);

        adapter.Apply(Document(exempt: true));

        Assert.Empty(engine.Blocked);
    }

    [Fact]
    public void Apply_RollsBackWhenADeviceFails()
    {
        var engine = new FakeEngine();
        engine.Devices.Add(Device("usb#1", "1234:5678"));
        engine.Devices.Add(Device("usb#2", "1234:5678"));
        engine.FailOnBlockInstanceId = "usb#2";

        var adapter = new WindowsUsbAdapter(engine);

        Assert.Throws<InvalidOperationException>(
            () => adapter.Apply(Document(new UsbPolicy { BlockAll = true })));

        Assert.Empty(engine.Blocked);
    }

    [Fact]
    public void Apply_RefusesToTouchADeviceThatIsNotRemovable()
    {
        var engine = new FakeEngine();
        engine.Devices.Add(Device("disk#0", removable: false));

        var adapter = new WindowsUsbAdapter(engine);

        var exception = Assert.Throws<InvalidOperationException>(
            () => adapter.Apply(Document(new UsbPolicy { BlockAll = true })));
        Assert.Contains("disk#0", exception.Message, StringComparison.Ordinal);
        Assert.Empty(engine.Blocked);
    }

    [Fact]
    public void Apply_RefusesAMalformedPolicy()
    {
        var adapter = new WindowsUsbAdapter(new FakeEngine());

        Assert.Throws<UsbPlanningException>(
            () => adapter.Apply(Document(new UsbPolicy { AllowedVidPid = ["oops"] })));
    }

    // ---- the rollback ---------------------------------------------------------

    [Fact]
    public void Rollback_RemovesEverythingTheAdapterInstalled()
    {
        var engine = new FakeEngine();
        engine.Devices.Add(Device("usb#2", "1234:5678"));

        var adapter = new WindowsUsbAdapter(engine);
        adapter.Apply(Document(new UsbPolicy { BlockAll = true }));
        adapter.Rollback(Document(new UsbPolicy { BlockAll = true }));

        Assert.Empty(engine.Blocked);
    }

    [Fact]
    public void Rollback_IsIdempotent()
    {
        var engine = new FakeEngine();
        var adapter = new WindowsUsbAdapter(engine);

        adapter.Rollback(Document());
        adapter.Rollback(Document());

        Assert.Equal(2, engine.RestoreAllCount);
    }

    [Fact]
    public void Rollback_DoesNothingWhenTheEngineIsUnavailable()
    {
        var engine = new FakeEngine { IsAvailable = false };
        var adapter = new WindowsUsbAdapter(engine);

        adapter.Rollback(Document());

        Assert.Equal(0, engine.RestoreAllCount);
    }

    [Fact]
    public void TheAdapterHasAStableName()
    {
        Assert.Equal("USB Storage", new WindowsUsbAdapter(new FakeEngine()).Name);
    }
}

/// <summary>
/// Pins the native removable-storage layer against the Windows SDK headers.
///
/// The values are reproduced in <c>UsbNative.cs</c> so the agent does not need
/// the Windows SDK to compile. These tests make sure a typo cannot reach a
/// production endpoint unnoticed.
/// </summary>
public sealed class UsbInteropTests
{
    private const uint FileDeviceMassStorage = 0x2d;
    private const uint FileDeviceDisk = 0x07;
    private const uint FileDeviceVolume = 0x56;
    private const uint MethodBuffered = 0;
    private const uint FileAnyAccess = 0;
    private const uint FileReadAccess = 1;
    private const uint FileWriteAccess = 2;

    private static uint CtlCode(uint deviceType, uint function, uint method, uint access) =>
        (deviceType << 16) | (access << 14) | (function << 2) | method;

    [Fact]
    public void TheDiskDriveClassGuidMatchesDevguid()
    {
        Assert.Equal(
            new Guid("4d36e967-e325-11ce-bfc1-08002be10318"),
            Usb.DiskDriveClassGuid);
    }

    [Fact]
    public void TheDevicePropertyKeysMatchDevpkey()
    {
        Assert.Equal(new Guid("a45c254e-df1c-4efd-8020-67d146a850e0"), Usb.DevpkeyFormatId);
        Assert.Equal(10u, Usb.DevpkeyDevicePath);
        Assert.Equal(14u, Usb.DevpkeyDeviceFriendlyName);
        Assert.Equal(4u, Usb.DevpkeyDeviceBusReportedDeviceDesc);
        Assert.Equal(
            new Guid("540b947e-8b40-45bc-a8a2-6a0b894cbda2"),
            Usb.DevpkeyBusReportedFormatId);
    }

    [Fact]
    public void TheControlCodesMatchTheCtlCodeMacro()
    {
        Assert.Equal(
            Usb.IoctlStorageGetDeviceNumber,
            CtlCode(FileDeviceMassStorage, 0x0420, MethodBuffered, FileAnyAccess));
        Assert.Equal(
            Usb.IoctlStorageQueryProperty,
            CtlCode(FileDeviceMassStorage, 0x0500, MethodBuffered, FileAnyAccess));
        Assert.Equal(
            Usb.IoctlDiskGetDiskAttributes,
            CtlCode(FileDeviceDisk, 0x003c, MethodBuffered, FileAnyAccess));
        Assert.Equal(
            Usb.IoctlDiskSetDiskAttributes,
            CtlCode(FileDeviceDisk, 0x003d, MethodBuffered, FileReadAccess | FileWriteAccess));
        Assert.Equal(
            Usb.IoctlVolumeGetVolumeDiskExtents,
            CtlCode(FileDeviceVolume, 0x0000, MethodBuffered, FileAnyAccess));
    }

    [Fact]
    public void TheConfigManagerConstantsMatchCfgmgr32()
    {
        Assert.Equal(0u, Usb.CmSuccess);
        Assert.Equal(0x00000008u, Usb.CmDisablePersist);
        Assert.Equal(0x00000016u, Usb.CmProbDisabled);
        Assert.Equal(0x00000002u, Usb.DigCfPresent);
    }

    [Fact]
    public void TheStorageConstantsMatchWinioctl()
    {
        Assert.Equal(0x0000000000000002ul, Usb.DiskAttributeReadOnly);
        Assert.Equal(0, Usb.StorageDeviceProperty);
        Assert.Equal(0, Usb.PropertyStandardQuery);
        Assert.Equal(0x07, Usb.BusTypeUsb);
    }

    [Fact]
    public void TheRegistryConstantsMatchAdvapi32()
    {
        Assert.Equal(7u, Usb.RegMultiSz);
        Assert.Equal(new IntPtr(unchecked((int)0x80000002)), Usb.HkeyLocalMachine);
    }

    [Fact]
    public void DeviceInfoData_MatchesTheSdkLayout()
    {
        Assert.Equal(24 + IntPtr.Size, Marshal.SizeOf<SpDevInfoData>());
        Assert.Equal(0, Marshal.OffsetOf<SpDevInfoData>(nameof(SpDevInfoData.cbSize)));
        Assert.Equal(4, Marshal.OffsetOf<SpDevInfoData>(nameof(SpDevInfoData.ClassGuid)));
        Assert.Equal(20, Marshal.OffsetOf<SpDevInfoData>(nameof(SpDevInfoData.DevInst)));
        Assert.Equal(24, Marshal.OffsetOf<SpDevInfoData>(nameof(SpDevInfoData.Reserved)));
    }

    [Fact]
    public void DevPropKey_MatchesTheSdkLayout()
    {
        Assert.Equal(20, Marshal.SizeOf<DevPropKey>());
        Assert.Equal(0, Marshal.OffsetOf<DevPropKey>(nameof(DevPropKey.FormatId)));
        Assert.Equal(16, Marshal.OffsetOf<DevPropKey>(nameof(DevPropKey.PropertyId)));
    }

    [Fact]
    public void StorageDeviceNumber_MatchesTheSdkLayout()
    {
        Assert.Equal(12, Marshal.SizeOf<StorageDeviceNumber>());
        Assert.Equal(0, Marshal.OffsetOf<StorageDeviceNumber>(nameof(StorageDeviceNumber.DeviceType)));
        Assert.Equal(4, Marshal.OffsetOf<StorageDeviceNumber>(nameof(StorageDeviceNumber.DeviceNumber)));
        Assert.Equal(8, Marshal.OffsetOf<StorageDeviceNumber>(nameof(StorageDeviceNumber.PartitionNumber)));
    }

    [Fact]
    public void StorageDeviceDescriptor_MatchesTheSdkLayout()
    {
        Assert.Equal(36, Marshal.SizeOf<StorageDeviceDescriptor>());
        Assert.Equal(0, Marshal.OffsetOf<StorageDeviceDescriptor>(nameof(StorageDeviceDescriptor.Version)));
        Assert.Equal(4, Marshal.OffsetOf<StorageDeviceDescriptor>(nameof(StorageDeviceDescriptor.Size)));
        Assert.Equal(8, Marshal.OffsetOf<StorageDeviceDescriptor>(nameof(StorageDeviceDescriptor.DeviceType)));
        Assert.Equal(9, Marshal.OffsetOf<StorageDeviceDescriptor>(nameof(StorageDeviceDescriptor.DeviceTypeModifier)));
        Assert.Equal(10, Marshal.OffsetOf<StorageDeviceDescriptor>(nameof(StorageDeviceDescriptor.RemovableMedia)));
        Assert.Equal(11, Marshal.OffsetOf<StorageDeviceDescriptor>(nameof(StorageDeviceDescriptor.CommandQueueing)));
        Assert.Equal(12, Marshal.OffsetOf<StorageDeviceDescriptor>(nameof(StorageDeviceDescriptor.VendorIdOffset)));
        Assert.Equal(16, Marshal.OffsetOf<StorageDeviceDescriptor>(nameof(StorageDeviceDescriptor.ProductIdOffset)));
        Assert.Equal(20, Marshal.OffsetOf<StorageDeviceDescriptor>(nameof(StorageDeviceDescriptor.ProductRevisionOffset)));
        Assert.Equal(24, Marshal.OffsetOf<StorageDeviceDescriptor>(nameof(StorageDeviceDescriptor.SerialNumberOffset)));
        Assert.Equal(28, Marshal.OffsetOf<StorageDeviceDescriptor>(nameof(StorageDeviceDescriptor.BusType)));
        Assert.Equal(32, Marshal.OffsetOf<StorageDeviceDescriptor>(nameof(StorageDeviceDescriptor.RawPropertiesLength)));
    }

    [Fact]
    public void StoragePropertyQuery_MatchesTheSdkLayout()
    {
        Assert.Equal(12, Marshal.SizeOf<StoragePropertyQuery>());
        Assert.Equal(0, Marshal.OffsetOf<StoragePropertyQuery>(nameof(StoragePropertyQuery.PropertyId)));
        Assert.Equal(4, Marshal.OffsetOf<StoragePropertyQuery>(nameof(StoragePropertyQuery.QueryType)));
        Assert.Equal(8, Marshal.OffsetOf<StoragePropertyQuery>(nameof(StoragePropertyQuery.AdditionalParameters)));
    }

    [Fact]
    public void GetDiskAttributes_MatchesTheSdkLayout()
    {
        Assert.Equal(16, Marshal.SizeOf<GetDiskAttributes>());
        Assert.Equal(0, Marshal.OffsetOf<GetDiskAttributes>(nameof(GetDiskAttributes.Version)));
        Assert.Equal(4, Marshal.OffsetOf<GetDiskAttributes>(nameof(GetDiskAttributes.Reserved1)));
        Assert.Equal(8, Marshal.OffsetOf<GetDiskAttributes>(nameof(GetDiskAttributes.Attributes)));
    }

    [Fact]
    public void SetDiskAttributes_MatchesTheSdkLayout()
    {
        Assert.Equal(40, Marshal.SizeOf<SetDiskAttributes>());
        Assert.Equal(0, Marshal.OffsetOf<SetDiskAttributes>(nameof(SetDiskAttributes.Version)));
        Assert.Equal(4, Marshal.OffsetOf<SetDiskAttributes>(nameof(SetDiskAttributes.Persist)));
        Assert.Equal(8, Marshal.OffsetOf<SetDiskAttributes>(nameof(SetDiskAttributes.Attributes)));
        Assert.Equal(16, Marshal.OffsetOf<SetDiskAttributes>(nameof(SetDiskAttributes.AttributesMask)));
        Assert.Equal(24, Marshal.OffsetOf<SetDiskAttributes>(nameof(SetDiskAttributes.ReservedDword1)));
        Assert.Equal(36, Marshal.OffsetOf<SetDiskAttributes>(nameof(SetDiskAttributes.ReservedDword4)));
    }
}
