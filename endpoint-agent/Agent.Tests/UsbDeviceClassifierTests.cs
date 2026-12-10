using EndpointAgent.Core.Enforcement;

namespace Agent.Tests;

/// <summary>
/// The removable-storage control must never touch a fixed disk, a USB hub, a
/// HID device or the volume Windows is running from. These tests pin the pure
/// classifier that guards the native enumeration.
/// </summary>
public sealed class UsbDeviceClassifierTests
{
    private static readonly IReadOnlySet<uint> NoSystemDisks = new HashSet<uint>();
    private static readonly IReadOnlySet<uint> SystemDiskOne = new HashSet<uint> { 1 };

    [Theory]
    [InlineData(@"USBSTOR\DISK&VEN_SANDISK&PROD_ULTRA&REV_1.00\0123456789ABCDEF")]
    [InlineData(@"usbstor\disk&ven_generic\0001")]
    public void ShouldEnforce_AcceptsUsbMassStorage(string instanceId)
    {
        Assert.True(UsbDeviceClassifier.ShouldEnforce(
            instanceId,
            Usb.BusTypeUsb,
            removable: true,
            diskNumber: 2,
            NoSystemDisks));
    }

    [Theory]
    [InlineData(@"USB\VID_2109&PID_2817\6&1A2B3C4D&0&1")]          // USB hub / controller
    [InlineData(@"HID\VID_046D&PID_C52B\7&2B3C4D5E&0&0000")]       // mouse/keyboard
    [InlineData(@"SCSI\DISK&VEN_NVME&PROD_SAMSUNG\4&2F3A")]        // internal NVMe
    [InlineData(@"IDE\DISK&VEN_WDC\5&1A2B3C4D&0&0.0.0")]          // internal SATA
    [InlineData("")]
    [InlineData(null)]
    public void ShouldEnforce_RejectsEverythingElse(string? instanceId)
    {
        Assert.False(UsbDeviceClassifier.ShouldEnforce(
            instanceId,
            Usb.BusTypeUsb,
            removable: true,
            diskNumber: 2,
            NoSystemDisks));
    }

    [Fact]
    public void ShouldEnforce_RejectsTheSystemDiskEvenWhenItIsUsb()
    {
        Assert.False(UsbDeviceClassifier.ShouldEnforce(
            @"USBSTOR\DISK&VEN_WINDOWS&PROD_TO_GO\0001",
            Usb.BusTypeUsb,
            removable: false,
            diskNumber: 1,
            SystemDiskOne));
    }

    [Fact]
    public void ShouldEnforce_AllowsUnknownDiskNumberButKeepsThePrefixGuard()
    {
        Assert.True(UsbDeviceClassifier.ShouldEnforce(
            @"USBSTOR\DISK&VEN_SANDISK&PROD_ULTRA\0001",
            Usb.BusTypeUsb,
            removable: true,
            diskNumber: -1,
            SystemDiskOne));

        Assert.False(UsbDeviceClassifier.ShouldEnforce(
            @"SCSI\DISK&VEN_SYSTEM\0001",
            Usb.BusTypeUsb,
            removable: true,
            diskNumber: -1,
            SystemDiskOne));
    }

    [Fact]
    public void ShouldEnforce_RequiresRemovableOrTheUsbBus()
    {
        Assert.False(UsbDeviceClassifier.ShouldEnforce(
            @"USBSTOR\DISK&VEN_ODD&PROD_DEVICE\0001",
            busType: 0,
            removable: false,
            diskNumber: 3,
            NoSystemDisks));
    }
}
