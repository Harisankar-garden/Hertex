using System.Runtime.InteropServices;
using System.Text;

namespace EndpointAgent.Core.Enforcement;

/// <summary>
/// The Windows constants the removable-storage adapter uses.
///
/// Every value is taken from the Windows SDK headers and is reproduced here so
/// the adapter does not need the Windows SDK to compile. The
/// <c>UsbInteropTests</c> test pins the values against the headers, so a
/// typo cannot slip into production unnoticed.
/// </summary>
internal static class Usb
{
    // ---- devguid.h -----------------------------------------------------------

    /// <summary>GUID_DEVCLASS_DISKDRIVE.</summary>
    public static readonly Guid DiskDriveClassGuid =
        new("4d36e967-e325-11ce-bfc1-08002be10318");

    // ---- setupapi.h ----------------------------------------------------------

    /// <summary>DIGCF_PRESENT (0x00000002): only the devices that are present.</summary>
    public const uint DigCfPresent = 0x00000002;

    /// <summary>INVALID_HANDLE_VALUE.</summary>
    public static readonly IntPtr InvalidHandleValue = new(unchecked((int)0xFFFFFFFF));

    // ---- devpkey.h -----------------------------------------------------------

    /// <summary>The format id every DEVPKEY_Device_* key shares.</summary>
    public static readonly Guid DevpkeyFormatId =
        new("a45c254e-df1c-4efd-8020-67d146a850e0");

    /// <summary>DEVPKEY_Device_DevicePath (pid 10).</summary>
    public const uint DevpkeyDevicePath = 10;

    /// <summary>DEVPKEY_Device_FriendlyName (pid 14).</summary>
    public const uint DevpkeyDeviceFriendlyName = 14;

    /// <summary>DEVPKEY_Device_BusReportedDeviceDesc (pid 4).</summary>
    public const uint DevpkeyDeviceBusReportedDeviceDesc = 4;

    /// <summary>The format id of DEVPKEY_Device_BusReportedDeviceDesc.</summary>
    public static readonly Guid DevpkeyBusReportedFormatId =
        new("540b947e-8b40-45bc-a8a2-6a0b894cbda2");

    // ---- cfgmgr32.h ----------------------------------------------------------

    /// <summary>CR_SUCCESS (0x00000000).</summary>
    public const uint CmSuccess = 0x00000000;

    /// <summary>
    /// CM_DISABLE_PERSIST (0x00000008): the disabled state survives a reboot.
    /// </summary>
    public const uint CmDisablePersist = 0x00000008;

    // ---- cfg.h ---------------------------------------------------------------

    /// <summary>CM_PROB_DISABLED (0x00000016): the device was disabled by hand.</summary>
    public const uint CmProbDisabled = 0x00000016;

    // ---- winioctl.h ----------------------------------------------------------

    /// <summary>
    /// IOCTL_STORAGE_GET_DEVICE_NUMBER: CTL_CODE(IOCTL_STORAGE_BASE, 0x0420,
    /// METHOD_BUFFERED, FILE_ANY_ACCESS) = 0x002D1080.
    /// </summary>
    public const uint IoctlStorageGetDeviceNumber = 0x002D1080;

    /// <summary>
    /// IOCTL_STORAGE_QUERY_PROPERTY: CTL_CODE(IOCTL_STORAGE_BASE, 0x0500,
    /// METHOD_BUFFERED, FILE_ANY_ACCESS) = 0x002D1400.
    /// </summary>
    public const uint IoctlStorageQueryProperty = 0x002D1400;

    /// <summary>
    /// IOCTL_VOLUME_GET_VOLUME_DISK_EXTENTS: CTL_CODE(IOCTL_VOLUME_BASE,
    /// 0x0000, METHOD_BUFFERED, FILE_ANY_ACCESS) = 0x00560000.
    /// </summary>
    public const uint IoctlVolumeGetVolumeDiskExtents = 0x00560000;

    /// <summary>
    /// IOCTL_DISK_GET_DISK_ATTRIBUTES: CTL_CODE(IOCTL_DISK_BASE, 0x003c,
    /// METHOD_BUFFERED, FILE_ANY_ACCESS) = 0x000700F0.
    /// </summary>
    public const uint IoctlDiskGetDiskAttributes = 0x000700F0;

    /// <summary>
    /// IOCTL_DISK_SET_DISK_ATTRIBUTES: CTL_CODE(IOCTL_DISK_BASE, 0x003d,
    /// METHOD_BUFFERED, FILE_READ_ACCESS | FILE_WRITE_ACCESS) = 0x0007C0F4.
    /// </summary>
    public const uint IoctlDiskSetDiskAttributes = 0x0007C0F4;

    /// <summary>DISK_ATTRIBUTE_READ_ONLY (0x0000000000000002).</summary>
    public const ulong DiskAttributeReadOnly = 0x0000000000000002;

    /// <summary>STORAGE_PROPERTY_ID.StorageDeviceProperty (0).</summary>
    public const int StorageDeviceProperty = 0;

    /// <summary>STORAGE_QUERY_TYPE.PropertyStandardQuery (0).</summary>
    public const int PropertyStandardQuery = 0;

    /// <summary>STORAGE_BUS_TYPE.BusTypeUsb (0x07).</summary>
    public const int BusTypeUsb = 0x07;

    // ---- fileapi.h / winbase.h -----------------------------------------------

    /// <summary>FILE_READ_ACCESS (0x00000001).</summary>
    public const uint FileReadAccess = 0x00000001;

    /// <summary>FILE_WRITE_ACCESS (0x00000002).</summary>
    public const uint FileWriteAccess = 0x00000002;

    /// <summary>FILE_SHARE_READ (0x00000001).</summary>
    public const uint FileShareRead = 0x00000001;

    /// <summary>FILE_SHARE_WRITE (0x00000002).</summary>
    public const uint FileShareWrite = 0x00000002;

    /// <summary>OPEN_EXISTING (3).</summary>
    public const uint OpenExisting = 3;

    // ---- winerror.h ----------------------------------------------------------

    /// <summary>ERROR_NO_MORE_ITEMS (259).</summary>
    public const uint ErrorNoMoreItems = 259;

    // ---- advapi32.h ----------------------------------------------------------

    /// <summary>REG_MULTI_SZ (7).</summary>
    public const uint RegMultiSz = 7;

    /// <summary>KEY_READ (0x20019).</summary>
    public const uint KeyRead = 0x20019;

    /// <summary>KEY_ALL_ACCESS (0xF003F).</summary>
    public const uint KeyAllAccess = 0xF003F;

    /// <summary>HKEY_LOCAL_MACHINE.</summary>
    public static readonly IntPtr HkeyLocalMachine = new(unchecked((int)0x80000002));

    /// <summary>
    /// The key the agent records the devices it changed under.
    ///
    /// The record has to survive a restart of the agent service: a device that
    /// was disabled persistently stays disabled until somebody re-enables it,
    /// so the agent must be able to find its own changes after a crash or a
    /// reboot.
    /// </summary>
    public const string StateKeyPath = @"SOFTWARE\EndpointSecurity\UsbPolicy";

    /// <summary>The value that lists the devices the agent disabled.</summary>
    public const string BlockedDevicesValue = "BlockedDevices";

    /// <summary>The value that lists the devices the agent made read-only.</summary>
    public const string WriteProtectedDevicesValue = "WriteProtectedDevices";
}

/// <summary>setupapi.h: <c>SP_DEVINFO_DATA</c>.</summary>
[StructLayout(LayoutKind.Sequential)]
internal struct SpDevInfoData
{
    /// <summary>The size of the structure, in bytes.</summary>
    public uint cbSize;

    /// <summary>The class guid of the device.</summary>
    public Guid ClassGuid;

    /// <summary>The device instance handle.</summary>
    public uint DevInst;

    /// <summary>Reserved; must be null. It is a pointer, so its width follows the process.</summary>
    public IntPtr Reserved;
}

/// <summary>devpropdef.h: <c>DEVPROPKEY</c>.</summary>
[StructLayout(LayoutKind.Sequential)]
internal struct DevPropKey
{
    /// <summary>The format id of the property.</summary>
    public Guid FormatId;

    /// <summary>The property id inside the format.</summary>
    public uint PropertyId;
}

/// <summary>winioctl.h: <c>STORAGE_DEVICE_NUMBER</c>.</summary>
[StructLayout(LayoutKind.Sequential)]
internal struct StorageDeviceNumber
{
    /// <summary>The FILE_DEVICE_XXX type of the device.</summary>
    public uint DeviceType;

    /// <summary>The number of the device.</summary>
    public uint DeviceNumber;

    /// <summary>The partition number, or 0xFFFFFFFF when the device is not partitionable.</summary>
    public uint PartitionNumber;
}

/// <summary>winioctl.h: <c>DISK_EXTENT</c>.</summary>
[StructLayout(LayoutKind.Sequential)]
internal struct DiskExtent
{
    /// <summary>The number of the physical disk that backs the volume.</summary>
    public uint DiskNumber;

    /// <summary>The offset of the extent on the disk.</summary>
    public long StartingOffset;

    /// <summary>The length of the extent.</summary>
    public long ExtentLength;
}

/// <summary>
/// winioctl.h: <c>VOLUME_DISK_EXTENTS</c>, with room for the first extent.
/// The buffer the driver fills can hold more than one; the caller walks the
/// array using <c>NumberOfDiskExtents</c>.
/// </summary>
[StructLayout(LayoutKind.Sequential)]
internal struct VolumeDiskExtents
{
    /// <summary>The number of extents that follow.</summary>
    public uint NumberOfDiskExtents;

    /// <summary>The first extent; the rest follow in memory.</summary>
    public DiskExtent FirstExtent;
}

/// <summary>winioctl.h: <c>STORAGE_DEVICE_DESCRIPTOR</c>, fixed part only.</summary>
[StructLayout(LayoutKind.Sequential)]
internal struct StorageDeviceDescriptor
{
    /// <summary>The version of the descriptor.</summary>
    public uint Version;

    /// <summary>The total size of the descriptor, including the strings.</summary>
    public uint Size;

    /// <summary>The SCSI-2 device type.</summary>
    public byte DeviceType;

    /// <summary>The SCSI-2 device type modifier.</summary>
    public byte DeviceTypeModifier;

    /// <summary>True when the device has removable media.</summary>
    public byte RemovableMedia;

    /// <summary>True when the device supports multiple outstanding commands.</summary>
    public byte CommandQueueing;

    /// <summary>The offset of the vendor id string.</summary>
    public uint VendorIdOffset;

    /// <summary>The offset of the product id string.</summary>
    public uint ProductIdOffset;

    /// <summary>The offset of the product revision string.</summary>
    public uint ProductRevisionOffset;

    /// <summary>The offset of the serial number string.</summary>
    public uint SerialNumberOffset;

    /// <summary>The bus the device sits on.</summary>
    public int BusType;

    /// <summary>The length of the bus-specific data.</summary>
    public uint RawPropertiesLength;
}

/// <summary>winioctl.h: <c>STORAGE_PROPERTY_QUERY</c>.</summary>
[StructLayout(LayoutKind.Sequential)]
internal struct StoragePropertyQuery
{
    /// <summary>The property that is being queried.</summary>
    public int PropertyId;

    /// <summary>The kind of query.</summary>
    public int QueryType;

    /// <summary>Room for the parameters of the individual properties.</summary>
    public byte AdditionalParameters;
}

/// <summary>winioctl.h: <c>GET_DISK_ATTRIBUTES</c>.</summary>
[StructLayout(LayoutKind.Sequential)]
internal struct GetDiskAttributes
{
    /// <summary>The size of the structure, used for versioning.</summary>
    public uint Version;

    /// <summary>Reserved; must be ignored.</summary>
    public uint Reserved1;

    /// <summary>The attributes of the disk.</summary>
    public ulong Attributes;
}

/// <summary>winioctl.h: <c>SET_DISK_ATTRIBUTES</c>.</summary>
[StructLayout(LayoutKind.Sequential)]
internal struct SetDiskAttributes
{
    /// <summary>The size of the structure, used for versioning.</summary>
    public uint Version;

    /// <summary>True when the attributes have to survive a reboot.</summary>
    public byte Persist;

    /// <summary>Reserved; must be zero.</summary>
    public byte ReservedByte1;

    /// <summary>Reserved; must be zero.</summary>
    public byte ReservedByte2;

    /// <summary>Reserved; must be zero.</summary>
    public byte ReservedByte3;

    /// <summary>The new attributes of the disk.</summary>
    public ulong Attributes;

    /// <summary>The attributes that are being modified.</summary>
    public ulong AttributesMask;

    /// <summary>Reserved; must be zero.</summary>
    public uint ReservedDword1;

    /// <summary>Reserved; must be zero.</summary>
    public uint ReservedDword2;

    /// <summary>Reserved; must be zero.</summary>
    public uint ReservedDword3;

    /// <summary>Reserved; must be zero.</summary>
    public uint ReservedDword4;
}

/// <summary>
/// The Windows device-installation and storage entry points the adapter uses.
///
/// The signatures come from <c>setupapi.h</c>, <c>cfgmgr32.h</c>,
/// <c>winioctl.h</c>, <c>fileapi.h</c>, and <c>advapi32.h</c>.
/// </summary>
internal static class UsbNative
{
    private const string SetupApiLibrary = "setupapi.dll";
    private const string CfgMgr32Library = "cfgmgr32.dll";
    private const string Kernel32Library = "kernel32.dll";
    private const string AdvApi32Library = "advapi32.dll";

    /// <summary>Opens a device information set for the given device class.</summary>
    [DllImport(SetupApiLibrary, CharSet = CharSet.Unicode, SetLastError = true)]
    public static extern IntPtr SetupDiGetClassDevsW(
        ref Guid classGuid,
        IntPtr enumerator,
        IntPtr hwndParent,
        uint flags);

    /// <summary>Reads one member of a device information set.</summary>
    [DllImport(SetupApiLibrary, SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    public static extern bool SetupDiEnumDeviceInfo(
        IntPtr deviceInfoSet,
        uint memberIndex,
        ref SpDevInfoData deviceInfoData);

    /// <summary>Reads the instance id of a device.</summary>
    [DllImport(SetupApiLibrary, CharSet = CharSet.Unicode, SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    public static extern bool SetupDiGetDeviceInstanceIdW(
        IntPtr deviceInfoSet,
        ref SpDevInfoData deviceInfoData,
        StringBuilder deviceInstanceId,
        uint deviceInstanceIdSize,
        out uint requiredSize);

    /// <summary>Reads a device property, for example the device path.</summary>
    [DllImport(SetupApiLibrary, CharSet = CharSet.Unicode, SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    public static extern bool SetupDiGetDevicePropertyW(
        IntPtr deviceInfoSet,
        ref SpDevInfoData deviceInfoData,
        ref DevPropKey propertyKey,
        out uint propertyType,
        byte[] propertyBuffer,
        uint propertyBufferSize,
        out uint requiredSize);

    /// <summary>Reads a device registry property, for example the friendly name.</summary>
    [DllImport(SetupApiLibrary, CharSet = CharSet.Unicode, SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    public static extern bool SetupDiGetDeviceRegistryPropertyW(
        IntPtr deviceInfoSet,
        ref SpDevInfoData deviceInfoData,
        uint property,
        out uint propertyRegDataType,
        byte[] propertyBuffer,
        uint propertyBufferSize,
        out uint requiredSize);

    /// <summary>Releases a device information set.</summary>
    [DllImport(SetupApiLibrary, SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    public static extern bool SetupDiDestroyDeviceInfoList(IntPtr deviceInfoSet);

    /// <summary>Reads the parent of a device node.</summary>
    [DllImport(CfgMgr32Library)]
    public static extern uint CM_Get_Parent(out uint parentDevInst, uint devInst, uint flags);

    /// <summary>Reads the instance id of a device node.</summary>
    [DllImport(CfgMgr32Library, CharSet = CharSet.Unicode)]
    public static extern uint CM_Get_Device_IDW(
        uint devInst,
        StringBuilder buffer,
        uint bufferLen,
        uint flags);

    /// <summary>Reads the status and the problem code of a device node.</summary>
    [DllImport(CfgMgr32Library)]
    public static extern uint CM_Get_DevNode_Status(
        out uint status,
        out uint problem,
        uint devInst,
        uint flags);

    /// <summary>Disables a device node.</summary>
    [DllImport(CfgMgr32Library)]
    public static extern uint CM_Disable_DevNode(uint devInst, uint flags);

    /// <summary>Enables a device node.</summary>
    [DllImport(CfgMgr32Library)]
    public static extern uint CM_Enable_DevNode(uint devInst, uint flags);

    /// <summary>Opens a device, for example a physical drive.</summary>
    [DllImport(Kernel32Library, CharSet = CharSet.Unicode, SetLastError = true)]
    public static extern IntPtr CreateFileW(
        string fileName,
        uint desiredAccess,
        uint shareMode,
        IntPtr securityAttributes,
        uint creationDisposition,
        uint flagsAndAttributes,
        IntPtr templateFile);

    /// <summary>Sends a control code to a device.</summary>
    [DllImport(Kernel32Library, SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    public static extern bool DeviceIoControl(
        IntPtr device,
        uint controlCode,
        IntPtr inBuffer,
        uint inBufferSize,
        IntPtr outBuffer,
        uint outBufferSize,
        out uint bytesReturned,
        IntPtr overlapped);

    /// <summary>Closes a handle.</summary>
    [DllImport(Kernel32Library, SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    public static extern bool CloseHandle(IntPtr handle);

    /// <summary>Opens a registry key.</summary>
    [DllImport(AdvApi32Library, CharSet = CharSet.Unicode, SetLastError = true)]
    public static extern int RegOpenKeyExW(
        IntPtr hKey,
        string subKey,
        uint options,
        uint samDesired,
        out IntPtr result);

    /// <summary>Creates a registry key.</summary>
    [DllImport(AdvApi32Library, CharSet = CharSet.Unicode, SetLastError = true)]
    public static extern int RegCreateKeyExW(
        IntPtr hKey,
        string subKey,
        uint reserved,
        IntPtr lpClass,
        uint flags,
        uint samDesired,
        IntPtr lpSecurityAttributes,
        out IntPtr result);

    /// <summary>Writes a registry value.</summary>
    [DllImport(AdvApi32Library, CharSet = CharSet.Unicode, SetLastError = true)]
    public static extern int RegSetValueExW(
        IntPtr hKey,
        string valueName,
        uint reserved,
        uint valueType,
        byte[] data,
        uint dataSize);

    /// <summary>Reads a registry value.</summary>
    [DllImport(AdvApi32Library, CharSet = CharSet.Unicode, SetLastError = true)]
    public static extern int RegQueryValueExW(
        IntPtr hKey,
        string valueName,
        IntPtr reserved,
        out uint valueType,
        byte[] data,
        ref uint dataSize);

    /// <summary>Deletes a registry value.</summary>
    [DllImport(AdvApi32Library, CharSet = CharSet.Unicode, SetLastError = true)]
    public static extern int RegDeleteValueW(IntPtr hKey, string valueName);

    /// <summary>Closes a registry key.</summary>
    [DllImport(AdvApi32Library)]
    public static extern int RegCloseKey(IntPtr hKey);
}

/// <summary>
/// Decides whether a disk-drive device node is a removable USB mass-storage
/// device the agent may act on.
///
/// The disk-drive setup class already excludes USB hubs, HID devices and
/// keyboards, but it also contains the system disk. The classifier is a pure
/// function so the guard can be tested on every platform: a device is eligible
/// only when Windows enumerates it under <c>USBSTOR\</c> (the USB mass-storage
/// driver), the storage stack agrees it is on the USB bus or removable, and the
/// physical disk is not one of the disks that backs the system volume.
/// </summary>
internal static class UsbDeviceClassifier
{
    /// <summary>The device-instance prefix of the USB mass-storage driver.</summary>
    public const string UsbStoragePrefix = @"USBSTOR\";

    /// <summary>True when the instance id belongs to the USB mass-storage driver.</summary>
    public static bool IsUsbStorageInstanceId(string? instanceId) =>
        !string.IsNullOrEmpty(instanceId) &&
        instanceId.StartsWith(UsbStoragePrefix, StringComparison.OrdinalIgnoreCase);

    /// <summary>
    /// True when the device may be blocked or write-protected.
    /// </summary>
    /// <param name="instanceId">The Windows device instance id.</param>
    /// <param name="busType">The storage bus type from the device descriptor.</param>
    /// <param name="removable">Whether the descriptor reports removable media.</param>
    /// <param name="diskNumber">The physical drive number, or -1 when unknown.</param>
    /// <param name="systemDisks">The physical disks that back the system volume.</param>
    public static bool ShouldEnforce(
        string? instanceId,
        int busType,
        bool removable,
        int diskNumber,
        IReadOnlySet<uint> systemDisks)
    {
        ArgumentNullException.ThrowIfNull(systemDisks);

        if (!IsUsbStorageInstanceId(instanceId))
        {
            return false;
        }

        if (!removable && busType != Usb.BusTypeUsb)
        {
            return false;
        }

        // A boot-from-USB Windows installation (or Windows To Go) presents the
        // system volume on a USBSTOR disk. Disabling it would take the machine
        // down, so it is never eligible. When the disk number could not be read
        // the prefix and bus checks still apply; the system-disk guard is
        // best-effort defence in depth.
        return diskNumber < 0 || !systemDisks.Contains((uint)diskNumber);
    }
}

/// <summary>
/// The native removable-storage engine. Every call into the operating system
/// lives here; the adapter above it only deals with the abstract engine
/// contract.
///
/// Two mechanisms carry the policy:
///
/// <list type="bullet">
///   <item><description>
///     Blocking disables the device node of the disk, so the storage stack
///     never brings the volume up. The disable is persistent, which means the
///     agent has to remember what it disabled: the record lives in the
///     registry so a restart of the service can still undo it.
///   </description></item>
///   <item><description>
///     Write protection sets the read-only attribute of the disk through
///     <c>IOCTL_DISK_SET_DISK_ATTRIBUTES</c>. The attribute is persisted by
///     the operating system, so the agent records the device the same way.
///   </description></item>
/// </list>
///
/// The system disk is never touched: only devices enumerated under the USB
/// mass-storage driver (<c>USBSTOR\</c>) are returned, and a device that backs
/// the running system volume is excluded even then.
/// </summary>
internal sealed class NativeUsbEngine : IUsbEnforcementEngine
{
    private const int StorageDescriptorBufferSize = 1024;

    private readonly Dictionary<string, NativeDevice> _devices = new(StringComparer.Ordinal);
    private readonly HashSet<string> _blocked = new(StringComparer.Ordinal);
    private readonly HashSet<string> _writeProtected = new(StringComparer.Ordinal);
    private readonly object _gate = new();

    /// <summary>
    /// Creates the engine and loads the record of the devices a previous run
    /// of the agent changed.
    /// </summary>
    public NativeUsbEngine()
    {
        if (!OperatingSystem.IsWindows())
        {
            return;
        }

        LoadState();
    }

    /// <inheritdoc />
    public bool IsAvailable => OperatingSystem.IsWindows();

    /// <inheritdoc />
    public string? UnavailableReason => OperatingSystem.IsWindows()
        ? null
        : "Removable-storage enforcement is only available on Windows";

    /// <inheritdoc />
    public IReadOnlyList<UsbDeviceInfo> EnumerateDevices()
    {
        if (!OperatingSystem.IsWindows())
        {
            throw new InvalidOperationException(
                "Removable-storage enforcement is only available on Windows");
        }

        var devices = new List<UsbDeviceInfo>();
        var found = new Dictionary<string, NativeDevice>(StringComparer.Ordinal);
        var systemDisks = ReadSystemDiskNumbers();

        var classGuid = Usb.DiskDriveClassGuid;
        var infoSet = UsbNative.SetupDiGetClassDevsW(
            ref classGuid,
            IntPtr.Zero,
            IntPtr.Zero,
            Usb.DigCfPresent);

        if (infoSet == Usb.InvalidHandleValue)
        {
            throw new InvalidOperationException(
                $"SetupDiGetClassDevsW failed with 0x{Marshal.GetLastWin32Error():X8}");
        }

        try
        {
            for (uint index = 0; ; index++)
            {
                var deviceInfo = new SpDevInfoData
                {
                    cbSize = (uint)Marshal.SizeOf<SpDevInfoData>(),
                };

                if (!UsbNative.SetupDiEnumDeviceInfo(infoSet, index, ref deviceInfo))
                {
                    var error = Marshal.GetLastWin32Error();
                    if (error == Usb.ErrorNoMoreItems)
                    {
                        break;
                    }

                    throw new InvalidOperationException(
                        $"SetupDiEnumDeviceInfo failed with 0x{error:X8}");
                }

                var instanceId = ReadInstanceId(infoSet, ref deviceInfo);
                if (instanceId is null ||
                    !UsbDeviceClassifier.IsUsbStorageInstanceId(instanceId))
                {
                    // Fixed disks, virtual disks and any other storage class are
                    // outside this control. Only USB mass storage is eligible.
                    continue;
                }

                var devicePath = ReadDevicePath(infoSet, ref deviceInfo);
                if (devicePath is null)
                {
                    continue;
                }

                var descriptor = QueryStorageDescriptor(devicePath);
                if (descriptor is null)
                {
                    // The device could not be classified, so it is left alone.
                    // Touching a device the agent cannot identify could mean
                    // touching the system disk.
                    continue;
                }

                var removable = descriptor.RemovableMedia || descriptor.BusType == Usb.BusTypeUsb;
                if (!removable)
                {
                    continue;
                }

                var native = new NativeDevice(
                    deviceInfo.DevInst,
                    instanceId,
                    devicePath,
                    ReadDescription(infoSet, ref deviceInfo),
                    ReadIdentity(deviceInfo.DevInst, descriptor));

                if (!UsbDeviceClassifier.ShouldEnforce(
                        instanceId,
                        descriptor.BusType,
                        descriptor.RemovableMedia,
                        native.PhysicalDriveNumber,
                        systemDisks))
                {
                    // Either this is the system disk or it is not USB mass
                    // storage. Never touch it.
                    continue;
                }

                found[instanceId] = native;
                devices.Add(new UsbDeviceInfo(
                    native.InstanceId,
                    native.VidPid,
                    native.SerialNumber,
                    native.Description,
                    Removable: true));
            }
        }
        finally
        {
            UsbNative.SetupDiDestroyDeviceInfoList(infoSet);
        }

        lock (_gate)
        {
            _devices.Clear();
            foreach (var device in found)
            {
                _devices[device.Key] = device.Value;
            }
        }

        return devices;
    }

    /// <inheritdoc />
    public UsbDeviceState GetState(string instanceId)
    {
        ArgumentNullException.ThrowIfNull(instanceId);

        var device = Resolve(instanceId);
        return new UsbDeviceState(IsDisabled(device), IsWriteProtected(device));
    }

    /// <inheritdoc />
    public void BlockDevice(string instanceId)
    {
        ArgumentNullException.ThrowIfNull(instanceId);

        var device = Resolve(instanceId);

        if (IsDisabled(device))
        {
            // The device was disabled before the agent touched it, so the
            // agent must not re-enable it later.
            return;
        }

        var result = UsbNative.CM_Disable_DevNode(device.DevInst, Usb.CmDisablePersist);
        if (result != Usb.CmSuccess)
        {
            throw new InvalidOperationException(
                $"CM_Disable_DevNode failed with 0x{result:X8}");
        }

        lock (_gate)
        {
            _blocked.Add(instanceId);
        }

        SaveState();
    }

    /// <inheritdoc />
    public void WriteProtectDevice(string instanceId)
    {
        ArgumentNullException.ThrowIfNull(instanceId);

        var device = Resolve(instanceId);

        if (IsWriteProtected(device))
        {
            // The device was read-only before the agent touched it.
            return;
        }

        SetReadOnly(device, readOnly: true);

        lock (_gate)
        {
            _writeProtected.Add(instanceId);
        }

        SaveState();
    }

    /// <inheritdoc />
    public void RestoreAll()
    {
        if (!OperatingSystem.IsWindows())
        {
            // Nothing can be installed on this platform, so nothing to undo.
            return;
        }

        List<string> blocked;
        List<string> writeProtected;
        lock (_gate)
        {
            blocked = _blocked.ToList();
            writeProtected = _writeProtected.ToList();
        }

        if (blocked.Count == 0 && writeProtected.Count == 0)
        {
            return;
        }

        // The cache is empty after a restart of the service, so the devices
        // have to be looked up before they can be restored.
        EnumerateDevices();

        var failures = new List<string>();

        foreach (var instanceId in blocked)
        {
            var device = TryResolve(instanceId);
            if (device is null)
            {
                // The device is gone; there is nothing left to restore.
                Forget(instanceId);
                continue;
            }

            var result = UsbNative.CM_Enable_DevNode(device.DevInst, 0);
            if (result == Usb.CmSuccess)
            {
                Forget(instanceId);
            }
            else
            {
                failures.Add($"CM_Enable_DevNode('{instanceId}') failed with 0x{result:X8}");
            }
        }

        foreach (var instanceId in writeProtected)
        {
            var device = TryResolve(instanceId);
            if (device is null)
            {
                Forget(instanceId);
                continue;
            }

            try
            {
                SetReadOnly(device, readOnly: false);
                Forget(instanceId);
            }
            catch (Exception ex)
            {
                failures.Add($"the read-only attribute of '{instanceId}' could not be cleared: {ex.Message}");
            }
        }

        SaveState();

        if (failures.Count > 0)
        {
            throw new InvalidOperationException(
                "The removable-storage policy could not be rolled back: " + string.Join("; ", failures));
        }
    }

    /// <inheritdoc />
    public void Dispose()
    {
        GC.SuppressFinalize(this);
    }

    /// <summary>
    /// Looks a device up, refreshing the cache when it is not known yet.
    /// </summary>
    private NativeDevice Resolve(string instanceId)
    {
        var device = TryResolve(instanceId);
        if (device is not null)
        {
            return device;
        }

        EnumerateDevices();

        device = TryResolve(instanceId);
        if (device is null)
        {
            throw new InvalidOperationException(
                $"The storage device '{instanceId}' is no longer present");
        }

        return device;
    }

    /// <summary>Looks a device up in the cache.</summary>
    private NativeDevice? TryResolve(string instanceId)
    {
        lock (_gate)
        {
            return _devices.GetValueOrDefault(instanceId);
        }
    }

    /// <summary>Removes a device from the agent's record.</summary>
    private void Forget(string instanceId)
    {
        lock (_gate)
        {
            _blocked.Remove(instanceId);
            _writeProtected.Remove(instanceId);
        }
    }

    /// <summary>Reports whether the device node of a device is disabled.</summary>
    private static bool IsDisabled(NativeDevice device)
    {
        var result = UsbNative.CM_Get_DevNode_Status(out _, out var problem, device.DevInst, 0);
        if (result != Usb.CmSuccess)
        {
            return false;
        }

        return problem == Usb.CmProbDisabled;
    }

    /// <summary>Reports whether the disk of a device is read-only.</summary>
    private static bool IsWriteProtected(NativeDevice device)
    {
        var handle = OpenPhysicalDrive(device, Usb.FileReadAccess);
        if (handle == Usb.InvalidHandleValue)
        {
            return false;
        }

        try
        {
            var attributes = new GetDiskAttributes
            {
                Version = 1,
            };

            var size = (uint)Marshal.SizeOf<GetDiskAttributes>();
            var buffer = Marshal.AllocHGlobal((int)size);
            try
            {
                Marshal.StructureToPtr(attributes, buffer, fDeleteOld: false);

                if (!UsbNative.DeviceIoControl(
                        handle,
                        Usb.IoctlDiskGetDiskAttributes,
                        IntPtr.Zero,
                        0,
                        buffer,
                        size,
                        out _,
                        IntPtr.Zero))
                {
                    return false;
                }

                var result = Marshal.PtrToStructure<GetDiskAttributes>(buffer);
                return (result.Attributes & Usb.DiskAttributeReadOnly) != 0;
            }
            finally
            {
                Marshal.FreeHGlobal(buffer);
            }
        }
        finally
        {
            UsbNative.CloseHandle(handle);
        }
    }

    /// <summary>Sets or clears the read-only attribute of the disk of a device.</summary>
    private static void SetReadOnly(NativeDevice device, bool readOnly)
    {
        var handle = OpenPhysicalDrive(device, Usb.FileReadAccess | Usb.FileWriteAccess);
        if (handle == Usb.InvalidHandleValue)
        {
            throw new InvalidOperationException(
                $"The physical drive of '{device.InstanceId}' could not be opened " +
                $"(0x{Marshal.GetLastWin32Error():X8})");
        }

        try
        {
            var attributes = new SetDiskAttributes
            {
                Version = 1,
                Persist = 1,
                Attributes = readOnly ? Usb.DiskAttributeReadOnly : 0,
                AttributesMask = Usb.DiskAttributeReadOnly,
            };

            var size = (uint)Marshal.SizeOf<SetDiskAttributes>();
            var buffer = Marshal.AllocHGlobal((int)size);
            try
            {
                Marshal.StructureToPtr(attributes, buffer, fDeleteOld: false);

                if (!UsbNative.DeviceIoControl(
                        handle,
                        Usb.IoctlDiskSetDiskAttributes,
                        buffer,
                        size,
                        IntPtr.Zero,
                        0,
                        out _,
                        IntPtr.Zero))
                {
                    throw new InvalidOperationException(
                        $"IOCTL_DISK_SET_DISK_ATTRIBUTES failed with 0x{Marshal.GetLastWin32Error():X8}");
                }
            }
            finally
            {
                Marshal.FreeHGlobal(buffer);
            }
        }
        finally
        {
            UsbNative.CloseHandle(handle);
        }
    }

    /// <summary>Opens the physical drive behind a storage device.</summary>
    private static IntPtr OpenPhysicalDrive(NativeDevice device, uint access)
    {
        if (device.PhysicalDriveNumber < 0)
        {
            return Usb.InvalidHandleValue;
        }

        return UsbNative.CreateFileW(
            $@"\\.\PhysicalDrive{device.PhysicalDriveNumber}",
            access,
            Usb.FileShareRead | Usb.FileShareWrite,
            IntPtr.Zero,
            Usb.OpenExisting,
            0,
            IntPtr.Zero);
    }

    /// <summary>Reads the instance id of a device from a device information set.</summary>
    private static string? ReadInstanceId(IntPtr infoSet, ref SpDevInfoData deviceInfo)
    {
        var buffer = new StringBuilder(512);
        if (UsbNative.SetupDiGetDeviceInstanceIdW(
                infoSet,
                ref deviceInfo,
                buffer,
                (uint)buffer.Capacity,
                out _))
        {
            return buffer.ToString();
        }

        return null;
    }

    /// <summary>Reads the device path of a device from a device information set.</summary>
    private static string? ReadDevicePath(IntPtr infoSet, ref SpDevInfoData deviceInfo)
    {
        var key = new DevPropKey
        {
            FormatId = Usb.DevpkeyFormatId,
            PropertyId = Usb.DevpkeyDevicePath,
        };

        return ReadStringProperty(infoSet, ref deviceInfo, key);
    }

    /// <summary>Reads the operator-facing description of a device.</summary>
    private static string? ReadDescription(IntPtr infoSet, ref SpDevInfoData deviceInfo)
    {
        var friendly = new DevPropKey
        {
            FormatId = Usb.DevpkeyFormatId,
            PropertyId = Usb.DevpkeyDeviceFriendlyName,
        };

        var description = ReadStringProperty(infoSet, ref deviceInfo, friendly);
        if (!string.IsNullOrWhiteSpace(description))
        {
            return description;
        }

        var bus = new DevPropKey
        {
            FormatId = Usb.DevpkeyBusReportedFormatId,
            PropertyId = Usb.DevpkeyDeviceBusReportedDeviceDesc,
        };

        return ReadStringProperty(infoSet, ref deviceInfo, bus);
    }

    /// <summary>Reads a string device property.</summary>
    private static string? ReadStringProperty(
        IntPtr infoSet,
        ref SpDevInfoData deviceInfo,
        DevPropKey key)
    {
        var buffer = new byte[1024];
        if (!UsbNative.SetupDiGetDevicePropertyW(
                infoSet,
                ref deviceInfo,
                ref key,
                out _,
                buffer,
                (uint)buffer.Length,
                out var required))
        {
            return null;
        }

        if (required == 0 || required > buffer.Length)
        {
            return null;
        }

        return Encoding.Unicode.GetString(buffer, 0, (int)required).TrimEnd('\0');
    }

    /// <summary>
    /// Reads the vendor/product id and the serial number of a device.
    ///
    /// The USB device node is the authoritative source for the vendor and the
    /// product id; the storage descriptor is used when the device node does
    /// not carry them.
    /// </summary>
    private static (string? VidPid, string? SerialNumber) ReadIdentity(
        uint devInst,
        StorageDescriptor descriptor)
    {
        string? vidPid = null;
        string? serial = null;

        var usbInstanceId = FindUsbInstanceId(devInst);
        if (usbInstanceId is not null)
        {
            vidPid = ParseVidPid(usbInstanceId);
            serial = ParseUsbSerial(usbInstanceId);
        }

        if (vidPid is null &&
            descriptor.VendorId is not null &&
            descriptor.ProductId is not null &&
            UsbPolicyPlanner.TryNormalizeVidPid(
                $"{descriptor.VendorId}:{descriptor.ProductId}",
                out var normalized))
        {
            vidPid = normalized;
        }

        serial ??= descriptor.SerialNumber;

        return (vidPid, serial);
    }

    /// <summary>
    /// Walks up the device tree until the USB device node is found. The disk
    /// drive sits below the USB mass-storage node, which sits below the USB
    /// device node that carries the vendor and product id.
    /// </summary>
    private static string? FindUsbInstanceId(uint devInst)
    {
        var current = devInst;

        for (var depth = 0; depth < 5; depth++)
        {
            var instanceId = ReadDeviceInstanceId(current);
            if (instanceId is not null &&
                instanceId.StartsWith("USB\\", StringComparison.OrdinalIgnoreCase))
            {
                return instanceId;
            }

            if (UsbNative.CM_Get_Parent(out var parent, current, 0) != Usb.CmSuccess)
            {
                return null;
            }

            current = parent;
        }

        return null;
    }

    /// <summary>Reads the instance id of a device node.</summary>
    private static string? ReadDeviceInstanceId(uint devInst)
    {
        var buffer = new StringBuilder(512);
        var result = UsbNative.CM_Get_Device_IDW(devInst, buffer, (uint)buffer.Capacity, 0);
        if (result != Usb.CmSuccess)
        {
            return null;
        }

        var value = buffer.ToString();
        return string.IsNullOrWhiteSpace(value) ? null : value;
    }

    /// <summary>Parses the vendor and the product id out of a USB instance id.</summary>
    private static string? ParseVidPid(string usbInstanceId)
    {
        var vendor = ReadHexToken(usbInstanceId, "VID_");
        var product = ReadHexToken(usbInstanceId, "PID_");
        if (vendor is null || product is null)
        {
            return null;
        }

        return UsbPolicyPlanner.TryNormalizeVidPid($"{vendor}:{product}", out var normalized)
            ? normalized
            : null;
    }

    /// <summary>Reads the four hexadecimal digits that follow a token.</summary>
    private static string? ReadHexToken(string instanceId, string token)
    {
        var index = instanceId.IndexOf(token, StringComparison.OrdinalIgnoreCase);
        if (index < 0)
        {
            return null;
        }

        var start = index + token.Length;
        if (start + 4 > instanceId.Length)
        {
            return null;
        }

        var value = instanceId.Substring(start, 4);
        return value.All(Uri.IsHexDigit) ? value : null;
    }

    /// <summary>
    /// Parses the serial number out of a USB instance id. Windows generates an
    /// identifier such as "5&1a2b3c4d&0&2" for the devices that do
    /// not report a serial number; that is not a serial number and must never
    /// be matched against the allow list.
    /// </summary>
    private static string? ParseUsbSerial(string usbInstanceId)
    {
        var separator = usbInstanceId.LastIndexOf('\\');
        if (separator < 0 || separator == usbInstanceId.Length - 1)
        {
            return null;
        }

        var candidate = usbInstanceId[(separator + 1)..].Trim();
        if (candidate.Length == 0 || IsGeneratedInstanceSuffix(candidate))
        {
            return null;
        }

        return candidate;
    }

    /// <summary>Reports whether an instance id suffix was generated by Windows.</summary>
    private static bool IsGeneratedInstanceSuffix(string value)
    {
        var parts = value.Split('&');
        if (parts.Length < 2)
        {
            return false;
        }

        return parts[0].All(char.IsDigit) && parts[1].All(Uri.IsHexDigit);
    }

    /// <summary>Reads the storage descriptor of a device.</summary>
    private static StorageDescriptor? QueryStorageDescriptor(string devicePath)
    {
        var handle = UsbNative.CreateFileW(
            devicePath,
            Usb.FileReadAccess,
            Usb.FileShareRead | Usb.FileShareWrite,
            IntPtr.Zero,
            Usb.OpenExisting,
            0,
            IntPtr.Zero);

        if (handle == Usb.InvalidHandleValue)
        {
            return null;
        }

        try
        {
            var query = new StoragePropertyQuery
            {
                PropertyId = Usb.StorageDeviceProperty,
                QueryType = Usb.PropertyStandardQuery,
            };

            var querySize = (uint)Marshal.SizeOf<StoragePropertyQuery>();
            var input = Marshal.AllocHGlobal((int)querySize);
            try
            {
                Marshal.StructureToPtr(query, input, fDeleteOld: false);

                var output = Marshal.AllocHGlobal(StorageDescriptorBufferSize);
                try
                {
                    if (!UsbNative.DeviceIoControl(
                            handle,
                            Usb.IoctlStorageQueryProperty,
                            input,
                            querySize,
                            output,
                            StorageDescriptorBufferSize,
                            out var returned,
                            IntPtr.Zero))
                    {
                        return null;
                    }

                    return ParseStorageDescriptor(output, returned);
                }
                finally
                {
                    Marshal.FreeHGlobal(output);
                }
            }
            finally
            {
                Marshal.FreeHGlobal(input);
            }
        }
        finally
        {
            UsbNative.CloseHandle(handle);
        }
    }

    /// <summary>Reads the storage descriptor out of the buffer the driver filled.</summary>
    private static StorageDescriptor? ParseStorageDescriptor(IntPtr buffer, uint returned)
    {
        var fixedSize = (uint)Marshal.SizeOf<StorageDeviceDescriptor>();
        if (returned < fixedSize)
        {
            return null;
        }

        var descriptor = Marshal.PtrToStructure<StorageDeviceDescriptor>(buffer);

        return new StorageDescriptor(
            descriptor.RemovableMedia != 0,
            descriptor.BusType,
            ReadOffsetString(buffer, returned, descriptor.VendorIdOffset),
            ReadOffsetString(buffer, returned, descriptor.ProductIdOffset),
            ReadOffsetString(buffer, returned, descriptor.SerialNumberOffset));
    }

    /// <summary>Reads the zero-terminated string at an offset of a descriptor.</summary>
    private static string? ReadOffsetString(IntPtr buffer, uint returned, uint offset)
    {
        if (offset == 0 || offset >= returned)
        {
            return null;
        }

        var length = (int)(returned - offset);
        var bytes = new byte[length];
        Marshal.Copy(buffer + (int)offset, bytes, 0, length);

        var end = Array.IndexOf(bytes, (byte)0);
        if (end < 0)
        {
            return null;
        }

        var value = Encoding.ASCII.GetString(bytes, 0, end).Trim();
        return value.Length == 0 ? null : value;
    }

    /// <summary>
    /// Reads the physical disks that back the volume Windows is installed on.
    /// Returns an empty set when the volume cannot be queried; the caller then
    /// relies on the USBSTOR prefix alone.
    /// </summary>
    private static IReadOnlySet<uint> ReadSystemDiskNumbers()
    {
        var disks = new HashSet<uint>();

        try
        {
            var windows = Environment.GetFolderPath(Environment.SpecialFolder.Windows);
            var root = Path.GetPathRoot(windows);
            if (string.IsNullOrEmpty(root))
            {
                return disks;
            }

            // "C:\" -> "\\.\C:"
            var volume = @"\\.\" + root.TrimEnd('\\').TrimEnd(':') + ":";

            var handle = UsbNative.CreateFileW(
                volume,
                desiredAccess: 0,
                Usb.FileShareRead | Usb.FileShareWrite,
                IntPtr.Zero,
                Usb.OpenExisting,
                0,
                IntPtr.Zero);

            if (handle == Usb.InvalidHandleValue)
            {
                return disks;
            }

            try
            {
                const int bufferSize = 1024;
                var buffer = Marshal.AllocHGlobal(bufferSize);
                try
                {
                    if (!UsbNative.DeviceIoControl(
                            handle,
                            Usb.IoctlVolumeGetVolumeDiskExtents,
                            IntPtr.Zero,
                            0,
                            buffer,
                            bufferSize,
                            out var returned,
                            IntPtr.Zero) ||
                        returned < Marshal.SizeOf<VolumeDiskExtents>())
                    {
                        return disks;
                    }

                    var header = Marshal.PtrToStructure<VolumeDiskExtents>(buffer);
                    var extentSize = Marshal.SizeOf<DiskExtent>();
                    var first = (int)Marshal.OffsetOf<VolumeDiskExtents>(
                        nameof(VolumeDiskExtents.FirstExtent));
                    var available = ((int)returned - first) / extentSize;

                    for (var index = 0;
                         index < header.NumberOfDiskExtents && index < available;
                         index++)
                    {
                        var extent = Marshal.PtrToStructure<DiskExtent>(
                            buffer + first + (index * extentSize));
                        disks.Add(extent.DiskNumber);
                    }
                }
                finally
                {
                    Marshal.FreeHGlobal(buffer);
                }
            }
            finally
            {
                UsbNative.CloseHandle(handle);
            }
        }
        catch (Exception)
        {
            // A volume query must never take the policy apply down; the
            // USBSTOR prefix and bus type checks still apply.
        }

        return disks;
    }

    /// <summary>
    /// Reads the number of the physical drive behind a storage device, which is
    /// what the disk attribute control codes need.
    /// </summary>
    private static int ReadPhysicalDriveNumber(string devicePath)
    {
        var handle = UsbNative.CreateFileW(
            devicePath,
            Usb.FileReadAccess,
            Usb.FileShareRead | Usb.FileShareWrite,
            IntPtr.Zero,
            Usb.OpenExisting,
            0,
            IntPtr.Zero);

        if (handle == Usb.InvalidHandleValue)
        {
            return -1;
        }

        try
        {
            var number = new StorageDeviceNumber();
            var size = (uint)Marshal.SizeOf<StorageDeviceNumber>();
            var buffer = Marshal.AllocHGlobal((int)size);
            try
            {
                Marshal.StructureToPtr(number, buffer, fDeleteOld: false);

                if (!UsbNative.DeviceIoControl(
                        handle,
                        Usb.IoctlStorageGetDeviceNumber,
                        IntPtr.Zero,
                        0,
                        buffer,
                        size,
                        out _,
                        IntPtr.Zero))
                {
                    return -1;
                }

                var result = Marshal.PtrToStructure<StorageDeviceNumber>(buffer);
                return (int)result.DeviceNumber;
            }
            finally
            {
                Marshal.FreeHGlobal(buffer);
            }
        }
        finally
        {
            UsbNative.CloseHandle(handle);
        }
    }

    /// <summary>
    /// Loads the record of the devices a previous run of the agent changed.
    /// </summary>
    private void LoadState()
    {
        try
        {
            foreach (var instanceId in ReadMultiString(Usb.BlockedDevicesValue))
            {
                _blocked.Add(instanceId);
            }

            foreach (var instanceId in ReadMultiString(Usb.WriteProtectedDevicesValue))
            {
                _writeProtected.Add(instanceId);
            }
        }
        catch (Exception)
        {
            // A record that cannot be read must never stop the agent from
            // starting. The devices stay changed, which is visible in Device
            // Manager and can be undone by hand.
        }
    }

    /// <summary>Writes the record of the devices the agent changed.</summary>
    private void SaveState()
    {
        if (!OperatingSystem.IsWindows())
        {
            return;
        }

        List<string> blocked;
        List<string> writeProtected;
        lock (_gate)
        {
            blocked = _blocked.OrderBy(value => value, StringComparer.Ordinal).ToList();
            writeProtected = _writeProtected.OrderBy(value => value, StringComparer.Ordinal).ToList();
        }

        WriteMultiString(Usb.BlockedDevicesValue, blocked);
        WriteMultiString(Usb.WriteProtectedDevicesValue, writeProtected);
    }

    /// <summary>Reads a registry value that holds a list of strings.</summary>
    private static IReadOnlyList<string> ReadMultiString(string valueName)
    {
        var key = IntPtr.Zero;
        if (UsbNative.RegOpenKeyExW(
                Usb.HkeyLocalMachine,
                Usb.StateKeyPath,
                0,
                Usb.KeyRead,
                out key) != 0)
        {
            return [];
        }

        try
        {
            var size = 0u;
            var result = UsbNative.RegQueryValueExW(
                key,
                valueName,
                IntPtr.Zero,
                out _,
                Array.Empty<byte>(),
                ref size);
            if (result != 0 || size == 0)
            {
                return [];
            }

            var buffer = new byte[size];
            result = UsbNative.RegQueryValueExW(key, valueName, IntPtr.Zero, out _, buffer, ref size);
            if (result != 0)
            {
                return [];
            }

            return ParseMultiString(buffer, size);
        }
        finally
        {
            UsbNative.RegCloseKey(key);
        }
    }

    /// <summary>Writes a registry value that holds a list of strings.</summary>
    private static void WriteMultiString(string valueName, IReadOnlyList<string> values)
    {
        var key = IntPtr.Zero;
        var opened = UsbNative.RegCreateKeyExW(
            Usb.HkeyLocalMachine,
            Usb.StateKeyPath,
            0,
            IntPtr.Zero,
            0,
            Usb.KeyAllAccess,
            IntPtr.Zero,
            out key);

        if (opened != 0)
        {
            throw new InvalidOperationException(
                $"The registry key '{Usb.StateKeyPath}' could not be created (0x{opened:X8})");
        }

        try
        {
            if (values.Count == 0)
            {
                UsbNative.RegDeleteValueW(key, valueName);
                return;
            }

            var buffer = BuildMultiString(values);
            var result = UsbNative.RegSetValueExW(
                key,
                valueName,
                0,
                Usb.RegMultiSz,
                buffer,
                (uint)buffer.Length);

            if (result != 0)
            {
                throw new InvalidOperationException(
                    $"The registry value '{valueName}' could not be written (0x{result:X8})");
            }
        }
        finally
        {
            UsbNative.RegCloseKey(key);
        }
    }

    /// <summary>Builds the byte buffer of a REG_MULTI_SZ value.</summary>
    private static byte[] BuildMultiString(IReadOnlyList<string> values)
    {
        var builder = new StringBuilder();
        foreach (var value in values)
        {
            builder.Append(value);
            builder.Append('\0');
        }

        // A multi-string ends with an extra null terminator.
        builder.Append('\0');

        return Encoding.Unicode.GetBytes(builder.ToString());
    }

    /// <summary>Splits the byte buffer of a REG_MULTI_SZ value.</summary>
    private static IReadOnlyList<string> ParseMultiString(byte[] buffer, uint size)
    {
        var text = Encoding.Unicode.GetString(buffer, 0, (int)Math.Min(size, (uint)buffer.Length));
        return text
            .Split('\0', StringSplitOptions.RemoveEmptyEntries)
            .Where(value => value.Length > 0)
            .ToList();
    }

    /// <summary>The storage facts the agent needs about one device.</summary>
    private sealed record StorageDescriptor(
        bool RemovableMedia,
        int BusType,
        string? VendorId,
        string? ProductId,
        string? SerialNumber);

    /// <summary>One device the native layer can act on.</summary>
    private sealed record NativeDevice(
        uint DevInst,
        string InstanceId,
        string DevicePath,
        string? Description,
        (string? VidPid, string? SerialNumber) Identity)
    {
        /// <summary>The number of the physical drive behind the device.</summary>
        public int PhysicalDriveNumber { get; } = ReadPhysicalDriveNumber(DevicePath);

        /// <summary>The USB vendor and product id of the device.</summary>
        public string? VidPid => Identity.VidPid;

        /// <summary>The serial number of the device.</summary>
        public string? SerialNumber => Identity.SerialNumber;
    }
}
