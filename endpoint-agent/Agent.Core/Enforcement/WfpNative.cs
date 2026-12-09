using System.Buffers.Binary;
using System.Runtime.InteropServices;

namespace EndpointAgent.Core.Enforcement;

/// <summary>
/// The Windows Filtering Platform constants this adapter uses.
///
/// Every value is taken from the Windows SDK headers and is reproduced here
/// so the adapter does not need the Windows SDK to compile. The
/// <c>WfpInteropTests</c> test pins the values against the headers, so a
/// typo cannot slip into production unnoticed.
/// </summary>
internal static class Wfp
{
    // ---- fwptypes.h: FWP_DATA_TYPE --------------------------------------------

    /// <summary>FWP_UINT8 (1).</summary>
    public const uint DataTypeUInt8 = 1;

    /// <summary>FWP_UINT16 (2).</summary>
    public const uint DataTypeUInt16 = 2;

    /// <summary>FWP_UINT32 (3).</summary>
    public const uint DataTypeUInt32 = 3;

    /// <summary>FWP_V4_ADDR_MASK (0x100).</summary>
    public const uint DataTypeV4AddrMask = 0x100;

    /// <summary>FWP_V6_ADDR_MASK (0x101).</summary>
    public const uint DataTypeV6AddrMask = 0x101;

    // ---- fwptypes.h: matching and actions -------------------------------------

    /// <summary>FWP_MATCH_EQUAL (0).</summary>
    public const uint MatchEqual = 0;

    /// <summary>FWP_ACTION_BLOCK (0x1 | FWP_ACTION_FLAG_TERMINATING).</summary>
    public const uint ActionBlock = 0x00001001;

    /// <summary>FWP_ACTION_PERMIT (0x2 | FWP_ACTION_FLAG_TERMINATING).</summary>
    public const uint ActionPermit = 0x00001002;

    // ---- fwpmtypes.h: flags ---------------------------------------------------

    /// <summary>FWPM_SUBLAYER_FLAG_PERSISTENT (0x00000001).</summary>
    public const ushort SubLayerFlagPersistent = 0x0001;

    // ---- fwpmu.h: session and error codes -------------------------------------

    /// <summary>RPC_C_AUTHN_WINNT (10), the authentication service WFP accepts.</summary>
    public const uint RpcAuthnWinNt = 10;

    /// <summary>ERROR_SUCCESS (0).</summary>
    public const uint ErrorSuccess = 0;

    /// <summary>FWP_E_SUBLAYER_NOT_FOUND (0x80320007).</summary>
    public const uint FwpSubLayerNotFound = 0x80320007;

    /// <summary>FWP_E_ALREADY_EXISTS (0x80320009).</summary>
    public const uint FwpAlreadyExists = 0x80320009;

    // ---- fwpmu.h: the layers and conditions this adapter uses -------------------

    /// <summary>FWPM_LAYER_ALE_AUTH_CONNECT_V4.</summary>
    public static readonly Guid LayerAleAuthConnectV4 =
        new("c38d57d1-05a7-4c33-904f-7fbceee60e82");

    /// <summary>FWPM_LAYER_ALE_AUTH_CONNECT_V6.</summary>
    public static readonly Guid LayerAleAuthConnectV6 =
        new("4a72393b-319f-44bc-84c3-ba54dcb3b6b4");

    /// <summary>
    /// FWPM_CONDITION_IP_REMOTE_ADDRESS.
    ///
    /// The ALE authorisation layers expose the unsuffixed remote-address
    /// condition. The <c>_V4</c> and <c>_V6</c> variants belong to the RPC
    /// endpoint mapper layer and are rejected at this layer.
    /// </summary>
    public static readonly Guid ConditionIpRemoteAddress =
        new("b235ae9a-1d64-49b8-a44c-5ff3d9095045");

    /// <summary>FWPM_CONDITION_IP_REMOTE_PORT.</summary>
    public static readonly Guid ConditionIpRemotePort =
        new("c35a604d-d22b-4e1a-91b4-68f674ee674b");

    /// <summary>FWPM_CONDITION_IP_PROTOCOL.</summary>
    public static readonly Guid ConditionIpProtocol =
        new("3971ef2b-623e-4f9a-8cb1-6e79b806b9a7");
}

/// <summary>fwpmtypes.h: <c>FWPM_DISPLAY_DATA0</c>.</summary>
[StructLayout(LayoutKind.Sequential)]
internal struct FwpmDisplayData0
{
    /// <summary>The display name, as a UTF-16 string.</summary>
    public IntPtr Name;

    /// <summary>The description, as a UTF-16 string.</summary>
    public IntPtr Description;
}

/// <summary>fwptypes.h: <c>FWP_BYTE_BLOB</c>.</summary>
[StructLayout(LayoutKind.Sequential)]
internal struct FwpByteBlob
{
    /// <summary>Number of bytes.</summary>
    public uint Size;

    /// <summary>Pointer to the bytes.</summary>
    public IntPtr Data;
}

/// <summary>fwptypes.h: <c>FWP_V4_ADDR_AND_MASK</c>.</summary>
[StructLayout(LayoutKind.Sequential)]
internal struct FwpV4AddrAndMask
{
    /// <summary>The IPv4 address, in host byte order.</summary>
    public uint Addr;

    /// <summary>The mask that selects the significant address bits.</summary>
    public uint Mask;
}

/// <summary>fwptypes.h: <c>FWP_V6_ADDR_AND_MASK</c>.</summary>
[StructLayout(LayoutKind.Sequential, Size = 17)]
internal struct FwpV6AddrAndMask
{
    /// <summary>The sixteen address bytes.</summary>
    [MarshalAs(UnmanagedType.ByValArray, SizeConst = 16)]
    public byte[] Address;

    /// <summary>The prefix length in bits.</summary>
    public byte PrefixLength;
}

/// <summary>fwptypes.h: the value union of <c>FWP_VALUE0</c>.</summary>
[StructLayout(LayoutKind.Explicit, Size = 8)]
internal struct FwpValueUnion
{
    /// <summary>An 8-bit value.</summary>
    [FieldOffset(0)]
    public byte UInt8;

    /// <summary>A 16-bit value.</summary>
    [FieldOffset(0)]
    public ushort UInt16;

    /// <summary>A 32-bit value.</summary>
    [FieldOffset(0)]
    public uint UInt32;

    /// <summary>A pointer to a 64-bit value or to a typed value structure.</summary>
    [FieldOffset(0)]
    public IntPtr Pointer;
}

/// <summary>fwptypes.h: <c>FWP_VALUE0</c>.</summary>
[StructLayout(LayoutKind.Sequential)]
internal struct FwpValue0
{
    /// <summary>The <c>FWP_DATA_TYPE</c> of the value.</summary>
    public uint Type;

    /// <summary>The value itself.</summary>
    public FwpValueUnion Value;
}

/// <summary>fwptypes.h: the value union of <c>FWP_CONDITION_VALUE0</c>.</summary>
[StructLayout(LayoutKind.Explicit, Size = 8)]
internal struct FwpConditionValueUnion
{
    /// <summary>An 8-bit value.</summary>
    [FieldOffset(0)]
    public byte UInt8;

    /// <summary>A 16-bit value.</summary>
    [FieldOffset(0)]
    public ushort UInt16;

    /// <summary>A 32-bit value.</summary>
    [FieldOffset(0)]
    public uint UInt32;

    /// <summary>A pointer to a typed value, for example an address mask.</summary>
    [FieldOffset(0)]
    public IntPtr Pointer;
}

/// <summary>fwptypes.h: <c>FWP_CONDITION_VALUE0</c>.</summary>
[StructLayout(LayoutKind.Sequential)]
internal struct FwpConditionValue0
{
    /// <summary>The <c>FWP_DATA_TYPE</c> of the value.</summary>
    public uint Type;

    /// <summary>The value itself.</summary>
    public FwpConditionValueUnion Value;
}

/// <summary>fwpmtypes.h: the union inside <c>FWPM_ACTION0</c>.</summary>
[StructLayout(LayoutKind.Explicit, Size = 16)]
internal struct FwpmActionUnion
{
    /// <summary>The filter type, for a built-in action.</summary>
    [FieldOffset(0)]
    public Guid FilterType;

    /// <summary>The callout key, for a callout action.</summary>
    [FieldOffset(0)]
    public Guid CalloutKey;
}

/// <summary>fwpmtypes.h: <c>FWPM_ACTION0</c>.</summary>
[StructLayout(LayoutKind.Sequential)]
internal struct FwpmAction0
{
    /// <summary>The <c>FWP_ACTION_TYPE</c>, for example <c>FWP_ACTION_BLOCK</c>.</summary>
    public uint Type;

    /// <summary>The action payload.</summary>
    public FwpmActionUnion Action;
}

/// <summary>fwpmtypes.h: <c>FWPM_FILTER_CONDITION0</c>.</summary>
[StructLayout(LayoutKind.Sequential)]
internal struct FwpmFilterCondition0
{
    /// <summary>The condition identifier, for example <c>FWPM_CONDITION_IP_REMOTE_PORT</c>.</summary>
    public Guid FieldKey;

    /// <summary>The <c>FWP_MATCH_TYPE</c> of the condition.</summary>
    public uint MatchType;

    /// <summary>The value the condition compares against.</summary>
    public FwpConditionValue0 ConditionValue;
}

/// <summary>fwpmtypes.h: <c>FWPM_SUBLAYER0</c>.</summary>
[StructLayout(LayoutKind.Sequential)]
internal struct FwpmSubLayer0
{
    /// <summary>The key that identifies the sub-layer.</summary>
    public Guid SubLayerKey;

    /// <summary>The name and description shown in the WFP console.</summary>
    public FwpmDisplayData0 DisplayData;

    /// <summary>Sub-layer flags. <c>UINT32</c> in the SDK.</summary>
    public uint Flags;

    /// <summary>The provider that owns the sub-layer, if any.</summary>
    public IntPtr ProviderKey;

    /// <summary>Provider-specific data.</summary>
    public FwpByteBlob ProviderData;

    /// <summary>The priority of the sub-layer. Higher is evaluated first.</summary>
    public ushort Weight;
}

/// <summary>fwpmtypes.h: <c>FWPM_SESSION0</c>.</summary>
[StructLayout(LayoutKind.Sequential)]
internal struct FwpmSession0
{
    /// <summary>The key that identifies the session.</summary>
    public Guid SessionKey;

    /// <summary>The name and description shown in the WFP console.</summary>
    public FwpmDisplayData0 DisplayData;

    /// <summary>Session flags.</summary>
    public uint Flags;

    /// <summary>How long to wait for the transaction lock.</summary>
    public uint TxnWaitTimeoutInMSec;

    /// <summary>The process that owns the session.</summary>
    public uint ProcessId;

    /// <summary>The security identifier of the session owner.</summary>
    public IntPtr Sid;

    /// <summary>The name of the session owner.</summary>
    public IntPtr Username;

    /// <summary>True for a kernel-mode session.</summary>
    public int KernelMode;
}

/// <summary>fwpmtypes.h: the context union inside <c>FWPM_FILTER0</c>.</summary>
[StructLayout(LayoutKind.Explicit, Size = 16)]
internal struct FwpmFilterContextUnion
{
    /// <summary>Raw provider context data.</summary>
    [FieldOffset(0)]
    public ulong RawContext;

    /// <summary>The key of the provider context.</summary>
    [FieldOffset(0)]
    public Guid ProviderContextKey;
}

/// <summary>fwpmtypes.h: <c>FWPM_FILTER0</c>.</summary>
[StructLayout(LayoutKind.Sequential)]
internal struct FwpmFilter0
{
    /// <summary>The key that identifies the filter.</summary>
    public Guid FilterKey;

    /// <summary>The name and description shown in the WFP console.</summary>
    public FwpmDisplayData0 DisplayData;

    /// <summary>Filter flags.</summary>
    public uint Flags;

    /// <summary>The provider that owns the filter, if any.</summary>
    public IntPtr ProviderKey;

    /// <summary>Provider-specific data.</summary>
    public FwpByteBlob ProviderData;

    /// <summary>The layer the filter is installed on.</summary>
    public Guid LayerKey;

    /// <summary>The sub-layer the filter belongs to.</summary>
    public Guid SubLayerKey;

    /// <summary>The priority of the filter. Higher is evaluated first.</summary>
    public FwpValue0 Weight;

    /// <summary>The number of conditions in <see cref="FilterCondition"/>.</summary>
    public uint NumFilterConditions;

    /// <summary>The conditions that make the filter match.</summary>
    public IntPtr FilterCondition;

    /// <summary>What happens when the filter matches.</summary>
    public FwpmAction0 Action;

    /// <summary>The provider context of the filter.</summary>
    public FwpmFilterContextUnion Context;

    /// <summary>Reserved; must be null.</summary>
    public IntPtr Reserved;

    /// <summary>The runtime identifier assigned by the filter engine.</summary>
    public ulong FilterId;

    /// <summary>The effective weight assigned by the filter engine.</summary>
    public FwpValue0 EffectiveWeight;
}

/// <summary>
/// The Windows Filtering Platform entry points the adapter uses.
///
/// The signatures come from <c>fwpmu.h</c>. Every call returns a
/// <c>DWORD</c>: zero on success and an <c>FWP_E_*</c> or <c>RPC_*</c> code
/// on failure.
/// </summary>
internal static class WfpNative
{
    private const string Library = "fwpuclnt.dll";

    /// <summary>Opens a session to the filter engine.</summary>
    [DllImport(Library, ExactSpelling = true)]
    public static extern uint FwpmEngineOpen0(
        IntPtr serverName,
        uint authnService,
        IntPtr authIdentity,
        IntPtr session,
        out IntPtr engineHandle);

    /// <summary>Closes the session to the filter engine.</summary>
    [DllImport(Library, ExactSpelling = true)]
    public static extern uint FwpmEngineClose0(IntPtr engineHandle);

    /// <summary>Starts a read/write transaction.</summary>
    [DllImport(Library, ExactSpelling = true)]
    public static extern uint FwpmTransactionBegin0(IntPtr engineHandle, uint flags);

    /// <summary>Commits the open transaction.</summary>
    [DllImport(Library, ExactSpelling = true)]
    public static extern uint FwpmTransactionCommit0(IntPtr engineHandle);

    /// <summary>Aborts the open transaction and discards its changes.</summary>
    [DllImport(Library, ExactSpelling = true)]
    public static extern uint FwpmTransactionAbort0(IntPtr engineHandle);

    /// <summary>Adds a sub-layer.</summary>
    [DllImport(Library, ExactSpelling = true)]
    public static extern uint FwpmSubLayerAdd0(
        IntPtr engineHandle,
        ref FwpmSubLayer0 subLayer,
        IntPtr securityDescriptor);

    /// <summary>Removes a sub-layer and every filter in it.</summary>
    [DllImport(Library, ExactSpelling = true)]
    public static extern uint FwpmSubLayerDeleteByKey0(IntPtr engineHandle, ref Guid key);

    /// <summary>Reads a sub-layer. The result must be released with <see cref="FwpmFreeMemory0"/>.</summary>
    /// <remarks>
    /// The export is <c>FwpmSubLayerGetByKey0</c>. A declaration named
    /// <c>FwpmSubLayerByKey0</c> compiles but throws
    /// <see cref="EntryPointNotFoundException"/> the first time a policy is
    /// applied on Windows, so the name is pinned by a test.
    /// </remarks>
    [DllImport(Library, ExactSpelling = true, EntryPoint = "FwpmSubLayerGetByKey0")]
    public static extern uint FwpmSubLayerGetByKey0(
        IntPtr engineHandle,
        ref Guid key,
        out IntPtr subLayer);

    /// <summary>Adds a filter.</summary>
    [DllImport(Library, ExactSpelling = true)]
    public static extern uint FwpmFilterAdd0(
        IntPtr engineHandle,
        ref FwpmFilter0 filter,
        IntPtr securityDescriptor,
        out ulong id);

    /// <summary>
    /// Releases memory that the filter engine allocated.
    ///
    /// The SDK signature is <c>void FwpmFreeMemory0(void **p)</c>: it takes the
    /// address of the pointer, frees <c>*p</c> and nulls it. Declaring the
    /// parameter as a plain <see cref="IntPtr"/> would pass the structure
    /// itself, so WFP would read the structure's first eight bytes as a
    /// pointer and free an arbitrary address.
    /// </summary>
    [DllImport(Library, ExactSpelling = true)]
    public static extern void FwpmFreeMemory0(ref IntPtr memory);
}

/// <summary>
/// The native WFP engine. Every call into the operating system lives here;
/// the adapter above it only deals with the abstract engine contract.
/// </summary>
internal sealed class NativeWfpEngine : IWfpEngine
{
    private IntPtr _engine;

    /// <inheritdoc />
    public bool IsAvailable => OperatingSystem.IsWindows();

    /// <inheritdoc />
    public string? UnavailableReason => OperatingSystem.IsWindows()
        ? null
        : "The Windows Filtering Platform is only available on Windows";

    /// <inheritdoc />
    public bool IsOpen => _engine != IntPtr.Zero;

    /// <inheritdoc />
    public void Open()
    {
        if (_engine != IntPtr.Zero)
        {
            return;
        }

        if (!OperatingSystem.IsWindows())
        {
            throw new InvalidOperationException(
                "The Windows Filtering Platform is only available on Windows");
        }

        var result = WfpNative.FwpmEngineOpen0(
            IntPtr.Zero,
            Wfp.RpcAuthnWinNt,
            IntPtr.Zero,
            IntPtr.Zero,
            out var engine);

        if (result != Wfp.ErrorSuccess)
        {
            throw new InvalidOperationException(
                $"FwpmEngineOpen0 failed with 0x{result:X8}");
        }

        _engine = engine;
    }

    /// <inheritdoc />
    public void Close()
    {
        if (_engine == IntPtr.Zero)
        {
            return;
        }

        var engine = _engine;
        _engine = IntPtr.Zero;
        WfpNative.FwpmEngineClose0(engine);
    }

    /// <inheritdoc />
    public void BeginTransaction()
    {
        var result = WfpNative.FwpmTransactionBegin0(_engine, 0);
        if (result != Wfp.ErrorSuccess)
        {
            throw new InvalidOperationException(
                $"FwpmTransactionBegin0 failed with 0x{result:X8}");
        }
    }

    /// <inheritdoc />
    public void CommitTransaction()
    {
        var result = WfpNative.FwpmTransactionCommit0(_engine);
        if (result != Wfp.ErrorSuccess)
        {
            throw new InvalidOperationException(
                $"FwpmTransactionCommit0 failed with 0x{result:X8}");
        }
    }

    /// <inheritdoc />
    public void AbortTransaction()
    {
        var result = WfpNative.FwpmTransactionAbort0(_engine);
        if (result != Wfp.ErrorSuccess)
        {
            throw new InvalidOperationException(
                $"FwpmTransactionAbort0 failed with 0x{result:X8}");
        }
    }

    /// <inheritdoc />
    public void AddSubLayer(Guid key, string name, string description, ushort weight)
    {
        var namePointer = Marshal.StringToHGlobalUni(name);
        var descriptionPointer = Marshal.StringToHGlobalUni(description);

        try
        {
            var subLayer = new FwpmSubLayer0
            {
                SubLayerKey = key,
                DisplayData = new FwpmDisplayData0
                {
                    Name = namePointer,
                    Description = descriptionPointer,
                },
                Flags = Wfp.SubLayerFlagPersistent,
                Weight = weight,
            };

            var result = WfpNative.FwpmSubLayerAdd0(_engine, ref subLayer, IntPtr.Zero);
            if (result == Wfp.FwpAlreadyExists)
            {
                // The sub-layer is already there; the caller wanted it anyway.
                return;
            }

            if (result != Wfp.ErrorSuccess)
            {
                throw new InvalidOperationException(
                    $"FwpmSubLayerAdd0 failed with 0x{result:X8}");
            }
        }
        finally
        {
            Marshal.FreeHGlobal(namePointer);
            Marshal.FreeHGlobal(descriptionPointer);
        }
    }

    /// <inheritdoc />
    public void RemoveSubLayer(Guid key)
    {
        var result = WfpNative.FwpmSubLayerDeleteByKey0(_engine, ref key);
        if (result == Wfp.ErrorSuccess || result == Wfp.FwpSubLayerNotFound)
        {
            return;
        }

        throw new InvalidOperationException(
            $"FwpmSubLayerDeleteByKey0 failed with 0x{result:X8}");
    }

    /// <inheritdoc />
    public bool SubLayerExists(Guid key)
    {
        var result = WfpNative.FwpmSubLayerGetByKey0(_engine, ref key, out var subLayer);
        if (subLayer != IntPtr.Zero)
        {
            WfpNative.FwpmFreeMemory0(ref subLayer);
            return result == Wfp.ErrorSuccess;
        }

        return false;
    }

    /// <inheritdoc />
    public Guid AddFilter(WfpFilterSpec spec, Guid subLayerKey)
    {
        ArgumentNullException.ThrowIfNull(spec);

        var key = Guid.NewGuid();
        var namePointer = Marshal.StringToHGlobalUni(spec.Name);
        var descriptionPointer = Marshal.StringToHGlobalUni(spec.Description);
        var conditionsPointer = IntPtr.Zero;
        var conditionValues = new List<IntPtr>();

        try
        {
            var conditions = BuildConditions(spec.Conditions, conditionValues);
            if (conditions.Length > 0)
            {
                var size = Marshal.SizeOf<FwpmFilterCondition0>();
                conditionsPointer = Marshal.AllocHGlobal(size * conditions.Length);
                for (var index = 0; index < conditions.Length; index++)
                {
                    Marshal.StructureToPtr(
                        conditions[index],
                        new IntPtr(conditionsPointer + (index * size)),
                        fDeleteOld: false);
                }
            }

            var filter = new FwpmFilter0
            {
                FilterKey = key,
                DisplayData = new FwpmDisplayData0
                {
                    Name = namePointer,
                    Description = descriptionPointer,
                },
                LayerKey = spec.Layer == WfpLayer.AleAuthConnectV6
                    ? Wfp.LayerAleAuthConnectV6
                    : Wfp.LayerAleAuthConnectV4,
                SubLayerKey = subLayerKey,
                // WFP orders filters from the highest weight to the lowest.
                // The planner works in the FWP_UINT8 range (1-255) so the
                // tier weights stay small, stable and easy to reason about.
                Weight = new FwpValue0
                {
                    Type = Wfp.DataTypeUInt8,
                    Value = new FwpValueUnion { UInt8 = checked((byte)spec.Weight) },
                },
                NumFilterConditions = (uint)conditions.Length,
                FilterCondition = conditionsPointer,
                Action = new FwpmAction0
                {
                    Type = spec.Action == WfpFilterAction.Block
                        ? Wfp.ActionBlock
                        : Wfp.ActionPermit,
                },
            };

            var result = WfpNative.FwpmFilterAdd0(_engine, ref filter, IntPtr.Zero, out _);
            if (result != Wfp.ErrorSuccess)
            {
                throw new InvalidOperationException(
                    $"FwpmFilterAdd0 failed with 0x{result:X8}");
            }

            return key;
        }
        finally
        {
            if (conditionsPointer != IntPtr.Zero)
            {
                Marshal.FreeHGlobal(conditionsPointer);
            }

            foreach (var value in conditionValues)
            {
                Marshal.FreeHGlobal(value);
            }

            Marshal.FreeHGlobal(namePointer);
            Marshal.FreeHGlobal(descriptionPointer);
        }
    }

    /// <inheritdoc />
    public void Dispose() => Close();

    /// <summary>
    /// Builds the native condition array. A filter with no conditions matches
    /// every packet at its layer, which is how the default deny is expressed.
    /// </summary>
    private static FwpmFilterCondition0[] BuildConditions(
        IReadOnlyList<WfpCondition> conditions,
        List<IntPtr> allocations)
    {
        if (conditions.Count == 0)
        {
            return [];
        }

        var result = new FwpmFilterCondition0[conditions.Count];
        for (var index = 0; index < conditions.Count; index++)
        {
            result[index] = BuildCondition(conditions[index], allocations);
        }

        return result;
    }

    /// <summary>Builds one native condition.</summary>
    private static FwpmFilterCondition0 BuildCondition(
        WfpCondition condition,
        List<IntPtr> allocations)
    {
        var native = new FwpmFilterCondition0
        {
            MatchType = Wfp.MatchEqual,
        };

        switch (condition.Kind)
        {
            case WfpConditionKind.RemoteAddressV4:
            {
                var address = System.Net.IPAddress.Parse(condition.Address ?? "0.0.0.0");
                var hostOrder = ToHostOrderV4(address.GetAddressBytes());
                var mask = IPv4Mask(condition.PrefixLength);

                var value = Marshal.AllocHGlobal(Marshal.SizeOf<FwpV4AddrAndMask>());
                Marshal.StructureToPtr(
                    new FwpV4AddrAndMask { Addr = hostOrder, Mask = mask },
                    value,
                    fDeleteOld: false);
                allocations.Add(value);

                native.FieldKey = Wfp.ConditionIpRemoteAddress;
                native.ConditionValue.Type = Wfp.DataTypeV4AddrMask;
                native.ConditionValue.Value.Pointer = value;
                return native;
            }

            case WfpConditionKind.RemoteAddressV6:
            {
                var address = System.Net.IPAddress.Parse(condition.Address ?? "::");
                var bytes = address.GetAddressBytes();

                var value = Marshal.AllocHGlobal(Marshal.SizeOf<FwpV6AddrAndMask>());
                Marshal.StructureToPtr(
                    new FwpV6AddrAndMask
                    {
                        Address = bytes,
                        PrefixLength = (byte)(condition.PrefixLength ?? 128),
                    },
                    value,
                    fDeleteOld: false);
                allocations.Add(value);

                native.FieldKey = Wfp.ConditionIpRemoteAddress;
                native.ConditionValue.Type = Wfp.DataTypeV6AddrMask;
                native.ConditionValue.Value.Pointer = value;
                return native;
            }

            case WfpConditionKind.RemotePort:
            {
                native.FieldKey = Wfp.ConditionIpRemotePort;
                native.ConditionValue.Type = Wfp.DataTypeUInt16;
                native.ConditionValue.Value.UInt16 = (ushort)(condition.Port ?? 0);
                return native;
            }

            case WfpConditionKind.Protocol:
            {
                native.FieldKey = Wfp.ConditionIpProtocol;
                native.ConditionValue.Type = Wfp.DataTypeUInt8;
                native.ConditionValue.Value.UInt8 = (byte)(condition.Protocol ?? 0);
                return native;
            }

            default:
                throw new ArgumentOutOfRangeException(
                    nameof(condition),
                    condition.Kind,
                    "Unsupported WFP condition.");
        }
    }

    /// <summary>
    /// Converts IPv4 address bytes to the 32-bit value WFP expects.
    ///
    /// <c>FWP_V4_ADDR_AND_MASK</c> stores the address in host order: the
    /// dotted-quad read as a normal integer, so <c>10.0.0.1</c> is
    /// <c>0x0A000001</c>. <see cref="System.Net.IPAddress.GetAddressBytes"/>
    /// returns network (big-endian) order, so reading it with
    /// <see cref="BitConverter.ToUInt32(byte[], int)"/> silently byte-swaps
    /// every filter on little-endian machines and makes it match the wrong
    /// address.
    /// </summary>
    internal static uint ToHostOrderV4(byte[] addressBytes)
    {
        ArgumentNullException.ThrowIfNull(addressBytes);
        if (addressBytes.Length != 4)
        {
            throw new ArgumentException(
                "An IPv4 address must be exactly four bytes.",
                nameof(addressBytes));
        }

        return BinaryPrimitives.ReadUInt32BigEndian(addressBytes);
    }

    /// <summary>
    /// Builds the contiguous IPv4 mask for a prefix length. A null prefix
    /// means an exact host address.
    /// </summary>
    private static uint IPv4Mask(int? prefixLength)
    {
        if (prefixLength is null)
        {
            return uint.MaxValue;
        }

        var bits = prefixLength.Value;
        if (bits is < 0 or > 32)
        {
            throw new ArgumentOutOfRangeException(
                nameof(prefixLength),
                bits,
                "An IPv4 prefix length must be between 0 and 32.");
        }

        if (bits == 0)
        {
            return 0;
        }

        return uint.MaxValue << (32 - bits);
    }
}
