using System.Buffers.Binary;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Threading;
using EndpointAgent.Core.Tpm;
using Microsoft.Win32.SafeHandles;

namespace EndpointAgent.Core.Tpm.Windows;

/// <summary>Submits TPM 2.0 commands to Windows TPM Base Services.</summary>
public sealed class TbsTpmClient : ITbsTpmClient
{
    private const ushort TpmTagNoSessions = 0x8001;
    private const ushort TpmTagSessions = 0x8002;
    private const uint TpmCcActivateCredential = 0x00000147;
    private const uint TpmCcNvWrite = 0x00000137;
    private const uint TpmCcNvRead = 0x0000014E;
    private const uint TpmCcNvDefineSpace = 0x0000012A;
    private const uint TpmRsPassword = 0x40000009;
    private const uint TpmRhOwner = 0x40000001;
    private const ushort TpmAlgSha256 = 0x000B;
    private const uint TpmNvOwnerWrite = 0x00000002;
    private const uint TpmNvAuthWrite = 0x00000004;
    private const uint TpmNvOwnerRead = 0x00020000;
    private const uint TpmNvAuthRead = 0x00040000;
    private const uint TpmRcNvUninitialized = 0x0000014A;
    private const uint TpmRcNvDefined = 0x0000014C;
    private const ulong FirstOrdinaryNvIndex = 0x01000000;
    private const ulong LastOrdinaryNvIndex = 0x01FFFFFF;
    private const int NvValueSize = sizeof(ulong);
    private const uint TbsContextVersion2 = 2;
    private const uint TbsIncludeTpm20 = 1U << 2;
    private const uint TbsLocalityZero = 0;
    private const uint TbsCommandPriorityNormal = 200;
    private const uint TbsErrorInsufficientBuffer = 0x80284005;
    private const int MaximumNativeResponseSize = 16 * 1024 * 1024;

    /// <summary>
    /// Returns true when a TPM 2.0 context can be opened through TBS. This is
    /// the availability probe the agent uses before selecting the hardware
    /// provider; it never throws.
    /// </summary>
    public static bool IsTpmAvailable()
    {
        if (!OperatingSystem.IsWindows())
        {
            return false;
        }

        try
        {
            using var context = CreateContext();
            return !context.IsInvalid;
        }
        catch (Exception)
        {
            return false;
        }
    }

    /// <inheritdoc />
    public CredentialActivationResult ActivateCredential(
        uint activateHandle,
        uint endorsementKeyHandle,
        byte[] activateAuthValue,
        byte[] endorsementAuthValue,
        CredentialActivationRequest request)
    {
        EnsureWindows();
        ArgumentNullException.ThrowIfNull(activateAuthValue);
        ArgumentNullException.ThrowIfNull(endorsementAuthValue);
        ArgumentNullException.ThrowIfNull(request);

        byte[]? command = null;
        byte[]? parameters = null;
        byte[]? response = null;
        byte[]? certificateInfo = null;
        byte[]? secret = null;

        try
        {
            using var context = CreateContext();
            parameters = Concat(
                EncodeTpm2B(request.CredentialBlob),
                EncodeTpm2B(request.EncryptedSecret));

            command = BuildCommand(
                TpmCcActivateCredential,
                [activateHandle, endorsementKeyHandle],
                parameters,
                [activateAuthValue, endorsementAuthValue]);

            response = SubmitCommand(context, command);
            var responseCode = ReadResponseCode(response);
            if (responseCode != 0)
            {
                throw new TpmException(
                    TpmErrorCode.CredentialActivationFailed,
                    $"TPM2_ActivateCredential failed with response code 0x{responseCode:X8}.");
            }

            var responseParameters = ReadResponseParameters(response);
            var parameterOffset = 0;
            certificateInfo = ReadTpm2B(responseParameters, ref parameterOffset);
            secret = ReadTpm2B(responseParameters, ref parameterOffset);

            if (parameterOffset != responseParameters.Length)
            {
                throw new FormatException(
                    "TPM2_ActivateCredential returned unexpected trailing parameters.");
            }

            return new CredentialActivationResult(certificateInfo, secret);
        }
        catch (TpmException)
        {
            throw;
        }
        catch (FormatException exception)
        {
            throw new TpmException(
                TpmErrorCode.CredentialActivationFailed,
                "TPM2_ActivateCredential returned a malformed response.",
                exception);
        }
        catch (DllNotFoundException exception)
        {
            throw NativeFailure("tbs.dll is unavailable", exception);
        }
        catch (EntryPointNotFoundException exception)
        {
            throw NativeFailure("the required TBS entry point is unavailable", exception);
        }
        finally
        {
            Clear(command);
            Clear(parameters);
            Clear(response);
            Clear(certificateInfo);
            Clear(secret);
        }
    }

    /// <inheritdoc />
    public ulong ReadNvIndex(ulong index, byte[] ownerAuthValue, byte[] indexAuthValue)
    {
        EnsureWindows();
        ValidateNvArguments(index, ownerAuthValue, indexAuthValue);

        try
        {
            using var context = CreateContext();
            EnsureNvIndexDefined(context, index, ownerAuthValue, indexAuthValue);
            return ReadNvValue(context, index, indexAuthValue);
        }
        catch (TpmException)
        {
            throw;
        }
        catch (FormatException exception)
        {
            throw new TpmException(
                TpmErrorCode.NvUnavailable,
                "The TPM returned a malformed NV response.",
                exception);
        }
        catch (DllNotFoundException exception)
        {
            throw NativeFailure("tbs.dll is unavailable", exception);
        }
        catch (EntryPointNotFoundException exception)
        {
            throw NativeFailure("the required TBS entry point is unavailable", exception);
        }
    }

    /// <inheritdoc />
    public bool TryWriteNvIndexIfGreater(
        ulong index,
        ulong value,
        byte[] ownerAuthValue,
        byte[] indexAuthValue)
    {
        EnsureWindows();
        ValidateNvArguments(index, ownerAuthValue, indexAuthValue);

        if (value == 0)
        {
            return false;
        }

        Mutex? mutex = null;
        var acquired = false;

        try
        {
            mutex = new Mutex(
                false,
                $"Global\\EndpointAgent.NvIndex.{index:X8}");

            try
            {
                acquired = mutex.WaitOne();
            }
            catch (AbandonedMutexException)
            {
                // The previous owner died while holding the mutex. The mutex is
                // now owned by this thread, so the read/compare/write sequence
                // can safely continue.
                acquired = true;
            }

            if (!acquired)
            {
                throw new TpmException(
                    TpmErrorCode.NvUnavailable,
                    $"The TPM NV mutex for index 0x{index:X8} could not be acquired.");
            }

            using var context = CreateContext();
            EnsureNvIndexDefined(context, index, ownerAuthValue, indexAuthValue);
            var current = ReadNvValue(context, index, indexAuthValue);
            if (value <= current)
            {
                return false;
            }

            WriteNvValue(context, index, value, indexAuthValue);
            return true;
        }
        catch (TpmException)
        {
            throw;
        }
        catch (FormatException exception)
        {
            throw new TpmException(
                TpmErrorCode.NvUnavailable,
                "The TPM returned a malformed NV response.",
                exception);
        }
        catch (UnauthorizedAccessException exception)
        {
            throw new TpmException(
                TpmErrorCode.NvUnavailable,
                $"Access to the TPM NV mutex for index 0x{index:X8} was denied.",
                exception);
        }
        catch (IOException exception)
        {
            throw new TpmException(
                TpmErrorCode.NvUnavailable,
                $"The TPM NV mutex for index 0x{index:X8} could not be used.",
                exception);
        }
        catch (DllNotFoundException exception)
        {
            throw NativeFailure("tbs.dll is unavailable", exception);
        }
        catch (EntryPointNotFoundException exception)
        {
            throw NativeFailure("the required TBS entry point is unavailable", exception);
        }
        finally
        {
            if (acquired)
            {
                mutex?.ReleaseMutex();
            }

            mutex?.Dispose();
        }
    }

    private static void EnsureWindows()
    {
        if (!OperatingSystem.IsWindows())
        {
            throw new TpmException(
                TpmErrorCode.NotSupported,
                "The Windows TBS TPM client is available only on Windows.");
        }
    }

    private static void ValidateNvArguments(
        ulong index,
        byte[] ownerAuthValue,
        byte[] indexAuthValue)
    {
        ArgumentNullException.ThrowIfNull(ownerAuthValue);
        ArgumentNullException.ThrowIfNull(indexAuthValue);

        if (index < FirstOrdinaryNvIndex || index > LastOrdinaryNvIndex)
        {
            throw new ArgumentOutOfRangeException(
                nameof(index),
                index,
                "The TPM NV index must be in the application-owned ordinary range 0x01000000-0x01FFFFFF.");
        }
    }

    private static SafeTbsContextHandle CreateContext()
    {
        var parameters = new TbsContextParams2
        {
            Version = TbsContextVersion2,
            Flags = TbsIncludeTpm20,
        };

        var status = Tbsi_Context_Create(ref parameters, out var context);
        if (status != 0)
        {
            context?.Dispose();
            throw NativeFailure(
                $"Tbsi_Context_Create failed with native status 0x{status:X8}.");
        }

        return context;
    }

    private static void EnsureNvIndexDefined(
        SafeTbsContextHandle context,
        ulong index,
        byte[] ownerAuthValue,
        byte[] indexAuthValue)
    {
        var publicArea = new byte[14];
        BinaryPrimitives.WriteUInt32BigEndian(publicArea.AsSpan(0, 4), checked((uint)index));
        BinaryPrimitives.WriteUInt16BigEndian(publicArea.AsSpan(4, 2), TpmAlgSha256);
        BinaryPrimitives.WriteUInt32BigEndian(
            publicArea.AsSpan(6, 4),
            TpmNvOwnerWrite | TpmNvAuthWrite | TpmNvOwnerRead | TpmNvAuthRead);
        BinaryPrimitives.WriteUInt16BigEndian(publicArea.AsSpan(10, 2), 0);
        BinaryPrimitives.WriteUInt16BigEndian(publicArea.AsSpan(12, 2), NvValueSize);

        var parameters = Concat(
            EncodeTpm2B(indexAuthValue),
            EncodeTpm2B(publicArea));

        var command = BuildCommand(
            TpmCcNvDefineSpace,
            [TpmRhOwner],
            parameters,
            [ownerAuthValue]);

        try
        {
            var response = SubmitCommand(context, command);
            try
            {
                var responseCode = ReadResponseCode(response);
                if (responseCode == TpmRcNvDefined)
                {
                    return;
                }

                if (responseCode != 0)
                {
                    throw new TpmException(
                        TpmErrorCode.NvUnavailable,
                        $"TPM2_NV_DefineSpace failed for index 0x{index:X8} " +
                        $"with response code 0x{responseCode:X8}.");
                }
            }
            finally
            {
                Clear(response);
            }
        }
        finally
        {
            Clear(parameters);
            Clear(command);
        }
    }

    private static ulong ReadNvValue(
        SafeTbsContextHandle context,
        ulong index,
        byte[] indexAuthValue)
    {
        var parameters = new byte[4];
        BinaryPrimitives.WriteUInt16BigEndian(parameters.AsSpan(0, 2), NvValueSize);
        BinaryPrimitives.WriteUInt16BigEndian(parameters.AsSpan(2, 2), 0);

        var command = BuildCommand(
            TpmCcNvRead,
            [checked((uint)index), checked((uint)index)],
            parameters,
            [indexAuthValue]);

        try
        {
            var response = SubmitCommand(context, command);
            try
            {
                var responseCode = ReadResponseCode(response);
                if (responseCode == TpmRcNvUninitialized)
                {
                    // A newly defined ordinary index has an implicit zero value
                    // until its first successful write.
                    return 0;
                }

                if (responseCode != 0)
                {
                    throw new TpmException(
                        TpmErrorCode.NvUnavailable,
                        $"TPM2_NV_Read failed for index 0x{index:X8} " +
                        $"with response code 0x{responseCode:X8}.");
                }

                var responseParameters = ReadResponseParameters(response);
                var parameterOffset = 0;
                var data = ReadTpm2B(responseParameters, ref parameterOffset);
                try
                {
                    if (parameterOffset != responseParameters.Length || data.Length != NvValueSize)
                    {
                        throw new FormatException(
                            "TPM2_NV_Read returned an invalid data buffer.");
                    }

                    return BinaryPrimitives.ReadUInt64BigEndian(data);
                }
                finally
                {
                    Clear(data);
                }
            }
            finally
            {
                Clear(response);
            }
        }
        finally
        {
            Clear(command);
        }
    }

    private static void WriteNvValue(
        SafeTbsContextHandle context,
        ulong index,
        ulong value,
        byte[] indexAuthValue)
    {
        var data = new byte[NvValueSize];
        BinaryPrimitives.WriteUInt64BigEndian(data, value);

        var parameters = new byte[2 + NvValueSize + 2];
        BinaryPrimitives.WriteUInt16BigEndian(parameters.AsSpan(0, 2), NvValueSize);
        Buffer.BlockCopy(data, 0, parameters, 2, NvValueSize);
        BinaryPrimitives.WriteUInt16BigEndian(parameters.AsSpan(2 + NvValueSize, 2), 0);

        var command = BuildCommand(
            TpmCcNvWrite,
            [checked((uint)index), checked((uint)index)],
            parameters,
            [indexAuthValue]);

        try
        {
            var response = SubmitCommand(context, command);
            try
            {
                var responseCode = ReadResponseCode(response);
                if (responseCode != 0)
                {
                    throw new TpmException(
                        TpmErrorCode.NvUnavailable,
                        $"TPM2_NV_Write failed for index 0x{index:X8} " +
                        $"with response code 0x{responseCode:X8}.");
                }
            }
            finally
            {
                Clear(response);
            }
        }
        finally
        {
            Clear(data);
            Clear(parameters);
            Clear(command);
        }
    }

    private static byte[] BuildCommand(
        uint commandCode,
        IReadOnlyList<uint> handles,
        byte[] parameters,
        IReadOnlyList<byte[]>? authorizationValues)
    {
        var hasSessions = authorizationValues is not null;
        var authorizationSize = 0;
        if (hasSessions)
        {
            foreach (var authorizationValue in authorizationValues!)
            {
                if (authorizationValue.Length > ushort.MaxValue)
                {
                    throw new ArgumentException("A TPM password authorization is too large.");
                }

                authorizationSize += 9 + authorizationValue.Length;
            }
        }

        var totalSize = checked(10 + (handles.Count * 4) + parameters.Length);
        if (hasSessions)
        {
            totalSize = checked(totalSize + 4 + authorizationSize);
        }

        var command = new byte[totalSize];
        var offset = 0;
        BinaryPrimitives.WriteUInt16BigEndian(
            command.AsSpan(offset, 2),
            hasSessions ? TpmTagSessions : TpmTagNoSessions);
        offset += 2;
        BinaryPrimitives.WriteUInt32BigEndian(command.AsSpan(offset, 4), checked((uint)totalSize));
        offset += 4;
        BinaryPrimitives.WriteUInt32BigEndian(command.AsSpan(offset, 4), commandCode);
        offset += 4;

        foreach (var handle in handles)
        {
            BinaryPrimitives.WriteUInt32BigEndian(command.AsSpan(offset, 4), handle);
            offset += 4;
        }

        if (hasSessions)
        {
            // A TPM 2.0 command places its authorization area between the
            // handle area and the command-specific parameter area.
            BinaryPrimitives.WriteUInt32BigEndian(
                command.AsSpan(offset, 4),
                checked((uint)authorizationSize));
            offset += 4;

            foreach (var authorizationValue in authorizationValues!)
            {
                BinaryPrimitives.WriteUInt32BigEndian(command.AsSpan(offset, 4), TpmRsPassword);
                offset += 4;
                BinaryPrimitives.WriteUInt16BigEndian(command.AsSpan(offset, 2), 0);
                offset += 2;
                command[offset++] = 0x01; // continueSession
                BinaryPrimitives.WriteUInt16BigEndian(
                    command.AsSpan(offset, 2),
                    checked((ushort)authorizationValue.Length));
                offset += 2;
                Buffer.BlockCopy(authorizationValue, 0, command, offset, authorizationValue.Length);
                offset += authorizationValue.Length;
            }
        }

        Buffer.BlockCopy(parameters, 0, command, offset, parameters.Length);
        return command;
    }

    private static byte[] EncodeTpm2B(byte[] value)
    {
        ArgumentNullException.ThrowIfNull(value);
        if (value.Length > ushort.MaxValue)
        {
            throw new ArgumentException("A TPM2B value is too large.", nameof(value));
        }

        var encoded = new byte[2 + value.Length];
        BinaryPrimitives.WriteUInt16BigEndian(encoded.AsSpan(0, 2), checked((ushort)value.Length));
        Buffer.BlockCopy(value, 0, encoded, 2, value.Length);
        return encoded;
    }

    private static byte[] SubmitCommand(SafeTbsContextHandle context, byte[] command)
    {
        // Buffers are managed arrays pinned for the native call. There is no
        // unmanaged allocation to leak, and the pinned arrays are zeroed even
        // when TBS fails, so command secrets do not linger in the heap.
        var input = (byte[])command.Clone();
        var sizingProbe = new byte[1];
        var inputHandle = GCHandle.Alloc(input, GCHandleType.Pinned);
        var probeHandle = GCHandle.Alloc(sizingProbe, GCHandleType.Pinned);
        try
        {
            var inputPointer = inputHandle.AddrOfPinnedObject();
            var requiredSize = 0U;
            var status = Tbsip_Submit_Command(
                context,
                TbsLocalityZero,
                TbsCommandPriorityNormal,
                inputPointer,
                checked((uint)input.Length),
                probeHandle.AddrOfPinnedObject(),
                ref requiredSize);

            if (status != 0 && status != TbsErrorInsufficientBuffer)
            {
                throw NativeFailure(
                    $"Tbsip_Submit_Command sizing failed with native status 0x{status:X8}.");
            }

            if (requiredSize == 0 || requiredSize > MaximumNativeResponseSize)
            {
                throw NativeFailure(
                    $"Tbsip_Submit_Command returned an invalid response size ({requiredSize}).");
            }

            for (var attempt = 0; attempt < 3; attempt++)
            {
                var allocatedSize = requiredSize;
                var output = new byte[(int)allocatedSize];
                var outputHandle = GCHandle.Alloc(output, GCHandleType.Pinned);
                try
                {
                    var outputSize = allocatedSize;
                    status = Tbsip_Submit_Command(
                        context,
                        TbsLocalityZero,
                        TbsCommandPriorityNormal,
                        inputPointer,
                        checked((uint)input.Length),
                        outputHandle.AddrOfPinnedObject(),
                        ref outputSize);

                    if (status == TbsErrorInsufficientBuffer)
                    {
                        if (outputSize > allocatedSize && outputSize <= MaximumNativeResponseSize)
                        {
                            requiredSize = outputSize;
                            continue;
                        }

                        throw NativeFailure(
                            $"Tbsip_Submit_Command requires {outputSize} response bytes.");
                    }

                    if (status != 0)
                    {
                        throw NativeFailure(
                            $"Tbsip_Submit_Command failed with native status 0x{status:X8}.");
                    }

                    if (outputSize == 0 || outputSize > allocatedSize)
                    {
                        throw NativeFailure("Tbsip_Submit_Command returned an invalid response size.");
                    }

                    var response = new byte[(int)outputSize];
                    Buffer.BlockCopy(output, 0, response, 0, response.Length);
                    return response;
                }
                finally
                {
                    CryptographicOperations.ZeroMemory(output);
                    outputHandle.Free();
                }
            }

            throw NativeFailure("The TPM response size changed repeatedly during submission.");
        }
        finally
        {
            CryptographicOperations.ZeroMemory(input);
            inputHandle.Free();
            probeHandle.Free();
        }
    }

    private static uint ReadResponseCode(byte[] response)
    {
        if (response.Length < 10)
        {
            throw new FormatException("The TPM response header is truncated.");
        }

        var responseSize = BinaryPrimitives.ReadUInt32BigEndian(response.AsSpan(2, 4));
        if (responseSize != response.Length)
        {
            throw new FormatException("The TPM response size does not match its header.");
        }

        return BinaryPrimitives.ReadUInt32BigEndian(response.AsSpan(6, 4));
    }

    private static byte[] ReadResponseParameters(byte[] response)
    {
        if (response.Length < 10)
        {
            throw new FormatException("The TPM response header is truncated.");
        }

        var tag = BinaryPrimitives.ReadUInt16BigEndian(response.AsSpan(0, 2));
        if (tag == TpmTagNoSessions)
        {
            return response[10..];
        }

        if (tag != TpmTagSessions)
        {
            throw new FormatException($"The TPM returned an invalid response tag 0x{tag:X4}.");
        }

        if (response.Length < 14)
        {
            throw new FormatException("The TPM response parameter area is truncated.");
        }

        var parameterSize = BinaryPrimitives.ReadUInt32BigEndian(response.AsSpan(10, 4));
        var parameterOffset = 14;
        if (parameterSize > int.MaxValue ||
            parameterOffset + (long)parameterSize > response.Length)
        {
            throw new FormatException("The TPM response parameter area is invalid.");
        }

        // A sessions response has no authorizationSize field; the response
        // sessions follow the parameter area directly.
        return response[parameterOffset..(parameterOffset + (int)parameterSize)];
    }

    private static byte[] ReadTpm2B(byte[] buffer, ref int offset)
    {
        if (offset < 0 || offset + 2 > buffer.Length)
        {
            throw new FormatException("A TPM2B header is truncated.");
        }

        var size = BinaryPrimitives.ReadUInt16BigEndian(buffer.AsSpan(offset, 2));
        offset += 2;
        if (offset + size > buffer.Length)
        {
            throw new FormatException("A TPM2B value is truncated.");
        }

        var value = new byte[size];
        Buffer.BlockCopy(buffer, offset, value, 0, size);
        offset += size;
        return value;
    }

    private static byte[] Concat(byte[] first, byte[] second)
    {
        var result = new byte[first.Length + second.Length];
        Buffer.BlockCopy(first, 0, result, 0, first.Length);
        Buffer.BlockCopy(second, 0, result, first.Length, second.Length);
        return result;
    }

    private static void Clear(byte[]? buffer)
    {
        if (buffer is not null)
        {
            CryptographicOperations.ZeroMemory(buffer);
        }
    }

    private static TpmException NativeFailure(string message)
    {
        return new TpmException(TpmErrorCode.NativeFailure, message);
    }

    private static TpmException NativeFailure(string message, Exception innerException)
    {
        return new TpmException(TpmErrorCode.NativeFailure, message, innerException);
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct TbsContextParams2
    {
        public uint Version;

        // Bit 0: requestRaw, bit 1: includeTpm12, bit 2: includeTpm20.
        public uint Flags;
    }

    [DllImport("tbs.dll", ExactSpelling = true)]
    private static extern uint Tbsi_Context_Create(
        ref TbsContextParams2 contextParams,
        out SafeTbsContextHandle context);

    [DllImport("tbs.dll", ExactSpelling = true)]
    private static extern uint Tbsip_Context_Close(IntPtr context);

    [DllImport("tbs.dll", ExactSpelling = true)]
    private static extern uint Tbsip_Submit_Command(
        SafeTbsContextHandle context,
        uint locality,
        uint priority,
        IntPtr input,
        uint inputSize,
        IntPtr output,
        ref uint outputSize);

    private sealed class SafeTbsContextHandle : SafeHandleZeroOrMinusOneIsInvalid
    {
        public SafeTbsContextHandle()
            : base(ownsHandle: true)
        {
        }

        protected override bool ReleaseHandle()
        {
            return Tbsip_Context_Close(handle) == 0;
        }
    }
}
