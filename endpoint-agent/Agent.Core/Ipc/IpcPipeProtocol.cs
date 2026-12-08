using System.Buffers.Binary;
using System.Text.Json;
using System.Text.Json.Serialization;

namespace EndpointAgent.Core.Ipc;

/// <summary>
/// Wire framing for the local named-pipe protocol between the agent service
/// and the user-session UI.
///
/// A frame is a 4-byte little-endian length prefix followed by that many
/// bytes of UTF-8 JSON. The prefix lets a reader reject an implausible frame
/// before allocating for it, so a broken or hostile local peer cannot make the
/// agent allocate unbounded memory.
/// </summary>
public static class IpcPipeProtocol
{
    /// <summary>Maximum size of a single frame's JSON body, in bytes.</summary>
    public const int MaxFrameBytes = 64 * 1024;

    /// <summary>
    /// Serializer settings shared by both ends of the pipe: camelCase member
    /// names and enum values written as strings.
    /// </summary>
    public static JsonSerializerOptions JsonOptions { get; } = CreateOptions();

    private static JsonSerializerOptions CreateOptions()
    {
        var options = new JsonSerializerOptions(JsonSerializerDefaults.Web);
        options.Converters.Add(new JsonStringEnumConverter());
        return options;
    }

    /// <summary>Writes one length-prefixed JSON frame.</summary>
    public static async Task WriteAsync<T>(
        Stream stream,
        T value,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(stream);

        var payload = JsonSerializer.SerializeToUtf8Bytes(value, JsonOptions);
        if (payload.Length > MaxFrameBytes)
        {
            throw new IpcProtocolException(
                $"IPC frame of {payload.Length} bytes exceeds the {MaxFrameBytes}-byte limit.");
        }

        var header = new byte[sizeof(int)];
        BinaryPrimitives.WriteInt32LittleEndian(header, payload.Length);
        await stream.WriteAsync(header, cancellationToken).ConfigureAwait(false);
        await stream.WriteAsync(payload, cancellationToken).ConfigureAwait(false);
        await stream.FlushAsync(cancellationToken).ConfigureAwait(false);
    }

    /// <summary>Reads one length-prefixed JSON frame.</summary>
    public static async Task<T> ReadAsync<T>(
        Stream stream,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(stream);

        var header = new byte[sizeof(int)];
        await stream.ReadExactlyAsync(header, cancellationToken).ConfigureAwait(false);

        var length = BinaryPrimitives.ReadInt32LittleEndian(header);
        if (length < 0 || length > MaxFrameBytes)
        {
            throw new IpcProtocolException(
                $"IPC frame length {length} is outside the accepted range 0..{MaxFrameBytes}.");
        }

        var payload = new byte[length];
        await stream.ReadExactlyAsync(payload, cancellationToken).ConfigureAwait(false);

        T? value;
        try
        {
            value = JsonSerializer.Deserialize<T>(payload, JsonOptions);
        }
        catch (JsonException ex)
        {
            throw new IpcProtocolException("IPC frame is not valid JSON.", ex);
        }

        if (value is null)
        {
            throw new IpcProtocolException("IPC frame carried a null value.");
        }

        return value;
    }
}

/// <summary>Raised when a peer sends a frame that violates the IPC protocol.</summary>
public sealed class IpcProtocolException : Exception
{
    /// <summary>Creates the exception with a message.</summary>
    public IpcProtocolException(string message)
        : base(message)
    {
    }

    /// <summary>Creates the exception with a message and an inner cause.</summary>
    public IpcProtocolException(string message, Exception innerException)
        : base(message, innerException)
    {
    }
}
