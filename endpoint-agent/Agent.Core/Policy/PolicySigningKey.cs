namespace EndpointAgent.Core.Policy;

/// <summary>
/// Parses the organisation's Ed25519 policy-signing public key from operator
/// configuration. Accepts the three formats an operator is likely to paste:
///
/// <list type="bullet">
///   <item><description>64 hex characters (<c>a1b2…</c>).</description></item>
///   <item><description>Base64 of the raw 32-byte key.</description></item>
///   <item><description>A PEM <c>PUBLIC KEY</c> block (SubjectPublicKeyInfo).</description></item>
/// </list>
///
/// Returns null when the value is absent or cannot be interpreted as an
/// Ed25519 public key; callers must treat null as a configuration error.
/// </summary>
public static class PolicySigningKey
{
    private const int RawKeyLength = 32;
    private const int SpkiLength = 44;

    // Ed25519 SubjectPublicKeyInfo prefix: 30 2a 30 05 06 03 2b 65 70 03 21 00
    private static readonly byte[] SpkiPrefix =
    [
        0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00,
    ];

    /// <summary>Parses the configured key, returning null when invalid or empty.</summary>
    public static byte[]? TryParse(string? configured)
    {
        if (string.IsNullOrWhiteSpace(configured))
        {
            return null;
        }

        var value = configured.Trim();

        if (value.Contains("-----BEGIN", StringComparison.Ordinal))
        {
            var body = string.Concat(
                value.Split('\n', StringSplitOptions.TrimEntries)
                    .Where(line => !line.Contains("-----", StringComparison.Ordinal)));
            return TryParseBase64(body);
        }

        if (value.Length == RawKeyLength * 2 && IsHex(value))
        {
            return Convert.FromHexString(value);
        }

        return TryParseBase64(value);
    }

    private static byte[]? TryParseBase64(string value)
    {
        try
        {
            return ExtractRawKey(Convert.FromBase64String(value));
        }
        catch (FormatException)
        {
            return null;
        }
    }

    private static byte[]? ExtractRawKey(byte[] bytes)
    {
        if (bytes.Length == RawKeyLength)
        {
            return bytes;
        }

        if (bytes.Length == SpkiLength && bytes.AsSpan(0, SpkiPrefix.Length).SequenceEqual(SpkiPrefix))
        {
            return bytes[SpkiPrefix.Length..];
        }

        return null;
    }

    private static bool IsHex(string value)
    {
        foreach (var c in value)
        {
            if (!Uri.IsHexDigit(c))
            {
                return false;
            }
        }

        return true;
    }
}
