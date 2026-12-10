using System.Formats.Asn1;
using System.Security.Cryptography.X509Certificates;
using System.Text.RegularExpressions;

namespace EndpointAgent.Core.Identity;

/// <summary>
/// Resolves the device id the control plane assigned to this endpoint.
///
/// The control plane identifies a device by the <c>device:&lt;id&gt;</c> URI SAN
/// in the client certificate it issued (with a <c>device-&lt;id&gt;</c> canonical
/// CN and DNS-name fallback). The agent must use the same value for its policy
/// stream, audit events, update checks and tray status, otherwise the console
/// shows the local TPM key label instead of the inventory record.
/// </summary>
public static class DeviceIdentity
{
    // Mirrors control-plane/internal/auth.deviceIDPattern. Keep the two in sync:
    // an id the server would reject must never be used as a device identity.
    private static readonly Regex DeviceIdPattern = new(
        "^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$",
        RegexOptions.CultureInvariant | RegexOptions.Compiled);

    private const string SubjectAlternativeNameOid = "2.5.29.17";

    // GeneralName choice tags from RFC 5280 §4.2.1.6.
    private const int DnsNameTag = 2;
    private const int UriNameTag = 6;

    /// <summary>
    /// Returns the URI-SAN device id, falling back to a DNS SAN, the canonical
    /// CN, and finally <paramref name="fallback"/>.
    /// </summary>
    public static string Resolve(X509Certificate2 certificate, string fallback)
    {
        ArgumentNullException.ThrowIfNull(certificate);
        ArgumentException.ThrowIfNullOrWhiteSpace(fallback);

        var (fromUriSan, fromDnsSan) = ReadSubjectAlternativeNames(certificate);
        if (fromUriSan is not null)
        {
            return fromUriSan;
        }

        // Match the control plane's precedence exactly: URI SAN, canonical CN,
        // then DNS SAN. A device certificate without a SAN is unusual, but the
        // server accepts it, so the agent must resolve it the same way.
        var commonName = certificate.GetNameInfo(X509NameType.SimpleName, forIssuer: false);
        if (Normalise(commonName) is { } fromCommonName)
        {
            return fromCommonName;
        }

        return fromDnsSan ?? fallback;
    }

    private static (string? Uri, string? Dns) ReadSubjectAlternativeNames(
        X509Certificate2 certificate)
    {
        string? uriCandidate = null;
        string? dnsCandidate = null;

        foreach (var extension in certificate.Extensions)
        {
            if (extension.Oid?.Value != SubjectAlternativeNameOid)
            {
                continue;
            }

            // System.Security.Cryptography does not expose URI SANs (.NET 8
            // only enumerates DNS and IP names), so read GeneralNames directly.
            try
            {
                var reader = new AsnReader(extension.RawData, AsnEncodingRules.DER);
                var names = reader.ReadSequence();

                while (names.HasData)
                {
                    var tag = names.PeekTag();
                    if (tag.TagClass != TagClass.ContextSpecific)
                    {
                        names.ReadEncodedValue();
                        continue;
                    }

                    switch (tag.TagValue)
                    {
                        case UriNameTag:
                            var rawUri = names.ReadCharacterString(
                                UniversalTagNumber.IA5String, tag);
                            uriCandidate ??= TryResolveDeviceUri(rawUri);
                            break;

                        case DnsNameTag:
                            var rawDns = names.ReadCharacterString(
                                UniversalTagNumber.IA5String, tag);
                            dnsCandidate ??= Normalise(rawDns);
                            break;

                        default:
                            names.ReadEncodedValue();
                            break;
                    }
                }
            }
            catch (AsnContentException)
            {
                // A malformed SAN is not an identity; try the next extension
                // and ultimately fall back to the CN.
            }
        }

        return (uriCandidate, dnsCandidate);
    }

    private static string? TryResolveDeviceUri(string value)
    {
        if (!Uri.TryCreate(value, UriKind.Absolute, out var uri) ||
            !string.Equals(uri.Scheme, "device", StringComparison.OrdinalIgnoreCase))
        {
            return null;
        }

        var separator = value.IndexOf(':');
        if (separator < 0)
        {
            return null;
        }

        var id = value[(separator + 1)..].TrimStart('/');
        return Normalise(id);
    }

    private static string? Normalise(string? value)
    {
        if (string.IsNullOrWhiteSpace(value))
        {
            return null;
        }

        // Mirrors the control plane: the device- prefix is optional on CN and
        // DNS values, and is not stripped from URI-SAN ids unless present.
        var trimmed = value.Trim();
        if (trimmed.StartsWith("device-", StringComparison.OrdinalIgnoreCase))
        {
            trimmed = trimmed["device-".Length..];
        }

        return DeviceIdPattern.IsMatch(trimmed) ? trimmed : null;
    }
}
