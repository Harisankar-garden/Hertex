using System.Text.Json;
using System.Text.Json.Serialization;
using Device;
using EndpointAgent.Core.Enforcement;

namespace EndpointAgent.Core.Policy;

/// <summary>Raised when a policy bundle payload cannot be decoded.</summary>
public sealed class PolicyDecodeException : Exception
{
    public PolicyDecodeException(string message) : base(message)
    {
    }

    public PolicyDecodeException(string message, Exception inner) : base(message, inner)
    {
    }
}

/// <summary>
/// Decodes the canonical policy document produced by the control plane
/// (<c>policy.Compile</c>) into the agent's <see cref="Enforcement.PolicyDocument"/>.
///
/// The signed payload is the plaintext canonical JSON (the control plane
/// decrypts the envelope before delivery):
/// <code>
/// {
///   "org_id": "...", "policy_id": "...", "version_epoch": 7,
///   "issued_at": "...", "expires_at": "...",
///   "rules": {
///     "revision": 3,
///     "default_domain_action": "block",
///     "applications":     [ { "id","name","process","category","allowed" } ],
///     "external_devices": [ { "id","name","detail","allowed" } ],
///     "domains":          [ { "domain","allowed","include_subdomains","note" } ]
///   }
/// }
/// </code>
///
/// This type performs no signature verification; callers must validate the
/// bundle with <see cref="PolicyValidator"/> first.
/// </summary>
public static class PolicyBundleDecoder
{
    private const int HttpPort = 80;
    private const int HttpsPort = 443;
    private const string DefaultDomainAction = "block";

    private static readonly JsonSerializerOptions JsonOptions = new()
    {
        PropertyNameCaseInsensitive = true,
    };

    /// <summary>
    /// Decodes a signed policy bundle into a <see cref="PolicyDocument"/>.
    /// </summary>
    /// <param name="bundle">The bundle received from <c>StreamPolicies</c>.</param>
    /// <param name="controlPlaneEndpoints">
    /// Endpoints that must always stay reachable. Injected by the service from
    /// its own configuration so a policy can never lock the agent out.
    /// </param>
    /// <exception cref="PolicyDecodeException">The payload is empty or malformed.</exception>
    public static PolicyDocument Decode(
        PolicyBundle bundle,
        IReadOnlyList<string>? controlPlaneEndpoints = null)
    {
        ArgumentNullException.ThrowIfNull(bundle);

        if (bundle.Payload.IsEmpty)
        {
            throw new PolicyDecodeException("policy payload is empty");
        }

        SignedDocument? document;
        try
        {
            document = JsonSerializer.Deserialize<SignedDocument>(bundle.Payload.Span, JsonOptions);
        }
        catch (JsonException ex)
        {
            throw new PolicyDecodeException("policy payload is not valid JSON", ex);
        }

        if (document is null)
        {
            throw new PolicyDecodeException("policy payload decoded to null");
        }

        var rules = document.Rules ?? new RuleDocument();

        var allowedDomains = new List<string>();
        var blockedDomains = new List<string>();
        var networkRules = new List<NetworkRule>();

        foreach (var rule in rules.Domains ?? [])
        {
            var domain = NormaliseDomain(rule.Domain);
            if (domain is null)
            {
                continue;
            }

            if (rule.Allowed)
            {
                allowedDomains.Add(domain);

                // An allowed domain must be usable in a browser. HTTPS is the
                // normal path, but plain HTTP (port 80), HTTP/3 (QUIC over
                // UDP 443) and redirects to HTTPS all occur before the page
                // loads. Without these permits the default-deny filter blocks
                // the redirect and the site appears unreachable.
                networkRules.Add(new NetworkRule(domain, HttpPort, "tcp")
                {
                    IncludeSubdomains = rule.IncludeSubdomains,
                });
                networkRules.Add(new NetworkRule(domain, HttpsPort, "tcp")
                {
                    IncludeSubdomains = rule.IncludeSubdomains,
                });
                networkRules.Add(new NetworkRule(domain, HttpsPort, "udp")
                {
                    IncludeSubdomains = rule.IncludeSubdomains,
                });
            }
            else
            {
                blockedDomains.Add(domain);
            }
        }

        var allowedProcesses = new List<string>();
        var blockedProcesses = new List<string>();
        var allowedPublishers = new List<string>();
        var allowedHashes = new List<string>();

        foreach (var application in rules.Applications ?? [])
        {
            var process = string.IsNullOrWhiteSpace(application.Process)
                ? null
                : application.Process.Trim();
            var publisher = string.IsNullOrWhiteSpace(application.Publisher)
                ? null
                : application.Publisher.Trim();
            var hash = string.IsNullOrWhiteSpace(application.Hash)
                ? null
                : application.Hash.Trim().ToLowerInvariant();

            if (process is null && publisher is null && hash is null)
            {
                continue;
            }

            if (!application.Allowed)
            {
                // A blocked rule is expressed by process name only. The
                // control plane rejects publisher/hash attributes on blocked
                // rules, so a blocked rule that carries one is corrupt and
                // must not be silently downgraded to a weaker rule.
                if (publisher is not null || hash is not null)
                {
                    throw new PolicyDecodeException(
                        $"blocked application {Describe(application)} carries a publisher or hash rule");
                }

                if (process is not null)
                {
                    blockedProcesses.Add(process);
                }

                continue;
            }

            if (process is not null)
            {
                allowedProcesses.Add(process);
            }

            if (publisher is not null)
            {
                allowedPublishers.Add(BuildPublisherRule(publisher, application.Product, application.FileName));
            }

            if (hash is not null)
            {
                if (!IsSha256(hash))
                {
                    throw new PolicyDecodeException(
                        $"allowed application {Describe(application)} has an invalid sha256 hash");
                }

                allowedHashes.Add(hash);
            }
        }

        var (blockAllUsb, writeProtectUsb, allowedVidPid) = MapUsbRules(rules.ExternalDevices);

        return new PolicyDocument
        {
            PolicyId = bundle.PolicyId,
            Exempt = rules.Exempt,
            DefaultDomainAction = string.IsNullOrWhiteSpace(rules.DefaultDomainAction)
                ? DefaultDomainAction
                : rules.DefaultDomainAction,
            NetworkRules = networkRules,
            AllowedDomains = allowedDomains,
            BlockedDomains = blockedDomains,
            Usb = new UsbPolicy
            {
                BlockAll = blockAllUsb,
                WriteProtect = writeProtectUsb,
                AllowedVidPid = allowedVidPid,
            },
            AppControl = new AppControlPolicy
            {
                Enabled = allowedProcesses.Count > 0
                    || blockedProcesses.Count > 0
                    || allowedPublishers.Count > 0
                    || allowedHashes.Count > 0,
                AllowedProcesses = allowedProcesses,
                BlockedProcesses = blockedProcesses,
                AllowedPublishers = allowedPublishers,
                AllowedHashes = allowedHashes,
                AuditOnly = rules.AuditOnly,
            },
            ControlPlaneEndpoints = controlPlaneEndpoints ?? [],
        };
    }

    /// <summary>
    /// Builds the canonical publisher rule string understood by the
    /// application-control adapter: a <c>;</c>-separated list of key/value
    /// pairs where <c>publisher</c> is required and <c>product</c> and
    /// <c>file</c> narrow it.
    /// </summary>
    private static string BuildPublisherRule(string publisher, string? product, string? fileName)
    {
        var rule = $"publisher={publisher}";
        if (!string.IsNullOrWhiteSpace(product))
        {
            rule += $";product={product.Trim()}";
        }

        if (!string.IsNullOrWhiteSpace(fileName))
        {
            rule += $";file={fileName.Trim()}";
        }

        return rule;
    }

    /// <summary>True when the value is a 64-character lower-case hex digest.</summary>
    private static bool IsSha256(string value)
    {
        if (value.Length != 64)
        {
            return false;
        }

        foreach (var character in value)
        {
            var isHex = character is >= '0' and <= '9' or >= 'a' and <= 'f';
            if (!isHex)
            {
                return false;
            }
        }

        return true;
    }

    /// <summary>Human-readable label for a rule, used in error messages.</summary>
    private static string Describe(ApplicationRule application) =>
        string.IsNullOrWhiteSpace(application.Id) ? "<unnamed>" : application.Id;

    private static (bool BlockAll, bool WriteProtect, IReadOnlyList<string> AllowedVidPid) MapUsbRules(
        List<ExternalDeviceRule>? devices)
    {
        var blockAll = false;
        var writeProtect = false;
        var allowedVidPid = new List<string>();

        foreach (var device in devices ?? [])
        {
            switch (device.Id)
            {
                case "usb-storage":
                    blockAll |= !device.Allowed;
                    break;
                case "usb-write":
                    writeProtect |= !device.Allowed;
                    break;
                default:
                    if (device.Allowed && LooksLikeVidPid(device.Detail))
                    {
                        allowedVidPid.Add(device.Detail!.Trim().ToLowerInvariant());
                    }

                    break;
            }
        }

        return (blockAll, writeProtect, allowedVidPid);
    }

    private static bool LooksLikeVidPid(string? detail)
    {
        if (detail is null || detail.Length != 9 || detail[4] != ':')
        {
            return false;
        }

        for (var i = 0; i < detail.Length; i++)
        {
            if (i == 4)
            {
                continue;
            }

            if (!Uri.IsHexDigit(detail[i]))
            {
                return false;
            }
        }

        return true;
    }

    /// <summary>
    /// Lower-cases a domain and strips an optional scheme, port, path and
    /// leading <c>www.</c>. Returns null when the value cannot be a hostname.
    /// </summary>
    private static string? NormaliseDomain(string? value)
    {
        if (string.IsNullOrWhiteSpace(value))
        {
            return null;
        }

        var domain = value.Trim().ToLowerInvariant();
        domain = domain.StartsWith("http://", StringComparison.Ordinal)
            ? domain["http://".Length..]
            : domain;
        domain = domain.StartsWith("https://", StringComparison.Ordinal)
            ? domain["https://".Length..]
            : domain;

        var stop = domain.IndexOfAny(new[] { '/', '?', '#' });
        if (stop >= 0)
        {
            domain = domain[..stop];
        }

        var colon = domain.IndexOf(':');
        if (colon >= 0)
        {
            domain = domain[..colon];
        }

        domain = domain.TrimEnd('.');
        if (domain.StartsWith("www.", StringComparison.Ordinal))
        {
            domain = domain["www.".Length..];
        }

        return domain.Length is 0 or > 253 ? null : domain;
    }

    private sealed class SignedDocument
    {
        [JsonPropertyName("org_id")]
        public string? OrgId { get; set; }

        [JsonPropertyName("policy_id")]
        public string? PolicyId { get; set; }

        [JsonPropertyName("version_epoch")]
        public ulong VersionEpoch { get; set; }

        [JsonPropertyName("issued_at")]
        public string? IssuedAt { get; set; }

        [JsonPropertyName("expires_at")]
        public string? ExpiresAt { get; set; }

        [JsonPropertyName("rules")]
        public RuleDocument? Rules { get; set; }
    }

    private sealed class RuleDocument
    {
        [JsonPropertyName("revision")]
        public ulong Revision { get; set; }

        [JsonPropertyName("default_domain_action")]
        public string? DefaultDomainAction { get; set; }

        /// <summary>
        /// When true the endpoint evaluates application control without
        /// blocking, so a new policy can be observed before it is enforced.
        /// </summary>
        [JsonPropertyName("audit_only")]
        public bool AuditOnly { get; set; }

        /// <summary>
        /// Per-device exemption. Emitted by the control plane once
        /// <c>rules.CompileForDevice</c> is wired into distribution; absent
        /// values default to false.
        /// </summary>
        [JsonPropertyName("exempt")]
        public bool Exempt { get; set; }

        [JsonPropertyName("applications")]
        public List<ApplicationRule>? Applications { get; set; }

        [JsonPropertyName("external_devices")]
        public List<ExternalDeviceRule>? ExternalDevices { get; set; }

        [JsonPropertyName("domains")]
        public List<DomainRule>? Domains { get; set; }
    }

    private sealed class ApplicationRule
    {
        [JsonPropertyName("id")]
        public string? Id { get; set; }

        [JsonPropertyName("name")]
        public string? Name { get; set; }

        [JsonPropertyName("process")]
        public string? Process { get; set; }

        [JsonPropertyName("category")]
        public string? Category { get; set; }

        [JsonPropertyName("allowed")]
        public bool Allowed { get; set; }

        /// <summary>Code-signing publisher name for a WDAC publisher rule.</summary>
        [JsonPropertyName("publisher")]
        public string? Publisher { get; set; }

        /// <summary>Optional product name that narrows a publisher rule.</summary>
        [JsonPropertyName("product")]
        public string? Product { get; set; }

        /// <summary>Optional executable name that narrows a publisher rule.</summary>
        [JsonPropertyName("file_name")]
        public string? FileName { get; set; }

        /// <summary>SHA-256 digest of the executable for a WDAC hash rule.</summary>
        [JsonPropertyName("hash")]
        public string? Hash { get; set; }
    }

    private sealed class ExternalDeviceRule
    {
        [JsonPropertyName("id")]
        public string? Id { get; set; }

        [JsonPropertyName("name")]
        public string? Name { get; set; }

        [JsonPropertyName("detail")]
        public string? Detail { get; set; }

        [JsonPropertyName("allowed")]
        public bool Allowed { get; set; }
    }

    private sealed class DomainRule
    {
        [JsonPropertyName("domain")]
        public string? Domain { get; set; }

        [JsonPropertyName("allowed")]
        public bool Allowed { get; set; }

        [JsonPropertyName("include_subdomains")]
        public bool IncludeSubdomains { get; set; }

        [JsonPropertyName("note")]
        public string? Note { get; set; }
    }
}
