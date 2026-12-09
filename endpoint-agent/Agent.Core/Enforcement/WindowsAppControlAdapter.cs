using System.Text;
using System.Xml;
using EndpointAgent.Core.Audit;

namespace EndpointAgent.Core.Enforcement;

/// <summary>
/// One publisher allow rule of an application-control policy.
///
/// A publisher rule names the signer of an executable and may narrow the rule
/// to a product and to a file name. The canonical text form is
/// <c>publisher=<name>[;product=<product>][;file=<file>]</c>,
/// which is what the policy decoder produces and what
/// <see cref="AppControlPublisherRule.Parse"/> accepts.
/// </summary>
/// <param name="Publisher">The publisher (signer) name the rule matches.</param>
/// <param name="Product">The product name the rule narrows to, when it has one.</param>
/// <param name="File">The file name the rule narrows to, when it has one.</param>
public sealed record AppControlPublisherRule(string Publisher, string? Product, string? File)
{
    /// <summary>
    /// The canonical format of a publisher rule. The publisher name is
    /// required; the product name and the file name narrow the rule.
    /// </summary>
    public const string ExpectedFormat = "publisher=<name>[;product=<product>][;file=<file>]";

    /// <summary>
    /// Parses a publisher rule.
    /// </summary>
    /// <param name="rule">The rule text to parse.</param>
    /// <returns>The parsed rule.</returns>
    /// <exception cref="ArgumentNullException"><paramref name="rule"/> is null.</exception>
    /// <exception cref="AppControlPlanningException">
    /// The rule does not follow <see cref="ExpectedFormat"/>. The message names
    /// the part of the rule that is wrong, because a publisher rule that is
    /// silently dropped would quietly widen the allow-list.
    /// </exception>
    public static AppControlPublisherRule Parse(string rule)
    {
        ArgumentNullException.ThrowIfNull(rule);

        var text = rule.Trim();
        if (text.Length == 0)
        {
            throw new AppControlPlanningException(
                $"A publisher rule is empty. The expected format is '{ExpectedFormat}'.");
        }

        string? publisher = null;
        string? product = null;
        string? file = null;

        foreach (var segment in text.Split(';'))
        {
            var pair = segment.Trim();
            if (pair.Length == 0)
            {
                throw new AppControlPlanningException(
                    $"The publisher rule '{text}' is malformed: it contains an empty segment. " +
                    $"The expected format is '{ExpectedFormat}'.");
            }

            var separator = pair.IndexOf('=');
            if (separator <= 0)
            {
                throw new AppControlPlanningException(
                    $"The publisher rule '{text}' is malformed: '{pair}' is not a 'key=value' pair. " +
                    $"The expected format is '{ExpectedFormat}'.");
            }

            var key = pair[..separator].Trim();
            var value = pair[(separator + 1)..].Trim();

            if (value.Length == 0)
            {
                throw new AppControlPlanningException(
                    $"The publisher rule '{text}' is malformed: the value of '{key}' is empty. " +
                    $"The expected format is '{ExpectedFormat}'.");
            }

            switch (key)
            {
                case "publisher":
                    if (publisher is not null)
                    {
                        throw new AppControlPlanningException(
                            $"The publisher rule '{text}' is malformed: the publisher name is set more than once. " +
                            $"The expected format is '{ExpectedFormat}'.");
                    }

                    if (product is not null || file is not null)
                    {
                        throw new AppControlPlanningException(
                            $"The publisher rule '{text}' is malformed: the publisher name must come first. " +
                            $"The expected format is '{ExpectedFormat}'.");
                    }

                    publisher = value;
                    break;

                case "product":
                    if (publisher is null)
                    {
                        throw new AppControlPlanningException(
                            $"The publisher rule '{text}' is malformed: the product name must follow the publisher name. " +
                            $"The expected format is '{ExpectedFormat}'.");
                    }

                    if (product is not null)
                    {
                        throw new AppControlPlanningException(
                            $"The publisher rule '{text}' is malformed: the product name is set more than once. " +
                            $"The expected format is '{ExpectedFormat}'.");
                    }

                    product = value;
                    break;

                case "file":
                    if (publisher is null)
                    {
                        throw new AppControlPlanningException(
                            $"The publisher rule '{text}' is malformed: the file name must follow the publisher name. " +
                            $"The expected format is '{ExpectedFormat}'.");
                    }

                    if (file is not null)
                    {
                        throw new AppControlPlanningException(
                            $"The publisher rule '{text}' is malformed: the file name is set more than once. " +
                            $"The expected format is '{ExpectedFormat}'.");
                    }

                    file = value;
                    break;

                default:
                    throw new AppControlPlanningException(
                        $"The publisher rule '{text}' is malformed: '{key}' is not a known key. " +
                        $"The expected format is '{ExpectedFormat}'.");
            }
        }

        if (publisher is null)
        {
            throw new AppControlPlanningException(
                $"The publisher rule '{text}' is malformed: the publisher name is missing. " +
                $"The expected format is '{ExpectedFormat}'.");
        }

        return new AppControlPublisherRule(publisher, product, file);
    }
}

/// <summary>
/// Raised when an application-control policy cannot be turned into a CI
/// policy. The policy is refused as a whole: a rule that cannot be expressed
/// would either widen the allow-list or block the agent itself.
/// </summary>
public sealed class AppControlPlanningException : Exception
{
    /// <summary>Creates the exception with a message.</summary>
    public AppControlPlanningException(string message)
        : base(message)
    {
    }

    /// <summary>Creates the exception with a message and an inner exception.</summary>
    public AppControlPlanningException(string message, Exception innerException)
        : base(message, innerException)
    {
    }
}

/// <summary>
/// The CI policy the planner produced for one application-control policy.
/// </summary>
/// <param name="PolicyName">The display name of the policy.</param>
/// <param name="Xml">The CI policy XML, exactly as it is handed to the engine.</param>
/// <param name="AuditOnly">True when the policy only logs instead of blocking.</param>
/// <param name="PublisherRules">The publisher allow rules of the policy.</param>
/// <param name="AllowedHashes">The SHA-256 allow rules of the policy.</param>
/// <param name="AllowedPaths">The path allow rules of the policy.</param>
/// <param name="BlockedPaths">The path deny rules of the policy.</param>
/// <param name="RequiredPublisherRules">
/// The mandatory publisher rules that were injected into the policy.
/// </param>
/// <param name="RequiredAllowedPaths">
/// The mandatory path rules that were injected into the policy.
/// </param>
public sealed record AppControlPolicyPlan(
    string PolicyName,
    string Xml,
    bool AuditOnly,
    IReadOnlyList<AppControlPublisherRule> PublisherRules,
    IReadOnlyList<string> AllowedHashes,
    IReadOnlyList<string> AllowedPaths,
    IReadOnlyList<string> BlockedPaths,
    IReadOnlyList<AppControlPublisherRule> RequiredPublisherRules,
    IReadOnlyList<string> RequiredAllowedPaths)
{
    /// <summary>
    /// The policy XML as UTF-8 bytes without a byte order mark. This is the
    /// exact byte sequence the engine signs and installs.
    /// </summary>
    public byte[] Utf8Bytes => Encoding.UTF8.GetBytes(Xml);
}

/// <summary>
/// Builds the CI policy XML for an application-control policy.
///
/// The planner is a pure function: it never touches the file system, the
/// registry or the operating system, so the generated policy can be verified
/// on any development machine and compared byte for byte.
///
/// The output is deterministic. Every rule collection is sorted with an
/// ordinal comparison and the version is a constant, so the same policy always
/// produces the same bytes no matter in which order the rules arrived.
/// </summary>
public static class AppControlPolicyPlanner
{
    /// <summary>
    /// The XML namespace of the generated CI policy.
    /// </summary>
    public const string PolicyNamespace = "http://schemas.microsoft.com/PolicyDesigner/2020/10/CI";

    /// <summary>The policy version written into every generated policy.</summary>
    public const string PolicyVersion = "1.0.0.0";

    /// <summary>The display name of the policy the agent installs.</summary>
    public const string PolicyName = "Hertex Agent Application Control";

    /// <summary>
    /// The rule option that turns the policy into an audit-only policy: the
    /// operating system logs what it would have blocked.
    /// </summary>
    public const string AuditModeOption = "Enabled:Audit Mode";

    /// <summary>
    /// The rule option that enforces the policy on user-mode code. An
    /// enforcing policy carries this option and no audit-mode option.
    /// </summary>
    public const string UserModeCodeIntegrityOption = "Enabled:UMCI";

    /// <summary>The number of hexadecimal characters in a SHA-256 digest.</summary>
    public const int Sha256Length = 64;

    /// <summary>
    /// Builds the CI policy for an application-control policy.
    /// </summary>
    /// <param name="policy">The policy to translate.</param>
    /// <param name="mandatoryAllowSet">
    /// The rules every enforced policy must contain. When it is null the
    /// documented default set is used, so a policy can never be generated
    /// without it.
    /// </param>
    /// <returns>The generated policy plan.</returns>
    /// <exception cref="ArgumentNullException"><paramref name="policy"/> is null.</exception>
    /// <exception cref="AppControlPlanningException">
    /// The policy cannot be expressed as a CI policy. The reasons are a
    /// malformed publisher rule, an invalid SHA-256 hash, a publisher or hash
    /// rule on a blocked application, a process that is both allowed and
    /// blocked, an allow-list without a single allow rule, an unusable
    /// mandatory allow set, and a deny rule that would override the mandatory
    /// allow set.
    /// </exception>
    public static AppControlPolicyPlan Build(
        AppControlPolicy policy,
        AppControlAllowSet? mandatoryAllowSet = null)
    {
        ArgumentNullException.ThrowIfNull(policy);

        var required = mandatoryAllowSet ?? AppControlAllowSet.Default;
        ValidateAllowSet(required);

        var publisherRules = new List<AppControlPublisherRule>();
        foreach (var rule in policy.AllowedPublishers)
        {
            if (string.IsNullOrWhiteSpace(rule))
            {
                throw new AppControlPlanningException(
                    $"A publisher rule is empty. The expected format is '{AppControlPublisherRule.ExpectedFormat}'.");
            }

            publisherRules.Add(AppControlPublisherRule.Parse(rule));
        }

        var hashes = new List<string>();
        foreach (var hash in policy.AllowedHashes)
        {
            if (!IsValidSha256(hash))
            {
                throw new AppControlPlanningException(
                    $"The SHA-256 hash '{hash}' is invalid: expected {Sha256Length} lower-case hexadecimal " +
                    "characters without a '0x' prefix and without separators.");
            }

            hashes.Add(hash);
        }

        var allowedPaths = new List<string>();
        foreach (var process in policy.AllowedProcesses)
        {
            allowedPaths.Add(ValidatePath(process, "allowed"));
        }

        var blockedPaths = new List<string>();
        foreach (var process in policy.BlockedProcesses)
        {
            blockedPaths.Add(ValidatePath(process, "blocked"));
        }

        foreach (var blocked in blockedPaths)
        {
            if (allowedPaths.Contains(blocked, StringComparer.Ordinal))
            {
                throw new AppControlPlanningException(
                    $"The process '{blocked}' is both allowed and blocked by the application control policy.");
            }
        }

        // The planner sorts and de-duplicates, so the generated policy does
        // not depend on the order in which the control plane listed the rules.
        var sortedPublishers = publisherRules
            .Distinct()
            .OrderBy(rule => rule.Publisher, StringComparer.Ordinal)
            .ThenBy(rule => rule.Product, StringComparer.Ordinal)
            .ThenBy(rule => rule.File, StringComparer.Ordinal)
            .ToList();

        var sortedHashes = hashes
            .Distinct()
            .OrderBy(hash => hash, StringComparer.Ordinal)
            .ToList();

        var sortedAllowedPaths = allowedPaths
            .Distinct()
            .OrderBy(path => path, StringComparer.Ordinal)
            .ToList();

        var sortedBlockedPaths = blockedPaths
            .Distinct()
            .OrderBy(path => path, StringComparer.Ordinal)
            .ToList();

        if (sortedPublishers.Count == 0 && sortedHashes.Count == 0 && sortedAllowedPaths.Count == 0)
        {
            throw new AppControlPlanningException(
                "The application control policy is an allow-list but contains no allow rule. " +
                "Applying it would block every executable, including the agent itself.");
        }

        // A deny rule wins over an allow rule in a CI policy, so a deny that
        // covers the agent, its runtime or Windows would lock the machine up
        // even though the mandatory allow set is present.
        foreach (var blocked in sortedBlockedPaths)
        {
            foreach (var requiredPath in required.AllowedPaths)
            {
                if (DenyCoversAllow(blocked, requiredPath))
                {
                    throw new AppControlPlanningException(
                        $"The deny rule '{blocked}' would override the mandatory allow rule '{requiredPath}'. " +
                        "The agent and its runtime must never be denied, or the policy would lock the endpoint up.");
                }
            }

            foreach (var protectedName in required.ProtectedFileNames)
            {
                if (DenyNamesProtectedFile(blocked, protectedName))
                {
                    throw new AppControlPlanningException(
                        $"The deny rule '{blocked}' would block '{protectedName}', which is the agent itself. " +
                        "The agent must never be denied, or the policy would lock the endpoint up.");
                }
            }
        }

        // The mandatory allow set is injected into every policy, so a generated
        // policy can never lack the rules the endpoint needs to keep running.
        var requiredPublishers = required.PublisherRules
            .Distinct()
            .OrderBy(rule => rule.Publisher, StringComparer.Ordinal)
            .ThenBy(rule => rule.Product, StringComparer.Ordinal)
            .ThenBy(rule => rule.File, StringComparer.Ordinal)
            .ToList();

        var requiredPaths = required.AllowedPaths
            .Distinct()
            .OrderBy(path => path, StringComparer.Ordinal)
            .ToList();

        var mergedPublishers = sortedPublishers
            .Concat(requiredPublishers)
            .Distinct()
            .OrderBy(rule => rule.Publisher, StringComparer.Ordinal)
            .ThenBy(rule => rule.Product, StringComparer.Ordinal)
            .ThenBy(rule => rule.File, StringComparer.Ordinal)
            .ToList();

        var mergedAllowedPaths = sortedAllowedPaths
            .Concat(requiredPaths)
            .Distinct()
            .OrderBy(path => path, StringComparer.Ordinal)
            .ToList();

        var xml = BuildXml(
            mergedPublishers,
            sortedHashes,
            mergedAllowedPaths,
            sortedBlockedPaths,
            policy.AuditOnly);

        return new AppControlPolicyPlan(
            PolicyName,
            xml,
            policy.AuditOnly,
            mergedPublishers,
            sortedHashes,
            mergedAllowedPaths,
            sortedBlockedPaths,
            requiredPublishers,
            requiredPaths);
    }

    /// <summary>
    /// Checks that the mandatory allow set can actually protect the endpoint.
    /// </summary>
    /// <param name="allowSet">The set to check.</param>
    /// <exception cref="AppControlPlanningException">
    /// The set has no publisher rule or no path rule. A set without the
    /// Microsoft signers would let Windows lock itself up, and a set without
    /// the agent's path would let the policy lock the agent out.
    /// </exception>
    private static void ValidateAllowSet(AppControlAllowSet allowSet)
    {
        if (allowSet.PublisherRules.Count == 0)
        {
            throw new AppControlPlanningException(
                "The mandatory application control allow set has no publisher rule. " +
                "Without the Microsoft signers, the policy would block Windows itself.");
        }

        if (allowSet.AllowedPaths.Count == 0)
        {
            throw new AppControlPlanningException(
                "The mandatory application control allow set has no path rule. " +
                "Without the agent's install path and runtime, the policy would block the agent itself.");
        }
    }

    /// <summary>
    /// Reports whether a deny rule would override a mandatory allow rule.
    /// </summary>
    /// <param name="denied">The deny rule.</param>
    /// <param name="allowed">The mandatory allow rule.</param>
    /// <returns>True when the deny rule covers the allow rule.</returns>
    private static bool DenyCoversAllow(string denied, string allowed)
    {
        var deny = NormalisePath(denied);
        var allow = NormalisePath(allowed);

        if (deny == allow)
        {
            return true;
        }

        // A directory deny covers everything below it.
        if (deny.EndsWith("\\*", StringComparison.Ordinal)
            && allow.StartsWith(deny[..^2], StringComparison.Ordinal))
        {
            return true;
        }

        // A deny inside an allowed directory is covered by it.
        if (allow.EndsWith("\\*", StringComparison.Ordinal)
            && deny.StartsWith(allow[..^2], StringComparison.Ordinal))
        {
            return true;
        }

        // A wildcard inside the denied path: compare the literal prefix, which
        // is the part that decides which files the rule can reach.
        var wildcard = deny.IndexOf('*', StringComparison.Ordinal);
        if (wildcard > 0)
        {
            var prefix = deny[..wildcard].TrimEnd('\\');
            if (prefix.Length > 0 && allow.StartsWith(prefix, StringComparison.Ordinal))
            {
                return true;
            }
        }

        return false;
    }

    /// <summary>
    /// Reports whether a deny rule names one of the agent's own executables.
    /// </summary>
    /// <param name="denied">The deny rule.</param>
    /// <param name="protectedName">The file name that must stay allowed.</param>
    /// <returns>True when the deny rule names the file.</returns>
    private static bool DenyNamesProtectedFile(string denied, string protectedName)
    {
        var deny = NormalisePath(denied);
        var name = protectedName.ToLowerInvariant();

        var separator = deny.LastIndexOf('\\');
        var fileName = separator >= 0 ? deny[(separator + 1)..] : deny;

        return fileName == name || fileName == name + "*";
    }

    /// <summary>
    /// Normalises a path for comparison: lower case, backslash separators and
    /// no trailing separator.
    /// </summary>
    private static string NormalisePath(string path) =>
        path.Trim().Replace('/', '\\').TrimEnd('\\').ToLowerInvariant();

    /// <summary>
    /// Reports whether a value is a bare lower-case SHA-256 digest.
    /// </summary>
    /// <param name="value">The value to check.</param>
    /// <returns>
    /// True when the value is exactly <see cref="Sha256Length"/> lower-case
    /// hexadecimal characters. A prefix, a separator or an upper-case letter
    /// makes the value invalid, because the digest has to be written the same
    /// way the operating system reports it.
    /// </returns>
    public static bool IsValidSha256(string? value)
    {
        if (value is null || value.Length != Sha256Length)
        {
            return false;
        }

        foreach (var character in value)
        {
            var isDigit = character is >= '0' and <= '9';
            var isLowerHex = character is >= 'a' and <= 'f';
            if (!isDigit && !isLowerHex)
            {
                return false;
            }
        }

        return true;
    }

    /// <summary>
    /// Validates one process rule and returns its normalised value.
    /// </summary>
    /// <param name="process">The process name or path of the rule.</param>
    /// <param name="kind">The kind of the rule, used in the error message.</param>
    /// <returns>The trimmed process name or path.</returns>
    /// <exception cref="AppControlPlanningException">
    /// The rule is empty, or it is a publisher or hash rule. Publisher and
    /// hash rules are only valid on allowed applications: a CI policy denies
    /// by path, so a denied publisher would silently become an allow rule.
    /// </exception>
    private static string ValidatePath(string? process, string kind)
    {
        if (string.IsNullOrWhiteSpace(process))
        {
            throw new AppControlPlanningException(
                $"The {kind} application rule has no process name.");
        }

        var value = process.Trim();
        if (IsPublisherOrHashRule(value))
        {
            throw new AppControlPlanningException(
                $"The {kind} application rule '{value}' is a publisher or hash rule. " +
                "Publisher and hash rules are only valid on allowed applications.");
        }

        return value;
    }

    /// <summary>
    /// Reports whether a rule text is a publisher rule or a hash rule rather
    /// than a process name.
    /// </summary>
    private static bool IsPublisherOrHashRule(string value)
    {
        var separator = value.IndexOf('=');
        if (separator > 0)
        {
            var key = value[..separator].Trim();
            if (key.Equals("publisher", StringComparison.OrdinalIgnoreCase)
                || key.Equals("hash", StringComparison.OrdinalIgnoreCase)
                || key.Equals("sha256", StringComparison.OrdinalIgnoreCase))
            {
                return true;
            }
        }

        return value.Length == Sha256Length && IsHex(value);
    }

    /// <summary>Reports whether every character is a hexadecimal digit.</summary>
    private static bool IsHex(string value)
    {
        foreach (var character in value)
        {
            var isDigit = character is >= '0' and <= '9';
            var isHexLetter = character is >= 'a' and <= 'f' or >= 'A' and <= 'F';
            if (!isDigit && !isHexLetter)
            {
                return false;
            }
        }

        return true;
    }

    /// <summary>
    /// Renders the CI policy XML.
    /// </summary>
    /// <remarks>
    /// The writer is configured explicitly (two-space indent, line feed line
    /// endings, UTF-8 without a byte order mark) so that the same policy
    /// always produces the same bytes.
    /// </remarks>
    private static string BuildXml(
        IReadOnlyList<AppControlPublisherRule> publishers,
        IReadOnlyList<string> hashes,
        IReadOnlyList<string> allowedPaths,
        IReadOnlyList<string> blockedPaths,
        bool auditOnly)
    {
        var settings = new XmlWriterSettings
        {
            Indent = true,
            IndentChars = "  ",
            NewLineChars = "\n",
            Encoding = new UTF8Encoding(encoderShouldEmitUTF8Identifier: false),
            OmitXmlDeclaration = false,
        };

        using var stream = new MemoryStream();
        using (var writer = XmlWriter.Create(stream, settings))
        {
            writer.WriteStartElement("CIPolicy", PolicyNamespace);

            writer.WriteStartElement("Version", PolicyNamespace);
            writer.WriteString(PolicyVersion);
            writer.WriteEndElement();

            writer.WriteStartElement("PolicyRules", PolicyNamespace);

            writer.WriteStartElement("RuleCollection", PolicyNamespace);
            writer.WriteAttributeString("Type", "Allow");

            foreach (var publisher in publishers)
            {
                writer.WriteStartElement("FilePublisher", PolicyNamespace);
                writer.WriteAttributeString("Name", publisher.Publisher);
                if (publisher.Product is not null)
                {
                    writer.WriteAttributeString("Product", publisher.Product);
                }

                if (publisher.File is not null)
                {
                    writer.WriteAttributeString("FileName", publisher.File);
                }

                writer.WriteEndElement();
            }

            foreach (var hash in hashes)
            {
                writer.WriteStartElement("FileHash", PolicyNamespace);
                writer.WriteAttributeString("HashAlgorithm", "SHA256");
                writer.WriteAttributeString("Value", hash);
                writer.WriteEndElement();
            }

            foreach (var path in allowedPaths)
            {
                writer.WriteStartElement("FilePath", PolicyNamespace);
                writer.WriteAttributeString("Path", path);
                writer.WriteEndElement();
            }

            writer.WriteEndElement();

            if (blockedPaths.Count > 0)
            {
                writer.WriteStartElement("RuleCollection", PolicyNamespace);
                writer.WriteAttributeString("Type", "Deny");

                foreach (var path in blockedPaths)
                {
                    writer.WriteStartElement("FilePath", PolicyNamespace);
                    writer.WriteAttributeString("Path", path);
                    writer.WriteEndElement();
                }

                writer.WriteEndElement();
            }

            writer.WriteEndElement();

            writer.WriteStartElement("PolicyOptions", PolicyNamespace);
            writer.WriteStartElement("Option", PolicyNamespace);
            writer.WriteStartElement("OptionName", PolicyNamespace);
            writer.WriteString(auditOnly ? AuditModeOption : UserModeCodeIntegrityOption);
            writer.WriteEndElement();
            writer.WriteEndElement();
            writer.WriteEndElement();

            writer.WriteEndElement();
        }

        return Encoding.UTF8.GetString(stream.ToArray());
    }
}

/// <summary>
/// A snapshot of an application-control policy that is currently in force.
///
/// The snapshot is what makes the rollback of the adapter possible: the
/// policy that was in force before the agent installed its own policy is
/// captured before the install and put back when the install fails or when
/// the policy is rolled back.
/// </summary>
/// <param name="PolicyId">The identifier of the policy.</param>
/// <param name="DisplayName">The display name of the policy.</param>
/// <param name="Xml">
/// The CI policy XML, when the snapshot was taken from a policy the agent
/// generated. It is empty when the policy was found on the machine only.
/// </param>
/// <param name="SourcePath">
/// The path of the compiled policy file, when there is one. It is used to
/// restore a policy that the agent did not generate itself.
/// </param>
public sealed record AppControlPolicySnapshot(
    Guid PolicyId,
    string DisplayName,
    string Xml,
    string? SourcePath = null);

/// <summary>
/// The operating system calls the application-control adapter needs.
///
/// The adapter owns the policy logic and the transaction; the engine owns the
/// Windows calls. Splitting them this way is what makes the rollback
/// behaviour and the event emission testable without a Windows host.
/// </summary>
public interface IAppControlEngine : IDisposable
{
    /// <summary>False when the platform cannot provide application control.</summary>
    bool IsAvailable { get; }

    /// <summary>Why the platform cannot provide application control, when it cannot.</summary>
    string? UnavailableReason { get; }

    /// <summary>
    /// Checks that the operating system accepts the policy without installing
    /// it. The call must not change any policy state.
    /// </summary>
    /// <param name="policyXml">The CI policy XML to check.</param>
    void ValidatePolicy(string policyXml);

    /// <summary>
    /// Installs the policy and returns a snapshot of what is now in force.
    /// </summary>
    /// <param name="policyXml">The CI policy XML to install.</param>
    /// <param name="policyName">The display name of the policy.</param>
    /// <returns>The snapshot of the installed policy.</returns>
    AppControlPolicySnapshot ApplyPolicy(string policyXml, string policyName);

    /// <summary>
    /// Returns the policy that is currently in force, or null when no policy
    /// is installed.
    /// </summary>
    AppControlPolicySnapshot? QueryCurrentPolicy();

    /// <summary>
    /// Removes the policy with the given identifier. Removing a policy that is
    /// not installed is not an error.
    /// </summary>
    /// <param name="policyId">The identifier of the policy to remove.</param>
    void RemovePolicy(Guid policyId);

    /// <summary>
    /// Puts a previously captured policy back in force.
    /// </summary>
    /// <param name="snapshot">The policy to restore.</param>
    void RestorePolicy(AppControlPolicySnapshot snapshot);
}

/// <summary>
/// Enforces the application-control policy with Windows Defender Application
/// Control (Phase 2C).
///
/// The adapter translates the policy into a CI policy XML with
/// <see cref="AppControlPolicyPlanner"/> and hands it to an
/// <see cref="IAppControlEngine"/>, which owns the Windows calls. The
/// adapter never talks to the operating system itself, so the whole
/// transaction - capture the policy that is in force, install the new one,
/// put the old one back when anything fails - is verifiable on any machine.
///
/// Application control is an allow-list. Only the applications the policy
/// allows may run, so a policy without a single allow rule is refused: it
/// would block everything, including the agent that administers the policy.
/// </summary>
public sealed class WindowsAppControlAdapter : IEnforcementAdapter
{
    /// <summary>The name of the adapter, as it is shown in the console.</summary>
    public const string AdapterName = "WDAC Application Control";

    private readonly IAppControlEngine _engine;
    private readonly IEnforcementEventSink _events;
    private readonly AppControlAllowSet _allowSet;
    private readonly object _gate = new();

    private AppControlPolicySnapshot? _appliedPolicy;
    private AppControlPolicySnapshot? _previousPolicy;

    /// <summary>
    /// Creates the adapter.
    /// </summary>
    /// <param name="engine">The engine to use. Defaults to the native one.</param>
    /// <param name="events">
    /// Receives the blocked-application events. Defaults to a sink that
    /// discards them.
    /// </param>
    /// <param name="allowSet">
    /// The mandatory rules every enforced policy must contain. Defaults to the
    /// set for the machine the agent runs on: the Microsoft signers, the
    /// agent's install directory and the directories its runtime is loaded
    /// from.
    /// </param>
    public WindowsAppControlAdapter(
        IAppControlEngine? engine = null,
        IEnforcementEventSink? events = null,
        AppControlAllowSet? allowSet = null)
    {
        _engine = engine ?? new NativeAppControlEngine();
        _events = events ?? NullEnforcementEventSink.Instance;
        _allowSet = allowSet ?? AppControlAllowSet.ForCurrentMachine();
    }

    /// <inheritdoc />
    public string Name => AdapterName;

    /// <summary>
    /// Validates that the policy can be applied.
    /// </summary>
    /// <remarks>
    /// The dry run never changes the state of the machine: it translates the
    /// policy, asks the engine whether the operating system accepts the
    /// result and reports why the policy would be refused.
    /// </remarks>
    /// <param name="policy">The policy to validate.</param>
    /// <returns>Null when the policy can be applied, otherwise the reason.</returns>
    public string? DryRun(PolicyDocument policy)
    {
        ArgumentNullException.ThrowIfNull(policy);

        if (policy.Exempt || !policy.AppControl.Enabled)
        {
            // Nothing will be enforced, so there is nothing to validate.
            return null;
        }

        AppControlPolicyPlan plan;
        try
        {
            plan = AppControlPolicyPlanner.Build(policy.AppControl, _allowSet);
        }
        catch (AppControlPlanningException ex)
        {
            return ex.Message;
        }

        if (!_engine.IsAvailable)
        {
            return _engine.UnavailableReason ?? "Windows Defender Application Control is not available";
        }

        try
        {
            _engine.ValidatePolicy(plan.Xml);
        }
        catch (Exception ex)
        {
            return $"The application control policy was rejected: {ex.Message}";
        }

        return null;
    }

    /// <summary>
    /// Installs the policy.
    /// </summary>
    /// <remarks>
    /// The policy that is in force is captured before the new policy is
    /// installed. If the install fails, the captured policy is put back, so
    /// the endpoint is never left with a half-installed policy that could
    /// block the agent itself.
    /// </remarks>
    /// <param name="policy">The policy to install.</param>
    /// <exception cref="InvalidOperationException">The policy could not be installed.</exception>
    /// <exception cref="AppControlPlanningException">The policy cannot be expressed as a CI policy.</exception>
    public void Apply(PolicyDocument policy)
    {
        ArgumentNullException.ThrowIfNull(policy);

        if (policy.Exempt || !policy.AppControl.Enabled)
        {
            // Nothing will be enforced, so there is nothing to fail open
            // about. The adapter still removes a policy it installed earlier.
            RemoveInstalledPolicy();
            return;
        }

        if (!_engine.IsAvailable)
        {
            throw new InvalidOperationException(
                _engine.UnavailableReason ?? "Windows Defender Application Control is not available");
        }

        var plan = AppControlPolicyPlanner.Build(policy.AppControl, _allowSet);

        lock (_gate)
        {
            var previous = _engine.QueryCurrentPolicy();

            AppControlPolicySnapshot installed;
            try
            {
                installed = _engine.ApplyPolicy(plan.Xml, plan.PolicyName);
            }
            catch (Exception ex)
            {
                RestoreAfterFailure(previous);
                throw new InvalidOperationException(
                    "The application control policy could not be applied", ex);
            }

            _previousPolicy = previous;
            _appliedPolicy = installed;
        }

        EmitBlockedApplications(policy);
    }

    /// <summary>
    /// Puts the policy that was in force before the last apply back in force.
    /// </summary>
    /// <remarks>
    /// The operation is idempotent: rolling back twice leaves the same state
    /// as rolling back once, and rolling back an adapter that never applied
    /// anything does nothing at all.
    /// </remarks>
    /// <param name="policy">The policy that was applied.</param>
    public void Rollback(PolicyDocument policy)
    {
        ArgumentNullException.ThrowIfNull(policy);

        if (!_engine.IsAvailable)
        {
            // Nothing can be installed on this platform, so nothing to undo.
            return;
        }

        lock (_gate)
        {
            var applied = _appliedPolicy;
            var previous = _previousPolicy;

            _appliedPolicy = null;
            _previousPolicy = null;

            if (applied is null)
            {
                // The adapter never installed a policy, so there is nothing
                // to undo. This also makes the rollback safe to call twice.
                return;
            }

            _engine.RemovePolicy(applied.PolicyId);

            if (previous is not null)
            {
                _engine.RestorePolicy(previous);
            }
        }
    }

    /// <summary>
    /// Removes the agent's application-control policy from a fresh process.
    ///
    /// <see cref="Rollback"/> can only undo a policy this process applied,
    /// which is empty after a service restart. The uninstaller can still remove
    /// a policy an earlier instance left behind because the agent's policy id
    /// is stable, so it is looked up and removed by id.
    /// </summary>
    public void Cleanup() => RemoveInstalledPolicy();

    /// <summary>
    /// Removes the policy the agent installed. It is used when the policy
    /// switches application control off or marks the endpoint as exempt.
    /// </summary>
    private void RemoveInstalledPolicy()
    {
        lock (_gate)
        {
            _appliedPolicy = null;
            _previousPolicy = null;

            if (!_engine.IsAvailable)
            {
                // The engine cannot talk to the operating system, so it cannot
                // remove anything. Nothing was installed either, because
                // installing a policy needs the engine.
                return;
            }

            var current = _engine.QueryCurrentPolicy();
            if (current is not null)
            {
                _engine.RemovePolicy(current.PolicyId);
            }
        }
    }

    /// <summary>
    /// Puts the policy that was in force back after a failed install.
    /// </summary>
    /// <param name="previous">The policy that was in force before the install.</param>
    private void RestoreAfterFailure(AppControlPolicySnapshot? previous)
    {
        try
        {
            var current = _engine.QueryCurrentPolicy();
            if (current is not null && current != previous)
            {
                _engine.RemovePolicy(current.PolicyId);
            }

            if (previous is not null)
            {
                _engine.RestorePolicy(previous);
            }
        }
        catch (Exception)
        {
            // The original failure is the one worth reporting; the restore is
            // best effort.
        }
    }

    /// <summary>
    /// Reports every application the policy blocks so the console can show
    /// what the policy denies. A failing sink must never break the
    /// transaction, so the emission is isolated.
    /// </summary>
    /// <remarks>
    /// The events are only raised in enforcing mode. In audit-only mode the
    /// operating system logs what it would have blocked, but nothing is
    /// blocked, so reporting a blocked application would be wrong.
    /// </remarks>
    /// <param name="policy">The policy that was applied.</param>
    private void EmitBlockedApplications(PolicyDocument policy)
    {
        if (policy.AppControl.AuditOnly)
        {
            return;
        }

        foreach (var process in policy.AppControl.BlockedProcesses)
        {
            if (string.IsNullOrWhiteSpace(process))
            {
                continue;
            }

            try
            {
                _events.Emit(AuditEvents.ApplicationWasBlocked(process.Trim(), policy.PolicyId));
            }
            catch (Exception)
            {
                // The audit sink is best effort.
            }
        }
    }
}
