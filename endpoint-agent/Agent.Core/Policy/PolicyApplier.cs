using EndpointAgent.Core.Enforcement;

namespace EndpointAgent.Core.Policy;

/// <summary>Outcome of attempting to apply one policy bundle.</summary>
public enum PolicyApplyStatus
{
    /// <summary>Signature valid, decoded, and every adapter committed.</summary>
    Applied,

    /// <summary>Device is exempt (unrestricted); adapters were deliberately skipped.</summary>
    Exempt,

    /// <summary>Signature invalid, or the bundle is older than the committed epoch.</summary>
    Rejected,

    /// <summary>Payload could not be decoded.</summary>
    Malformed,

    /// <summary>An adapter failed; changes were rolled back and the previous policy kept.</summary>
    Failed,
}

/// <summary>Structured result of <see cref="PolicyApplier.Apply"/>.</summary>
public sealed record PolicyApplyOutcome(
    PolicyApplyStatus Status,
    string PolicyId,
    ulong VersionEpoch,
    PolicyDocument? Document,
    ApplyEngine.ApplyOutcome? EngineOutcome,
    string? Error);

/// <summary>
/// Owns the policy pipeline for one endpoint: verify → decode → apply.
///
/// Guarantees:
/// <list type="bullet">
///   <item><description>An unverified bundle is never applied.</description></item>
///   <item><description>A bundle that fails to decode never changes system state.</description></item>
///   <item><description>An exempt device skips enforcement entirely.</description></item>
///   <item><description>On any failure the last successfully applied document is retained.</description></item>
///   <item><description>The anti-rollback epoch advances only after a successful commit.</description></item>
/// </list>
/// </summary>
public sealed class PolicyApplier
{
    private readonly ApplyEngine _engine;
    private readonly PolicyValidator? _validator;
    private readonly IReadOnlyList<string> _controlPlaneEndpoints;

    public PolicyApplier(
        ApplyEngine engine,
        PolicyValidator? validator = null,
        IReadOnlyList<string>? controlPlaneEndpoints = null)
    {
        _engine = engine ?? throw new ArgumentNullException(nameof(engine));
        _validator = validator;
        _controlPlaneEndpoints = controlPlaneEndpoints ?? [];
    }

    /// <summary>The most recently applied document, or null before the first success.</summary>
    public PolicyDocument? LastApplied { get; private set; }

    /// <summary>Policy id of the most recently applied bundle.</summary>
    public string? LastAppliedPolicyId { get; private set; }

    /// <summary>Version epoch of the most recently applied bundle.</summary>
    public ulong LastAppliedEpoch { get; private set; }

    /// <summary>Current anti-rollback epoch (0 when verification is disabled).</summary>
    public ulong CurrentEpoch => _validator?.CurrentEpoch ?? 0;

    /// <summary>Validates, decodes, and applies a bundle received from the stream.</summary>
    public PolicyApplyOutcome Apply(Device.PolicyBundle bundle) =>
        ApplyCore(bundle, cached: false);

    /// <summary>
    /// Re-applies the last policy from the encrypted offline cache at startup.
    ///
    /// The bundle was validated and applied before it was cached, and the
    /// cached copy is integrity-protected by AES-GCM, so only the signature is
    /// re-checked: the anti-rollback epoch already equals this bundle's epoch
    /// and <see cref="PolicyValidator.Validate"/> would reject it as a replay.
    /// The epoch is not committed again.
    /// </summary>
    public PolicyApplyOutcome ApplyCached(Device.PolicyBundle bundle) =>
        ApplyCore(bundle, cached: true);

    private PolicyApplyOutcome ApplyCore(Device.PolicyBundle bundle, bool cached)
    {
        ArgumentNullException.ThrowIfNull(bundle);

        var policyId = bundle.PolicyId;
        var epoch = bundle.VersionEpoch;

        if (_validator is not null)
        {
            var validation = cached
                ? _validator.ValidateSignature(bundle)
                : _validator.Validate(bundle);
            if (validation != PolicyValidator.ValidationResult.Accepted)
            {
                return new PolicyApplyOutcome(
                    PolicyApplyStatus.Rejected,
                    policyId,
                    epoch,
                    Document: null,
                    EngineOutcome: null,
                    Error: Describe(validation));
            }
        }

        PolicyDocument document;
        try
        {
            document = PolicyBundleDecoder.Decode(bundle, _controlPlaneEndpoints);
        }
        catch (PolicyDecodeException ex)
        {
            return new PolicyApplyOutcome(
                PolicyApplyStatus.Malformed,
                policyId,
                epoch,
                Document: null,
                EngineOutcome: null,
                Error: ex.Message);
        }

        if (document.Exempt)
        {
            RecordSuccess(document, policyId, epoch);
            return new PolicyApplyOutcome(
                PolicyApplyStatus.Exempt,
                policyId,
                epoch,
                document,
                EngineOutcome: null,
                Error: null);
        }

        var outcome = _engine.Apply(document);
        if (outcome.Result != ApplyEngine.ApplyResult.Committed)
        {
            return new PolicyApplyOutcome(
                PolicyApplyStatus.Failed,
                policyId,
                epoch,
                document,
                outcome,
                outcome.ErrorMessage);
        }

        if (!cached)
        {
            _validator?.CommitEpoch(epoch);
        }

        RecordSuccess(document, policyId, epoch);

        return new PolicyApplyOutcome(
            PolicyApplyStatus.Applied,
            policyId,
            epoch,
            document,
            outcome,
            Error: null);
    }

    private void RecordSuccess(PolicyDocument document, string policyId, ulong epoch)
    {
        LastApplied = document;
        LastAppliedPolicyId = policyId;
        LastAppliedEpoch = epoch;
    }

    private static string Describe(PolicyValidator.ValidationResult result) => result switch
    {
        PolicyValidator.ValidationResult.InvalidSignature => "Ed25519 signature verification failed",
        PolicyValidator.ValidationResult.RollbackRejected => "version epoch is not newer than the committed epoch",
        PolicyValidator.ValidationResult.Malformed => "bundle is missing policy_id, payload, or signature",
        _ => "policy rejected",
    };
}
