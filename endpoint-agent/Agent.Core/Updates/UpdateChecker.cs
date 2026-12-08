using Device;
using EndpointAgent.Core.Transport;
using Grpc.Core;

namespace EndpointAgent.Core.Updates;

/// <summary>Result of one update-channel check.</summary>
public enum UpdateCheckStatus
{
    UpdateAvailable,
    UpToDate,
    /// <summary>The control plane has no update channel configured.</summary>
    NoChannel,
    InvalidManifest,
    Unreachable,
    InvalidCurrentVersion,
}

/// <summary>A verified update check result.</summary>
public sealed record UpdateCheckResult(
    UpdateCheckStatus Status,
    SemanticVersion? CurrentVersion = null,
    SemanticVersion? LatestVersion = null,
    UpdateManifestPayload? Manifest = null,
    string? Error = null)
{
    public bool UpdateAvailable => Status == UpdateCheckStatus.UpdateAvailable;
}

/// <summary>
/// Checks the control plane's signed release manifest and decides whether the
/// running agent is behind. It never downloads or replaces binaries; applying
/// an update remains an installer responsibility.
/// </summary>
public sealed class UpdateChecker
{
    private readonly AgentTransportOptions _transport;
    private readonly UpdateManifestVerifier _verifier;
    private readonly string _orgId;
    private readonly string _deviceId;

    public UpdateChecker(
        AgentTransportOptions transport,
        UpdateManifestVerifier verifier,
        string orgId,
        string deviceId)
    {
        _transport = transport ?? throw new ArgumentNullException(nameof(transport));
        _verifier = verifier ?? throw new ArgumentNullException(nameof(verifier));
        ArgumentException.ThrowIfNullOrWhiteSpace(orgId);
        ArgumentException.ThrowIfNullOrWhiteSpace(deviceId);
        _orgId = orgId;
        _deviceId = deviceId;
    }

    /// <summary>
    /// Asks the control plane for the current release. A missing channel or an
    /// unreachable server is reported, never thrown, so the caller can retry
    /// without disturbing policy enforcement.
    /// </summary>
    public async Task<UpdateCheckResult> CheckAsync(
        string currentVersion,
        CancellationToken cancellationToken)
    {
        if (!SemanticVersion.TryParse(currentVersion, out var current))
        {
            return new UpdateCheckResult(
                UpdateCheckStatus.InvalidCurrentVersion,
                Error: $"running agent version {currentVersion} is not semver");
        }

        var headers = new Metadata();
        if (_transport.AllowInsecure)
        {
            headers.Add("x-org-id", _orgId);
            headers.Add("x-device-id", _deviceId);
        }

        using var channel = MtlsChannelFactory.Create(_transport);
        var client = new DeviceService.DeviceServiceClient(channel);

        UpdateManifest manifest;
        try
        {
            manifest = await client.GetUpdateManifestAsync(
                new UpdateRequest
                {
                    DeviceId = _deviceId,
                    CurrentVersion = currentVersion,
                },
                headers,
                deadline: DateTime.UtcNow.Add(_transport.UnaryCallTimeout),
                cancellationToken: cancellationToken).ConfigureAwait(false);
        }
        catch (RpcException ex) when (ex.StatusCode == StatusCode.NotFound)
        {
            return new UpdateCheckResult(UpdateCheckStatus.NoChannel);
        }
        catch (RpcException ex)
        {
            return new UpdateCheckResult(
                UpdateCheckStatus.Unreachable,
                Error: $"update check failed: {ex.Status.Detail}");
        }

        return Evaluate(manifest, current, _verifier, _orgId);
    }

    /// <summary>
    /// Verifies a manifest and compares versions. Exposed separately so the
    /// decision logic is testable without a gRPC server.
    /// </summary>
    public static UpdateCheckResult Evaluate(
        UpdateManifest manifest,
        SemanticVersion current,
        UpdateManifestVerifier verifier,
        string orgId)
    {
        ArgumentNullException.ThrowIfNull(manifest);
        ArgumentNullException.ThrowIfNull(verifier);

        var verification = verifier.Verify(manifest, orgId);
        if (!verification.IsValid || verification.Payload is null || verification.Version is null)
        {
            return new UpdateCheckResult(
                UpdateCheckStatus.InvalidManifest,
                CurrentVersion: current,
                Error: verification.Error);
        }

        var latest = verification.Version.Value;
        return latest > current
            ? new UpdateCheckResult(
                UpdateCheckStatus.UpdateAvailable,
                current,
                latest,
                verification.Payload)
            : new UpdateCheckResult(
                UpdateCheckStatus.UpToDate,
                current,
                latest,
                verification.Payload);
    }
}
