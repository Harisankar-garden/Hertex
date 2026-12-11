using System.Reflection;
using System.Security.Cryptography.X509Certificates;
using EndpointAgent.Core.Audit;
using EndpointAgent.Core.Cache;
using EndpointAgent.Core.Certificates;
using EndpointAgent.Core.Connection;
using EndpointAgent.Core.Enforcement;
using EndpointAgent.Core.Enrollment;
using EndpointAgent.Core.Identity;
using EndpointAgent.Core.Policy;
using EndpointAgent.Core.Queue;
using EndpointAgent.Core.Tpm;
using EndpointAgent.Core.Transport;
using EndpointAgent.Core.Updates;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;

namespace EndpointAgent.Service;

/// <summary>
/// Long-running service body: enroll, open the persistent policy stream, and
/// monitor the device certificate for renewal. Hosted by
/// <see cref="IHost"/>, which runs it under the Windows Service Control
/// Manager in production and as a console process during development.
/// </summary>
public sealed class AgentWorker : BackgroundService
{
    /// <summary>TPM NV index holding the last applied policy version epoch.</summary>
    private const ulong PolicyNvIndex = 0x01500001;

    /// <summary>How often the agent asks the control plane for a newer release.</summary>
    private static readonly TimeSpan UpdateCheckInterval = TimeSpan.FromHours(6);

    private readonly AgentOptions _options;
    private readonly IHostApplicationLifetime _lifetime;
    private readonly ILogger<AgentWorker> _logger;
    private readonly AgentRuntimeState _state;

    public AgentWorker(
        IOptions<AgentOptions> options,
        IHostApplicationLifetime lifetime,
        ILogger<AgentWorker> logger,
        AgentRuntimeState state)
    {
        _options = options.Value;
        _lifetime = lifetime;
        _logger = logger;
        _state = state ?? throw new ArgumentNullException(nameof(state));
    }

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        if (!_options.IsConfigured)
        {
            _logger.LogError(
                "Agent is not configured: set Agent:OrgId in appsettings.json " +
                "or HERTEX_ORG_ID (legacy ENDPOINT_ORG_ID). Service will stop.");

            // EX_CONFIG (78) so the installer / SCM event log shows a clear failure
            // instead of a service that runs but does nothing.
            Environment.ExitCode = 78;
            _lifetime.StopApplication();
            return;
        }

        var transport = new AgentTransportOptions
        {
            ControlPlaneAddress = _options.ControlPlaneAddress,
            AllowInsecure = _options.AllowInsecure,
            ServerCaCertificatePem = ReadPemIfPresent(_options.ServerCaPath),
        };

        _logger.LogInformation(
            "Starting endpoint agent for org {OrgId} against {ControlPlane} (key {KeyName}).",
            _options.OrgId, _options.ControlPlaneAddress, _options.KeyName);

        // Identity keys live in the hardware TPM on Windows. When the operator
        // disables it, or no TPM 2.0 device is present, the simulator keeps the
        // same ITpmProvider contract so the service loop is identical.
        var tpmSelection = TpmProviderFactory.Create(_options.UseHardwareTpmOrDefault);
        if (tpmSelection.FellBack)
        {
            _logger.LogWarning(
                "Hardware TPM unavailable ({Reason}); using the simulated TPM. " +
                "Device identity keys will not be hardware-bound.",
                tpmSelection.FallbackReason);
        }
        else
        {
            _logger.LogInformation(
                "Using the {Backend} TPM provider for the device identity key.",
                tpmSelection.Backend);
        }

        using var tpmOwner = tpmSelection.Provider as IDisposable;
        var tpm = tpmSelection.Provider;

        if (!TryCreateValidator(tpm, out var validator))
        {
            // EX_CONFIG (78) — a misconfigured security agent must not run
            // without policy verification.
            Environment.ExitCode = 78;
            _lifetime.StopApplication();
            return;
        }

        // A stored certificate lets the agent restart without a single-use
        // token. The TPM keeps the matching private key, so only the public
        // certificate is persisted.
        var certificateStore = new CertificateStore(ResolveCertificatePath());
        var certificatePem = certificateStore.TryLoadPem();
        var initialEpoch = 0UL;
        var enrolledNow = false;

        if (certificatePem is not null && IsUsableCertificate(certificatePem))
        {
            _logger.LogInformation(
                "Loaded stored device certificate from {Path}.", certificateStore.Path);
            _state.SetEnrolled(true);
        }
        else
        {
            var enrolled = await EnrollAsync(tpm, transport, certificateStore, stoppingToken);
            if (enrolled is null)
            {
                Environment.ExitCode = 78;
                _lifetime.StopApplication();
                return;
            }

            certificatePem = enrolled.DeviceCertificatePem;
            initialEpoch = enrolled.VersionEpoch;
            enrolledNow = true;
            _state.SetEnrolled(true);
        }

        var clientCertificate = AttachCertificate(tpm, certificatePem);
        if (clientCertificate is null && !enrolledNow && !string.IsNullOrWhiteSpace(_options.Jti))
        {
            // The stored certificate does not belong to this TPM key (for
            // example the simulator restarted with a fresh key). A configured
            // token lets the agent recover by re-enrolling the same identity.
            _logger.LogWarning("Stored certificate does not match the TPM key; re-enrolling.");
            certificateStore.Delete();

            var enrolled = await EnrollAsync(tpm, transport, certificateStore, stoppingToken);
            if (enrolled is not null)
            {
                certificatePem = enrolled.DeviceCertificatePem;
                initialEpoch = enrolled.VersionEpoch;
                enrolledNow = true;
                clientCertificate = AttachCertificate(tpm, certificatePem);
            }
        }

        if (clientCertificate is null)
        {
            Environment.ExitCode = 78;
            _lifetime.StopApplication();
            return;
        }

        using var deviceCertificate = clientCertificate;
        transport.ClientCertificate = clientCertificate;

        // The control plane identifies the device by the URI SAN in the
        // certificate it issued (device:<id>). Use that value for the policy
        // stream, audit records, update checks and the tray, so the agent's
        // identity matches the inventory record. The TPM key name is only a
        // local label and is never sent as the device id.
        var deviceId = DeviceIdentity.Resolve(clientCertificate, _options.KeyName);

        // The user-session UI reads this state over the local named pipe.
        _state.SetIdentity(_options.OrgId, deviceId, CurrentAgentVersion());

        // Telemetry: buffer every event locally, deliver in the background, and
        // never block enforcement on the control plane.
        var auditQueue = new EventQueue(Path.Combine(AppContext.BaseDirectory, "audit-events.db"));
        using var auditSink = new GrpcAuditSink(transport, _options.OrgId, deviceId);
        using var audit = new AuditClient(auditQueue, auditSink);
        _state.SetPendingAuditProvider(() => audit.PendingCount);

        // Enforcement adapters report what they blocked through the same
        // queue, so a blocked domain or application reaches the console's
        // Audit Log like every other event.
        var applier = new PolicyApplier(
            new ApplyEngine(EnforcementAdapterFactory.Create(new AuditEnforcementEventSink(audit))),
            validator,
            ControlPlaneEndpoints(_options.ControlPlaneAddress));

        using var auditCts = new CancellationTokenSource();
        var auditLoop = audit.RunAsync(auditCts.Token);

        if (enrolledNow)
        {
            audit.Record(AuditEvents.Enrolled(deviceId, initialEpoch));
        }

        // Keep the last good bundle encrypted at rest so a reboot without a
        // reachable control plane still enforces the policy the endpoint had
        // before it went offline. The key is DPAPI-protected on Windows.
        var cacheRoot = Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData);
        var cacheDirectory = string.IsNullOrWhiteSpace(cacheRoot)
            ? Path.Combine(AppContext.BaseDirectory, "cache")
            : Path.Combine(cacheRoot, "HertexAgent", "cache");

        OfflineCache? offlineCache = null;
        try
        {
            offlineCache = new OfflineCache(
                CacheKeyProviderFactory.Create(cacheDirectory),
                cacheDirectory);
        }
        catch (Exception ex)
        {
            // No cache is a degraded state, not a reason to stop enforcing
            // the live policy stream. Do not retry with the same directory:
            // if the ACL is the problem, a second constructor would fail the
            // same way and take the service down.
            _logger.LogWarning(ex, "The offline policy cache at {Directory} is unavailable.", cacheDirectory);
        }

        using var offlineCacheLifetime = offlineCache;

        ApplyCachedPolicy(offlineCache, applier, audit);

        using var stream = new PolicyStreamClient(
            transport,
            deviceId: deviceId,
            onBundle: bundle =>
            {
                var outcome = applier.Apply(bundle);
                LogPolicyOutcome(outcome);
                RecordPolicyAudit(audit, outcome);

                if ((outcome.Status is PolicyApplyStatus.Applied or PolicyApplyStatus.Exempt) &&
                    offlineCache is not null)
                {
                    try
                    {
                        offlineCache.Store(
                            bundle.PolicyId,
                            bundle.VersionEpoch,
                            bundle.Payload.ToByteArray(),
                            bundle.Ed25519Signature.ToByteArray());
                    }
                    catch (Exception ex)
                    {
                        // The live policy is already enforced; a cache write
                        // failure must not undo it.
                        _logger.LogWarning(ex, "Could not write the offline policy cache.");
                    }
                }

                // The tray UI reports what the agent is currently enforcing.
                _state.SetPolicy(
                    outcome.Status.ToString(),
                    outcome.VersionEpoch,
                    DateTimeOffset.UtcNow);
                _state.SetActiveAdapters(outcome.EngineOutcome?.AppliedAdapters ?? []);
            },
            onStateChange: state =>
            {
                _logger.LogInformation("Policy stream state: {State}.", state);
                _state.SetConnected(state == PolicyStreamState.Connected);
            });

        stream.Start(initialEpoch);

        // A "sync now" from the tray re-opens the policy stream so the agent
        // asks the control plane for the newest bundle.
        _state.SetSyncHandler(() => stream.RestartAsync());

        // The update channel reuses the same policy-signing key the agent
        // already trusts, so a published release needs no extra bootstrap
        // secret. It only reports availability; installing the release remains
        // the job of the platform installer.
        using var updateCts = new CancellationTokenSource();
        var updateLoop = RunUpdateChecksAsync(transport, deviceId, updateCts.Token);

        // Renewal reuses the mTLS identity: no new enrollment token is needed.
        // On success the new certificate is persisted, bound to the same TPM
        // key, and hot-swapped into the stream and audit channels.
        using var renewalClient = new CertificateRenewalClient(tpm, transport);
        CertificateRenewalMonitor? renewalMonitor = null;

        using var renewal = new CertificateRenewalMonitor(
            renewalCallback: async () =>
            {
                try
                {
                    var renewed = await renewalClient
                        .RenewAsync(_options.KeyName, stoppingToken)
                        .ConfigureAwait(false);

                    var renewedCertificate = tpm.AttachCertificate(
                        _options.KeyName, renewed.CertificatePem);

                    certificateStore.SavePem(renewed.CertificatePem);
                    transport.ClientCertificate = renewedCertificate;
                    renewalMonitor?.SetCertificate(renewedCertificate);
                    renewalClient.UpdateClientCertificate(renewedCertificate);
                    auditSink.UpdateClientCertificate(renewedCertificate);
                    await stream.RestartAsync(renewedCertificate).ConfigureAwait(false);

                    _logger.LogInformation(
                        "Device certificate renewed; valid until {NotAfter:u}.", renewedCertificate.NotAfter);
                    audit.Record(AuditEvents.Renewed(deviceId, renewedCertificate.NotAfter));
                }
                catch (OperationCanceledException) when (stoppingToken.IsCancellationRequested)
                {
                    // Service is stopping; the next start will retry if needed.
                }
                catch (Exception ex)
                {
                    _logger.LogError(
                        ex, "Certificate renewal failed; retrying on the next check interval.");
                    audit.Record(AuditEvents.RenewalFailed(deviceId, ex.Message));
                }
            });

        renewalMonitor = renewal;
        renewal.SetCertificate(clientCertificate);
        renewal.Start();

        try
        {
            await Task.Delay(Timeout.Infinite, stoppingToken);
        }
        catch (OperationCanceledException)
        {
            // Normal shutdown.
        }

        await stream.StopAsync();
        await renewal.StopAsync();

        updateCts.Cancel();
        try
        {
            await updateLoop.ConfigureAwait(false);
        }
        catch (OperationCanceledException)
        {
            // Expected on shutdown.
        }

        // Stop the flush loop, then make one bounded attempt to drain what is
        // still queued so a clean shutdown does not strand recent events.
        auditCts.Cancel();
        try
        {
            await auditLoop.ConfigureAwait(false);
        }
        catch (OperationCanceledException)
        {
            // Expected on shutdown.
        }

        using (var finalFlush = new CancellationTokenSource(TimeSpan.FromSeconds(5)))
        {
            try
            {
                await audit.FlushAsync(finalFlush.Token).ConfigureAwait(false);
            }
            catch (OperationCanceledException)
            {
                _logger.LogWarning(
                    "Audit queue still holds {Pending} events; they will be sent after restart.",
                    audit.PendingCount);
            }
            catch (Exception ex)
            {
                _logger.LogWarning(ex, "Final audit flush failed; {Pending} events remain queued.", audit.PendingCount);
            }
        }

        _logger.LogInformation(
            "Endpoint agent stopped ({Submitted} events delivered, {Dropped} dropped).",
            audit.SubmittedCount,
            audit.DroppedCount);
    }

    /// <summary>
    /// Periodically compares the running agent with the control plane's signed
    /// release manifest. Verification failures and unreachable servers are
    /// logged and never interrupt policy enforcement.
    /// </summary>
    private async Task RunUpdateChecksAsync(
        AgentTransportOptions transport,
        string deviceId,
        CancellationToken stoppingToken)
    {
        var publicKey = PolicySigningKey.TryParse(_options.PolicySigningPublicKey);
        if (publicKey is null)
        {
            // Development mode (AllowInsecure) has no signing key to verify a
            // release against, so the update channel stays off.
            return;
        }

        var checker = new UpdateChecker(
            transport,
            new UpdateManifestVerifier(publicKey),
            _options.OrgId,
            deviceId);
        var currentVersion = CurrentAgentVersion();

        while (!stoppingToken.IsCancellationRequested)
        {
            try
            {
                var result = await checker.CheckAsync(currentVersion, stoppingToken).ConfigureAwait(false);
                switch (result.Status)
                {
                    case UpdateCheckStatus.UpdateAvailable:
                        _logger.LogWarning(
                            "Agent update available: {Current} -> {Latest} (mandatory={Mandatory}). {Notes}",
                            result.CurrentVersion,
                            result.LatestVersion,
                            result.Manifest?.Mandatory,
                            result.Manifest?.Notes);
                        break;
                    case UpdateCheckStatus.UpToDate:
                        _logger.LogInformation(
                            "Agent {Current} is current with published release {Latest}.",
                            result.CurrentVersion,
                            result.LatestVersion);
                        break;
                    case UpdateCheckStatus.InvalidManifest:
                        _logger.LogError(
                            "Published update manifest was rejected: {Reason}.", result.Error);
                        break;
                    case UpdateCheckStatus.InvalidCurrentVersion:
                        _logger.LogWarning("Update check skipped: {Reason}.", result.Error);
                        break;
                    case UpdateCheckStatus.NoChannel:
                        _logger.LogDebug("Control plane has no update channel configured.");
                        break;
                    case UpdateCheckStatus.Unreachable:
                        _logger.LogWarning("Update check failed: {Reason}.", result.Error);
                        break;
                }
            }
            catch (OperationCanceledException) when (stoppingToken.IsCancellationRequested)
            {
                return;
            }
            catch (Exception ex)
            {
                _logger.LogWarning(ex, "Update check failed; retrying on the next interval.");
            }

            try
            {
                await Task.Delay(UpdateCheckInterval, stoppingToken).ConfigureAwait(false);
            }
            catch (OperationCanceledException)
            {
                return;
            }
        }
    }

    /// <summary>Returns the running agent version as a semver-compatible string.</summary>
    private static string CurrentAgentVersion()
    {
        var assembly = typeof(AgentWorker).Assembly;
        var informational = assembly
            .GetCustomAttribute<AssemblyInformationalVersionAttribute>()?
            .InformationalVersion;
        if (!string.IsNullOrWhiteSpace(informational))
        {
            return informational;
        }

        return assembly.GetName().Version?.ToString() ?? "0.0.0";
    }

    /// <summary>Mirrors an applied policy outcome into the audit chain.</summary>
    private static void RecordPolicyAudit(AuditClient audit, PolicyApplyOutcome outcome)
    {
        switch (outcome.Status)
        {
            case PolicyApplyStatus.Applied:
                audit.Record(AuditEvents.Applied(
                    outcome.PolicyId,
                    outcome.VersionEpoch,
                    outcome.EngineOutcome?.AppliedAdapters ?? Array.Empty<string>()));
                break;

            case PolicyApplyStatus.Exempt:
                audit.Record(AuditEvents.Exempt(outcome.PolicyId, outcome.VersionEpoch));
                break;

            case PolicyApplyStatus.Rejected:
            case PolicyApplyStatus.Malformed:
                audit.Record(AuditEvents.Rejected(outcome.PolicyId, outcome.VersionEpoch, outcome.Error));
                break;

            case PolicyApplyStatus.Failed:
                audit.Record(AuditEvents.ApplyFailed(outcome.PolicyId, outcome.VersionEpoch, outcome.Error));
                break;
        }
    }

    /// <summary>
    /// Builds the policy validator from configuration. Returns false when the
    /// agent is misconfigured and must not start.
    /// </summary>
    private bool TryCreateValidator(ITpmProvider tpm, out PolicyValidator? validator)
    {
        validator = null;

        if (!string.IsNullOrWhiteSpace(_options.PolicySigningPublicKey))
        {
            var key = PolicySigningKey.TryParse(_options.PolicySigningPublicKey);
            if (key is null)
            {
                _logger.LogError(
                    "Agent:PolicySigningPublicKey is not a valid Ed25519 public key. " +
                    "Expected 64 hex characters, base64 of the raw 32-byte key, " +
                    "or a PEM PUBLIC KEY block.");
                return false;
            }

            validator = new PolicyValidator(tpm, PolicyNvIndex, key);
            return true;
        }

        if (!_options.AllowInsecure)
        {
            _logger.LogError(
                "No policy signing public key configured. Set Agent:PolicySigningPublicKey " +
                "or HERTEX_POLICY_PUBLIC_KEY (legacy ENDPOINT_POLICY_PUBLIC_KEY), or set AllowInsecure for local development. " +
                "Refusing to run without policy verification.");
            return false;
        }

        _logger.LogWarning(
            "Policy signature verification is DISABLED because AllowInsecure is set. " +
            "Never use this configuration in production.");
        return true;
    }

    /// <summary>
    /// Applies the last policy from the encrypted offline cache before the
    /// stream connects, so a reboot while the control plane is unreachable
    /// does not leave the endpoint unenforced.
    /// </summary>
    private void ApplyCachedPolicy(OfflineCache? cache, PolicyApplier applier, AuditClient audit)
    {
        if (cache is null)
        {
            return;
        }

        CachedPolicy? cached;
        try
        {
            cached = cache.Load();
        }
        catch (Exception ex)
        {
            _logger.LogWarning(ex, "The offline policy cache could not be read.");
            return;
        }

        if (cached is null)
        {
            return;
        }

        if (cached.Signature is not { Length: > 0 })
        {
            _logger.LogWarning(
                "Cached policy {PolicyId} has no signature and will not be re-applied.",
                cached.PolicyId);
            return;
        }

        var bundle = new Device.PolicyBundle
        {
            PolicyId = cached.PolicyId,
            VersionEpoch = cached.VersionEpoch,
            Payload = Google.Protobuf.ByteString.CopyFrom(cached.Payload),
            Ed25519Signature = Google.Protobuf.ByteString.CopyFrom(cached.Signature),
        };

        var outcome = applier.ApplyCached(bundle);
        LogPolicyOutcome(outcome);
        RecordPolicyAudit(audit, outcome);

        _state.SetPolicy(
            outcome.Status.ToString(),
            outcome.VersionEpoch,
            DateTimeOffset.UtcNow);
        _state.SetActiveAdapters(outcome.EngineOutcome?.AppliedAdapters ?? []);

        if (outcome.Status is PolicyApplyStatus.Applied or PolicyApplyStatus.Exempt)
        {
            _logger.LogInformation(
                "Restored policy {PolicyId} epoch={Epoch} from the offline cache.",
                outcome.PolicyId,
                outcome.VersionEpoch);
        }
    }

    /// <summary>Logs a structured policy outcome at the severity it deserves.</summary>
    private void LogPolicyOutcome(PolicyApplyOutcome outcome)
    {
        switch (outcome.Status)
        {
            case PolicyApplyStatus.Applied:
                _logger.LogInformation(
                    "Policy applied: {PolicyId} epoch={Epoch} adapters=[{Adapters}].",
                    outcome.PolicyId,
                    outcome.VersionEpoch,
                    string.Join(", ", outcome.EngineOutcome?.AppliedAdapters ?? Array.Empty<string>()));
                break;

            case PolicyApplyStatus.Exempt:
                _logger.LogWarning(
                    "Policy {PolicyId} epoch={Epoch}: device is EXEMPT (unrestricted); " +
                    "enforcement skipped.",
                    outcome.PolicyId,
                    outcome.VersionEpoch);
                break;

            case PolicyApplyStatus.Rejected:
                _logger.LogError(
                    "Policy {PolicyId} epoch={Epoch} REJECTED: {Reason}. Keeping previous policy.",
                    outcome.PolicyId,
                    outcome.VersionEpoch,
                    outcome.Error);
                break;

            case PolicyApplyStatus.Malformed:
                _logger.LogError(
                    "Policy {PolicyId} epoch={Epoch} MALFORMED: {Reason}. Keeping previous policy.",
                    outcome.PolicyId,
                    outcome.VersionEpoch,
                    outcome.Error);
                break;

            case PolicyApplyStatus.Failed:
                _logger.LogError(
                    "Policy {PolicyId} epoch={Epoch} FAILED at {Adapter}: {Reason}. " +
                    "Rolled back [{RolledBack}]. Keeping previous policy.",
                    outcome.PolicyId,
                    outcome.VersionEpoch,
                    outcome.EngineOutcome?.FailedAdapter,
                    outcome.Error,
                    string.Join(", ", outcome.EngineOutcome?.RolledBackAdapters ?? Array.Empty<string>()));
                break;
        }
    }

    /// <summary>
    /// Derives the always-allow endpoints from the control-plane address so the
    /// network adapter can never block the agent's own connection.
    /// </summary>
    private static IReadOnlyList<string> ControlPlaneEndpoints(string address)
    {
        if (Uri.TryCreate(address, UriKind.Absolute, out var uri) && !string.IsNullOrEmpty(uri.Host))
        {
            return [uri.IsDefaultPort ? uri.Host : $"{uri.Host}:{uri.Port}"];
        }

        return string.IsNullOrWhiteSpace(address) ? [] : [address.Trim()];
    }

    /// <summary>
    /// Enrolls with the configured token and persists the issued certificate.
    /// Returns null when no token is configured or enrollment was cancelled.
    /// </summary>
    private async Task<EnrollmentResult?> EnrollAsync(
        ITpmProvider tpm,
        AgentTransportOptions transport,
        CertificateStore certificateStore,
        CancellationToken stoppingToken)
    {
        if (string.IsNullOrWhiteSpace(_options.Jti))
        {
            _logger.LogError(
                "No usable device certificate at {Path} and no enrollment token configured. " +
                "Set Agent:Jti (HERTEX_JTI) or issue a recovery token from the admin console.",
                certificateStore.Path);
            return null;
        }

        using var enrollment = new EnrollmentClient(tpm, transport);
        var enrolled = await EnrollWithRetryAsync(enrollment, stoppingToken);
        if (enrolled is null)
        {
            return null;
        }

        try
        {
            certificateStore.SavePem(enrolled.DeviceCertificatePem);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            // Failing to persist is not fatal, but the next restart needs a
            // fresh token again, so make the problem visible.
            _logger.LogWarning(
                ex, "Could not persist the device certificate to {Path}.", certificateStore.Path);
        }

        _logger.LogInformation(
            "Enrollment complete. Initial policy epoch {Epoch}.", enrolled.VersionEpoch);
        return enrolled;
    }

    private async Task<EnrollmentResult?> EnrollWithRetryAsync(
        EnrollmentClient enrollment,
        CancellationToken stoppingToken)
    {
        var delay = TimeSpan.FromSeconds(Math.Max(1, _options.EnrollmentRetrySeconds));

        while (!stoppingToken.IsCancellationRequested)
        {
            try
            {
                return await enrollment.EnrollAsync(
                    _options.OrgId, _options.Jti, _options.KeyName, stoppingToken);
            }
            catch (OperationCanceledException) when (stoppingToken.IsCancellationRequested)
            {
                return null;
            }
            catch (Exception ex)
            {
                _logger.LogWarning(
                    ex,
                    "Enrollment failed; retrying in {Delay}s. Check the control-plane address " +
                    "and that the enrollment token has not expired.",
                    delay.TotalSeconds);
            }

            try
            {
                await Task.Delay(delay, stoppingToken);
            }
            catch (OperationCanceledException)
            {
                return null;
            }
        }

        return null;
    }

    private static string? ReadPemIfPresent(string? path)
    {
        if (string.IsNullOrWhiteSpace(path)) return null;

        try
        {
            return File.Exists(path) ? File.ReadAllText(path) : null;
        }
        catch (IOException)
        {
            return null;
        }
        catch (UnauthorizedAccessException)
        {
            return null;
        }
    }

    /// <summary>
    /// Returns the configured certificate path, or a per-machine default. The
    /// Windows default lives under ProgramData so the service can write it
    /// regardless of where the binaries are installed.
    /// </summary>
    private string ResolveCertificatePath()
    {
        if (!string.IsNullOrWhiteSpace(_options.CertificatePath))
        {
            return _options.CertificatePath;
        }

        var directory = OperatingSystem.IsWindows()
            ? Path.Combine(
                Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData),
                "HertexAgent")
            : AppContext.BaseDirectory;

        return Path.Combine(directory, "device-cert.pem");
    }

    /// <summary>
    /// A stored certificate is reusable only while it is still valid. Once it
    /// has expired the control plane will reject it, so the agent falls back to
    /// token enrollment.
    /// </summary>
    private bool IsUsableCertificate(string pem)
    {
        try
        {
            using var certificate = X509Certificate2.CreateFromPem(pem);
            if (certificate.NotAfter.ToUniversalTime() > DateTime.UtcNow)
            {
                return true;
            }

            _logger.LogWarning(
                "Stored device certificate expired at {NotAfter:u}; falling back to token enrollment.",
                certificate.NotAfter);
            return false;
        }
        catch (Exception ex) when (ex is ArgumentException or System.Security.Cryptography.CryptographicException)
        {
            _logger.LogWarning(ex, "Stored device certificate could not be parsed; falling back to token enrollment.");
            return false;
        }
    }

    /// <summary>Binds the issued certificate to the TPM key for mTLS.</summary>
    private X509Certificate2? AttachCertificate(ITpmProvider tpm, string pem)
    {
        try
        {
            var certificate = tpm.AttachCertificate(_options.KeyName, pem);
            if (certificate.HasPrivateKey)
            {
                return certificate;
            }

            _logger.LogError(
                "Device certificate was not bound to TPM key {KeyName}; the agent cannot authenticate.",
                _options.KeyName);
            certificate.Dispose();
            return null;
        }
        catch (Exception ex) when (ex is TpmException or System.Security.Cryptography.CryptographicException or ArgumentException)
        {
            _logger.LogError(
                ex, "Could not bind the device certificate to TPM key {KeyName}.", _options.KeyName);
            return null;
        }
    }
}
