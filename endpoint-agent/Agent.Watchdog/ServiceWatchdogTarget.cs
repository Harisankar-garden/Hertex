using System.ComponentModel;
using System.ServiceProcess;
using EndpointAgent.Core.Watchdog;

namespace EndpointAgent.Watchdog;

/// <summary>
/// The real watchdog target: the supervised SCM service, the heartbeat file the
/// service writes, and the integrity manifest the installer pinned.
///
/// The watchdog reads only. It never inspects or mutates the agent's
/// configuration, so a compromise of the main service cannot use the watchdog
/// to gain privileges.
/// </summary>
public sealed class ServiceWatchdogTarget : IWatchdogTarget, IIntegritySource
{
    private readonly string _serviceName;
    private readonly string _installDirectory;
    private readonly string _manifestPath;
    private readonly string _heartbeatPath;

    /// <summary>Creates the target for a service in an install directory.</summary>
    public ServiceWatchdogTarget(string serviceName, string installDirectory)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(serviceName);
        ArgumentException.ThrowIfNullOrWhiteSpace(installDirectory);

        _serviceName = serviceName;
        _installDirectory = installDirectory;
        _manifestPath = Path.Combine(installDirectory, IntegrityManifest.FileName);
        _heartbeatPath = Path.Combine(installDirectory, AgentHeartbeat.FileName);
    }

    /// <inheritdoc />
    public bool IsRunning
    {
        get
        {
            if (!OperatingSystem.IsWindows()) return false;

            try
            {
                using var controller = new ServiceController(_serviceName);
                return controller.Status
                    is ServiceControllerStatus.Running
                    or ServiceControllerStatus.StartPending;
            }
            catch (InvalidOperationException)
            {
                // The service is not registered.
                return false;
            }
            catch (Win32Exception)
            {
                // SCM refused the query; treat the service as not running so
                // the monitor reports it.
                return false;
            }
        }
    }

    /// <inheritdoc />
    public DateTime? LastHeartbeat
    {
        get
        {
            var heartbeat = AgentHeartbeatFile.TryRead(_heartbeatPath);
            return heartbeat?.WrittenAtUtc.UtcDateTime;
        }
    }

    /// <summary>
    /// Verifies the installed binaries against the hashes the installer pinned.
    /// A missing or malformed manifest is reported as a finding: the watchdog
    /// must never conclude "everything is fine" because it could not check.
    /// </summary>
    public IReadOnlyList<IntegrityFinding> CheckIntegrity()
    {
        var manifest = IntegrityManifest.TryLoad(_manifestPath);
        if (manifest is null)
        {
            return
            [
                new IntegrityFinding(
                    IntegrityManifest.FileName,
                    IntegrityProblem.ManifestUnusable,
                    null,
                    null,
                    $"The integrity manifest '{IntegrityManifest.FileName}' is missing or unreadable, " +
                    "so the installed binaries cannot be verified."),
            ];
        }

        return BinaryIntegrityVerifier.Verify(manifest, _installDirectory);
    }
}
