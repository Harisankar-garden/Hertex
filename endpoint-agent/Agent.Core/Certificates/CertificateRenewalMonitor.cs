using System.Security.Cryptography.X509Certificates;

namespace EndpointAgent.Core.Certificates;

/// <summary>
/// Monitors the device certificate lifetime and triggers renewal when 70% of
/// the validity period has elapsed. The renewal callback is responsible for
/// obtaining a new enrollment token and re-enrolling.
/// </summary>
public sealed class CertificateRenewalMonitor : IDisposable
{
    /// <summary>Fraction of certificate lifetime at which renewal is triggered.</summary>
    public const double RenewalThreshold = 0.70;

    private readonly Func<Task>? _renewalCallback;
    private readonly TimeSpan _checkInterval;
    private CancellationTokenSource? _cts;
    private Task? _monitorTask;
    private X509Certificate2? _currentCert;
    private bool _disposed;
    private bool _renewalInProgress;

    public CertificateRenewalMonitor(
        Func<Task>? renewalCallback = null,
        TimeSpan? checkInterval = null)
    {
        _renewalCallback = renewalCallback;
        _checkInterval = checkInterval ?? TimeSpan.FromMinutes(5);
    }

    /// <summary>The certificate currently being monitored.</summary>
    public X509Certificate2? CurrentCertificate => _currentCert;

    /// <summary>Whether a renewal is currently in progress.</summary>
    public bool RenewalInProgress => _renewalInProgress;

    /// <summary>
    /// Sets the certificate to monitor. Computes the renewal time as
    /// NotBefore + 70% × (NotAfter − NotBefore).
    /// </summary>
    public void SetCertificate(X509Certificate2 certificate)
    {
        ArgumentNullException.ThrowIfNull(certificate);
        _currentCert = certificate;
    }

    /// <summary>
    /// Computes the UTC time at which renewal should be triggered for the
    /// given certificate.
    /// </summary>
    public static DateTime ComputeRenewalTime(X509Certificate2 certificate)
    {
        ArgumentNullException.ThrowIfNull(certificate);
        var lifetime = certificate.NotAfter.ToUniversalTime() - certificate.NotBefore.ToUniversalTime();
        return certificate.NotBefore.ToUniversalTime() + TimeSpan.FromTicks((long)(lifetime.Ticks * RenewalThreshold));
    }

    /// <summary>Returns true when the certificate has passed the renewal threshold.</summary>
    public bool IsRenewalDue(DateTime utcNow)
    {
        if (_currentCert is null) return false;
        return utcNow >= ComputeRenewalTime(_currentCert);
    }

    /// <summary>Starts the background monitoring loop.</summary>
    public void Start()
    {
        ObjectDisposedException.ThrowIf(_disposed, this);
        if (_monitorTask is not null) return;

        _cts = new CancellationTokenSource();
        _monitorTask = MonitorLoopAsync(_cts.Token);
    }

    /// <summary>Stops the monitoring loop.</summary>
    public async Task StopAsync()
    {
        if (_cts is null) return;
        await _cts.CancelAsync();
        if (_monitorTask is not null)
        {
            try { await _monitorTask; }
            catch (OperationCanceledException) { }
        }
    }

    private async Task MonitorLoopAsync(CancellationToken ct)
    {
        while (!ct.IsCancellationRequested)
        {
            try
            {
                await Task.Delay(_checkInterval, ct);
            }
            catch (OperationCanceledException) { break; }

            if (_currentCert is null || _renewalInProgress || _renewalCallback is null)
                continue;

            if (IsRenewalDue(DateTime.UtcNow))
            {
                _renewalInProgress = true;
                try
                {
                    await _renewalCallback();
                }
                catch (Exception)
                {
                    // Renewal failed; will retry on next check interval.
                }
                finally
                {
                    _renewalInProgress = false;
                }
            }
        }
    }

    public void Dispose()
    {
        if (_disposed) return;
        _disposed = true;
        _cts?.Cancel();
        _cts?.Dispose();
    }
}
