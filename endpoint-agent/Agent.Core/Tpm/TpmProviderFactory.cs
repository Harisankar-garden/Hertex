namespace EndpointAgent.Core.Tpm;

/// <summary>Which TPM implementation backs the agent identity.</summary>
public enum TpmBackend
{
    /// <summary>In-process software keys, used off Windows and for tests.</summary>
    Simulated,

    /// <summary>Non-exportable keys held by the Windows TPM (CNG/TBS).</summary>
    Windows,
}

/// <summary>
/// The chosen TPM provider plus why a fallback happened. The selection owns the
/// provider and disposes it; ownership can be transferred by leaving the
/// selection undisposed once the provider is adopted by the service.
/// </summary>
public sealed class TpmProviderSelection : IDisposable
{
    public TpmProviderSelection(ITpmProvider provider, TpmBackend backend, string? fallbackReason = null)
    {
        Provider = provider ?? throw new ArgumentNullException(nameof(provider));
        Backend = backend;
        FallbackReason = fallbackReason;
    }

    /// <summary>The provider the service should use.</summary>
    public ITpmProvider Provider { get; }

    /// <summary>Which implementation was selected.</summary>
    public TpmBackend Backend { get; }

    /// <summary>
    /// Set when hardware was requested but the simulator was used instead. A
    /// non-null reason must be logged loudly by the caller.
    /// </summary>
    public string? FallbackReason { get; }

    /// <summary>True when the requested hardware TPM was not available.</summary>
    public bool FellBack => FallbackReason is not null;

    public void Dispose()
    {
        if (Provider is IDisposable disposable)
        {
            disposable.Dispose();
        }
    }
}

/// <summary>
/// Chooses the TPM provider for a host. Hardware TPMs are Windows-only, so the
/// agent keeps the simulator elsewhere and falls back with a visible reason when
/// the feature is enabled but no TPM 2.0 device is present.
/// </summary>
public static class TpmProviderFactory
{
    /// <summary>
    /// Creates the provider for this host.
    /// </summary>
    /// <param name="useHardwareTpm">
    /// True when the operator asked for the Windows TPM. Off Windows this still
    /// yields the simulator with a fallback reason.
    /// </param>
    /// <param name="hardwareFactory">
    /// Creates the Windows provider or returns <see langword="null"/> when no
    /// TPM 2.0 device is available. Overridable for tests.
    /// </param>
    /// <param name="isWindows">Platform probe, overridable for tests.</param>
    public static TpmProviderSelection Create(
        bool useHardwareTpm,
        Func<ITpmProvider?>? hardwareFactory = null,
        Func<bool>? isWindows = null)
    {
        isWindows ??= OperatingSystem.IsWindows;
        hardwareFactory ??= CreateWindowsProvider;

        if (!useHardwareTpm)
        {
            return new TpmProviderSelection(new SimulatedTpmProvider(), TpmBackend.Simulated);
        }

        if (!isWindows())
        {
            return new TpmProviderSelection(
                new SimulatedTpmProvider(),
                TpmBackend.Simulated,
                "hardware TPM keys are only supported on Windows");
        }

        try
        {
            var hardware = hardwareFactory();
            if (hardware is null)
            {
                return new TpmProviderSelection(
                    new SimulatedTpmProvider(),
                    TpmBackend.Simulated,
                    "no TPM 2.0 device was detected");
            }

            return new TpmProviderSelection(hardware, TpmBackend.Windows);
        }
        catch (Exception exception)
        {
            return new TpmProviderSelection(
                new SimulatedTpmProvider(),
                TpmBackend.Simulated,
                $"TPM initialisation failed: {exception.Message}");
        }
    }

    private static ITpmProvider? CreateWindowsProvider()
    {
        if (!Windows.TbsTpmClient.IsTpmAvailable())
        {
            return null;
        }

        return new Windows.WindowsTpmProvider();
    }
}
