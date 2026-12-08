using EndpointAgent.Core.Tpm;

namespace Agent.Tests;

public sealed class TpmProviderFactoryTests
{
    [Fact]
    public void Create_WhenHardwareDisabled_UsesSimulator()
    {
        using var selection = TpmProviderFactory.Create(useHardwareTpm: false);

        Assert.Equal(TpmBackend.Simulated, selection.Backend);
        Assert.IsType<SimulatedTpmProvider>(selection.Provider);
        Assert.False(selection.FellBack);
    }

    [Fact]
    public void Create_WhenHardwareRequestedOffWindows_FallsBackWithReason()
    {
        using var selection = TpmProviderFactory.Create(
            useHardwareTpm: true,
            isWindows: () => false);

        Assert.Equal(TpmBackend.Simulated, selection.Backend);
        Assert.IsType<SimulatedTpmProvider>(selection.Provider);
        Assert.True(selection.FellBack);
        Assert.Contains("Windows", selection.FallbackReason);
    }

    [Fact]
    public void Create_WhenHardwareAvailable_UsesHardwareProvider()
    {
        var hardware = new FakeTpmProvider();

        using var selection = TpmProviderFactory.Create(
            useHardwareTpm: true,
            hardwareFactory: () => hardware,
            isWindows: () => true);

        Assert.Equal(TpmBackend.Windows, selection.Backend);
        Assert.Same(hardware, selection.Provider);
        Assert.False(selection.FellBack);
    }

    [Fact]
    public void Create_WhenNoTpmDetected_FallsBackWithReason()
    {
        using var selection = TpmProviderFactory.Create(
            useHardwareTpm: true,
            hardwareFactory: () => null,
            isWindows: () => true);

        Assert.Equal(TpmBackend.Simulated, selection.Backend);
        Assert.True(selection.FellBack);
        Assert.Contains("no TPM 2.0", selection.FallbackReason);
    }

    [Fact]
    public void Create_WhenHardwareInitThrows_FallsBackWithReason()
    {
        using var selection = TpmProviderFactory.Create(
            useHardwareTpm: true,
            hardwareFactory: () => throw new InvalidOperationException("provider missing"),
            isWindows: () => true);

        Assert.Equal(TpmBackend.Simulated, selection.Backend);
        Assert.True(selection.FellBack);
        Assert.Contains("provider missing", selection.FallbackReason);
    }

    [Fact]
    public void Dispose_ReleasesSelectedProvider()
    {
        var hardware = new FakeTpmProvider();
        var selection = TpmProviderFactory.Create(
            useHardwareTpm: true,
            hardwareFactory: () => hardware,
            isWindows: () => true);

        selection.Dispose();

        Assert.True(hardware.Disposed);
    }

    private sealed class FakeTpmProvider : ITpmProvider, IDisposable
    {
        public bool Disposed { get; private set; }

        public void Dispose() => Disposed = true;

        public ulong ReadNvIndex(ulong index) => 0;

        public bool TryWriteNvIndexIfGreater(ulong index, ulong value) => true;

        public TpmKeyReference GenerateEcdsaP256Key(string keyName) => throw new NotSupportedException();

        public TpmKeyReference GetEcdsaP256Key(string keyName) => throw new NotSupportedException();

        public CredentialActivationResult ActivateCredential(CredentialActivationRequest request) =>
            throw new NotSupportedException();

        public byte[] CreateCertificateSigningRequest(string keyName, string commonName) =>
            throw new NotSupportedException();

        public System.Security.Cryptography.X509Certificates.X509Certificate2 AttachCertificate(
            string keyName,
            string certificatePem) => throw new NotSupportedException();
    }
}
