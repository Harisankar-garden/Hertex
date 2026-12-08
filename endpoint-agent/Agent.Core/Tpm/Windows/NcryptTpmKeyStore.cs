namespace EndpointAgent.Core.Tpm.Windows;

/// <summary>Compatibility name for the Windows CNG TPM key store.</summary>
public sealed class NcryptTpmKeyStore : WindowsNcryptTpmKeyStore
{
    /// <summary>Creates a key store for the specified platform TPM provider.</summary>
    public NcryptTpmKeyStore(string providerName = DefaultProviderName)
        : base(providerName)
    {
    }
}
