using System.Collections.ObjectModel;
using EndpointAgent.Core.Tpm;

namespace EndpointAgent.Core.Tpm.Windows;

/// <summary>Configuration for the Windows TPM provider.</summary>
public sealed class WindowsTpmOptions
{
    /// <summary>Default CNG platform TPM provider name.</summary>
    public const string DefaultProviderName = "Microsoft Platform Crypto Provider";

    /// <summary>CNG provider used for persisted TPM keys.</summary>
    public string ProviderName { get; set; } = DefaultProviderName;

    /// <summary>Application NV index used for the policy version epoch.</summary>
    public ulong VersionEpochNvIndex { get; set; } = VersionEpochStore.DefaultNvIndex;

    /// <summary>Owner-hierarchy password used when defining the NV index.</summary>
    public byte[] OwnerAuthValue { get; set; } = Array.Empty<byte>();

    /// <summary>Password used to authorize access to the NV index.</summary>
    public byte[] IndexAuthValue { get; set; } = Array.Empty<byte>();

    /// <summary>Credential-activation handles keyed by attestation-key name.</summary>
    public IReadOnlyDictionary<string, TpmActivationHandle> ActivationHandles { get; set; } =
        new ReadOnlyDictionary<string, TpmActivationHandle>(
            new Dictionary<string, TpmActivationHandle>(StringComparer.Ordinal));
}
