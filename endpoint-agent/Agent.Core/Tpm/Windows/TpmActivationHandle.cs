namespace EndpointAgent.Core.Tpm.Windows;

/// <summary>Deployment configuration for a TPM credential-activation pair.</summary>
public sealed class TpmActivationHandle
{
    private readonly byte[] _activateAuthValue;
    private readonly byte[] _endorsementAuthValue;

    /// <summary>Creates an immutable activation-handle configuration.</summary>
    public TpmActivationHandle(
        uint activateHandle,
        uint endorsementKeyHandle,
        byte[] activateAuthValue,
        byte[] endorsementAuthValue)
    {
        ArgumentNullException.ThrowIfNull(activateAuthValue);
        ArgumentNullException.ThrowIfNull(endorsementAuthValue);

        ActivateHandle = activateHandle;
        EndorsementKeyHandle = endorsementKeyHandle;
        _activateAuthValue = activateAuthValue.ToArray();
        _endorsementAuthValue = endorsementAuthValue.ToArray();
    }

    /// <summary>TPM handle of the credential's activation key.</summary>
    public uint ActivateHandle { get; }

    /// <summary>TPM handle of the endorsement key.</summary>
    public uint EndorsementKeyHandle { get; }

    /// <summary>Password authorization for the activation key.</summary>
    public byte[] ActivateAuthValue => _activateAuthValue.ToArray();

    /// <summary>Password authorization for the endorsement key.</summary>
    public byte[] EndorsementAuthValue => _endorsementAuthValue.ToArray();
}
