namespace EndpointAgent.Core.Tpm;

/// <summary>Stable TPM wrapper error categories.</summary>
public enum TpmErrorCode
{
    InvalidArgument,
    NotSupported,
    NotFound,
    ExportForbidden,
    CredentialActivationFailed,
    VersionRollback,
    NvUnavailable,
    NativeFailure
}

/// <summary>Exception raised by the TPM abstraction.</summary>
public class TpmException : Exception
{
    public TpmException(TpmErrorCode code, string message)
        : base(message)
    {
        Code = code;
    }

    public TpmException(TpmErrorCode code, string message, Exception innerException)
        : base(message, innerException)
    {
        Code = code;
    }

    /// <summary>Machine-readable error category.</summary>
    public TpmErrorCode Code { get; }
}

/// <summary>Raised when an attempted policy epoch would roll the TPM state back.</summary>
public sealed class VersionRollbackException : TpmException
{
    public VersionRollbackException(ulong storedEpoch, ulong attemptedEpoch)
        : base(
            TpmErrorCode.VersionRollback,
            $"TPM version epoch rollback rejected: stored={storedEpoch}, attempted={attemptedEpoch}.")
    {
        StoredEpoch = storedEpoch;
        AttemptedEpoch = attemptedEpoch;
    }

    /// <summary>The current, trusted epoch.</summary>
    public ulong StoredEpoch { get; }

    /// <summary>The rejected epoch.</summary>
    public ulong AttemptedEpoch { get; }
}
