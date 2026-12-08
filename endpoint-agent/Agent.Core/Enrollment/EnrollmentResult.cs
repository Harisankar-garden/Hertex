namespace EndpointAgent.Core.Enrollment;

/// <summary>Result of a successful device enrollment.</summary>
public sealed class EnrollmentResult
{
    public EnrollmentResult(
        string deviceCertificatePem,
        string enrollmentToken,
        ulong versionEpoch)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(deviceCertificatePem);
        DeviceCertificatePem = deviceCertificatePem;
        EnrollmentToken = enrollmentToken ?? string.Empty;
        VersionEpoch = versionEpoch;
    }

    /// <summary>PEM-encoded device mTLS certificate issued by the org CA.</summary>
    public string DeviceCertificatePem { get; }

    /// <summary>Opaque enrollment token returned by the server (for audit).</summary>
    public string EnrollmentToken { get; }

    /// <summary>Initial policy version epoch assigned at enrollment.</summary>
    public ulong VersionEpoch { get; }
}
