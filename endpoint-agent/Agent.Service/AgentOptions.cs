namespace EndpointAgent.Service;

/// <summary>
/// Runtime configuration for the endpoint agent service.
///
/// Values are read from, in order of increasing precedence:
///   1. <c>appsettings.json</c> next to the executable (<c>Agent</c> section).
///   2. <c>ENDPOINT_*</c> environment variables (see <see cref="ApplyEnvironment"/>).
/// </summary>
public sealed class AgentOptions
{
    /// <summary>Control-plane gRPC endpoint, e.g. <c>https://cp.example.com:443</c>.</summary>
    public string ControlPlaneAddress { get; set; } = "https://localhost:50051";

    /// <summary>Organisation UUID the device enrolls into.</summary>
    public string OrgId { get; set; } = string.Empty;

    /// <summary>Single-use enrollment token (JTI) issued by the admin API.</summary>
    public string Jti { get; set; } = string.Empty;

    /// <summary>TPM key name used for the device identity key.</summary>
    public string KeyName { get; set; } = "device-identity";

    /// <summary>
    /// Use the hardware TPM for the device identity key instead of the
    /// in-process simulator. When unset the agent enables it on Windows and
    /// uses the simulator everywhere else.
    /// </summary>
    public bool? UseHardwareTpm { get; set; }

    /// <summary>
    /// Effective hardware-TPM preference. Hardware keys are Windows-only, so
    /// the default is true on Windows and false elsewhere.
    /// </summary>
    public bool UseHardwareTpmOrDefault => UseHardwareTpm ?? OperatingSystem.IsWindows();

    /// <summary>Skip server certificate validation (development only).</summary>
    public bool AllowInsecure { get; set; }

    /// <summary>Optional PEM file containing the control-plane CA chain.</summary>
    public string? ServerCaPath { get; set; }

    /// <summary>
    /// Organisation Ed25519 policy-signing public key (hex, base64, or PEM).
    /// Required unless <see cref="AllowInsecure"/> is set, in which case
    /// signature verification is disabled with a loud warning.
    /// </summary>
    public string PolicySigningPublicKey { get; set; } = string.Empty;

    /// <summary>Delay between enrollment retries while the control plane is unreachable.</summary>
    public int EnrollmentRetrySeconds { get; set; } = 30;

    /// <summary>
    /// Path of the persisted device certificate. When empty the agent uses
    /// <c>%ProgramData%\EndpointSecurityAgent\device-cert.pem</c> on Windows and
    /// the executable directory elsewhere. A stored certificate removes the
    /// need for a single-use token after the first enrollment.
    /// </summary>
    public string? CertificatePath { get; set; }

    /// <summary>
    /// True when the organisation is known. Enrollment additionally needs a
    /// single-use token; after the first run the stored certificate is enough.
    /// </summary>
    public bool IsConfigured => !string.IsNullOrWhiteSpace(OrgId);

    /// <summary>
    /// Applies the legacy <c>ENDPOINT_*</c> environment variables on top of the
    /// JSON configuration. This keeps the documented dev workflow working and
    /// lets the installer avoid writing secrets to disk.
    /// </summary>
    public void ApplyEnvironment()
    {
        ControlPlaneAddress = ReadString("ENDPOINT_CP_ADDRESS") ?? ControlPlaneAddress;
        OrgId = ReadString("ENDPOINT_ORG_ID") ?? OrgId;
        Jti = ReadString("ENDPOINT_JTI") ?? Jti;
        KeyName = ReadString("ENDPOINT_KEY_NAME") ?? KeyName;
        ServerCaPath = ReadString("ENDPOINT_SERVER_CA") ?? ServerCaPath;
        CertificatePath = ReadString("ENDPOINT_CERTIFICATE_PATH") ?? CertificatePath;
        PolicySigningPublicKey = ReadString("ENDPOINT_POLICY_PUBLIC_KEY") ?? PolicySigningPublicKey;

        var insecure = ReadString("ENDPOINT_ALLOW_INSECURE");
        if (insecure is not null)
            AllowInsecure = insecure is "1" or "true" or "TRUE" or "True";

        var hardwareTpm = ReadString("ENDPOINT_USE_HARDWARE_TPM");
        if (hardwareTpm is not null)
            UseHardwareTpm = hardwareTpm is "1" or "true" or "TRUE" or "True";

        var retry = ReadString("ENDPOINT_ENROLL_RETRY_SECONDS");
        if (int.TryParse(retry, out var seconds) && seconds > 0)
            EnrollmentRetrySeconds = seconds;
    }

    private static string? ReadString(string name)
    {
        var value = Environment.GetEnvironmentVariable(name);
        return string.IsNullOrWhiteSpace(value) ? null : value.Trim();
    }
}
