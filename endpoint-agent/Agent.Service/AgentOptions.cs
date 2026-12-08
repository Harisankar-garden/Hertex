namespace EndpointAgent.Service;

/// <summary>
/// Runtime configuration for the endpoint agent service.
///
/// Values are read from, in order of increasing precedence:
///   1. <c>appsettings.json</c> next to the executable (<c>Agent</c> section).
///   2. Legacy <c>ENDPOINT_*</c> environment variables.
///   3. <c>HERTEX_*</c> environment variables (preferred; see <see cref="ApplyEnvironment"/>).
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
    /// <c>%ProgramData%\HertexAgent\device-cert.pem</c> on Windows and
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
    /// Applies environment overrides on top of the JSON configuration. The
    /// <c>HERTEX_*</c> names are preferred; the older <c>ENDPOINT_*</c> names
    /// keep working so existing installs and scripts do not break. This lets
    /// the installer avoid writing secrets to disk.
    /// </summary>
    public void ApplyEnvironment()
    {
        ControlPlaneAddress = ReadString("HERTEX_CP_ADDRESS", "ENDPOINT_CP_ADDRESS") ?? ControlPlaneAddress;
        OrgId = ReadString("HERTEX_ORG_ID", "ENDPOINT_ORG_ID") ?? OrgId;
        Jti = ReadString("HERTEX_JTI", "ENDPOINT_JTI") ?? Jti;
        KeyName = ReadString("HERTEX_KEY_NAME", "ENDPOINT_KEY_NAME") ?? KeyName;
        ServerCaPath = ReadString("HERTEX_SERVER_CA", "ENDPOINT_SERVER_CA") ?? ServerCaPath;
        CertificatePath = ReadString("HERTEX_CERTIFICATE_PATH", "ENDPOINT_CERTIFICATE_PATH") ?? CertificatePath;
        PolicySigningPublicKey = ReadString("HERTEX_POLICY_PUBLIC_KEY", "ENDPOINT_POLICY_PUBLIC_KEY") ?? PolicySigningPublicKey;

        var insecure = ReadString("HERTEX_ALLOW_INSECURE", "ENDPOINT_ALLOW_INSECURE");
        if (insecure is not null)
            AllowInsecure = insecure is "1" or "true" or "TRUE" or "True";

        var hardwareTpm = ReadString("HERTEX_USE_HARDWARE_TPM", "ENDPOINT_USE_HARDWARE_TPM");
        if (hardwareTpm is not null)
            UseHardwareTpm = hardwareTpm is "1" or "true" or "TRUE" or "True";

        var retry = ReadString("HERTEX_ENROLL_RETRY_SECONDS", "ENDPOINT_ENROLL_RETRY_SECONDS");
        if (int.TryParse(retry, out var seconds) && seconds > 0)
            EnrollmentRetrySeconds = seconds;
    }

    private static string? ReadString(params string[] names)
    {
        foreach (var name in names)
        {
            var value = Environment.GetEnvironmentVariable(name);
            if (!string.IsNullOrWhiteSpace(value))
            {
                return value.Trim();
            }
        }

        return null;
    }
}
