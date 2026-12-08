using System.Globalization;
using System.Text;
using System.Text.Json;

namespace EndpointAgent.Core.Enforcement;

/// <summary>
/// The Windows constants and tools the application-control engine uses.
///
/// Every value is reproduced here so the adapter does not need the Windows
/// SDK to compile. The <c>AppControlNativeTests</c> test pins the values, so
/// a typo cannot slip into production unnoticed.
/// </summary>
internal static class AppControlNative
{
    /// <summary>
    /// The identifier of the policy the agent owns. It is stable across
    /// releases, because the operating system uses it to recognise the
    /// agent's policy when it is updated or removed.
    /// </summary>
    public static readonly Guid ProductPolicyId = new("8f4b6a21-7c3d-4e59-9a02-5d6e7f801234");

    /// <summary>The tool that installs and removes Code Integrity policies.</summary>
    public const string CiToolFileName = "CiTool.exe";

    /// <summary>
    /// The PowerShell cmdlet that compiles a CI policy XML into the binary
    /// policy the operating system installs.
    /// </summary>
    public const string CompileCommandlet = "ConvertFrom-CIPolicy";

    /// <summary>The directory below ProgramData that holds the agent's policies.</summary>
    public const string PolicyDirectoryName = "HertexAgent\\wdac";

    /// <summary>The timestamp server used when the policy is signed.</summary>
    public const string TimestampServer = "http://timestamp.digicert.com";

    /// <summary>
    /// How many compiled policies are kept on disk. The previous policy is
    /// needed to restore the machine when the install fails, so a few are
    /// kept; the rest is removed so the directory cannot grow without bound.
    /// </summary>
    public const int RetainedPolicyFiles = 3;
}

/// <summary>
/// The native application-control engine.
///
/// Every call into the operating system lives here: the adapter above it only
/// deals with the abstract engine contract. The engine drives the Windows
/// Code Integrity tooling - <c>CiTool.exe</c> installs and removes the
/// compiled policy, and the <c>ConvertFrom-CIPolicy</c> cmdlet compiles the
/// XML the planner produced.
///
/// The engine degrades gracefully off Windows: it reports that it is not
/// available instead of throwing at construction time, so the agent can run
/// on a development machine and in the test suite.
/// </summary>
internal sealed class NativeAppControlEngine : IAppControlEngine
{
    private readonly string? _signingCertificateThumbprint;
    private readonly string _policyDirectory;
    private readonly string? _timestampServer;

    /// <summary>
    /// Creates the engine.
    /// </summary>
    /// <param name="signingCertificateThumbprint">
    /// The thumbprint of the certificate the policy is signed with. When it is
    /// not set, the engine looks for a code-signing certificate with a
    /// private key in the local machine store.
    /// </param>
    /// <param name="policyDirectory">
    /// The directory the compiled policies are written to. Defaults to
    /// <c>%ProgramData%\HertexAgent\wdac</c>.
    /// </param>
    /// <param name="timestampServer">
    /// The RFC 3161 timestamp server used when signing. When null, the
    /// <c>HERTEX_WDAC_TIMESTAMP_SERVER</c> environment variable is used; if
    /// that is unset the default URL applies, and if it is set to an empty
    /// string timestamping is disabled so an air-gapped endpoint can sign
    /// offline.
    /// </param>
    public NativeAppControlEngine(
        string? signingCertificateThumbprint = null,
        string? policyDirectory = null,
        string? timestampServer = null)
    {
        _signingCertificateThumbprint = signingCertificateThumbprint;
        _policyDirectory = string.IsNullOrWhiteSpace(policyDirectory)
            ? DefaultPolicyDirectory()
            : policyDirectory!;
        _timestampServer = timestampServer ?? ConfiguredTimestampServer();
    }

    /// <summary>
    /// Resolves the timestamp server without requiring network access.
    /// An explicitly empty <c>HERTEX_WDAC_TIMESTAMP_SERVER</c> disables
    /// timestamping, which is what an air-gapped endpoint needs.
    /// </summary>
    private static string? ConfiguredTimestampServer()
    {
        var configured = Environment.GetEnvironmentVariable("HERTEX_WDAC_TIMESTAMP_SERVER");
        if (configured is null)
        {
            return AppControlNative.TimestampServer;
        }

        var trimmed = configured.Trim();
        return trimmed.Length == 0 ? null : trimmed;
    }

    /// <inheritdoc />
    public bool IsAvailable => OperatingSystem.IsWindows() && CiToolPath() is not null;

    /// <inheritdoc />
    public string? UnavailableReason
    {
        get
        {
            if (!OperatingSystem.IsWindows())
            {
                return "Windows Defender Application Control is only available on Windows";
            }

            var path = CiToolPath();
            return path is null
                ? $"{AppControlNative.CiToolFileName} was not found at {ExpectedCiToolPath()}"
                : null;
        }
    }

    /// <inheritdoc />
    public void ValidatePolicy(string policyXml)
    {
        ArgumentNullException.ThrowIfNull(policyXml);
        EnsureWindows();

        // The candidate policy is compiled in a throw-away directory. The
        // operating system is asked whether it accepts the policy, but no
        // policy is installed and nothing outside the temporary directory is
        // touched.
        var directory = Path.Combine(
            Path.GetTempPath(),
            "endpoint-agent-wdac-" + Guid.NewGuid().ToString("N"));

        Directory.CreateDirectory(directory);
        try
        {
            var xmlPath = Path.Combine(directory, "policy.xml");
            var binaryPath = Path.Combine(directory, "policy.cip");

            File.WriteAllText(xmlPath, policyXml, new UTF8Encoding(false));
            CompileToBinary(xmlPath, binaryPath);
        }
        finally
        {
            TryDeleteDirectory(directory);
        }
    }

    /// <inheritdoc />
    public AppControlPolicySnapshot ApplyPolicy(string policyXml, string policyName)
    {
        ArgumentNullException.ThrowIfNull(policyXml);
        ArgumentNullException.ThrowIfNull(policyName);
        EnsureWindows();

        var directory = EnsurePolicyDirectory();
        var stamp = DateTime.UtcNow.ToString("yyyyMMdd-HHmmss", CultureInfo.InvariantCulture);
        var xmlPath = Path.Combine(directory, $"policy-{stamp}.xml");
        var binaryPath = Path.Combine(directory, $"policy-{stamp}.cip");

        File.WriteAllText(xmlPath, policyXml, new UTF8Encoding(false));
        CompileToBinary(xmlPath, binaryPath);
        SignPolicy(binaryPath);

        RunCiTool("--update-policy", binaryPath);

        TrimOldPolicies(directory);

        return new AppControlPolicySnapshot(
            AppControlNative.ProductPolicyId,
            policyName,
            policyXml,
            binaryPath);
    }

    /// <inheritdoc />
    public AppControlPolicySnapshot? QueryCurrentPolicy()
    {
        EnsureWindows();

        var (exitCode, standardOutput, standardError) = RunCiTool("--list-policies");
        if (exitCode != 0)
        {
            throw new InvalidOperationException(
                $"{AppControlNative.CiToolFileName} --list-policies failed with exit code {exitCode}: {standardError.Trim()}");
        }

        return FindProductPolicy(standardOutput);
    }

    /// <inheritdoc />
    public void RemovePolicy(Guid policyId)
    {
        EnsureWindows();

        // Removing a policy that is not installed is not an error for
        // CiTool, so the rollback stays idempotent.
        RunCiTool("--remove-policy", policyId.ToString("B"));
    }

    /// <inheritdoc />
    public void RestorePolicy(AppControlPolicySnapshot snapshot)
    {
        ArgumentNullException.ThrowIfNull(snapshot);
        EnsureWindows();

        if (!string.IsNullOrWhiteSpace(snapshot.Xml))
        {
            ApplyPolicy(snapshot.Xml, snapshot.DisplayName);
            return;
        }

        if (!string.IsNullOrWhiteSpace(snapshot.SourcePath) && File.Exists(snapshot.SourcePath))
        {
            RunCiTool("--update-policy", snapshot.SourcePath!);
            return;
        }

        throw new InvalidOperationException(
            "The captured policy can no longer be restored: neither its XML nor its compiled file is available.");
    }

    /// <inheritdoc />
    public void Dispose()
    {
        // The engine owns no handle that has to be released.
    }

    /// <summary>
    /// Compiles the CI policy XML into the binary policy the operating system
    /// installs.
    /// </summary>
    /// <param name="xmlPath">The path of the policy XML.</param>
    /// <param name="binaryPath">The path the binary policy is written to.</param>
    private static void CompileToBinary(string xmlPath, string binaryPath)
    {
        // The script text is constant. The paths are handed to PowerShell as
        // environment variables, so they are never parsed as script.
        const string script =
            "$ErrorActionPreference = 'Stop'; " +
            "ConvertFrom-CIPolicy -XmlFilePath $env:HERTEX_WDAC_XML " +
            "-BinaryFilePath $env:HERTEX_WDAC_BINARY | Out-Null";

        RunPowerShellOrThrow(
            script,
            "the policy could not be compiled",
            new Dictionary<string, string>(StringComparer.Ordinal)
            {
                ["HERTEX_WDAC_XML"] = xmlPath,
                ["HERTEX_WDAC_BINARY"] = binaryPath,
            });
    }

    /// <summary>
    /// Signs the compiled policy. A Code Integrity policy is only accepted by
    /// the operating system when it carries a valid signature.
    /// </summary>
    /// <param name="binaryPath">The path of the compiled policy.</param>
    private void SignPolicy(string binaryPath)
    {
        var thumbprint = RequireThumbprint(
            ResolveSigningCertificate(),
            "The policy signing certificate thumbprint");

        // Constant script, data passed through the environment. The certificate
        // path is built at run time from a validated hexadecimal thumbprint.
        // Timestamping is omitted entirely when it is disabled, so an
        // air-gapped endpoint never waits on an unreachable server.
        var timestamp = _timestampServer;
        var script =
            "$ErrorActionPreference = 'Stop'; " +
            "$cert = Get-ChildItem -Path ('Cert:\\LocalMachine\\My\\' + $env:HERTEX_WDAC_THUMBPRINT); " +
            "if (-not $cert) { throw 'The policy signing certificate was not found in the local machine store.' }; " +
            "$signature = Set-AuthenticodeSignature -FilePath $env:HERTEX_WDAC_BINARY -Certificate $cert " +
            "-HashAlgorithm SHA256" +
            (timestamp is null ? string.Empty : " -TimestampServer $env:HERTEX_WDAC_TIMESTAMP") +
            "; " +
            "if ($signature.Status -ne 'Valid') { throw ('The policy could not be signed: ' + $signature.StatusMessage) }";

        var environment = new Dictionary<string, string>(StringComparer.Ordinal)
        {
            ["HERTEX_WDAC_THUMBPRINT"] = thumbprint,
            ["HERTEX_WDAC_BINARY"] = binaryPath,
        };
        if (timestamp is not null)
        {
            environment["HERTEX_WDAC_TIMESTAMP"] = timestamp;
        }

        RunPowerShellOrThrow(script, "the policy could not be signed", environment);
    }

    /// <summary>
    /// Returns the thumbprint of the certificate the policy is signed with.
    /// </summary>
    private string ResolveSigningCertificate()
    {
        if (!string.IsNullOrWhiteSpace(_signingCertificateThumbprint))
        {
            return _signingCertificateThumbprint!.Trim();
        }

        const string script =
            "$ErrorActionPreference = 'Stop'; " +
            "$cert = Get-ChildItem -Path Cert:\\LocalMachine\\My | " +
            "Where-Object { $_.HasPrivateKey -and " +
            "$_.EnhancedKeyUsageList.ObjectId.Value -contains '1.3.6.1.5.5.7.3.3' } | " +
            "Select-Object -First 1; " +
            "if (-not $cert) { throw 'No code-signing certificate with a private key was found in the local machine store.' }; " +
            "$cert.Thumbprint";

        var (exitCode, standardOutput, standardError) = RunPowerShell(script);
        var thumbprint = standardOutput.Trim();
        if (exitCode != 0 || thumbprint.Length == 0)
        {
            throw new InvalidOperationException(
                "The policy signing certificate could not be resolved. Configure the thumbprint of the " +
                $"policy signing certificate. {standardError.Trim()}".TrimEnd());
        }

        return thumbprint;
    }

    /// <summary>
    /// Validates a certificate thumbprint before it is used to build a
    /// certificate-store path.
    ///
    /// A thumbprint is a plain hexadecimal string. Rejecting anything else
    /// keeps a malformed operator-supplied value from turning into a
    /// wildcard or an unintended path, and keeps the value safe even though
    /// it is passed to PowerShell as data rather than script.
    /// </summary>
    private static string RequireThumbprint(string value, string source)
    {
        var thumbprint = value.Trim();
        var validLength = thumbprint.Length is 40 or 64;
        if (!validLength || !thumbprint.All(Uri.IsHexDigit))
        {
            throw new InvalidOperationException(
                $"{source} is not valid: expected 40 or 64 hexadecimal characters.");
        }

        return thumbprint.ToUpperInvariant();
    }

    /// <summary>
    /// Runs <c>CiTool.exe</c> with the given arguments.
    /// </summary>
    /// <param name="arguments">The arguments to pass to the tool.</param>
    /// <returns>The exit code and the output of the tool.</returns>
    private static (int ExitCode, string StandardOutput, string StandardError) RunCiTool(params string[] arguments)
    {
        var path = CiToolPath();
        if (path is null)
        {
            throw new InvalidOperationException(
                $"{AppControlNative.CiToolFileName} was not found at {ExpectedCiToolPath()}");
        }

        return RunProcess(path, arguments);
    }

    /// <summary>
    /// Runs a PowerShell script and throws when it fails.
    /// </summary>
    /// <param name="script">The script to run. It must be constant text.</param>
    /// <param name="message">What the script was doing, used in the error message.</param>
    /// <param name="environment">
    /// Values the constant script reads from the environment. Passing data
    /// this way means no value is ever concatenated into the script.
    /// </param>
    private static void RunPowerShellOrThrow(
        string script,
        string message,
        IReadOnlyDictionary<string, string>? environment = null)
    {
        var (exitCode, standardOutput, standardError) = RunPowerShell(script, environment);
        if (exitCode != 0)
        {
            throw new InvalidOperationException(
                $"{message}: {standardError.Trim()} {standardOutput.Trim()}".TrimEnd());
        }
    }

    /// <summary>
    /// Runs a PowerShell script.
    /// </summary>
    /// <param name="script">The script to run. It must be constant text.</param>
    /// <param name="environment">Environment values the script reads.</param>
    /// <returns>The exit code and the output of the script.</returns>
    private static (int ExitCode, string StandardOutput, string StandardError) RunPowerShell(
        string script,
        IReadOnlyDictionary<string, string>? environment = null)
    {
        var path = Path.Combine(
            Environment.GetEnvironmentVariable("SystemRoot") ?? "C:\\Windows",
            "System32",
            "WindowsPowerShell",
            "v1.0",
            "powershell.exe");

        return RunProcess(
            path,
            ["-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-Command", script],
            environment);
    }

    /// <summary>
    /// Runs a process and collects its output.
    /// </summary>
    /// <param name="fileName">The program to run.</param>
    /// <param name="arguments">The arguments to pass to the program.</param>
    /// <param name="environment">Environment values to set for the child.</param>
    /// <returns>The exit code and the output of the process.</returns>
    private static (int ExitCode, string StandardOutput, string StandardError) RunProcess(
        string fileName,
        IReadOnlyList<string> arguments,
        IReadOnlyDictionary<string, string>? environment = null)
        => ProcessRunner.Run(fileName, arguments, environment: environment);

    /// <summary>
    /// Looks for the agent's policy in the output of <c>CiTool --list-policies
    /// </c>. The tool reports the installed policies as JSON, but the exact
    /// shape of the document is a property of the Windows build, so the
    /// search walks the document instead of assuming a fixed layout.
    /// </summary>
    /// <param name="json">The JSON the tool produced.</param>
    /// <returns>The snapshot of the agent's policy, or null when it is absent.</returns>
    private static AppControlPolicySnapshot? FindProductPolicy(string json)
    {
        if (string.IsNullOrWhiteSpace(json))
        {
            return null;
        }

        JsonDocument document;
        try
        {
            document = JsonDocument.Parse(json);
        }
        catch (JsonException)
        {
            // The tool did not answer with JSON, so there is no policy to
            // report. This is not an error: the caller decides what to do.
            return null;
        }

        using (document)
        {
            return FindProductPolicy(document.RootElement);
        }
    }

    /// <summary>
    /// Walks a JSON document and returns the agent's policy when it is there.
    /// </summary>
    /// <param name="element">The element to inspect.</param>
    /// <returns>The snapshot of the agent's policy, or null when it is absent.</returns>
    private static AppControlPolicySnapshot? FindProductPolicy(JsonElement element)
    {
        switch (element.ValueKind)
        {
            case JsonValueKind.Object:
                var id = FindProductPolicyId(element);
                if (id is not null)
                {
                    return new AppControlPolicySnapshot(
                        id.Value,
                        FindText(element, "FriendlyName", "DisplayName", "PolicyName", "Name"),
                        string.Empty,
                        FindText(element, "Path", "FilePath", "PolicyFilePath", "PolicyFile"));
                }

                foreach (var property in element.EnumerateObject())
                {
                    var found = FindProductPolicy(property.Value);
                    if (found is not null)
                    {
                        return found;
                    }
                }

                break;

            case JsonValueKind.Array:
                foreach (var item in element.EnumerateArray())
                {
                    var found = FindProductPolicy(item);
                    if (found is not null)
                    {
                        return found;
                    }
                }

                break;
        }

        return null;
    }

    /// <summary>
    /// Returns the policy identifier of a JSON object when it is the agent's
    /// own policy.
    /// </summary>
    /// <param name="element">The object to inspect.</param>
    /// <returns>The identifier, or null when the object is not the agent's policy.</returns>
    private static Guid? FindProductPolicyId(JsonElement element)
    {
        foreach (var property in element.EnumerateObject())
        {
            if (property.Value.ValueKind != JsonValueKind.String)
            {
                continue;
            }

            var text = property.Value.GetString();
            if (string.IsNullOrWhiteSpace(text))
            {
                continue;
            }

            if (!Guid.TryParse(text.Trim().Trim('{', '}'), out var id))
            {
                continue;
            }

            if (id == AppControlNative.ProductPolicyId)
            {
                return id;
            }
        }

        return null;
    }

    /// <summary>
    /// Returns the first property of a JSON object that carries one of the
    /// given names.
    /// </summary>
    /// <param name="element">The object to inspect.</param>
    /// <param name="names">The property names to look for, in order.</param>
    /// <returns>The value of the property, or an empty string.</returns>
    private static string FindText(JsonElement element, params string[] names)
    {
        foreach (var name in names)
        {
            foreach (var property in element.EnumerateObject())
            {
                if (!string.Equals(property.Name, name, StringComparison.OrdinalIgnoreCase))
                {
                    continue;
                }

                if (property.Value.ValueKind == JsonValueKind.String)
                {
                    return property.Value.GetString() ?? string.Empty;
                }
            }
        }

        return string.Empty;
    }

    /// <summary>
    /// Creates the directory the compiled policies are written to.
    /// </summary>
    /// <returns>The path of the directory.</returns>
    private string EnsurePolicyDirectory()
    {
        Directory.CreateDirectory(_policyDirectory);
        return _policyDirectory;
    }

    /// <summary>
    /// Removes the compiled policies that are no longer needed. The most
    /// recent ones are kept because the previous policy is what the rollback
    /// restores.
    /// </summary>
    /// <param name="directory">The directory to trim.</param>
    private static void TrimOldPolicies(string directory)
    {
        try
        {
            var files = new DirectoryInfo(directory)
                .GetFiles("policy-*.cip")
                .OrderByDescending(file => file.Name)
                .Skip(AppControlNative.RetainedPolicyFiles)
                .ToList();

            foreach (var file in files)
            {
                file.Delete();
            }
        }
        catch (Exception)
        {
            // Trimming the directory is housekeeping; a failure must never
            // fail the policy install.
        }
    }

    /// <summary>
    /// Deletes a directory and everything in it. A failure is ignored: the
    /// directory is only temporary.
    /// </summary>
    /// <param name="directory">The directory to delete.</param>
    private static void TryDeleteDirectory(string directory)
    {
        try
        {
            if (Directory.Exists(directory))
            {
                Directory.Delete(directory, recursive: true);
            }
        }
        catch (Exception)
        {
            // The temporary directory is left behind; the operating system
            // cleans it up.
        }
    }

    /// <summary>
    /// The default directory the compiled policies are written to.
    /// </summary>
    /// <returns>The path of the directory.</returns>
    private static string DefaultPolicyDirectory() => Path.Combine(
        Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData),
        AppControlNative.PolicyDirectoryName);

    /// <summary>
    /// The path of <c>CiTool.exe</c>, or null when it is not installed.
    /// </summary>
    /// <returns>The path of the tool, or null.</returns>
    private static string? CiToolPath()
    {
        try
        {
            var path = ExpectedCiToolPath();
            return File.Exists(path) ? path : null;
        }
        catch (Exception)
        {
            return null;
        }
    }

    /// <summary>
    /// The path <c>CiTool.exe</c> is expected at.
    /// </summary>
    /// <returns>The path of the tool.</returns>
    private static string ExpectedCiToolPath() => Path.Combine(
        Environment.GetEnvironmentVariable("SystemRoot") ?? "C:\\Windows",
        "System32",
        AppControlNative.CiToolFileName);

    /// <summary>
    /// Throws when the agent does not run on Windows.
    /// </summary>
    private static void EnsureWindows()
    {
        if (!OperatingSystem.IsWindows())
        {
            throw new InvalidOperationException(
                "Windows Defender Application Control is only available on Windows");
        }
    }

}
