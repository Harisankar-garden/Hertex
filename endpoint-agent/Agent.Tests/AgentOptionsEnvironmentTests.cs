using EndpointAgent.Service;

namespace Agent.Tests;

/// <summary>
/// Covers the environment-variable layer of <see cref="AgentOptions"/>.
///
/// The agent is rebranded to Hertex: <c>HERTEX_*</c> names are preferred, but
/// existing installs and scripts use <c>ENDPOINT_*</c>, so both must keep
/// working and the new name must win when both are present.
/// </summary>
[Collection("environment")]
public sealed class AgentOptionsEnvironmentTests
{
    private const string OrgId = "00000000-0000-0000-0000-000000000001";

    private static readonly string[] KnownVariables =
    [
        "HERTEX_CP_ADDRESS", "ENDPOINT_CP_ADDRESS",
        "HERTEX_ORG_ID", "ENDPOINT_ORG_ID",
        "HERTEX_JTI", "ENDPOINT_JTI",
        "HERTEX_KEY_NAME", "ENDPOINT_KEY_NAME",
        "HERTEX_SERVER_CA", "ENDPOINT_SERVER_CA",
        "HERTEX_CERTIFICATE_PATH", "ENDPOINT_CERTIFICATE_PATH",
        "HERTEX_POLICY_PUBLIC_KEY", "ENDPOINT_POLICY_PUBLIC_KEY",
        "HERTEX_ALLOW_INSECURE", "ENDPOINT_ALLOW_INSECURE",
        "HERTEX_USE_HARDWARE_TPM", "ENDPOINT_USE_HARDWARE_TPM",
        "HERTEX_ENROLL_RETRY_SECONDS", "ENDPOINT_ENROLL_RETRY_SECONDS",
    ];

    [Fact]
    public void HertexNamesWinOverLegacyNames()
    {
        WithEnvironment(
            new Dictionary<string, string?>
            {
                ["HERTEX_CP_ADDRESS"] = "https://hertex.example:50051",
                ["ENDPOINT_CP_ADDRESS"] = "https://legacy.example:50051",
                ["HERTEX_ORG_ID"] = OrgId,
                ["HERTEX_JTI"] = "hertex-jti",
                ["HERTEX_ALLOW_INSECURE"] = "1",
                ["HERTEX_USE_HARDWARE_TPM"] = "0",
                ["HERTEX_ENROLL_RETRY_SECONDS"] = "45",
            },
            () =>
            {
                var options = new AgentOptions();
                options.ApplyEnvironment();

                Assert.Equal("https://hertex.example:50051", options.ControlPlaneAddress);
                Assert.Equal(OrgId, options.OrgId);
                Assert.Equal("hertex-jti", options.Jti);
                Assert.True(options.AllowInsecure);
                Assert.False(options.UseHardwareTpm);
                Assert.Equal(45, options.EnrollmentRetrySeconds);
            });
    }

    [Fact]
    public void LegacyNamesStillWork()
    {
        WithEnvironment(
            new Dictionary<string, string?>
            {
                ["ENDPOINT_CP_ADDRESS"] = "https://legacy.example:50051",
                ["ENDPOINT_ORG_ID"] = OrgId,
                ["ENDPOINT_JTI"] = "legacy-jti",
                ["ENDPOINT_ENROLL_RETRY_SECONDS"] = "12",
            },
            () =>
            {
                var options = new AgentOptions();
                options.ApplyEnvironment();

                Assert.Equal("https://legacy.example:50051", options.ControlPlaneAddress);
                Assert.Equal(OrgId, options.OrgId);
                Assert.Equal("legacy-jti", options.Jti);
                Assert.Equal(12, options.EnrollmentRetrySeconds);
            });
    }

    [Fact]
    public void JsonValuesSurviveWhenNoEnvironmentIsSet()
    {
        WithEnvironment(
            new Dictionary<string, string?>(),
            () =>
            {
                var options = new AgentOptions
                {
                    ControlPlaneAddress = "https://json.example:50051",
                    OrgId = OrgId,
                };
                options.ApplyEnvironment();

                Assert.Equal("https://json.example:50051", options.ControlPlaneAddress);
                Assert.Equal(OrgId, options.OrgId);
            });
    }

    private static void WithEnvironment(
        IReadOnlyDictionary<string, string?> values,
        Action action)
    {
        var previous = new Dictionary<string, string?>(StringComparer.Ordinal);
        try
        {
            foreach (var name in KnownVariables)
            {
                previous[name] = Environment.GetEnvironmentVariable(name);
                Environment.SetEnvironmentVariable(name, null);
            }

            foreach (var pair in values)
            {
                Environment.SetEnvironmentVariable(pair.Key, pair.Value);
            }

            action();
        }
        finally
        {
            foreach (var pair in previous)
            {
                Environment.SetEnvironmentVariable(pair.Key, pair.Value);
            }
        }
    }
}

/// <summary>Serialises the environment-mutating tests against each other.</summary>
[CollectionDefinition("environment", DisableParallelization = true)]
public sealed class EnvironmentCollection
{
}
