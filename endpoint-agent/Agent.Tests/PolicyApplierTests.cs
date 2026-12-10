using System.Text;
using Device;
using EndpointAgent.Core.Enforcement;
using EndpointAgent.Core.Policy;
using EndpointAgent.Core.Tpm;
using Org.BouncyCastle.Crypto.Generators;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Crypto.Signers;
using Org.BouncyCastle.Security;

namespace Agent.Tests;

public sealed class PolicyApplierTests : IDisposable
{
    private const ulong NvIndex = 0x01500001;
    private static readonly string[] ControlPlane = ["cp.example.com:50051"];

    private readonly SimulatedTpmProvider _tpm = new();
    private readonly byte[] _publicKey;
    private readonly byte[] _privateKey;

    public PolicyApplierTests()
    {
        var generator = new Ed25519KeyPairGenerator();
        generator.Init(new Ed25519KeyGenerationParameters(new SecureRandom()));
        var pair = generator.GenerateKeyPair();
        _publicKey = ((Ed25519PublicKeyParameters)pair.Public).GetEncoded();
        _privateKey = ((Ed25519PrivateKeyParameters)pair.Private).GetEncoded();
    }

    // ------------------------------------------------------------------
    // Helpers
    // ------------------------------------------------------------------

    private static byte[] Rules(string rulesJson) => Encoding.UTF8.GetBytes($$"""
        {
          "org_id": "11111111-1111-4111-8111-111111111111",
          "policy_id": "baseline",
          "version_epoch": 1,
          "issued_at": "2026-01-01T00:00:00Z",
          "expires_at": "2027-01-01T00:00:00Z",
          "rules": {{rulesJson}}
        }
        """);

    private byte[] Sign(byte[] payload)
    {
        var signer = new Ed25519Signer();
        signer.Init(true, new Ed25519PrivateKeyParameters(_privateKey, 0));
        signer.BlockUpdate(payload, 0, payload.Length);
        return signer.GenerateSignature();
    }

    private PolicyBundle Bundle(byte[] payload, ulong epoch = 1, string policyId = "baseline")
    {
        return new PolicyBundle
        {
            PolicyId = policyId,
            VersionEpoch = epoch,
            Payload = Google.Protobuf.ByteString.CopyFrom(payload),
            Ed25519Signature = Google.Protobuf.ByteString.CopyFrom(Sign(payload)),
        };
    }

    private PolicyApplier CreateApplier(PolicyValidator? validator, params IEnforcementAdapter[] adapters)
    {
        var set = adapters.Length > 0
            ? adapters
            : [new SimulatedNetworkAdapter(), new SimulatedUsbAdapter(), new SimulatedAppControlAdapter()];
        return new PolicyApplier(new ApplyEngine(set), validator, ControlPlane);
    }

    private PolicyValidator CreateValidator() => new(_tpm, NvIndex, _publicKey);

    // ------------------------------------------------------------------
    // Pipeline
    // ------------------------------------------------------------------

    [Fact]
    public void ValidPolicy_IsApplied_AndEpochCommitted()
    {
        var applier = CreateApplier(CreateValidator());
        var bundle = Bundle(Rules("""
            {
              "default_domain_action": "block",
              "domains": [ { "domain": "github.com", "allowed": true, "include_subdomains": true } ],
              "applications": [],
              "external_devices": []
            }
            """), epoch: 3);

        var outcome = applier.Apply(bundle);

        Assert.Equal(PolicyApplyStatus.Applied, outcome.Status);
        Assert.Equal("baseline", outcome.PolicyId);
        Assert.Equal(3UL, applier.LastAppliedEpoch);
        Assert.Equal(3UL, applier.CurrentEpoch);
        Assert.NotNull(applier.LastApplied);
        Assert.Contains("github.com", applier.LastApplied!.AllowedDomains);
    }

    [Fact]
    public void TamperedPayload_IsRejected_AndNothingApplied()
    {
        var applier = CreateApplier(CreateValidator());
        var bundle = Bundle(Rules("""{ "domains": [] }"""));
        bundle.Payload = Google.Protobuf.ByteString.CopyFrom(Rules("""{ "domains": [ { "domain": "evil.example", "allowed": true } ] }"""));

        var outcome = applier.Apply(bundle);

        Assert.Equal(PolicyApplyStatus.Rejected, outcome.Status);
        Assert.Null(applier.LastApplied);
        Assert.Equal(0UL, applier.CurrentEpoch);
    }

    [Fact]
    public void OlderEpoch_IsRejected_AfterCommit()
    {
        var validator = CreateValidator();
        var applier = CreateApplier(validator);

        Assert.Equal(PolicyApplyStatus.Applied, applier.Apply(Bundle(Rules("""{ "domains": [] }"""), epoch: 5)).Status);
        var second = applier.Apply(Bundle(Rules("""{ "domains": [] }"""), epoch: 4));

        Assert.Equal(PolicyApplyStatus.Rejected, second.Status);
        Assert.Equal(5UL, applier.LastAppliedEpoch);
    }

    [Fact]
    public void CachedBundle_WithTheCommittedEpoch_IsReappliedAtStartup()
    {
        var validator = CreateValidator();
        var applier = CreateApplier(validator);
        var bundle = Bundle(Rules("""{ "domains": [ { "domain": "github.com", "allowed": true } ] }"""), epoch: 5);

        Assert.Equal(PolicyApplyStatus.Applied, applier.Apply(bundle).Status);

        // At the next service start the cached copy still carries epoch 5 and
        // the TPM NV index already holds 5. It must apply, not be rejected as
        // a replay.
        var outcome = applier.ApplyCached(bundle);

        Assert.Equal(PolicyApplyStatus.Applied, outcome.Status);
        Assert.Equal(5UL, applier.LastAppliedEpoch);
        Assert.Equal(5UL, applier.CurrentEpoch);
    }

    [Fact]
    public void CachedBundle_WithABadSignature_IsRejected()
    {
        var applier = CreateApplier(CreateValidator());
        var bundle = Bundle(Rules("""{ "domains": [] }"""), epoch: 5);
        bundle.Payload = Google.Protobuf.ByteString.CopyFrom(Rules("""{ "domains": [ { "domain": "evil.example", "allowed": true } ] }"""));

        var outcome = applier.ApplyCached(bundle);

        Assert.Equal(PolicyApplyStatus.Rejected, outcome.Status);
        Assert.Null(applier.LastApplied);
    }

    [Fact]
    public void MalformedJson_IsRejected_WithoutTouchingState()
    {
        var applier = CreateApplier(CreateValidator());
        var payload = Encoding.UTF8.GetBytes("{ not json");
        var outcome = applier.Apply(Bundle(payload));

        Assert.Equal(PolicyApplyStatus.Malformed, outcome.Status);
        Assert.Null(applier.LastApplied);
    }

    [Fact]
    public void ExemptPolicy_SkipsEveryAdapter()
    {
        var network = new SimulatedNetworkAdapter();
        var usb = new SimulatedUsbAdapter();
        var applier = CreateApplier(CreateValidator(), network, usb);

        var outcome = applier.Apply(Bundle(Rules("""
            {
              "exempt": true,
              "domains": [ { "domain": "github.com", "allowed": true } ],
              "external_devices": [ { "id": "usb-storage", "allowed": false } ]
            }
            """), epoch: 2));

        Assert.Equal(PolicyApplyStatus.Exempt, outcome.Status);
        Assert.Empty(network.AppliedRules);
        Assert.Null(usb.AppliedPolicy);
        Assert.Equal(2UL, applier.LastAppliedEpoch);
    }

    [Fact]
    public void DryRunFailure_KeepsPreviousPolicy()
    {
        var network = new SimulatedNetworkAdapter();
        var applier = CreateApplier(CreateValidator(), network);

        var first = applier.Apply(Bundle(Rules("""{ "domains": [ { "domain": "github.com", "allowed": true } ] }"""), epoch: 1));
        Assert.Equal(PolicyApplyStatus.Applied, first.Status);

        network.DryRunShouldFail = true;
        var second = applier.Apply(Bundle(Rules("""{ "domains": [ { "domain": "gitlab.com", "allowed": true } ] }"""), epoch: 2));

        Assert.Equal(PolicyApplyStatus.Failed, second.Status);
        Assert.Equal(1UL, applier.LastAppliedEpoch);
        Assert.Contains("github.com", applier.LastApplied!.AllowedDomains);
        Assert.DoesNotContain("gitlab.com", applier.LastApplied.AllowedDomains);
    }

    [Fact]
    public void CommitFailure_RollsBack_AndKeepsPreviousPolicy()
    {
        var network = new SimulatedNetworkAdapter();
        var usb = new SimulatedUsbAdapter();
        var applier = CreateApplier(CreateValidator(), network, usb);

        Assert.Equal(PolicyApplyStatus.Applied, applier.Apply(Bundle(Rules("""{ "domains": [] }"""), epoch: 1)).Status);

        usb.ApplyShouldFail = true;
        var outcome = applier.Apply(Bundle(Rules("""{ "domains": [] }"""), epoch: 2));

        Assert.Equal(PolicyApplyStatus.Failed, outcome.Status);
        Assert.NotNull(outcome.EngineOutcome);
        Assert.Contains("WFP Network (simulated)", outcome.EngineOutcome!.RolledBackAdapters);
        Assert.Equal(1, network.RollbackCount);
        Assert.Equal(1UL, applier.LastAppliedEpoch);
    }

    [Fact]
    public void NoValidator_AppliesWithoutVerification()
    {
        var applier = CreateApplier(validator: null);
        var outcome = applier.Apply(Bundle(Rules("""{ "domains": [] }""")));

        Assert.Equal(PolicyApplyStatus.Applied, outcome.Status);
        Assert.Equal(0UL, applier.CurrentEpoch);
    }

    // ------------------------------------------------------------------
    // Decoder mapping
    // ------------------------------------------------------------------

    [Fact]
    public void Decoder_MapsDomains_Applications_AndUsb()
    {
        var payload = Rules("""
            {
              "default_domain_action": "block",
              "domains": [
                { "domain": "github.com", "allowed": true },
                { "domain": "www.whatsapp.com", "allowed": false },
                { "domain": "HTTPS://Zoom.us/path", "allowed": true }
              ],
              "applications": [
                { "id": "chrome", "name": "Chrome", "process": "chrome.exe", "allowed": true },
                { "id": "steam", "name": "Steam", "process": "steam.exe", "allowed": false }
              ],
              "external_devices": [
                { "id": "usb-storage", "name": "USB flash drives", "allowed": false },
                { "id": "usb-write", "name": "USB write access", "allowed": false }
              ]
            }
            """);

        var document = PolicyBundleDecoder.Decode(Bundle(payload), ControlPlane);

        Assert.Equal("block", document.DefaultDomainAction);
        Assert.Contains("github.com", document.AllowedDomains);
        Assert.Contains("zoom.us", document.AllowedDomains);
        Assert.Contains("whatsapp.com", document.BlockedDomains);
        Assert.Contains(document.NetworkRules, rule => rule.Destination == "github.com" && rule.Port == 443);

        Assert.True(document.AppControl.Enabled);
        Assert.Contains("chrome.exe", document.AppControl.AllowedProcesses);
        Assert.Contains("steam.exe", document.AppControl.BlockedProcesses);

        Assert.True(document.Usb.BlockAll);
        Assert.True(document.Usb.WriteProtect);

        Assert.Equal(ControlPlane, document.ControlPlaneEndpoints);
    }

    [Fact]
    public void Decoder_ExpandsAllowedDomainsAcrossWebPorts()
    {
        var payload = Rules("""
            {
              "default_domain_action": "block",
              "domains": [
                { "domain": "github.com", "allowed": true, "include_subdomains": true },
                { "domain": "gitlab.com", "allowed": true, "include_subdomains": false }
              ]
            }
            """);

        var document = PolicyBundleDecoder.Decode(Bundle(payload), ControlPlane);

        var github = document.NetworkRules.Where(rule => rule.Destination == "github.com").ToList();
        Assert.Contains(github, rule => rule is { Port: 80, Protocol: "tcp", IncludeSubdomains: true });
        Assert.Contains(github, rule => rule is { Port: 443, Protocol: "tcp", IncludeSubdomains: true });
        Assert.Contains(github, rule => rule is { Port: 443, Protocol: "udp", IncludeSubdomains: true });

        // A rule without include_subdomains is still expanded across the web
        // ports, but must not claim to cover sub-domains.
        Assert.All(
            document.NetworkRules.Where(rule => rule.Destination == "gitlab.com"),
            rule => Assert.False(rule.IncludeSubdomains));
    }

    [Fact]
    public void Decoder_RejectsEmptyPayload()
    {
        var bundle = new PolicyBundle { PolicyId = "baseline", VersionEpoch = 1 };

        Assert.Throws<PolicyDecodeException>(() => PolicyBundleDecoder.Decode(bundle));
    }

    [Fact]
    public void Decoder_DefaultsToDenyWhenRulesMissing()
    {
        var payload = Encoding.UTF8.GetBytes("""
            { "org_id": "o", "policy_id": "p", "version_epoch": 1 }
            """);

        var document = PolicyBundleDecoder.Decode(Bundle(payload));

        Assert.Equal("block", document.DefaultDomainAction);
        Assert.False(document.Exempt);
        Assert.Empty(document.NetworkRules);
    }

    // ------------------------------------------------------------------
    // Signing key parsing
    // ------------------------------------------------------------------

    [Fact]
    public void SigningKey_ParsesHexBase64AndPem()
    {
        var raw = _publicKey;
        var hex = Convert.ToHexString(raw);
        var base64 = Convert.ToBase64String(raw);

        var spki = new byte[44];
        new byte[]
        {
            0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00,
        }.CopyTo(spki, 0);
        raw.CopyTo(spki, 12);
        var pem = "-----BEGIN PUBLIC KEY-----\n" +
                  Convert.ToBase64String(spki) +
                  "\n-----END PUBLIC KEY-----";

        Assert.Equal(raw, PolicySigningKey.TryParse(hex));
        Assert.Equal(raw, PolicySigningKey.TryParse(base64));
        Assert.Equal(raw, PolicySigningKey.TryParse(pem));
    }

    [Theory]
    [InlineData("")]
    [InlineData("   ")]
    [InlineData("not-a-key")]
    [InlineData("abcd")]
    public void SigningKey_RejectsInvalidInput(string value)
    {
        Assert.Null(PolicySigningKey.TryParse(value));
    }

    public void Dispose() => _tpm.Dispose();
}
