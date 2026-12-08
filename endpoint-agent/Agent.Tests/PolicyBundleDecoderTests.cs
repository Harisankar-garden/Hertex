using System.Text;
using Device;
using EndpointAgent.Core.Policy;

namespace Agent.Tests;

/// <summary>
/// Covers the application-control attributes the control plane compiles into
/// the signed bundle: publisher rules, hash rules and audit mode.
///
/// These attributes are what the WDAC adapter turns into FilePublisher and
/// FileHash signing rules, so a silent decoding mistake would either weaken
/// the endpoint policy or block it entirely.
/// </summary>
public sealed class PolicyBundleDecoderTests
{
    private const string ValidHash = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

    private static PolicyBundle Bundle(string payload) => new()
    {
        PolicyId = "device-rules",
        VersionEpoch = 1,
        Payload = Google.Protobuf.ByteString.CopyFrom(Encoding.UTF8.GetBytes(payload)),
    };

    [Fact]
    public void Decode_PopulatesPublisherRuleWithProductAndFile()
    {
        var document = PolicyBundleDecoder.Decode(Bundle($$"""
            {
              "rules": {
                "applications": [
                  {
                    "id": "word",
                    "name": "Word",
                    "allowed": true,
                    "publisher": "Contoso Ltd",
                    "product": "Office",
                    "file_name": "WINWORD.EXE"
                  }
                ]
              }
            }
            """));

        Assert.Equal(["publisher=Contoso Ltd;product=Office;file=WINWORD.EXE"], document.AppControl.AllowedPublishers);
        Assert.True(document.AppControl.Enabled);
    }

    [Fact]
    public void Decode_PublisherRuleOmitsAbsentNarrowingFields()
    {
        var document = PolicyBundleDecoder.Decode(Bundle("""
            {
              "rules": {
                "applications": [
                  { "id": "app", "name": "App", "allowed": true, "publisher": "Contoso Ltd" }
                ]
              }
            }
            """));

        Assert.Equal(["publisher=Contoso Ltd"], document.AppControl.AllowedPublishers);
    }

    [Fact]
    public void Decode_PopulatesHashRule()
    {
        var document = PolicyBundleDecoder.Decode(Bundle($$"""
            {
              "rules": {
                "applications": [
                  { "id": "app", "name": "App", "allowed": true, "hash": "{{ValidHash}}" }
                ]
              }
            }
            """));

        Assert.Equal([ValidHash], document.AppControl.AllowedHashes);
    }

    [Fact]
    public void Decode_NormalisesHashToLowerCase()
    {
        var document = PolicyBundleDecoder.Decode(Bundle($$"""
            {
              "rules": {
                "applications": [
                  { "id": "app", "name": "App", "allowed": true, "hash": "{{ValidHash.ToUpperInvariant()}}" }
                ]
              }
            }
            """));

        Assert.Equal([ValidHash], document.AppControl.AllowedHashes);
    }

    [Fact]
    public void Decode_AppControlIsEnabledByPublisherRuleAlone()
    {
        // A publisher rule carries no process name. The adapter must still
        // receive an enabled application-control policy, otherwise the whole
        // publisher rule set would be ignored.
        var document = PolicyBundleDecoder.Decode(Bundle("""
            {
              "rules": {
                "applications": [
                  { "id": "app", "name": "App", "allowed": true, "publisher": "Contoso Ltd" }
                ]
              }
            }
            """));

        Assert.True(document.AppControl.Enabled);
        Assert.Empty(document.AppControl.AllowedProcesses);
    }

    [Fact]
    public void Decode_ReadsAuditOnly()
    {
        var document = PolicyBundleDecoder.Decode(Bundle("""
            {
              "rules": {
                "audit_only": true,
                "applications": [
                  { "id": "app", "name": "App", "process": "app.exe", "allowed": true }
                ]
              }
            }
            """));

        Assert.True(document.AppControl.AuditOnly);
    }

    [Fact]
    public void Decode_AuditOnlyDefaultsToFalse()
    {
        var document = PolicyBundleDecoder.Decode(Bundle("""
            {
              "rules": {
                "applications": [
                  { "id": "app", "name": "App", "process": "app.exe", "allowed": true }
                ]
              }
            }
            """));

        Assert.False(document.AppControl.AuditOnly);
    }

    [Fact]
    public void Decode_RejectsMalformedHash()
    {
        // A malformed digest must fail the bundle rather than silently drop
        // the rule: dropping it would downgrade a hash-based rule to nothing.
        var exception = Assert.Throws<PolicyDecodeException>(() =>
            PolicyBundleDecoder.Decode(Bundle("""
                {
                  "rules": {
                    "applications": [
                      { "id": "app", "name": "App", "allowed": true, "hash": "not-a-hash" }
                    ]
                  }
                }
                """)));

        Assert.Contains("sha256", exception.Message, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public void Decode_RejectsPublisherOnBlockedRule()
    {
        // WDAC is an allow-list technology: a blocked rule cannot carry a
        // publisher. Accepting it would create a rule the endpoint can never
        // enforce, so the bundle is rejected instead.
        var exception = Assert.Throws<PolicyDecodeException>(() =>
            PolicyBundleDecoder.Decode(Bundle("""
                {
                  "rules": {
                    "applications": [
                      { "id": "app", "name": "App", "allowed": false, "publisher": "Contoso Ltd" }
                    ]
                  }
                }
                """)));

        Assert.Contains("app", exception.Message, StringComparison.Ordinal);
    }

    [Fact]
    public void Decode_BlockedRuleWithoutProcessIsIgnored()
    {
        var document = PolicyBundleDecoder.Decode(Bundle("""
            {
              "rules": {
                "applications": [
                  { "id": "app", "name": "App", "allowed": false }
                ]
              }
            }
            """));

        Assert.False(document.AppControl.Enabled);
        Assert.Empty(document.AppControl.BlockedProcesses);
    }
}
