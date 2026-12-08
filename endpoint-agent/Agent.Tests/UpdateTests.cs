using System.Text;
using System.Text.Json;
using Device;
using EndpointAgent.Core.Updates;
using Google.Protobuf;
using Org.BouncyCastle.Crypto.Generators;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Crypto.Signers;
using Org.BouncyCastle.Security;

namespace Agent.Tests;

public sealed class SemanticVersionTests
{
    [Theory]
    [InlineData("1.4.2", 1, 4, 2, null)]
    [InlineData("v2.0.0", 2, 0, 0, null)]
    [InlineData("1.2.3.4", 1, 2, 3, null)]
    [InlineData("1.2.3-beta.1", 1, 2, 3, "beta.1")]
    [InlineData("1.2.3-rc.1+build.5", 1, 2, 3, "rc.1")]
    public void TryParse_AcceptsValidVersions(string text, int major, int minor, int patch, string? pre)
    {
        Assert.True(SemanticVersion.TryParse(text, out var version));
        Assert.Equal(major, version.Major);
        Assert.Equal(minor, version.Minor);
        Assert.Equal(patch, version.Patch);
        Assert.Equal(pre, version.PreRelease);
    }

    [Theory]
    [InlineData("")]
    [InlineData("1.2")]
    [InlineData("1.2.3.4.5")]
    [InlineData("1.2.x")]
    [InlineData("1.2.3-")]
    [InlineData("1.2.3-beta..1")]
    [InlineData("not-a-version")]
    [InlineData(null)]
    public void TryParse_RejectsInvalidVersions(string? text)
    {
        Assert.False(SemanticVersion.TryParse(text, out _));
    }

    [Theory]
    [InlineData("1.4.2", "1.4.1", 1)]
    [InlineData("1.4.1", "1.4.2", -1)]
    [InlineData("1.4.2", "1.4.2", 0)]
    [InlineData("2.0.0", "1.99.99", 1)]
    [InlineData("1.2.3", "1.2.3-beta.1", 1)]
    [InlineData("1.2.3-beta.2", "1.2.3-beta.1", 1)]
    [InlineData("1.2.3-beta.10", "1.2.3-beta.2", 1)]
    [InlineData("1.2.3-beta", "1.2.3-beta.1", -1)]
    [InlineData("1.2.3-alpha", "1.2.3-beta", -1)]
    public void CompareTo_FollowsSemverPrecedence(string left, string right, int expectedSign)
    {
        Assert.True(SemanticVersion.TryParse(left, out var leftVersion));
        Assert.True(SemanticVersion.TryParse(right, out var rightVersion));

        var result = leftVersion.CompareTo(rightVersion);
        Assert.Equal(expectedSign, Math.Sign(result));
    }

    [Fact]
    public void Operators_MatchCompareTo()
    {
        SemanticVersion.TryParse("2.0.0", out var newer);
        SemanticVersion.TryParse("1.9.9", out var older);

        Assert.True(newer > older);
        Assert.True(older < newer);
        Assert.True(newer >= older);
        Assert.True(older <= newer);
    }
}

public sealed class UpdateManifestVerifierTests
{
    private const string OrgId = "11111111-1111-1111-1111-111111111111";

    private static (UpdateManifestVerifier Verifier, byte[] PrivateKey) CreateVerifier()
    {
        var generator = new Ed25519KeyPairGenerator();
        generator.Init(new Ed25519KeyGenerationParameters(new SecureRandom()));
        var pair = generator.GenerateKeyPair();
        var publicKey = ((Ed25519PublicKeyParameters)pair.Public).GetEncoded();
        var privateKey = ((Ed25519PrivateKeyParameters)pair.Private).GetEncoded();
        return (new UpdateManifestVerifier(publicKey), privateKey);
    }

    private static UpdateManifestPayload Payload(string version = "1.4.2") => new()
    {
        OrgId = OrgId,
        Version = version,
        DownloadUrl = "https://releases.example.test/agent.exe",
        Sha256 = new string('a', 64),
        SizeBytes = 4096,
        ReleasedAtUnix = 1_764_547_200,
        Mandatory = false,
        Notes = "Security fixes.",
    };

    private static UpdateManifest Sign(UpdateManifestPayload payload, byte[] privateKey)
    {
        var bytes = JsonSerializer.SerializeToUtf8Bytes(payload);
        var signer = new Ed25519Signer();
        signer.Init(true, new Ed25519PrivateKeyParameters(privateKey, 0));
        signer.BlockUpdate(bytes, 0, bytes.Length);
        var signature = signer.GenerateSignature();

        return new UpdateManifest
        {
            Version = payload.Version,
            DownloadUrl = payload.DownloadUrl,
            Sha256 = payload.Sha256,
            SizeBytes = payload.SizeBytes,
            ReleasedAtUnix = payload.ReleasedAtUnix,
            Mandatory = payload.Mandatory,
            Notes = payload.Notes,
            Payload = ByteString.CopyFrom(bytes),
            Ed25519Signature = ByteString.CopyFrom(signature),
        };
    }

    [Fact]
    public void ValidManifest_IsAccepted_AndReadsSignedPayload()
    {
        var (verifier, privateKey) = CreateVerifier();
        var payload = Payload();
        var manifest = Sign(payload, privateKey);

        var result = verifier.Verify(manifest, OrgId);

        Assert.True(result.IsValid, result.Error);
        Assert.NotNull(result.Payload);
        Assert.Equal("1.4.2", result.Payload!.Version);
        Assert.Equal(payload.DownloadUrl, result.Payload.DownloadUrl);
        Assert.NotNull(result.Version);
        Assert.Equal(1, result.Version!.Value.Major);
    }

    [Fact]
    public void TamperedPayload_IsRejected()
    {
        var (verifier, privateKey) = CreateVerifier();
        var manifest = Sign(Payload(), privateKey);

        var tampered = JsonSerializer.SerializeToUtf8Bytes(
            new { version = "9.9.9", org_id = OrgId });
        manifest.Payload = ByteString.CopyFrom(tampered);

        var result = verifier.Verify(manifest, OrgId);

        Assert.False(result.IsValid);
        Assert.Contains("signature", result.Error, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public void ForgedOuterFields_AreRejected()
    {
        var (verifier, privateKey) = CreateVerifier();
        var manifest = Sign(Payload(), privateKey);

        // The outer, unsigned copy cannot be changed without detection.
        manifest.DownloadUrl = "https://attacker.example.test/agent.exe";

        var result = verifier.Verify(manifest, OrgId);

        Assert.False(result.IsValid);
        Assert.Contains("do not match", result.Error, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public void ManifestSignedForAnotherOrg_IsRejected()
    {
        var (verifier, privateKey) = CreateVerifier();
        var manifest = Sign(Payload(), privateKey);

        var result = verifier.Verify(manifest, "22222222-2222-2222-2222-222222222222");

        Assert.False(result.IsValid);
        Assert.Contains("organisation", result.Error, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public void MissingPayloadOrSignature_IsRejected()
    {
        var (verifier, privateKey) = CreateVerifier();

        var noPayload = Sign(Payload(), privateKey);
        noPayload.Payload = ByteString.Empty;
        Assert.False(verifier.Verify(noPayload, OrgId).IsValid);

        var noSignature = Sign(Payload(), privateKey);
        noSignature.Ed25519Signature = ByteString.Empty;
        Assert.False(verifier.Verify(noSignature, OrgId).IsValid);
    }

    [Fact]
    public void WrongKey_IsRejected()
    {
        var (_, privateKey) = CreateVerifier();
        var (otherVerifier, _) = CreateVerifier();
        var manifest = Sign(Payload(), privateKey);

        Assert.False(otherVerifier.Verify(manifest, OrgId).IsValid);
    }
}

public sealed class UpdateCheckerTests
{
    private const string OrgId = "11111111-1111-1111-1111-111111111111";

    private static (UpdateManifestVerifier Verifier, byte[] PrivateKey) CreateVerifier()
    {
        var generator = new Ed25519KeyPairGenerator();
        generator.Init(new Ed25519KeyGenerationParameters(new SecureRandom()));
        var pair = generator.GenerateKeyPair();
        var publicKey = ((Ed25519PublicKeyParameters)pair.Public).GetEncoded();
        var privateKey = ((Ed25519PrivateKeyParameters)pair.Private).GetEncoded();
        return (new UpdateManifestVerifier(publicKey), privateKey);
    }

    private static UpdateManifest Manifest(string version, byte[] privateKey)
    {
        var payload = new UpdateManifestPayload
        {
            OrgId = OrgId,
            Version = version,
            DownloadUrl = "https://releases.example.test/agent.exe",
            Sha256 = new string('b', 64),
            SizeBytes = 8192,
            ReleasedAtUnix = 1_764_547_200,
            Mandatory = true,
            Notes = string.Empty,
        };
        var bytes = JsonSerializer.SerializeToUtf8Bytes(payload);
        var signer = new Ed25519Signer();
        signer.Init(true, new Ed25519PrivateKeyParameters(privateKey, 0));
        signer.BlockUpdate(bytes, 0, bytes.Length);

        return new UpdateManifest
        {
            Version = payload.Version,
            DownloadUrl = payload.DownloadUrl,
            Sha256 = payload.Sha256,
            SizeBytes = payload.SizeBytes,
            ReleasedAtUnix = payload.ReleasedAtUnix,
            Mandatory = payload.Mandatory,
            Notes = payload.Notes,
            Payload = ByteString.CopyFrom(bytes),
            Ed25519Signature = ByteString.CopyFrom(signer.GenerateSignature()),
        };
    }

    [Fact]
    public void NewerManifest_ReportsUpdateAvailable()
    {
        var (verifier, privateKey) = CreateVerifier();
        SemanticVersion.TryParse("1.4.1", out var current);

        var result = UpdateChecker.Evaluate(Manifest("1.4.2", privateKey), current, verifier, OrgId);

        Assert.Equal(UpdateCheckStatus.UpdateAvailable, result.Status);
        Assert.True(result.UpdateAvailable);
        ScheduleCheck(result);
    }

    [Fact]
    public void SameOrOlderManifest_ReportsUpToDate()
    {
        var (verifier, privateKey) = CreateVerifier();
        SemanticVersion.TryParse("1.4.2", out var current);

        var same = UpdateChecker.Evaluate(Manifest("1.4.2", privateKey), current, verifier, OrgId);
        Assert.Equal(UpdateCheckStatus.UpToDate, same.Status);

        var older = UpdateChecker.Evaluate(Manifest("1.3.0", privateKey), current, verifier, OrgId);
        Assert.Equal(UpdateCheckStatus.UpToDate, older.Status);
    }

    [Fact]
    public void InvalidSignature_ReportsInvalidManifest()
    {
        var (verifier, privateKey) = CreateVerifier();
        var manifest = Manifest("1.4.2", privateKey);
        manifest.Payload = ByteString.CopyFrom(Encoding.UTF8.GetBytes("{}"));
        SemanticVersion.TryParse("1.4.1", out var current);

        var result = UpdateChecker.Evaluate(manifest, current, verifier, OrgId);

        Assert.Equal(UpdateCheckStatus.InvalidManifest, result.Status);
        Assert.False(result.UpdateAvailable);
    }

    private static void ScheduleCheck(UpdateCheckResult result)
    {
        Assert.NotNull(result.Manifest);
        Assert.NotNull(result.CurrentVersion);
        Assert.NotNull(result.LatestVersion);
        Assert.Equal("1.4.2", result.Manifest!.Version);
        Assert.True(result.LatestVersion > result.CurrentVersion);
        Assert.Equal("https://releases.example.test/agent.exe", result.Manifest.DownloadUrl);
    }
}
