using Device;
using EndpointAgent.Core.Policy;
using EndpointAgent.Core.Tpm;
using Org.BouncyCastle.Crypto.Generators;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Crypto.Signers;
using Org.BouncyCastle.Security;

namespace Agent.Tests;

public sealed class PolicyValidatorTests : IDisposable
{
    private readonly SimulatedTpmProvider _tpm = new();
    private const ulong NvIndex = 0x01500001;
    private readonly byte[] _publicKey;
    private readonly byte[] _privateKey;

    public PolicyValidatorTests()
    {
        var generator = new Ed25519KeyPairGenerator();
        generator.Init(new Ed25519KeyGenerationParameters(new SecureRandom()));
        var pair = generator.GenerateKeyPair();
        _publicKey = ((Ed25519PublicKeyParameters)pair.Public).GetEncoded();
        _privateKey = ((Ed25519PrivateKeyParameters)pair.Private).GetEncoded();
    }

    private byte[] Sign(byte[] payload)
    {
        var signer = new Ed25519Signer();
        signer.Init(true, new Ed25519PrivateKeyParameters(_privateKey, 0));
        signer.BlockUpdate(payload, 0, payload.Length);
        return signer.GenerateSignature();
    }

    private PolicyBundle MakeBundle(string policyId, ulong epoch, byte[] payload)
    {
        return new PolicyBundle
        {
            PolicyId = policyId,
            VersionEpoch = epoch,
            Payload = Google.Protobuf.ByteString.CopyFrom(payload),
            Ed25519Signature = Google.Protobuf.ByteString.CopyFrom(Sign(payload)),
        };
    }

    [Fact]
    public void ValidNewerPolicy_IsAccepted()
    {
        var validator = new PolicyValidator(_tpm, NvIndex, _publicKey);
        var bundle = MakeBundle("baseline", 5, "{\"usb\":\"block\"}"u8.ToArray());

        Assert.Equal(PolicyValidator.ValidationResult.Accepted, validator.Validate(bundle));
    }

    [Fact]
    public void TamperedPayload_InvalidSignature()
    {
        var validator = new PolicyValidator(_tpm, NvIndex, _publicKey);
        var bundle = MakeBundle("baseline", 5, "{\"usb\":\"block\"}"u8.ToArray());
        // Tamper with the payload after signing.
        bundle.Payload = Google.Protobuf.ByteString.CopyFrom("{\"usb\":\"allow\"}"u8.ToArray());

        Assert.Equal(PolicyValidator.ValidationResult.InvalidSignature, validator.Validate(bundle));
    }

    [Fact]
    public void OlderEpoch_RollbackRejected()
    {
        var validator = new PolicyValidator(_tpm, NvIndex, _publicKey);
        // Commit epoch 10.
        validator.CommitEpoch(10);

        // Try to apply epoch 5 (older) — must be rejected even with valid signature.
        var bundle = MakeBundle("baseline", 5, "{\"usb\":\"block\"}"u8.ToArray());
        Assert.Equal(PolicyValidator.ValidationResult.RollbackRejected, validator.Validate(bundle));
    }

    [Fact]
    public void EqualEpoch_RollbackRejected()
    {
        var validator = new PolicyValidator(_tpm, NvIndex, _publicKey);
        validator.CommitEpoch(10);

        var bundle = MakeBundle("baseline", 10, "{\"usb\":\"block\"}"u8.ToArray());
        Assert.Equal(PolicyValidator.ValidationResult.RollbackRejected, validator.Validate(bundle));
    }

    [Fact]
    public void NewerEpoch_AfterCommit_IsAccepted()
    {
        var validator = new PolicyValidator(_tpm, NvIndex, _publicKey);
        validator.CommitEpoch(10);

        var bundle = MakeBundle("baseline", 11, "{\"usb\":\"block\"}"u8.ToArray());
        Assert.Equal(PolicyValidator.ValidationResult.Accepted, validator.Validate(bundle));
    }

    [Fact]
    public void CommitEpoch_AdvancesMonotonically()
    {
        var validator = new PolicyValidator(_tpm, NvIndex, _publicKey);
        Assert.True(validator.CommitEpoch(5));
        Assert.True(validator.CommitEpoch(10));
        Assert.False(validator.CommitEpoch(7)); // cannot go backwards
        Assert.False(validator.CommitEpoch(10)); // equal rejected
        Assert.Equal(10UL, validator.CurrentEpoch);
    }

    [Fact]
    public void MalformedBundle_ReturnsMalformed()
    {
        var validator = new PolicyValidator(_tpm, NvIndex, _publicKey);
        var empty = new PolicyBundle();
        Assert.Equal(PolicyValidator.ValidationResult.Malformed, validator.Validate(empty));
    }

    [Fact]
    public void WrongKey_InvalidSignature()
    {
        // Use a different key pair for verification.
        var generator = new Ed25519KeyPairGenerator();
        generator.Init(new Ed25519KeyGenerationParameters(new SecureRandom()));
        var otherPair = generator.GenerateKeyPair();
        var otherPub = ((Ed25519PublicKeyParameters)otherPair.Public).GetEncoded();

        var validator = new PolicyValidator(_tpm, NvIndex, otherPub);
        var bundle = MakeBundle("baseline", 5, "payload"u8.ToArray());
        Assert.Equal(PolicyValidator.ValidationResult.InvalidSignature, validator.Validate(bundle));
    }

    public void Dispose() => _tpm.Dispose();
}
