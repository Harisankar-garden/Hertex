using System.Numerics;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;

namespace EndpointAgent.Core.Tpm;

/// <summary>
/// Deterministic in-process TPM simulator used by CI and unit tests.
/// Private keys remain inside the simulator and are never exposed through the
/// public TPM abstraction.
/// </summary>
public sealed class SimulatedTpmProvider : ITpmProvider, IDisposable
{
    private const uint EnvelopeMagic = 0x31505345; // "ESP1"
    private const int NonceSize = 12;
    private const int TagSize = 16;
    private const int MaximumEnvelopeFieldSize = 4096;

    private static readonly BigInteger CurvePrime = ParseHexBigInteger(
        "FFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFF");
    private static readonly BigInteger CurveOrder = ParseHexBigInteger(
        "FFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551");
    private static readonly BigInteger CurveB = ParseHexBigInteger(
        "5AC635D8AA3A93E7B3EBBD55769886BC651D06B0CC53B0F63BCE3C3E27D2604B");
    private static readonly BigInteger CurveA = CurvePrime - 3;

    private readonly object _gate = new();
    private readonly Dictionary<string, ECDsa> _keys = new(StringComparer.Ordinal);
    private readonly Dictionary<ulong, ulong> _nvIndices = [];
    private readonly ECDsa _endorsementKey;
    private bool _disposed;

    public SimulatedTpmProvider()
    {
        _endorsementKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
    }

    /// <summary>Simulated EK public key used by a platform MakeCredential.</summary>
    public byte[] EndorsementKeyPublicKey => ExportSubjectPublicKeyInfo(_endorsementKey);

    public TpmKeyReference GenerateEcdsaP256Key(string keyName)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(keyName);
        ObjectDisposedException.ThrowIf(_disposed, this);

        lock (_gate)
        {
            if (_keys.TryGetValue(keyName, out var existing))
            {
                return CreateReference(keyName, existing);
            }

            var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
            _keys.Add(keyName, key);
            return CreateReference(keyName, key);
        }
    }

    public TpmKeyReference GetEcdsaP256Key(string keyName)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(keyName);
        ObjectDisposedException.ThrowIf(_disposed, this);

        lock (_gate)
        {
            if (!_keys.TryGetValue(keyName, out var key))
            {
                throw new TpmException(
                    TpmErrorCode.NotFound,
                    $"TPM key '{keyName}' was not found.");
            }

            return CreateReference(keyName, key);
        }
    }

    public CredentialActivationResult ActivateCredential(CredentialActivationRequest request)
    {
        ArgumentNullException.ThrowIfNull(request);
        ObjectDisposedException.ThrowIf(_disposed, this);

        ECDsa attestationKey;
        lock (_gate)
        {
            if (!_keys.TryGetValue(request.KeyName, out var key))
            {
                throw new TpmException(
                    TpmErrorCode.NotFound,
                    $"TPM key '{request.KeyName}' was not found.");
            }

            attestationKey = key;
        }

        try
        {
            var ekName = ComputeKeyName(_endorsementKey);
            var akName = ComputeKeyName(attestationKey);

            var boundAkName = DecryptEnvelope(
                DeserializeEnvelope(request.EncryptedSecret),
                _endorsementKey,
                ekName);

            if (!CryptographicOperations.FixedTimeEquals(boundAkName, akName))
            {
                throw new TpmException(
                    TpmErrorCode.CredentialActivationFailed,
                    "The credential is not bound to this TPM attestation key.");
            }

            var secret = DecryptEnvelope(
                DeserializeEnvelope(request.CredentialBlob),
                attestationKey,
                akName);

            var certificateInfo = SHA256.HashData(
                Concat(akName, ekName));

            return new CredentialActivationResult(certificateInfo, secret);
        }
        catch (TpmException)
        {
            throw;
        }
        catch (Exception exception) when (
            exception is CryptographicException or FormatException or IOException)
        {
            throw new TpmException(
                TpmErrorCode.CredentialActivationFailed,
                "TPM ActivateCredential failed.",
                exception);
        }
    }

    public ulong ReadNvIndex(ulong index)
    {
        ObjectDisposedException.ThrowIf(_disposed, this);
        lock (_gate)
        {
            return _nvIndices.TryGetValue(index, out var value) ? value : 0UL;
        }
    }

    public bool TryWriteNvIndexIfGreater(ulong index, ulong value)
    {
        ObjectDisposedException.ThrowIf(_disposed, this);
        if (value == 0)
        {
            return false;
        }

        lock (_gate)
        {
            var current = _nvIndices.TryGetValue(index, out var stored) ? stored : 0UL;
            if (value <= current)
            {
                return false;
            }

            _nvIndices[index] = value;
            return true;
        }
    }

    /// <summary>
    /// Simulates the platform's TPM2_MakeCredential operation for a key held by
    /// this simulator. This helper is intentionally simulator-only.
    /// </summary>
    public SimulatedCredential CreateCredential(string keyName, byte[] secret)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(keyName);
        ArgumentNullException.ThrowIfNull(secret);
        ObjectDisposedException.ThrowIf(_disposed, this);

        if (secret.Length < 16 || secret.Length > 128)
        {
            throw new ArgumentOutOfRangeException(
                nameof(secret),
                "A simulated credential secret must contain between 16 and 128 bytes.");
        }

        ECDsa attestationKey;
        lock (_gate)
        {
            if (!_keys.TryGetValue(keyName, out var key))
            {
                throw new TpmException(
                    TpmErrorCode.NotFound,
                    $"TPM key '{keyName}' was not found.");
            }

            attestationKey = key;
        }

        var akName = ComputeKeyName(attestationKey);
        var ekName = ComputeKeyName(_endorsementKey);
        var credentialBlob = EncryptForPublic(attestationKey, secret, akName);
        var encryptedSecret = EncryptForPublic(_endorsementKey, akName, ekName);

        return new SimulatedCredential(credentialBlob, encryptedSecret);
    }

    public byte[] CreateCertificateSigningRequest(string keyName, string commonName)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(keyName);
        ArgumentException.ThrowIfNullOrWhiteSpace(commonName);
        ObjectDisposedException.ThrowIf(_disposed, this);

        ECDsa key;
        lock (_gate)
        {
            if (!_keys.TryGetValue(keyName, out var existing))
            {
                throw new TpmException(
                    TpmErrorCode.NotFound,
                    $"TPM key '{keyName}' was not found.");
            }
            key = existing;
        }

        var subject = new System.Security.Cryptography.X509Certificates.X500DistinguishedName($"CN={commonName}");
        var request = new System.Security.Cryptography.X509Certificates.CertificateRequest(
            subject, key, System.Security.Cryptography.HashAlgorithmName.SHA256);
        return request.CreateSigningRequest();
    }

    public X509Certificate2 AttachCertificate(
        string keyName,
        string certificatePem)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(keyName);
        ArgumentException.ThrowIfNullOrWhiteSpace(certificatePem);
        ObjectDisposedException.ThrowIf(_disposed, this);

        ECDsa key;
        lock (_gate)
        {
            if (!_keys.TryGetValue(keyName, out var existing))
            {
                throw new TpmException(
                    TpmErrorCode.NotFound,
                    $"TPM key '{keyName}' was not found.");
            }
            key = existing;
        }

        using var certificate = X509Certificate2.CreateFromPem(certificatePem);
        return certificate.CopyWithPrivateKey(key);
    }

    public void Dispose()
    {
        lock (_gate)
        {
            if (_disposed)
            {
                return;
            }

            _disposed = true;
            foreach (var key in _keys.Values)
            {
                key.Dispose();
            }

            _keys.Clear();
            _nvIndices.Clear();
            _endorsementKey.Dispose();
        }
    }

    private static TpmKeyReference CreateReference(string keyName, ECDsa key)
    {
        return new TpmKeyReference(
            keyName,
            TpmKeyAlgorithm.EcdsaP256,
            ExportSubjectPublicKeyInfo(key));
    }

    private static byte[] ExportSubjectPublicKeyInfo(ECDsa key)
    {
        return key.ExportSubjectPublicKeyInfo();
    }

    private static byte[] ComputeKeyName(ECDsa key)
    {
        return SHA256.HashData(ExportSubjectPublicKeyInfo(key));
    }

    private static byte[] EncryptForPublic(
        ECDsa receiverPublicKey,
        byte[] plaintext,
        byte[] associatedData)
    {
        using var ephemeral = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var sharedSecret = DeriveEcdhSecret(
            ephemeral.ExportParameters(includePrivateParameters: true),
            receiverPublicKey.ExportParameters(includePrivateParameters: false));

        var nonce = RandomNumberGenerator.GetBytes(NonceSize);
        var ciphertext = new byte[plaintext.Length];
        var tag = new byte[TagSize];

        using (var aes = new AesGcm(sharedSecret, TagSize))
        {
            aes.Encrypt(nonce, plaintext, ciphertext, tag, associatedData);
        }

        CryptographicOperations.ZeroMemory(sharedSecret);
        return SerializeEnvelope(new CredentialEnvelope(
            ephemeral.ExportSubjectPublicKeyInfo(),
            nonce,
            tag,
            ciphertext));
    }

    private static byte[] DecryptEnvelope(
        CredentialEnvelope envelope,
        ECDsa receiverPrivateKey,
        byte[] associatedData)
    {
        using var ephemeral = ECDsa.Create();
        ephemeral.ImportSubjectPublicKeyInfo(envelope.EphemeralPublicKey, out _);
        var sharedSecret = DeriveEcdhSecret(
            receiverPrivateKey.ExportParameters(includePrivateParameters: true),
            ephemeral.ExportParameters(includePrivateParameters: false));

        var plaintext = new byte[envelope.Ciphertext.Length];
        try
        {
            using var aes = new AesGcm(sharedSecret, TagSize);
            aes.Decrypt(
                envelope.Nonce,
                envelope.Ciphertext,
                envelope.Tag,
                plaintext,
                associatedData);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(sharedSecret);
        }

        return plaintext;
    }

    private static byte[] SerializeEnvelope(CredentialEnvelope envelope)
    {
        using var stream = new MemoryStream();
        using (var writer = new BinaryWriter(stream, Encoding.UTF8, leaveOpen: true))
        {
            writer.Write(EnvelopeMagic);
            writer.Write(envelope.EphemeralPublicKey.Length);
            writer.Write(envelope.EphemeralPublicKey);
            writer.Write(envelope.Nonce.Length);
            writer.Write(envelope.Nonce);
            writer.Write(envelope.Tag.Length);
            writer.Write(envelope.Tag);
            writer.Write(envelope.Ciphertext.Length);
            writer.Write(envelope.Ciphertext);
        }

        return stream.ToArray();
    }

    private static CredentialEnvelope DeserializeEnvelope(byte[] serialized)
    {
        ArgumentNullException.ThrowIfNull(serialized);

        try
        {
            using var stream = new MemoryStream(serialized, writable: false);
            using var reader = new BinaryReader(stream, Encoding.UTF8, leaveOpen: true);
            if (reader.ReadUInt32() != EnvelopeMagic)
            {
                throw new FormatException("Unknown simulated credential envelope.");
            }

            var ephemeral = ReadField(reader);
            var nonce = ReadField(reader);
            var tag = ReadField(reader);
            var ciphertext = ReadField(reader);

            if (nonce.Length != NonceSize || tag.Length != TagSize)
            {
                throw new FormatException("Invalid simulated credential envelope lengths.");
            }

            return new CredentialEnvelope(ephemeral, nonce, tag, ciphertext);
        }
        catch (EndOfStreamException exception)
        {
            throw new FormatException("Truncated simulated credential envelope.", exception);
        }
    }

    private static byte[] ReadField(BinaryReader reader)
    {
        var length = reader.ReadInt32();
        if (length < 0 || length > MaximumEnvelopeFieldSize)
        {
            throw new FormatException("Invalid simulated credential envelope field length.");
        }

        return reader.ReadBytes(length);
    }

    private static byte[] DeriveEcdhSecret(
        ECParameters privateParameters,
        ECParameters publicParameters)
    {
        if (privateParameters.D is null)
        {
            throw new CryptographicException("The simulator requires P-256 ECDH key material.");
        }

        var privateScalar = new BigInteger(
            privateParameters.D,
            isUnsigned: true,
            isBigEndian: true);
        if (privateScalar <= BigInteger.Zero || privateScalar >= CurveOrder)
        {
            throw new CryptographicException("The simulator ECDH private scalar is out of range.");
        }

        if (publicParameters.Q.X is null || publicParameters.Q.Y is null)
        {
            throw new CryptographicException("The simulator requires P-256 ECDH public key material.");
        }

        var peer = new AffinePoint(
            new BigInteger(publicParameters.Q.X, isUnsigned: true, isBigEndian: true),
            new BigInteger(publicParameters.Q.Y, isUnsigned: true, isBigEndian: true),
            IsInfinity: false);
        ValidatePoint(peer);

        var sharedPoint = MultiplyPoint(privateScalar, peer);
        if (sharedPoint.IsInfinity)
        {
            throw new CryptographicException("The simulator ECDH shared point is invalid.");
        }

        var xBytes = sharedPoint.X.ToByteArray(isUnsigned: true, isBigEndian: true);
        if (xBytes.Length > 32)
        {
            throw new CryptographicException("The simulator ECDH shared secret is too large.");
        }

        var padded = new byte[32];
        Buffer.BlockCopy(xBytes, 0, padded, 32 - xBytes.Length, xBytes.Length);
        return SHA256.HashData(padded);
    }

    private static void ValidatePoint(AffinePoint point)
    {
        if (point.X < BigInteger.Zero || point.X >= CurvePrime ||
            point.Y < BigInteger.Zero || point.Y >= CurvePrime)
        {
            throw new CryptographicException("The simulator ECDH public point is out of range.");
        }

        var left = Modulo(
            (point.X * point.X * point.X) + (CurveA * point.X) + CurveB,
            CurvePrime);
        var right = Modulo(point.Y * point.Y, CurvePrime);
        if (left != right)
        {
            throw new CryptographicException("The simulator ECDH public point is not on P-256.");
        }
    }

    private static AffinePoint MultiplyPoint(BigInteger scalar, AffinePoint point)
    {
        var result = AffinePoint.Infinity;
        var addend = point;
        var remaining = scalar;

        while (remaining > BigInteger.Zero)
        {
            if ((remaining & BigInteger.One) != BigInteger.Zero)
            {
                result = AddPoints(result, addend);
            }

            addend = AddPoints(addend, addend);
            remaining >>= 1;
        }

        return result;
    }

    private static AffinePoint AddPoints(AffinePoint left, AffinePoint right)
    {
        if (left.IsInfinity)
        {
            return right;
        }

        if (right.IsInfinity)
        {
            return left;
        }

        BigInteger slope;
        if (left.X == right.X)
        {
            if (left.Y != right.Y || left.Y.IsZero)
            {
                return AffinePoint.Infinity;
            }

            var numerator = Modulo(
                (3 * left.X * left.X) + CurveA,
                CurvePrime);
            var denominator = Modulo(2 * left.Y, CurvePrime);
            slope = Modulo(numerator * ModularInverse(denominator, CurvePrime), CurvePrime);
        }
        else
        {
            var numerator = Modulo(right.Y - left.Y, CurvePrime);
            var denominator = Modulo(right.X - left.X, CurvePrime);
            slope = Modulo(numerator * ModularInverse(denominator, CurvePrime), CurvePrime);
        }

        var x = Modulo(
            (slope * slope) - left.X - right.X,
            CurvePrime);
        var y = Modulo(
            (slope * (left.X - x)) - left.Y,
            CurvePrime);
        return new AffinePoint(x, y, IsInfinity: false);
    }

    private static BigInteger ModularInverse(BigInteger value, BigInteger modulus)
    {
        value = Modulo(value, modulus);
        if (value.IsZero)
        {
            throw new CryptographicException("The simulator ECDH point is not invertible.");
        }

        BigInteger oldR = value;
        BigInteger currentR = modulus;
        BigInteger oldT = BigInteger.One;
        BigInteger currentT = BigInteger.Zero;

        while (!currentR.IsZero)
        {
            var quotient = oldR / currentR;
            (oldR, currentR) = (currentR, oldR - (quotient * currentR));
            (oldT, currentT) = (currentT, oldT - (quotient * currentT));
        }

        if (oldR != BigInteger.One)
        {
            throw new CryptographicException("The simulator ECDH point is not invertible.");
        }

        return Modulo(oldT, modulus);
    }

    private static BigInteger Modulo(BigInteger value, BigInteger modulus)
    {
        var result = value % modulus;
        return result < BigInteger.Zero ? result + modulus : result;
    }

    private static BigInteger ParseHexBigInteger(string value)
    {
        return new BigInteger(
            Convert.FromHexString(value),
            isUnsigned: true,
            isBigEndian: true);
    }

    private static byte[] Concat(byte[] first, byte[] second)
    {
        var result = new byte[first.Length + second.Length];
        Buffer.BlockCopy(first, 0, result, 0, first.Length);
        Buffer.BlockCopy(second, 0, result, first.Length, second.Length);
        return result;
    }

    private sealed record CredentialEnvelope(
        byte[] EphemeralPublicKey,
        byte[] Nonce,
        byte[] Tag,
        byte[] Ciphertext);

    private readonly record struct AffinePoint(BigInteger X, BigInteger Y, bool IsInfinity)
    {
        public static AffinePoint Infinity => new(BigInteger.Zero, BigInteger.Zero, true);
    }
}

/// <summary>Opaque output of the simulator's MakeCredential helper.</summary>
public sealed record SimulatedCredential(byte[] CredentialBlob, byte[] EncryptedSecret);
