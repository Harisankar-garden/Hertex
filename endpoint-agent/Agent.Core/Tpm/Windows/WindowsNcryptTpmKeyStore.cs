using System.Buffers.Binary;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using EndpointAgent.Core.Tpm;
using Microsoft.Win32.SafeHandles;

namespace EndpointAgent.Core.Tpm.Windows;

/// <summary>Persists non-exportable ECDSA P-256 keys with the Windows CNG TPM provider.</summary>
public class WindowsNcryptTpmKeyStore : ITpmKeyStore
{
    /// <summary>Microsoft's platform TPM key-storage provider name.</summary>
    public const string DefaultProviderName = WindowsTpmOptions.DefaultProviderName;

    private const string AlgorithmProperty = "Algorithm";
    private const string LengthProperty = "Length";
    private const string ExportPolicyProperty = "Export Policy";
    private const string EccPublicBlobType = "ECCPUBLICBLOB";
    private const string EccP256Algorithm = "ECDSA_P256";
    private const uint MachineKeyFlag = 0x00000020;
    private const uint SilentFlag = 0x00000040;
    private const uint NteNotSupported = 0x80090029;
    private const uint NteBufferTooSmall = 0x80090028;
    private const uint NteBadKeyset = 0x80090016;
    private const uint NteNotFound = 0x80090008;
    private const uint NteAlreadyExists = 0x8009000B;
    private const uint EccPublicBlobMagic = 0x31534345;
    private const int P256CoordinateSize = 32;

    private readonly string _providerName;

    /// <summary>Creates a key store for the specified platform TPM provider.</summary>
    public WindowsNcryptTpmKeyStore(string providerName = DefaultProviderName)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(providerName);
        _providerName = providerName;
    }

    /// <inheritdoc />
    public TpmKeyReference GenerateEcdsaP256Key(string keyName)
    {
        EnsureWindows();
        ArgumentException.ThrowIfNullOrWhiteSpace(keyName);

        try
        {
            using var provider = OpenProvider();
            var key = OpenOrCreateMachineKey(provider, keyName);
            using (key)
            {
                ValidateKey(key);
                var publicKey = ExportSubjectPublicKeyInfo(key);
                return new TpmKeyReference(keyName, TpmKeyAlgorithm.EcdsaP256, publicKey);
            }
        }
        catch (TpmException)
        {
            throw;
        }
        catch (DllNotFoundException exception)
        {
            throw NativeFailure("ncrypt.dll is unavailable", exception);
        }
        catch (EntryPointNotFoundException exception)
        {
            throw NativeFailure("the required NCrypt entry point is unavailable", exception);
        }
    }

    /// <inheritdoc />
    public TpmKeyReference GetEcdsaP256Key(string keyName)
    {
        EnsureWindows();
        ArgumentException.ThrowIfNullOrWhiteSpace(keyName);

        try
        {
            using var provider = OpenProvider();
            if (!TryOpenMachineKey(provider, keyName, out var key))
            {
                throw new TpmException(
                    TpmErrorCode.NotFound,
                    $"TPM key '{keyName}' was not found in provider '{_providerName}'.");
            }

            using (key)
            {
                ValidateKey(key);
                var publicKey = ExportSubjectPublicKeyInfo(key);
                return new TpmKeyReference(keyName, TpmKeyAlgorithm.EcdsaP256, publicKey);
            }
        }
        catch (TpmException)
        {
            throw;
        }
        catch (DllNotFoundException exception)
        {
            throw NativeFailure("ncrypt.dll is unavailable", exception);
        }
        catch (EntryPointNotFoundException exception)
        {
            throw NativeFailure("the required NCrypt entry point is unavailable", exception);
        }
    }

    private static void EnsureWindows()
    {
        if (!OperatingSystem.IsWindows())
        {
            throw new TpmException(
                TpmErrorCode.NotSupported,
                "The Windows NCrypt TPM key store is available only on Windows.");
        }
    }

    private SafeNcryptProviderHandle OpenProvider()
    {
        SafeNcryptProviderHandle provider = null!;
        var status = NCryptOpenStorageProvider(out provider, _providerName, 0);
        if (status != 0)
        {
            provider?.Dispose();
            throw NativeFailure(
                $"NCrypt could not open provider '{_providerName}' (status 0x{status:X8}).");
        }

        return provider;
    }

    private static SafeNcryptKeyHandle OpenOrCreateMachineKey(
        SafeNcryptProviderHandle provider,
        string keyName)
    {
        if (TryOpenMachineKey(provider, keyName, out var existing))
        {
            return existing;
        }

        SafeNcryptKeyHandle created = null!;
        // NCryptCreatePersistedKey takes the algorithm, the key name, the
        // legacy key spec and the flags. The key name was missing from the
        // original declaration, so the call shifted every argument by one and
        // the TPM key was created under a garbage name (or the call crashed).
        var status = NCryptCreatePersistedKey(
            provider,
            out created,
            EccP256Algorithm,
            keyName,
            0,
            MachineKeyFlag);

        if (status == NteAlreadyExists)
        {
            created?.Dispose();
            if (TryOpenMachineKey(provider, keyName, out existing))
            {
                return existing;
            }

            throw NativeFailure(
                $"NCrypt reported that TPM key '{keyName}' already exists but could not open it.");
        }

        if (status != 0)
        {
            created?.Dispose();
            throw NativeFailure(
                $"NCrypt could not create TPM key '{keyName}' (status 0x{status:X8}).");
        }

        try
        {
            var lengthStatus = SetDwordProperty(created, LengthProperty, 256);
            if (lengthStatus != 0)
            {
                throw NativeFailure(
                    $"NCrypt could not set the key length for TPM key '{keyName}' " +
                    $"(status 0x{lengthStatus:X8}).");
            }

            var exportPolicyStatus = SetDwordProperty(created, ExportPolicyProperty, 0);
            if (exportPolicyStatus != 0 && exportPolicyStatus != NteNotSupported)
            {
                throw NativeFailure(
                    $"NCrypt could not set the export policy for TPM key '{keyName}' " +
                    $"(status 0x{exportPolicyStatus:X8}).");
            }

            status = NCryptFinalizeKey(created, 0);
            if (status != 0)
            {
                throw NativeFailure(
                    $"NCrypt could not finalize TPM key '{keyName}' (status 0x{status:X8}).");
            }

            return created;
        }
        catch
        {
            created.Dispose();
            throw;
        }
    }

    private static bool TryOpenMachineKey(
        SafeNcryptProviderHandle provider,
        string keyName,
        out SafeNcryptKeyHandle key)
    {
        key = null!;
        var status = NCryptOpenKey(provider, out key, keyName, 0, MachineKeyFlag);
        if (status == 0)
        {
            return true;
        }

        key?.Dispose();
        if (status == NteBadKeyset || status == NteNotFound)
        {
            return false;
        }

        throw NativeFailure(
            $"NCrypt could not open TPM key '{keyName}' (status 0x{status:X8}).");
    }

    private static void ValidateKey(SafeNcryptKeyHandle key)
    {
        var algorithm = GetStringProperty(key, AlgorithmProperty);
        if (!string.Equals(algorithm, EccP256Algorithm, StringComparison.Ordinal))
        {
            throw NativeFailure(
                $"The persisted CNG key uses algorithm '{algorithm}' instead of '{EccP256Algorithm}'.");
        }
    }

    private static uint SetDwordProperty(
        SafeNcryptKeyHandle key,
        string propertyName,
        uint value)
    {
        var buffer = new byte[sizeof(uint)];
        BinaryPrimitives.WriteUInt32LittleEndian(buffer, value);
        var handle = GCHandle.Alloc(buffer, GCHandleType.Pinned);
        try
        {
            return NCryptSetProperty(
                key,
                propertyName,
                handle.AddrOfPinnedObject(),
                (uint)buffer.Length,
                0);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(buffer);
            handle.Free();
        }
    }

    private static string GetStringProperty(
        SafeNcryptKeyHandle key,
        string propertyName)
    {
        var status = NCryptGetProperty(
            key,
            propertyName,
            IntPtr.Zero,
            0,
            out var requiredSize,
            0);

        if (status != 0 && status != NteBufferTooSmall)
        {
            throw NativeFailure(
                $"NCrypt could not query property '{propertyName}' (status 0x{status:X8}).");
        }

        if (requiredSize == 0 || requiredSize > int.MaxValue)
        {
            throw NativeFailure($"NCrypt returned an invalid size for property '{propertyName}'.");
        }

        var buffer = new byte[(int)requiredSize];
        var handle = GCHandle.Alloc(buffer, GCHandleType.Pinned);
        try
        {
            status = NCryptGetProperty(
                key,
                propertyName,
                handle.AddrOfPinnedObject(),
                requiredSize,
                out var actualSize,
                0);

            if (status != 0)
            {
                throw NativeFailure(
                    $"NCrypt could not query property '{propertyName}' (status 0x{status:X8}).");
            }

            if (actualSize > requiredSize)
            {
                throw NativeFailure($"NCrypt returned an invalid size for property '{propertyName}'.");
            }

            var bytes = new byte[(int)actualSize];
            Buffer.BlockCopy(buffer, 0, bytes, 0, bytes.Length);
            var text = Encoding.Unicode.GetString(bytes);
            var terminator = text.IndexOf('\0', StringComparison.Ordinal);
            return terminator >= 0 ? text[..terminator] : text;
        }
        finally
        {
            CryptographicOperations.ZeroMemory(buffer);
            handle.Free();
        }
    }

    private static byte[] ExportSubjectPublicKeyInfo(SafeNcryptKeyHandle key)
    {
        var status = NCryptExportKey(
            key,
            IntPtr.Zero,
            EccPublicBlobType,
            IntPtr.Zero,
            IntPtr.Zero,
            0,
            out var requiredSize,
            SilentFlag);

        if (status != 0 && status != NteBufferTooSmall)
        {
            throw NativeFailure(
                $"NCrypt could not size the ECC public blob (status 0x{status:X8}).");
        }

        if (requiredSize == 0 || requiredSize > int.MaxValue)
        {
            throw NativeFailure("NCrypt returned an invalid ECC public blob size.");
        }

        var buffer = new byte[(int)requiredSize];
        var handle = GCHandle.Alloc(buffer, GCHandleType.Pinned);
        try
        {
            status = NCryptExportKey(
                key,
                IntPtr.Zero,
                EccPublicBlobType,
                IntPtr.Zero,
                handle.AddrOfPinnedObject(),
                requiredSize,
                out var actualSize,
                SilentFlag);

            if (status != 0)
            {
                throw NativeFailure(
                    $"NCrypt could not export the ECC public blob (status 0x{status:X8}).");
            }

            if (actualSize == 0 || actualSize > requiredSize)
            {
                throw NativeFailure("NCrypt returned an invalid ECC public blob size.");
            }

            var publicBlob = new byte[(int)actualSize];
            Buffer.BlockCopy(buffer, 0, publicBlob, 0, publicBlob.Length);
            return ConvertEccPublicBlobToSubjectPublicKeyInfo(publicBlob);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(buffer);
            handle.Free();
        }
    }

    private static byte[] ConvertEccPublicBlobToSubjectPublicKeyInfo(byte[] publicBlob)
    {
        if (publicBlob.Length < 8 ||
            BinaryPrimitives.ReadUInt32LittleEndian(publicBlob) != EccPublicBlobMagic)
        {
            throw NativeFailure("NCrypt returned an invalid ECC public blob.");
        }

        var coordinateSize = BinaryPrimitives.ReadUInt32LittleEndian(publicBlob.AsSpan(4));
        if (coordinateSize != P256CoordinateSize ||
            publicBlob.Length != checked(8 + (2 * P256CoordinateSize)))
        {
            throw NativeFailure("NCrypt returned an ECC public blob that is not P-256.");
        }

        // SubjectPublicKeyInfo for id-ecPublicKey/prime256v1 with an
        // uncompressed SEC1 point (0x04 || X || Y).
        byte[] subjectPublicKeyInfo =
        [
            0x30, 0x59,
            0x30, 0x13,
            0x06, 0x07, 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x02, 0x01,
            0x06, 0x08, 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x03, 0x01, 0x07,
            0x03, 0x42, 0x00, 0x04,
        ];

        Buffer.BlockCopy(
            publicBlob,
            8,
            subjectPublicKeyInfo,
            subjectPublicKeyInfo.Length - (2 * P256CoordinateSize),
            P256CoordinateSize);
        Buffer.BlockCopy(
            publicBlob,
            8 + P256CoordinateSize,
            subjectPublicKeyInfo,
            subjectPublicKeyInfo.Length - P256CoordinateSize,
            P256CoordinateSize);

        return subjectPublicKeyInfo;
    }

    private static TpmException NativeFailure(string message)
    {
        return new TpmException(TpmErrorCode.NativeFailure, message);
    }

    private static TpmException NativeFailure(string message, Exception innerException)
    {
        return new TpmException(TpmErrorCode.NativeFailure, message, innerException);
    }

    /// <summary>
    /// Creates a PKCS#10 CSR signed by the TPM-resident key via CNG.
    /// The private key never leaves the TPM.
    /// </summary>
    public byte[] CreateCertificateSigningRequest(string keyName, string commonName)
    {
        EnsureWindows();
        ArgumentException.ThrowIfNullOrWhiteSpace(keyName);
        ArgumentException.ThrowIfNullOrWhiteSpace(commonName);

        using var provider = OpenProvider();
        if (!TryOpenMachineKey(provider, keyName, out var key))
        {
            throw new TpmException(
                TpmErrorCode.NotFound,
                $"TPM key '{keyName}' was not found in provider '{_providerName}'.");
        }

        using (key)
        {
            ValidateKey(key);
            var publicKey = ExportSubjectPublicKeyInfo(key);

            using var ecdsa = System.Security.Cryptography.ECDsa.Create();
            ecdsa.ImportSubjectPublicKeyInfo(publicKey, out _);

            var subject = new System.Security.Cryptography.X509Certificates.X500DistinguishedName($"CN={commonName}");
            var generator = new NcryptSignatureGenerator(key);
            var request = new System.Security.Cryptography.X509Certificates.CertificateRequest(
                subject, ecdsa, System.Security.Cryptography.HashAlgorithmName.SHA256);
            return request.CreateSigningRequest(generator);
        }
    }

    /// <summary>
    /// Binds an issued device certificate to the NCrypt TPM key so SChannel can
    /// present it for mutual TLS. The private key remains in the TPM.
    /// </summary>
    public X509Certificate2 AttachCertificate(
        string keyName,
        string certificatePem)
    {
        EnsureWindows();
        ArgumentException.ThrowIfNullOrWhiteSpace(keyName);
        ArgumentException.ThrowIfNullOrWhiteSpace(certificatePem);

        if (!OperatingSystem.IsWindows())
        {
            throw new TpmException(
                TpmErrorCode.NotSupported,
                "Attaching a certificate to a TPM key is available only on Windows.");
        }

        using var provider = OpenProvider();
        if (!TryOpenMachineKey(provider, keyName, out var key))
        {
            throw new TpmException(
                TpmErrorCode.NotFound,
                $"TPM key '{keyName}' was not found in provider '{_providerName}'.");
        }

        using (key)
        {
            ValidateKey(key);
            using var cngKey = System.Security.Cryptography.CngKey.Open(
                keyName,
                new System.Security.Cryptography.CngProvider(_providerName),
                System.Security.Cryptography.CngKeyOpenOptions.MachineKey |
                System.Security.Cryptography.CngKeyOpenOptions.Silent);
            using var ecdsa = new System.Security.Cryptography.ECDsaCng(cngKey);
            using var certificate = X509Certificate2.CreateFromPem(certificatePem);
            return certificate.CopyWithPrivateKey(ecdsa);
        }
    }

    /// <summary>
    /// X509SignatureGenerator that delegates signing to the NCrypt TPM key.
    /// </summary>
    private sealed class NcryptSignatureGenerator : System.Security.Cryptography.X509Certificates.X509SignatureGenerator
    {
        private readonly SafeNcryptKeyHandle _key;
        private readonly System.Security.Cryptography.X509Certificates.PublicKey _publicKey;

        public NcryptSignatureGenerator(SafeNcryptKeyHandle key)
        {
            _key = key;
            var spki = ExportSubjectPublicKeyInfo(key);
            using var ecdsa = System.Security.Cryptography.ECDsa.Create();
            ecdsa.ImportSubjectPublicKeyInfo(spki, out _);
            _publicKey = System.Security.Cryptography.X509Certificates.PublicKey.CreateFromSubjectPublicKeyInfo(spki, out _);
        }

        protected override System.Security.Cryptography.X509Certificates.PublicKey BuildPublicKey()
        {
            return _publicKey;
        }

        public override byte[] GetSignatureAlgorithmIdentifier(System.Security.Cryptography.HashAlgorithmName hashAlgorithm)
        {
            // ecdsa-with-SHA256: OID 1.2.840.10045.4.3.2
            return [0x30, 0x0a, 0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x02];
        }

        public override byte[] SignData(byte[] data, System.Security.Cryptography.HashAlgorithmName hashAlgorithm)
        {
            var hash = System.Security.Cryptography.SHA256.HashData(data);
            var signature = new byte[64]; // P-256 raw R||S
            var status = NCryptSignHash(
                _key,
                IntPtr.Zero,
                hash,
                (uint)hash.Length,
                signature,
                (uint)signature.Length,
                out var resultSize,
                0);

            if (status != 0)
            {
                throw NativeFailure($"NCryptSignHash failed (status 0x{status:X8}).");
            }

            // Convert raw R||S to DER-encoded ECDSA signature.
            return ConvertRawToDer(signature.AsSpan(0, (int)resultSize));
        }

        private static byte[] ConvertRawToDer(ReadOnlySpan<byte> raw)
        {
            var r = raw[..32];
            var s = raw[32..];
            // Trim leading zeros and add sign byte if needed.
            static byte[] EncodeInteger(ReadOnlySpan<byte> value)
            {
                var start = 0;
                while (start < value.Length - 1 && value[start] == 0) start++;
                var trimmed = value[start..];
                var needsPad = trimmed[0] > 0x7f;
                var len = trimmed.Length + (needsPad ? 1 : 0);
                var result = new byte[2 + len];
                result[0] = 0x02;
                result[1] = (byte)len;
                if (needsPad) result[2] = 0;
                trimmed.CopyTo(result.AsSpan(needsPad ? 3 : 2));
                return result;
            }

            var rEnc = EncodeInteger(r);
            var sEnc = EncodeInteger(s);
            var seq = new byte[2 + rEnc.Length + sEnc.Length];
            seq[0] = 0x30;
            seq[1] = (byte)(rEnc.Length + sEnc.Length);
            rEnc.CopyTo(seq.AsSpan(2));
            sEnc.CopyTo(seq.AsSpan(2 + rEnc.Length));
            return seq;
        }
    }

    [DllImport("ncrypt.dll", ExactSpelling = true)]
    private static extern uint NCryptSignHash(
        SafeNcryptKeyHandle key,
        IntPtr paddingInfo,
        byte[] hashValue,
        uint hashValueSize,
        byte[] signature,
        uint signatureSize,
        out uint resultSize,
        uint flags);

    [DllImport("ncrypt.dll", ExactSpelling = true)]
    private static extern uint NCryptOpenStorageProvider(
        out SafeNcryptProviderHandle provider,
        [MarshalAs(UnmanagedType.LPWStr)] string providerName,
        uint flags);

    [DllImport("ncrypt.dll", ExactSpelling = true)]
    private static extern uint NCryptOpenKey(
        SafeNcryptProviderHandle provider,
        out SafeNcryptKeyHandle key,
        [MarshalAs(UnmanagedType.LPWStr)] string keyName,
        uint legacyKeySpec,
        uint flags);

    [DllImport("ncrypt.dll", ExactSpelling = true)]
    private static extern uint NCryptCreatePersistedKey(
        SafeNcryptProviderHandle provider,
        out SafeNcryptKeyHandle key,
        [MarshalAs(UnmanagedType.LPWStr)] string algorithm,
        [MarshalAs(UnmanagedType.LPWStr)] string keyName,
        uint legacyKeySpec,
        uint flags);

    [DllImport("ncrypt.dll", ExactSpelling = true)]
    private static extern uint NCryptSetProperty(
        SafeNcryptKeyHandle key,
        [MarshalAs(UnmanagedType.LPWStr)] string propertyName,
        IntPtr input,
        uint inputSize,
        uint flags);

    [DllImport("ncrypt.dll", ExactSpelling = true)]
    private static extern uint NCryptGetProperty(
        SafeNcryptKeyHandle key,
        [MarshalAs(UnmanagedType.LPWStr)] string propertyName,
        IntPtr output,
        uint outputSize,
        out uint resultSize,
        uint flags);

    [DllImport("ncrypt.dll", ExactSpelling = true)]
    private static extern uint NCryptFinalizeKey(SafeNcryptKeyHandle key, uint flags);

    [DllImport("ncrypt.dll", ExactSpelling = true)]
    private static extern uint NCryptExportKey(
        SafeNcryptKeyHandle key,
        IntPtr exportKey,
        [MarshalAs(UnmanagedType.LPWStr)] string blobType,
        IntPtr parameterList,
        IntPtr output,
        uint outputSize,
        out uint resultSize,
        uint flags);

    // NCRYPT_PROV_HANDLE and NCRYPT_KEY_HANDLE are both released through
    // NCryptFreeObject. There is no NCryptFreeStorageProvider export: the old
    // declaration made the SafeHandle release path throw
    // EntryPointNotFoundException, which can terminate the process when a
    // finalizer runs.
    [DllImport("ncrypt.dll", ExactSpelling = true)]
    private static extern uint NCryptFreeObject(IntPtr handle);

    private sealed class SafeNcryptProviderHandle : SafeHandleZeroOrMinusOneIsInvalid
    {
        public SafeNcryptProviderHandle()
            : base(ownsHandle: true)
        {
        }

        protected override bool ReleaseHandle()
        {
            return NCryptFreeObject(handle) == 0;
        }
    }

    private sealed class SafeNcryptKeyHandle : SafeHandleZeroOrMinusOneIsInvalid
    {
        public SafeNcryptKeyHandle()
            : base(ownsHandle: true)
        {
        }

        protected override bool ReleaseHandle()
        {
            return NCryptFreeObject(handle) == 0;
        }
    }
}
