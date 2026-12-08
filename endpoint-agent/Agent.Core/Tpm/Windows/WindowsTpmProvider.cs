using EndpointAgent.Core.Tpm;

namespace EndpointAgent.Core.Tpm.Windows;

/// <summary>Windows TPM provider composed from NCrypt and TBS adapters.</summary>
public sealed class WindowsTpmProvider : ITpmProvider, IDisposable
{
    private readonly ITpmKeyStore _keyStore;
    private readonly ITbsTpmClient _tbsTpmClient;
    private readonly WindowsTpmOptions _options;
    private bool _disposed;

    /// <summary>Creates the production Windows provider.</summary>
    public WindowsTpmProvider(WindowsTpmOptions? options = null)
    {
        _options = options ?? new WindowsTpmOptions();
        _keyStore = new WindowsNcryptTpmKeyStore(_options.ProviderName);
        _tbsTpmClient = new TbsTpmClient();
    }

    /// <summary>Creates a provider over injected adapters for testing.</summary>
    public WindowsTpmProvider(
        ITpmKeyStore keyStore,
        ITbsTpmClient tbsTpmClient,
        WindowsTpmOptions? options = null)
    {
        _keyStore = keyStore ?? throw new ArgumentNullException(nameof(keyStore));
        _tbsTpmClient = tbsTpmClient ?? throw new ArgumentNullException(nameof(tbsTpmClient));
        _options = options ?? new WindowsTpmOptions();
    }

    /// <inheritdoc />
    public TpmKeyReference GenerateEcdsaP256Key(string keyName)
    {
        ObjectDisposedException.ThrowIf(_disposed, this);
        ArgumentException.ThrowIfNullOrWhiteSpace(keyName);
        return _keyStore.GenerateEcdsaP256Key(keyName);
    }

    /// <inheritdoc />
    public TpmKeyReference GetEcdsaP256Key(string keyName)
    {
        ObjectDisposedException.ThrowIf(_disposed, this);
        ArgumentException.ThrowIfNullOrWhiteSpace(keyName);
        return _keyStore.GetEcdsaP256Key(keyName);
    }

    /// <inheritdoc />
    public CredentialActivationResult ActivateCredential(CredentialActivationRequest request)
    {
        ObjectDisposedException.ThrowIf(_disposed, this);
        ArgumentNullException.ThrowIfNull(request);

        if (!_options.ActivationHandles.TryGetValue(request.KeyName, out var activation))
        {
            throw new TpmException(
                TpmErrorCode.NotFound,
                $"No TPM activation handle is configured for key '{request.KeyName}'.");
        }

        return _tbsTpmClient.ActivateCredential(
            activation.ActivateHandle,
            activation.EndorsementKeyHandle,
            activation.ActivateAuthValue,
            activation.EndorsementAuthValue,
            request);
    }

    /// <inheritdoc />
    public byte[] CreateCertificateSigningRequest(string keyName, string commonName)
    {
        ObjectDisposedException.ThrowIf(_disposed, this);
        ArgumentException.ThrowIfNullOrWhiteSpace(keyName);
        ArgumentException.ThrowIfNullOrWhiteSpace(commonName);

        if (_keyStore is WindowsNcryptTpmKeyStore ncryptStore)
        {
            return ncryptStore.CreateCertificateSigningRequest(keyName, commonName);
        }

        throw new TpmException(
            TpmErrorCode.NotSupported,
            "CSR creation requires the NCrypt key store.");
    }

    /// <inheritdoc />
    public System.Security.Cryptography.X509Certificates.X509Certificate2 AttachCertificate(
        string keyName,
        string certificatePem)
    {
        ObjectDisposedException.ThrowIf(_disposed, this);
        ArgumentException.ThrowIfNullOrWhiteSpace(keyName);
        ArgumentException.ThrowIfNullOrWhiteSpace(certificatePem);
        return _keyStore.AttachCertificate(keyName, certificatePem);
    }

    /// <inheritdoc />
    public ulong ReadNvIndex(ulong index)
    {
        ObjectDisposedException.ThrowIf(_disposed, this);
        return _tbsTpmClient.ReadNvIndex(
            index,
            _options.OwnerAuthValue,
            _options.IndexAuthValue);
    }

    /// <inheritdoc />
    public bool TryWriteNvIndexIfGreater(ulong index, ulong value)
    {
        ObjectDisposedException.ThrowIf(_disposed, this);
        return _tbsTpmClient.TryWriteNvIndexIfGreater(
            index,
            value,
            _options.OwnerAuthValue,
            _options.IndexAuthValue);
    }

    /// <summary>Reads the NV index configured by <see cref="WindowsTpmOptions.VersionEpochNvIndex"/>.</summary>
    public ulong ReadNvIndex()
    {
        ObjectDisposedException.ThrowIf(_disposed, this);
        return ReadNvIndex(_options.VersionEpochNvIndex);
    }

    /// <summary>Advances the NV index configured by <see cref="WindowsTpmOptions.VersionEpochNvIndex"/>.</summary>
    public bool TryWriteNvIndexIfGreater(ulong value)
    {
        ObjectDisposedException.ThrowIf(_disposed, this);
        return TryWriteNvIndexIfGreater(_options.VersionEpochNvIndex, value);
    }

    /// <summary>Releases the composed adapters when they own disposable resources.</summary>
    public void Dispose()
    {
        if (_disposed)
        {
            return;
        }

        _disposed = true;

        try
        {
            if (_keyStore is IDisposable disposableKeyStore)
            {
                disposableKeyStore.Dispose();
            }
        }
        finally
        {
            if (_tbsTpmClient is IDisposable disposableTbsClient &&
                !ReferenceEquals(_tbsTpmClient, _keyStore))
            {
                disposableTbsClient.Dispose();
            }
        }
    }
}
