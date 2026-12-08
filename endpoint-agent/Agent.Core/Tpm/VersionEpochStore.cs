namespace EndpointAgent.Core.Tpm;

/// <summary>
/// Fail-closed anti-rollback store for the last-applied policy
/// <c>version_epoch</c>. The backing provider must make
/// <see cref="ITpmNvStorage.TryWriteNvIndexIfGreater"/> atomic across callers.
/// </summary>
public sealed class VersionEpochStore
{
    /// <summary>
    /// Default application-owned TPM NV index. Deployments may override it in
    /// <see cref="WindowsTpmOptions.VersionEpochNvIndex"/>.
    /// </summary>
    public const ulong DefaultNvIndex = 0x01500001;

    private readonly ITpmNvStorage _storage;
    private readonly ulong _nvIndex;
    private readonly object _gate = new();

    public VersionEpochStore(ITpmNvStorage storage, ulong? nvIndex = null)
    {
        _storage = storage ?? throw new ArgumentNullException(nameof(storage));
        _nvIndex = nvIndex ?? DefaultNvIndex;
    }

    /// <summary>The TPM NV index used by this store.</summary>
    public ulong NvIndex => _nvIndex;

    /// <summary>Reads the last accepted policy epoch from TPM NV storage.</summary>
    public ulong Current
    {
        get
        {
            lock (_gate)
            {
                return _storage.ReadNvIndex(_nvIndex);
            }
        }
    }

    /// <summary>
    /// Returns whether an epoch is newer than the persisted epoch. Epoch zero
    /// is invalid because it is reserved as "not initialized".
    /// </summary>
    public bool IsAcceptable(ulong candidate)
    {
        return candidate != 0 && candidate > Current;
    }

    /// <summary>
    /// Advances the persisted epoch. Equal and older values are rejected and
    /// never mutate TPM state.
    /// </summary>
    public void Advance(ulong candidate)
    {
        if (candidate == 0)
        {
            throw new TpmException(
                TpmErrorCode.InvalidArgument,
                "Policy version epoch zero is not a valid persisted epoch.");
        }

        lock (_gate)
        {
            var stored = _storage.ReadNvIndex(_nvIndex);
            if (candidate <= stored)
            {
                throw new VersionRollbackException(stored, candidate);
            }

            if (!_storage.TryWriteNvIndexIfGreater(_nvIndex, candidate))
            {
                // Another process may have advanced the index between the read
                // and write. Re-read so the error reports the committed value.
                var latest = _storage.ReadNvIndex(_nvIndex);
                throw new VersionRollbackException(latest, candidate);
            }
        }
    }
}
