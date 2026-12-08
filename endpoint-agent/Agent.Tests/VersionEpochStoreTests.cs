using EndpointAgent.Core.Tpm;

namespace Agent.Tests;

public sealed class VersionEpochStoreTests
{
    [Fact]
    public void Advance_StoresNewerEpoch()
    {
        using var tpm = new SimulatedTpmProvider();
        var store = new VersionEpochStore(tpm);

        store.Advance(10);

        Assert.Equal(10UL, store.Current);
        Assert.True(store.IsAcceptable(11));
    }

    [Fact]
    public void Advance_RejectsOlderEpochWithoutMutatingNvState()
    {
        using var tpm = new SimulatedTpmProvider();
        var store = new VersionEpochStore(tpm);
        store.Advance(10);

        var error = Assert.Throws<VersionRollbackException>(() => store.Advance(9));

        Assert.Equal(10UL, error.StoredEpoch);
        Assert.Equal(9UL, error.AttemptedEpoch);
        Assert.Equal(10UL, store.Current);
    }

    [Fact]
    public void Advance_RejectsEqualEpoch()
    {
        using var tpm = new SimulatedTpmProvider();
        var store = new VersionEpochStore(tpm);
        store.Advance(10);

        var error = Assert.Throws<VersionRollbackException>(() => store.Advance(10));

        Assert.Equal(10UL, store.Current);
    }

    [Fact]
    public void Advance_RejectsEpochZero()
    {
        using var tpm = new SimulatedTpmProvider();
        var store = new VersionEpochStore(tpm);

        var error = Assert.Throws<TpmException>(() => store.Advance(0));

        Assert.Equal(TpmErrorCode.InvalidArgument, error.Code);
    }

    [Fact]
    public void ConcurrentAdvances_CommitOnlyMonotonicallyIncreasingValues()
    {
        using var tpm = new SimulatedTpmProvider();
        var store = new VersionEpochStore(tpm);

        Parallel.For(1, 101, candidate =>
        {
            try
            {
                store.Advance((ulong)candidate);
            }
            catch (VersionRollbackException)
            {
                // Expected when a lower candidate loses the race.
            }
        });

        Assert.Equal(100UL, store.Current);
        Assert.False(store.IsAcceptable(100));
        Assert.False(store.IsAcceptable(99));
        Assert.True(store.IsAcceptable(101));
    }
}
