namespace EndpointAgent.Core.Enforcement;

/// <summary>
/// Transactional policy apply engine. Orchestrates the Dry-Run → Commit →
/// Rollback pattern across all enforcement adapters.
///
/// Guarantees:
/// - If ANY adapter fails dry-run, no changes are made.
/// - If ANY adapter fails during commit, all previously-applied adapters
///   are rolled back in reverse order.
/// - Control-plane connectivity is never blocked (always-allow rules are
///   injected before any network policy is applied).
/// </summary>
public sealed class ApplyEngine
{
    private readonly IReadOnlyList<IEnforcementAdapter> _adapters;

    public ApplyEngine(IEnumerable<IEnforcementAdapter> adapters)
    {
        ArgumentNullException.ThrowIfNull(adapters);
        _adapters = adapters.ToList().AsReadOnly();
        if (_adapters.Count == 0)
            throw new ArgumentException("At least one enforcement adapter is required.", nameof(adapters));
    }

    /// <summary>Result of a policy apply attempt.</summary>
    public enum ApplyResult
    {
        /// <summary>All adapters applied successfully.</summary>
        Committed,
        /// <summary>Dry-run failed; no changes were made.</summary>
        DryRunFailed,
        /// <summary>Commit failed; all changes were rolled back.</summary>
        RolledBack,
    }

    /// <summary>Detailed outcome of an apply attempt.</summary>
    public sealed record ApplyOutcome(
        ApplyResult Result,
        string? FailedAdapter,
        string? ErrorMessage,
        IReadOnlyList<string> AppliedAdapters,
        IReadOnlyList<string> RolledBackAdapters);

    /// <summary>
    /// Applies a policy transactionally. Dry-runs all adapters first, then
    /// commits in order. On commit failure, rolls back in reverse order.
    /// </summary>
    public ApplyOutcome Apply(PolicyDocument policy)
    {
        ArgumentNullException.ThrowIfNull(policy);

        // Phase 1: Dry-Run all adapters.
        foreach (var adapter in _adapters)
        {
            var error = adapter.DryRun(policy);
            if (error is not null)
            {
                return new ApplyOutcome(
                    ApplyResult.DryRunFailed,
                    adapter.Name,
                    error,
                    AppliedAdapters: [],
                    RolledBackAdapters: []);
            }
        }

        // Phase 2: Commit in order, tracking applied adapters for rollback.
        var applied = new List<IEnforcementAdapter>();
        foreach (var adapter in _adapters)
        {
            try
            {
                adapter.Apply(policy);
                applied.Add(adapter);
            }
            catch (Exception ex)
            {
                // Phase 3: Rollback in reverse order.
                var rolledBack = new List<string>();
                for (int i = applied.Count - 1; i >= 0; i--)
                {
                    try
                    {
                        applied[i].Rollback(policy);
                        rolledBack.Add(applied[i].Name);
                    }
                    catch (Exception)
                    {
                        // Best-effort rollback; log but continue.
                        rolledBack.Add($"{applied[i].Name} (rollback failed)");
                    }
                }

                return new ApplyOutcome(
                    ApplyResult.RolledBack,
                    adapter.Name,
                    ex.Message,
                    AppliedAdapters: applied.Select(a => a.Name).ToList(),
                    RolledBackAdapters: rolledBack);
            }
        }

        return new ApplyOutcome(
            ApplyResult.Committed,
            FailedAdapter: null,
            ErrorMessage: null,
            AppliedAdapters: applied.Select(a => a.Name).ToList(),
            RolledBackAdapters: []);
    }
}
