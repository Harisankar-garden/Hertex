using EndpointAgent.Core.Ipc;

namespace EndpointAgent.Service;

/// <summary>
/// Thread-safe snapshot of the agent's runtime state.
///
/// The service worker updates it while it enrolls, connects, and applies
/// policy; the IPC host reads it to answer the status requests the
/// user-session UI makes over the local named pipe.
/// </summary>
public sealed class AgentRuntimeState
{
    private readonly object _gate = new();
    private string _orgId = string.Empty;
    private string _deviceId = string.Empty;
    private string _agentVersion = string.Empty;
    private bool _enrolled;
    private bool _connected;
    private string _policyState = "Unknown";
    private ulong _policyVersion;
    private DateTimeOffset? _lastPolicySyncUtc;
    private IReadOnlyList<string> _activeAdapters = [];
    private Func<long>? _pendingAuditProvider;
    private Func<Task>? _syncHandler;

    /// <summary>Records the identity this agent runs under.</summary>
    public void SetIdentity(string orgId, string deviceId, string agentVersion)
    {
        lock (_gate)
        {
            _orgId = orgId ?? string.Empty;
            _deviceId = deviceId ?? string.Empty;
            _agentVersion = agentVersion ?? string.Empty;
        }
    }

    /// <summary>Records whether the endpoint holds a valid device identity.</summary>
    public void SetEnrolled(bool enrolled)
    {
        lock (_gate)
        {
            _enrolled = enrolled;
        }
    }

    /// <summary>Records whether the policy stream is connected.</summary>
    public void SetConnected(bool connected)
    {
        lock (_gate)
        {
            _connected = connected;
        }
    }

    /// <summary>Records the outcome of the last policy application.</summary>
    public void SetPolicy(string state, ulong version, DateTimeOffset appliedAtUtc)
    {
        lock (_gate)
        {
            _policyState = state ?? "Unknown";
            _policyVersion = version;
            _lastPolicySyncUtc = appliedAtUtc;
        }
    }

    /// <summary>Records which enforcement adapters the last policy activated.</summary>
    public void SetActiveAdapters(IReadOnlyList<string> adapters)
    {
        lock (_gate)
        {
            _activeAdapters = adapters ?? [];
        }
    }

    /// <summary>
    /// Registers the source of the queued-audit-event count. The count lives
    /// in the audit queue, so the state asks for it when a snapshot is taken.
    /// </summary>
    public void SetPendingAuditProvider(Func<long> provider)
    {
        lock (_gate)
        {
            _pendingAuditProvider = provider;
        }
    }

    /// <summary>Registers the callback that re-opens the policy stream.</summary>
    public void SetSyncHandler(Func<Task> handler)
    {
        lock (_gate)
        {
            _syncHandler = handler;
        }
    }

    /// <summary>
    /// Asks the agent to re-open its policy stream. Returns null when the
    /// agent is not ready to sync yet.
    /// </summary>
    public Task? RequestSync()
    {
        Func<Task>? handler;
        lock (_gate)
        {
            handler = _syncHandler;
        }

        return handler is null ? null : Task.Run(handler);
    }

    /// <summary>Takes a consistent snapshot of the current state.</summary>
    public AgentStatus Snapshot()
    {
        Func<long>? pendingProvider;
        string orgId;
        string deviceId;
        string agentVersion;
        bool enrolled;
        bool connected;
        string policyState;
        ulong policyVersion;
        DateTimeOffset? lastSync;
        IReadOnlyList<string> adapters;

        lock (_gate)
        {
            pendingProvider = _pendingAuditProvider;
            orgId = _orgId;
            deviceId = _deviceId;
            agentVersion = _agentVersion;
            enrolled = _enrolled;
            connected = _connected;
            policyState = _policyState;
            policyVersion = _policyVersion;
            lastSync = _lastPolicySyncUtc;
            adapters = _activeAdapters;
        }

        var pending = 0L;
        if (pendingProvider is not null)
        {
            try
            {
                pending = pendingProvider();
            }
            catch (Exception)
            {
                // A status request must never fail because a counter could not
                // be read.
                pending = 0;
            }
        }

        return new AgentStatus
        {
            OrgId = orgId,
            DeviceId = deviceId,
            AgentVersion = agentVersion,
            Enrolled = enrolled,
            Connected = connected,
            PolicyState = policyState,
            PolicyVersion = policyVersion,
            LastPolicySyncUtc = lastSync,
            ActiveAdapters = adapters,
            PendingAuditEvents = pending,
            ObservedAtUtc = DateTimeOffset.UtcNow,
        };
    }
}
