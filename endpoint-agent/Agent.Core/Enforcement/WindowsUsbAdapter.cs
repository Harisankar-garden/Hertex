using EndpointAgent.Core.Audit;

namespace EndpointAgent.Core.Enforcement;

/// <summary>
/// One removable storage device the agent found on the endpoint.
/// </summary>
/// <param name="InstanceId">
/// The Windows device instance id. It identifies the device across reboots
/// and is what the native layer records when it changes a device.
/// </param>
/// <param name="VidPid">
/// The USB vendor and product id in the canonical <c>xxxx:yyyy</c> form, or
/// null when the device does not report one.
/// </param>
/// <param name="SerialNumber">The device serial number, when it reports one.</param>
/// <param name="Description">The operator-facing description of the device.</param>
/// <param name="Removable">
/// True when the device is removable storage. Only removable devices may be
/// blocked or write-protected: the system disk must never be touched.
/// </param>
public sealed record UsbDeviceInfo(
    string InstanceId,
    string? VidPid,
    string? SerialNumber,
    string? Description,
    bool Removable);

/// <summary>
/// The enforcement state a device is in.
/// </summary>
/// <param name="Disabled">True when the device node is disabled.</param>
/// <param name="WriteProtected">True when the disk is read-only.</param>
public sealed record UsbDeviceState(bool Disabled, bool WriteProtected);

/// <summary>
/// What the policy says about one device.
/// </summary>
/// <param name="Device">The device the decision is about.</param>
/// <param name="Allowed">
/// True when the device may be used. A device is allowed when the policy does
/// not block removable storage at all, or when the device is explicitly listed
/// in the allow list.
/// </param>
/// <param name="Blocked">True when the device must be disabled.</param>
/// <param name="WriteProtected">True when the device must be made read-only.</param>
/// <param name="ExplicitlyAllowed">
/// True when the device matched the allow list by vendor/product id or by
/// serial number. This is what distinguishes a device the operator approved
/// from one that merely happens to be permitted.
/// </param>
public sealed record UsbDeviceDecision(
    UsbDeviceInfo Device,
    bool Allowed,
    bool Blocked,
    bool WriteProtected,
    bool ExplicitlyAllowed);

/// <summary>
/// The normalised form of a removable-storage policy.
/// </summary>
/// <param name="BlockAll">True when every device outside the allow list is blocked.</param>
/// <param name="WriteProtect">True when the allowed devices are made read-only.</param>
/// <param name="AllowedVidPid">
/// The approved vendor/product ids in the canonical <c>xxxx:yyyy</c> form,
/// sorted and de-duplicated.
/// </param>
/// <param name="AllowedSerials">
/// The approved serial numbers, sorted and de-duplicated.
/// </param>
public sealed record UsbPolicyPlan(
    bool BlockAll,
    bool WriteProtect,
    IReadOnlyList<string> AllowedVidPid,
    IReadOnlyList<string> AllowedSerials);

/// <summary>Raised when a removable-storage policy cannot be turned into a plan.</summary>
public sealed class UsbPlanningException : Exception
{
    /// <summary>Creates the exception with a message.</summary>
    public UsbPlanningException(string message)
        : base(message)
    {
    }
}

/// <summary>
/// Turns a removable-storage policy into the decisions the adapter applies.
///
/// The planner is a pure function: it never touches the operating system, so
/// the security-critical part of the USB control (which device is allowed,
/// which one is blocked, which one is only read-only) is unit-testable on
/// every platform.
/// </summary>
public static class UsbPolicyPlanner
{
    /// <summary>The length of a canonical vendor/product id such as <c>0951:1666</c>.</summary>
    public const int VidPidLength = 9;

    /// <summary>The position of the separator in a canonical vendor/product id.</summary>
    public const int VidPidSeparatorIndex = 4;

    /// <summary>
    /// Normalises a vendor/product id to the canonical <c>xxxx:yyyy</c> form.
    /// </summary>
    /// <param name="value">The value to normalise.</param>
    /// <param name="normalized">The normalised value, when the input is valid.</param>
    /// <returns>
    /// True when the value is exactly four hexadecimal digits, a colon, and
    /// four more hexadecimal digits. The comparison is case-insensitive; the
    /// result is always lower case.
    /// </returns>
    public static bool TryNormalizeVidPid(string? value, out string normalized)
    {
        normalized = string.Empty;

        if (string.IsNullOrWhiteSpace(value))
        {
            return false;
        }

        var candidate = value.Trim();
        if (candidate.Length != VidPidLength || candidate[VidPidSeparatorIndex] != ':')
        {
            return false;
        }

        for (var index = 0; index < candidate.Length; index++)
        {
            if (index == VidPidSeparatorIndex)
            {
                continue;
            }

            if (!Uri.IsHexDigit(candidate[index]))
            {
                return false;
            }
        }

        normalized = candidate.ToLowerInvariant();
        return true;
    }

    /// <summary>
    /// Builds the plan for a policy.
    /// </summary>
    /// <param name="policy">The policy to plan.</param>
    /// <exception cref="UsbPlanningException">
    /// The policy contains a malformed vendor/product id or an empty serial
    /// number. A malformed allow-list entry is refused rather than ignored:
    /// silently dropping it would widen the policy without telling anybody.
    /// </exception>
    public static UsbPolicyPlan Build(UsbPolicy policy)
    {
        ArgumentNullException.ThrowIfNull(policy);

        var vidPids = new List<string>();
        foreach (var entry in policy.AllowedVidPid)
        {
            if (!TryNormalizeVidPid(entry, out var normalized))
            {
                throw new UsbPlanningException(
                    $"'{entry}' is not a valid vendor/product id; the expected form is 'xxxx:yyyy'.");
            }

            if (!vidPids.Contains(normalized, StringComparer.Ordinal))
            {
                vidPids.Add(normalized);
            }
        }

        vidPids.Sort(StringComparer.Ordinal);

        var serials = new List<string>();
        foreach (var entry in policy.AllowedSerials)
        {
            var serial = entry?.Trim() ?? string.Empty;
            if (serial.Length == 0)
            {
                throw new UsbPlanningException(
                    "The allow list contains an empty device serial number.");
            }

            if (!serials.Contains(serial, StringComparer.OrdinalIgnoreCase))
            {
                serials.Add(serial);
            }
        }

        serials.Sort(StringComparer.OrdinalIgnoreCase);

        return new UsbPolicyPlan(
            policy.BlockAll,
            policy.WriteProtect,
            vidPids,
            serials);
    }

    /// <summary>
    /// Decides what has to happen to one device.
    /// </summary>
    /// <param name="plan">The plan built from the policy.</param>
    /// <param name="device">The device to decide on.</param>
    /// <remarks>
    /// The rules are deliberately simple:
    /// <list type="bullet">
    ///   <item><description>
    ///     A device is explicitly allowed when its vendor/product id or its
    ///     serial number appears in the allow list.
    ///   </description></item>
    ///   <item><description>
    ///     A device is allowed when the policy does not block removable storage
    ///     at all, or when it is explicitly allowed.
    ///   </description></item>
    ///   <item><description>
    ///     A device that is not allowed is blocked when the policy blocks
    ///     removable storage.
    ///   </description></item>
    ///   <item><description>
    ///     An allowed device is made read-only when the policy asks for
    ///     write protection. A blocked device is disabled instead, so it is
    ///     never made read-only as well.
    ///   </description></item>
    /// </list>
    /// </remarks>
    public static UsbDeviceDecision Decide(UsbPolicyPlan plan, UsbDeviceInfo device)
    {
        ArgumentNullException.ThrowIfNull(plan);
        ArgumentNullException.ThrowIfNull(device);

        var explicitlyAllowed =
            (device.VidPid is not null && Contains(plan.AllowedVidPid, device.VidPid)) ||
            (device.SerialNumber is not null && Contains(plan.AllowedSerials, device.SerialNumber));

        var allowed = !plan.BlockAll || explicitlyAllowed;

        return new UsbDeviceDecision(
            device,
            allowed,
            Blocked: !allowed,
            WriteProtected: allowed && plan.WriteProtect,
            explicitlyAllowed);
    }

    /// <summary>
    /// Case-insensitive lookup in a short list. The allow lists hold a handful
    /// of entries at most, so a linear scan is cheaper than a hash set and
    /// keeps the plan comparable in tests.
    /// </summary>
    private static bool Contains(IReadOnlyList<string> values, string candidate) =>
        values.Any(value => string.Equals(value, candidate, StringComparison.OrdinalIgnoreCase));
}

/// <summary>
/// The removable-storage operations the adapter needs.
///
/// The adapter owns the policy logic and the transaction; the engine owns the
/// operating system calls. Splitting them this way is what makes the
/// allow/deny decision, the rollback behaviour, and the audit trail testable
/// without a Windows host.
/// </summary>
public interface IUsbEnforcementEngine : IDisposable
{
    /// <summary>False when the platform cannot enforce removable-storage rules.</summary>
    bool IsAvailable { get; }

    /// <summary>Why the platform cannot enforce removable-storage rules.</summary>
    string? UnavailableReason { get; }

    /// <summary>
    /// Lists the removable storage devices that are currently present.
    ///
    /// The engine never reports a fixed disk: the system disk must never be
    /// blocked or write-protected, so the removable filter belongs here.
    /// </summary>
    IReadOnlyList<UsbDeviceInfo> EnumerateDevices();

    /// <summary>Reads the enforcement state a device is currently in.</summary>
    UsbDeviceState GetState(string instanceId);

    /// <summary>
    /// Blocks a device so it cannot be used, and remembers the state it had
    /// so the change can be undone.
    /// </summary>
    void BlockDevice(string instanceId);

    /// <summary>
    /// Makes a device read-only, and remembers the state it had so the change
    /// can be undone.
    /// </summary>
    void WriteProtectDevice(string instanceId);

    /// <summary>
    /// Restores every device the engine changed to the state it had before,
    /// and forgets about them.
    ///
    /// The operation is idempotent: restoring devices that were never changed
    /// does nothing.
    /// </summary>
    void RestoreAll();
}

/// <summary>
/// Enforces the removable-storage policy on Windows (Phase 2B).
///
/// The adapter enforces two independent controls:
/// <list type="bullet">
///   <item><description>
///     <c>BlockAll</c> disables the device node of every removable disk that
///     is not on the allow list, so the volume never comes up.
///   </description></item>
///   <item><description>
///     <c>WriteProtect</c> marks the allowed devices read-only, so data can
///     still be copied off them but nothing can be written back.
///   </description></item>
/// </list>
///
/// A device is on the allow list when its USB vendor/product id or its serial
/// number appears in the policy, which lets an operator approve one specific
/// unit without opening the model to every device of that type.
///
/// Everything the adapter does is transactional. A failure during the commit
/// restores the devices that were already changed, so the endpoint is never
/// left with a half-applied policy. Before a new policy is applied the
/// previous one is rolled back, so a policy change never leaves a device
/// blocked by the policy it replaced.
///
/// The one device that is never touched is the system disk: the native layer
/// only ever reports removable media, and the adapter refuses to act on
/// anything else.
/// </summary>
public sealed class WindowsUsbAdapter : IEnforcementAdapter
{
    /// <summary>The adapter name shown in the console and the audit log.</summary>
    public const string AdapterName = "USB Storage";

    private readonly IUsbEnforcementEngine _engine;
    private readonly IEnforcementEventSink _events;
    private readonly object _gate = new();

    /// <summary>
    /// Creates the adapter.
    /// </summary>
    /// <param name="engine">The engine to use. Defaults to the native one.</param>
    /// <param name="events">
    /// Receives the storage-detected events. Defaults to a sink that discards
    /// them.
    /// </param>
    public WindowsUsbAdapter(
        IUsbEnforcementEngine? engine = null,
        IEnforcementEventSink? events = null)
    {
        _engine = engine ?? new NativeUsbEngine();
        _events = events ?? NullEnforcementEventSink.Instance;
    }

    /// <inheritdoc />
    public string Name => AdapterName;

    /// <summary>
    /// Validates that the policy can be applied.
    ///
    /// The most important check is the allow-list check: a malformed
    /// vendor/product id is refused, because ignoring it would silently widen
    /// the policy. The engine is also exercised read-only, so a platform that
    /// cannot enumerate the removable devices is reported before anything is
    /// changed.
    /// </summary>
    public string? DryRun(PolicyDocument policy)
    {
        ArgumentNullException.ThrowIfNull(policy);

        if (policy.Exempt)
        {
            return null;
        }

        if (!_engine.IsAvailable)
        {
            return _engine.UnavailableReason
                ?? "Removable-storage enforcement is only available on Windows";
        }

        UsbPolicyPlan plan;
        try
        {
            plan = UsbPolicyPlanner.Build(policy.Usb);
        }
        catch (UsbPlanningException ex)
        {
            return ex.Message;
        }

        if (!plan.BlockAll && !plan.WriteProtect)
        {
            // The policy does not restrict removable storage at all.
            return null;
        }

        try
        {
            foreach (var device in _engine.EnumerateDevices())
            {
                if (!device.Removable)
                {
                    return $"The device '{device.InstanceId}' is not removable and can never be blocked or write-protected";
                }
            }
        }
        catch (Exception ex)
        {
            return $"The removable storage devices could not be enumerated: {ex.Message}";
        }

        return null;
    }

    /// <summary>
    /// Installs the policy.
    /// </summary>
    /// <exception cref="InvalidOperationException">The policy could not be installed.</exception>
    public void Apply(PolicyDocument policy)
    {
        ArgumentNullException.ThrowIfNull(policy);

        if (policy.Exempt)
        {
            // An exempt endpoint must not carry any restriction.
            Rollback(policy);
            return;
        }

        if (!_engine.IsAvailable)
        {
            throw new InvalidOperationException(
                _engine.UnavailableReason
                    ?? "Removable-storage enforcement is only available on Windows");
        }

        var plan = UsbPolicyPlanner.Build(policy.Usb);

        List<UsbDeviceDecision> decisions;
        lock (_gate)
        {
            // Start from a clean baseline: a policy change must never leave a
            // device blocked by the policy it replaces.
            _engine.RestoreAll();

            decisions = _engine.EnumerateDevices()
                .Select(device => UsbPolicyPlanner.Decide(plan, device))
                .ToList();

            // The system disk must never be blocked or write-protected, so the
            // guard runs before anything is changed.
            foreach (var decision in decisions)
            {
                if (!decision.Device.Removable)
                {
                    throw new InvalidOperationException(
                        $"The device '{decision.Device.InstanceId}' is not removable; refusing to enforce the USB policy against it");
                }
            }

            try
            {
                foreach (var decision in decisions)
                {
                    if (decision.Blocked)
                    {
                        _engine.BlockDevice(decision.Device.InstanceId);
                    }
                    else if (decision.WriteProtected)
                    {
                        _engine.WriteProtectDevice(decision.Device.InstanceId);
                    }
                }
            }
            catch (Exception ex)
            {
                RestoreQuietly();
                throw new InvalidOperationException("The USB policy could not be applied", ex);
            }
        }

        EmitDetectedDevices(decisions, policy.PolicyId);
    }

    /// <summary>
    /// Removes everything this adapter installed.
    ///
    /// The operation is idempotent: the engine restores the devices it changed
    /// and forgets about them, so calling it twice, or calling it when
    /// <see cref="Apply"/> never ran, does nothing.
    /// </summary>
    public void Rollback(PolicyDocument policy)
    {
        ArgumentNullException.ThrowIfNull(policy);

        if (!_engine.IsAvailable)
        {
            // Nothing can be installed on this platform, so nothing to undo.
            return;
        }

        lock (_gate)
        {
            _engine.RestoreAll();
        }
    }

    /// <summary>
    /// Restores the devices that were changed by the failed apply. A failure
    /// here must never hide the original error, so it is swallowed.
    /// </summary>
    private void RestoreQuietly()
    {
        try
        {
            _engine.RestoreAll();
        }
        catch (Exception)
        {
            // The original failure is the one worth reporting.
        }
    }

    /// <summary>
    /// Reports every device that is not on the allow list so the console can
    /// show what was plugged into the endpoint. A failing sink must never
    /// break the transaction, so the emission is isolated.
    /// </summary>
    /// <remarks>
    /// The event carries whether the device was actually blocked. A device the
    /// policy merely permits is a detection, not a violation, and the control
    /// plane must not count it as one.
    /// </remarks>
    private void EmitDetectedDevices(IReadOnlyList<UsbDeviceDecision> decisions, string? policyId)
    {
        foreach (var decision in decisions)
        {
            if (decision.ExplicitlyAllowed)
            {
                continue;
            }

            var serial = string.IsNullOrWhiteSpace(decision.Device.SerialNumber)
                ? decision.Device.InstanceId
                : decision.Device.SerialNumber;

            try
            {
                _events.Emit(AuditEvents.StorageDetected(
                    serial,
                    decision.Device.Description,
                    policyId,
                    blocked: decision.Blocked));
            }
            catch (Exception)
            {
                // The audit sink is best effort.
            }
        }
    }
}
