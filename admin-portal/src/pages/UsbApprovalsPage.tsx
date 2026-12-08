import { useCallback, useEffect, useMemo, useState } from 'react';
import { Link, useSearchParams } from 'react-router-dom';
import {
  HardDrive,
  Search,
  ShieldAlert,
  ShieldOff,
  ShieldCheck,
  SlidersHorizontal,
  Usb,
} from 'lucide-react';

import {
  fetchDevices,
  fetchGroups,
  fetchPeripheralRules,
  savePeripheralRules,
} from '../api/admin';
import type { Device, DeviceGroup, PeripheralRule, USBDevice, USBRegistration, USBScope, USBAccessMode } from '../api/types';
import { Badge } from '../components/ui/Badge';
import {
  Card,
  CardHeader,
  EmptyState,
  ErrorState,
  PageHeader,
  Skeleton,
} from '../components/ui/Card';
import { CopyButton } from '../components/ui/RelativeTime';
import { Modal } from '../components/ui/Modal';
import { RelativeTime } from '../components/ui/RelativeTime';
import { SegmentedControl } from '../components/ui/Toggle';
import { Toggle } from '../components/ui/Toggle';
import { useToast } from '../components/ui/Toast';
import { useUsbRegistry } from '../context/UsbRegistry';
import { useAsyncData } from '../hooks/useAsyncData';

/** Status filter used in the toolbar and URL. */
type StatusFilter = 'pending' | 'approved' | 'blocked';

/** Parses the `status` query parameter into a known filter. */
function parseStatus(value: string | null): StatusFilter {
  switch (value) {
    case 'pending':
    case 'approved':
    case 'blocked':
      return value;
    default:
      return 'pending';
  }
}

/** Human-readable label for a scope value. */
function scopeLabel(scope: USBScope, scopeTarget: string, devices: Device[], groups: DeviceGroup[]): string {
  switch (scope) {
    case 'global':
      return 'Global';
    case 'device':
      return devices.find((d) => d.device_id === scopeTarget)?.device_id ?? scopeTarget;
    case 'group':
      return groups.find((g) => g.id === scopeTarget)?.name ?? scopeTarget;
    default:
      return scopeTarget;
  }
}

/** Human-readable label for an access mode. */
function accessModeLabel(mode: USBAccessMode): string {
  return mode === 'read_write' ? 'Read & Write' : 'Read-Only';
}

/** The display name of a registered storage device. */
function deviceLabel(device: USBDevice): string {
  const name = `${device.vendor || ''} ${device.model || ''}`.trim();
  return name || device.label || device.serial_number;
}

/** The badge tone that matches a scope. */
function scopeTone(scope: USBScope): 'info' | 'neutral' {
  return scope === 'global' ? 'info' : 'neutral';
}

/** The badge tone that matches a registration status. */
function statusTone(status: USBDevice['status']): 'warning' | 'success' | 'danger' {
  if (status === 'approved') return 'success';
  if (status === 'blocked') return 'danger';
  return 'warning';
}

/** The short label shown for a registration status. */
function statusLabel(status: USBDevice['status']): string {
  if (status === 'approved') return 'Approved';
  if (status === 'blocked') return 'Blocked';
  return 'Pending';
}

/** Form state for the pre-register modal. */
interface PreRegisterForm {
  serial_number: string;
  label: string;
  access_mode: USBAccessMode;
  scope: USBScope;
  scope_target: string;
  vendor: string;
  model: string;
  capacity: string;
}

/** The pre-register USB device modal. Exported so OverviewPage can import it. */
export function PreRegisterUSBDeviceModal({ open, onClose }: { open: boolean; onClose: () => void }) {
  const { push } = useToast();
  const registry = useUsbRegistry();
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [form, setForm] = useState<PreRegisterForm>({
    serial_number: '',
    label: '',
    access_mode: 'read_only',
    scope: 'global',
    scope_target: '',
    vendor: '',
    model: '',
    capacity: '',
  });

  // Fetch devices and groups for the scope target dropdowns.
  const devices = useAsyncData((signal) => fetchDevices({ signal }));
  const groups = useAsyncData((signal) => fetchGroups({ signal }));

  // Reset form when modal opens/closes.
  useEffect(() => {
    if (open) {
      setForm({
        serial_number: '',
        label: '',
        access_mode: 'read_only',
        scope: 'global',
        scope_target: '',
        vendor: '',
        model: '',
        capacity: '',
      });
      setError(null);
    }
  }, [open]);

  const handleChange = useCallback(
    (field: keyof PreRegisterForm, value: string) => {
      setForm((prev) => ({ ...prev, [field]: value }));
      if (error) setError(null);
    },
    [error],
  );

  const handleScopeChange = useCallback((scope: USBScope) => {
    setForm((prev) => ({ ...prev, scope, scope_target: '' }));
  }, []);

  const handleSubmit = useCallback(async (event: React.FormEvent) => {
    event.preventDefault();
    if (busy) return;
    if (!form.serial_number.trim()) {
      setError('Hardware Serial Number is required');
      return;
    }
    if (form.scope !== 'global' && !form.scope_target.trim()) {
      setError('Please select an endpoint or group');
      return;
    }

    setBusy(true);
    setError(null);

    const registration: USBRegistration = {
      serial_number: form.serial_number.trim(),
      label: form.label.trim() || undefined,
      access_mode: form.access_mode,
      scope: form.scope,
      scope_target: form.scope === 'global' ? undefined : form.scope_target,
      vendor: form.vendor.trim() || undefined,
      model: form.model.trim() || undefined,
      capacity: form.capacity.trim() || undefined,
    };

    try {
      await registry.preRegister(registration);
      push({
        title: 'Pre-registered USB device',
        description: `SN ${registration.serial_number}`,
        tone: 'success',
      });
      onClose();
    } catch (cause) {
      setError(cause instanceof Error ? cause.message : 'Could not pre-register the device');
      push({
        title: 'Could not pre-register the device',
        description: cause instanceof Error ? cause.message : undefined,
        tone: 'danger',
      });
    } finally {
      setBusy(false);
    }
  }, [form, busy, registry, push, onClose]);

  const scopeTargetOptions = useMemo(() => {
    if (form.scope === 'device') {
      return (devices.data ?? []).map((d) => ({ value: d.device_id, label: d.device_id }));
    }
    if (form.scope === 'group') {
      return (groups.data ?? []).map((g) => ({ value: g.id, label: g.name }));
    }
    return [];
  }, [form.scope, devices.data, groups.data]);

  return (
    <Modal
      open={open}
      onClose={onClose}
      title="Pre-Register USB Serial Number"
      description="Register a hardware serial number before it is seen on an endpoint. The drive will appear as pending approval."
      width="lg"
      footer={
        <>
          <button type="button" onClick={onClose} className="btn-secondary btn-sm" disabled={busy}>
            Cancel
          </button>
          <button type="button" onClick={handleSubmit} className="btn-primary btn-sm" disabled={busy}>
            {busy ? 'Registering…' : 'Pre-Register'}
          </button>
        </>
      }
    >
      <form onSubmit={handleSubmit} className="space-y-5">
        {error && (
          <div className="rounded-md bg-rose-500/10 p-3 text-sm text-rose-400" role="alert">
            {error}
          </div>
        )}

        <div>
          <label htmlFor="serial-number" className="mb-1.5 block text-xs font-semibold uppercase tracking-wide text-zinc-500 dark:text-zinc-400">
            Hardware Serial Number <span className="text-rose-400">*</span>
          </label>
          <input
            id="serial-number"
            type="text"
            value={form.serial_number}
            onChange={(e) => handleChange('serial_number', e.target.value)}
            placeholder="e.g. 4C530001290814112345"
            className="input font-mono"
            autoFocus
            disabled={busy}
          />
          <p className="mt-1 text-xs text-zinc-500">The exact hardware serial reported by the agent (no spaces).</p>
        </div>

        <div>
          <label htmlFor="label" className="mb-1.5 block text-xs font-semibold uppercase tracking-wide text-zinc-500 dark:text-zinc-400">
            Friendly Label
          </label>
          <input
            id="label"
            type="text"
            value={form.label}
            onChange={(e) => handleChange('label', e.target.value)}
            placeholder="e.g. SanDisk Ultra 128GB"
            className="input"
            disabled={busy}
          />
        </div>

        <div>
          <label className="mb-1.5 block text-xs font-semibold uppercase tracking-wide text-zinc-500 dark:text-zinc-400">
            Access Mode
          </label>
          <SegmentedControl<USBAccessMode>
            value={form.access_mode}
            onChange={(mode) => setForm((prev) => ({ ...prev, access_mode: mode }))}
            disabled={busy}
            options={[
              { value: 'read_only', label: 'Read-Only' },
              { value: 'read_write', label: 'Read & Write' },
            ]}
          />
        </div>

        <div>
          <label className="mb-1.5 block text-xs font-semibold uppercase tracking-wide text-zinc-500 dark:text-zinc-400">
            Scope
          </label>
          <SegmentedControl<USBScope>
            value={form.scope}
            onChange={handleScopeChange}
            disabled={busy}
            options={[
              { value: 'global', label: 'Global' },
              { value: 'device', label: 'This Endpoint Only' },
              { value: 'group', label: 'This Group' },
            ]}
          />
        </div>

        {form.scope !== 'global' && scopeTargetOptions.length > 0 && (
          <div>
            <label
              htmlFor="scope-target"
              className="mb-1.5 block text-xs font-semibold uppercase tracking-wide text-zinc-500 dark:text-zinc-400"
            >
              {form.scope === 'device' ? 'Endpoint' : 'Group'} <span className="text-rose-400">*</span>
            </label>
            <select
              id="scope-target"
              value={form.scope_target}
              onChange={(e) => handleChange('scope_target', e.target.value)}
              className="input"
              disabled={busy}
            >
              <option value="">Select {form.scope === 'device' ? 'endpoint' : 'group'}</option>
              {scopeTargetOptions.map((opt) => (
                <option key={opt.value} value={opt.value}>
                  {opt.label}
                </option>
              ))}
            </select>
          </div>
        )}

        {form.scope !== 'global' && scopeTargetOptions.length === 0 && (
          <p className="text-xs text-zinc-500">
            No {form.scope === 'device' ? 'endpoints' : 'groups'} available.
          </p>
        )}

        <div className="grid gap-4 sm:grid-cols-3">
          <div>
            <label htmlFor="vendor" className="mb-1.5 block text-xs font-semibold uppercase tracking-wide text-zinc-500 dark:text-zinc-400">
              Vendor (optional)
            </label>
            <input
              id="vendor"
              type="text"
              value={form.vendor}
              onChange={(e) => handleChange('vendor', e.target.value)}
              placeholder="e.g. SanDisk"
              className="input"
              disabled={busy}
            />
          </div>
          <div>
            <label htmlFor="model" className="mb-1.5 block text-xs font-semibold uppercase tracking-wide text-zinc-500 dark:text-zinc-400">
              Model (optional)
            </label>
            <input
              id="model"
              type="text"
              value={form.model}
              onChange={(e) => handleChange('model', e.target.value)}
              placeholder="e.g. Ultra"
              className="input"
              disabled={busy}
            />
          </div>
          <div>
            <label htmlFor="capacity" className="mb-1.5 block text-xs font-semibold uppercase tracking-wide text-zinc-500 dark:text-zinc-400">
              Capacity (optional)
            </label>
            <input
              id="capacity"
              type="text"
              value={form.capacity}
              onChange={(e) => handleChange('capacity', e.target.value)}
              placeholder="e.g. 128 GB"
              className="input"
              disabled={busy}
            />
          </div>
        </div>
      </form>
    </Modal>
  );
}

/** Props for {@link ScopeEditorModal}. */
interface ScopeEditorModalProps {
  /** The approved device whose scope is being edited. */
  device: USBDevice | null;
  /** Every enrolled endpoint, used as the device scope targets. */
  devices: Device[];
  /** Every device group, used as the group scope targets. */
  groups: DeviceGroup[];
  /** True while the change is being saved. */
  busy: boolean;
  /** Closes the dialog. */
  onClose: () => void;
  /** Saves the new scope and access mode. */
  onSave: (decision: {
    access_mode: USBAccessMode;
    scope: USBScope;
    scope_target: string;
  }) => void;
}

/**
 * The scope editor for an approved storage device.
 *
 * Narrowing an approval is a deliberate, auditable decision, so it lives in a
 * dialog instead of an inline control inside the table.
 */
function ScopeEditorModal({
  device,
  devices,
  groups,
  busy,
  onClose,
  onSave,
}: ScopeEditorModalProps) {
  const [accessMode, setAccessMode] = useState<USBAccessMode>('read_only');
  const [scope, setScope] = useState<USBScope>('global');
  const [scopeTarget, setScopeTarget] = useState('');
  const [error, setError] = useState<string | null>(null);

  // Load the current decision whenever a different device is opened.
  useEffect(() => {
    if (!device) return;
    setAccessMode(device.access_mode);
    setScope(device.scope);
    setScopeTarget(device.scope_target);
    setError(null);
  }, [device]);

  if (!device) return null;

  const targetOptions =
    scope === 'device'
      ? devices.map((entry) => ({ value: entry.device_id, label: entry.device_id }))
      : scope === 'group'
        ? groups.map((entry) => ({ value: entry.id, label: entry.name }))
        : [];

  const handleSubmit = () => {
    if (scope !== 'global' && !scopeTarget) {
      setError('Choose the endpoint or group this approval applies to');
      return;
    }
    onSave({
      access_mode: accessMode,
      scope,
      scope_target: scope === 'global' ? '' : scopeTarget,
    });
  };

  return (
    <Modal
      open
      onClose={onClose}
      title="Change approval scope"
      description={`${deviceLabel(device)} · SN ${device.serial_number}`}
      width="md"
      footer={
        <>
          <button
            type="button"
            onClick={onClose}
            className="btn-secondary btn-sm"
            disabled={busy}
          >
            Cancel
          </button>
          <button
            type="button"
            onClick={handleSubmit}
            className="btn-primary btn-sm"
            disabled={busy}
          >
            {busy ? 'Saving…' : 'Save changes'}
          </button>
        </>
      }
    >
      <div className="space-y-5">
        {error ? (
          <div
            role="alert"
            className="rounded-md bg-rose-500/10 p-3 text-sm text-rose-400"
          >
            {error}
          </div>
        ) : null}

        <div>
          <label className="mb-1.5 block text-xs font-semibold uppercase tracking-wide text-zinc-500">
            Access Mode
          </label>
          <SegmentedControl<USBAccessMode>
            value={accessMode}
            onChange={(mode) => setAccessMode(mode)}
            disabled={busy}
            options={[
              { value: 'read_only', label: 'Read-Only' },
              { value: 'read_write', label: 'Read & Write' },
            ]}
          />
        </div>

        <div>
          <label className="mb-1.5 block text-xs font-semibold uppercase tracking-wide text-zinc-500">
            Applies To
          </label>
          <SegmentedControl<USBScope>
            value={scope}
            onChange={(next) => {
              setScope(next);
              setScopeTarget('');
              setError(null);
            }}
            disabled={busy}
            options={[
              { value: 'global', label: 'Every endpoint' },
              { value: 'device', label: 'One endpoint' },
              { value: 'group', label: 'One group' },
            ]}
          />
        </div>

        {scope !== 'global' ? (
          <div>
            <label
              htmlFor="scope-target-edit"
              className="mb-1.5 block text-xs font-semibold uppercase tracking-wide text-zinc-500"
            >
              {scope === 'device' ? 'Endpoint' : 'Group'}{' '}
              <span className="text-rose-400">*</span>
            </label>
            <select
              id="scope-target-edit"
              value={scopeTarget}
              onChange={(event) => {
                setScopeTarget(event.target.value);
                setError(null);
              }}
              className="input"
              disabled={busy}
            >
              <option value="">
                Select {scope === 'device' ? 'endpoint' : 'group'}
              </option>
              {targetOptions.map((option) => (
                <option key={option.value} value={option.value}>
                  {option.label}
                </option>
              ))}
            </select>
            {targetOptions.length === 0 ? (
              <p className="mt-1 text-xs text-zinc-500">
                No {scope === 'device' ? 'endpoints' : 'groups'} are available.
              </p>
            ) : null}
          </div>
        ) : null}
      </div>
    </Modal>
  );
}

/**
 * The USB & External Storage Approvals page.
 *
 * Lists every registered storage device, grouped by approval status. Admins can
 * approve, block or revoke devices, and configure the default peripheral rules
 * that apply to all endpoints.
 */
export function UsbApprovalsPage() {
  const { push } = useToast();
  const [searchParams, setSearchParams] = useSearchParams();
  const registry = useUsbRegistry();
  const [search, setSearch] = useState('');
  const [registerOpen, setRegisterOpen] = useState(false);
  const [scopeDevice, setScopeDevice] = useState<USBDevice | null>(null);
  const [scopeBusy, setScopeBusy] = useState(false);

  // Peripheral rules (loaded separately, not via registry).
  const peripheralRules = useAsyncData((signal) => fetchPeripheralRules({ signal }));

  // Determine active status filter from URL.
  const statusFilter = parseStatus(searchParams.get('status'));

  // Update URL when filter changes.
  const setStatusFilter = useCallback(
    (next: StatusFilter) => {
      const params = new URLSearchParams(searchParams);
      if (next === 'pending') params.delete('status');
      else params.set('status', next);
      setSearchParams(params, { replace: true });
    },
    [searchParams, setSearchParams],
  );

  // Filter devices by status and search term.
  const filteredDevices = useMemo(() => {
    let list = registry.devices.filter((device) => device.status === statusFilter);

    const term = search.trim().toLowerCase();
    if (term) {
      list = list.filter((device) => {
        const serial = device.serial_number.toLowerCase();
        const vendor = device.vendor.toLowerCase();
        const model = device.model.toLowerCase();
        const detected = device.detected_device_id.toLowerCase();
        return (
          serial.includes(term) ||
          vendor.includes(term) ||
          model.includes(term) ||
          detected.includes(term)
        );
      });
    }

    // Sort: newest first by detected_at.
    return list.sort((a, b) => Date.parse(b.detected_at) - Date.parse(a.detected_at));
  }, [registry.devices, statusFilter, search]);

  // Fetch devices and groups for scope dropdowns in the table.
  const devices = useAsyncData((signal) => fetchDevices({ signal }));
  const groups = useAsyncData((signal) => fetchGroups({ signal }));

  /** Opens the scope editor for an approved device. */
  const openScopeEditor = useCallback((device: USBDevice) => {
    setScopeDevice(device);
  }, []);

  /** Saves a new scope and access mode for an approved device. */
  const saveScope = useCallback(
    async (decision: {
      access_mode: USBAccessMode;
      scope: USBScope;
      scope_target: string;
    }) => {
      if (!scopeDevice) return;
      setScopeBusy(true);
      try {
        await registry.approve(scopeDevice.id, decision);
        setScopeDevice(null);
        push({
          title: 'Approval updated',
          description: `${scopeDevice.serial_number} · ${scopeLabel(decision.scope, decision.scope_target, devices.data ?? [], groups.data ?? [])}`,
          tone: 'success',
        });
      } catch {
        // Registry already shows error toast.
      } finally {
        setScopeBusy(false);
      }
    },
    [scopeDevice, registry, push, devices.data, groups.data],
  );

  // Handle approve action.
  const handleApprove = useCallback(
    async (device: USBDevice) => {
      try {
        await registry.approve(device.id);
        push({
          title: `Approved ${device.vendor} ${device.model}`.trim() || `Approved SN ${device.serial_number}`,
          description: `SN ${device.serial_number}`,
          tone: 'success',
          action: {
            label: 'Undo',
            onClick: () => {
              void registry.revoke(device.id);
              push({ title: 'Approval revoked', tone: 'info', duration: 3000 });
            },
          },
          duration: 6000,
        });
      } catch {
        // Registry already shows error toast.
      }
    },
    [registry, push],
  );

  // Handle block action.
  const handleBlock = useCallback(
    async (device: USBDevice) => {
      try {
        await registry.block(device.id);
        push({
          title: `Blocked ${device.vendor} ${device.model}`.trim() || `Blocked SN ${device.serial_number}`,
          description: `SN ${device.serial_number}`,
          tone: 'warning',
          action: {
            label: 'Undo',
            onClick: () => {
              void registry.revoke(device.id);
              push({ title: 'Block revoked, back to pending', tone: 'info', duration: 3000 });
            },
          },
          duration: 6000,
        });
      } catch {
        // Registry already shows error toast.
      }
    },
    [registry, push],
  );

  // Handle revoke action (for approved or blocked).
  const handleRevoke = useCallback(
    async (device: USBDevice) => {
      try {
        await registry.revoke(device.id);
        push({
          title: `Approval revoked for ${device.vendor} ${device.model}`.trim() || `Approval revoked for SN ${device.serial_number}`,
          description: `SN ${device.serial_number} returned to pending`,
          tone: 'info',
          duration: 4000,
        });
      } catch {
        // Registry already shows error toast.
      }
    },
    [registry, push],
  );

  // Handle peripheral rule toggle.
  const handleRuleToggle = useCallback(
    async (rule: PeripheralRule) => {
      const nextRules = peripheralRules.data?.map((r) =>
        r.id === rule.id ? { ...r, enabled: !r.enabled } : r,
      ) ?? [];

      try {
        await savePeripheralRules(nextRules);
        push({
          title: 'Rule updated',
          description: rule.name,
          tone: 'success',
          duration: 3000,
        });
      } catch (cause) {
        // Revert optimistically.
        push({
          title: 'Could not update rule',
          description: cause instanceof Error ? cause.message : undefined,
          tone: 'danger',
        });
      }
    },
    [peripheralRules.data, push],
  );

  // Empty state messages per filter.
  const emptyStateConfig = useMemo(
    () => ({
      pending: {
        title: 'No pending approvals',
        description: 'New storage devices appear here when an endpoint reports them. Pre-register serial numbers to speed up approval.',
      },
      approved: {
        title: 'No approved devices',
        description: 'Approved storage devices appear here. They are allowed on endpoints according to their scope.',
      },
      blocked: {
        title: 'No blocked devices',
        description: 'Blocked storage devices appear here. They are denied on all endpoints.',
      },
    }),
    [],
  );

  const currentEmpty = emptyStateConfig[statusFilter];

  return (
    <div>
      <PageHeader
        title="USB Approvals"
        description="External storage stays blocked until an admin approves its hardware serial number."
        actions={
          <button
            type="button"
            onClick={() => setRegisterOpen(true)}
            className="btn-primary btn-sm"
          >
            <Usb className="h-3.5 w-3.5" />
            Pre-Register Serial
          </button>
        }
      />

      {/* Toolbar: filter tabs + search */}
      <Card className="overflow-hidden">
        <div className="flex flex-wrap items-center justify-between gap-3 border-b border-zinc-200 px-5 py-4 dark:border-white/[0.08]">
          <div className="flex flex-wrap items-center gap-2">
            {(
              [
                ['pending', 'Pending', registry.counts.pending] as const,
                ['approved', 'Approved', registry.counts.approved] as const,
                ['blocked', 'Blocked', registry.counts.blocked] as const,
              ]
            ).map(([value, label, count]) => (
              <button
                key={value}
                type="button"
                onClick={() => setStatusFilter(value as StatusFilter)}
                aria-pressed={statusFilter === value}
                className={`pill ${statusFilter === value ? 'pill-active' : 'pill-idle'}`}
              >
                {label}
                <span className="text-zinc-500 dark:text-zinc-400">{count}</span>
              </button>
            ))}
          </div>

          <div className="relative w-full sm:w-72">
            <Search className="pointer-events-none absolute left-3 top-1/2 h-4 w-4 -translate-y-1/2 text-zinc-400" />
            <input
              type="search"
              value={search}
              onChange={(e) => setSearch(e.target.value)}
              placeholder="Search serial, vendor, model, endpoint…"
              aria-label="Search USB devices"
              className="input pl-9"
            />
          </div>
        </div>

        {/* Table */}
        {registry.loading && !registry.devices.length ? (
          <div className="divide-y divide-zinc-100 dark:divide-white/[0.06]">
            {Array.from({ length: 6 }).map((_, rowIndex) => (
              <div key={rowIndex} className="flex items-center gap-4 px-5 py-4">
                <Skeleton className="h-4 w-48" />
                <Skeleton className="h-4 w-36" />
                <Skeleton className="h-4 w-40" />
                <Skeleton className="h-4 w-32" />
                <Skeleton className="h-4 w-24" />
                <Skeleton className="h-4 w-32" />
              </div>
            ))}
          </div>
        ) : registry.error && !registry.devices.length ? (
          <ErrorState message={registry.error} onRetry={registry.refresh} />
        ) : filteredDevices.length === 0 ? (
          <EmptyState title={currentEmpty.title} description={currentEmpty.description} />
        ) : (
          <>
            {/* Desktop table */}
            <div className="hidden overflow-x-auto lg:block">
              <table className="w-full min-w-[980px]">
                <thead className="border-b border-zinc-200 bg-zinc-50 dark:border-white/[0.08] dark:bg-white/[0.02]">
                  <tr>
                    <th scope="col" className="table-head">
                      Storage Device
                    </th>
                    <th scope="col" className="table-head">
                      Serial Number
                    </th>
                    <th scope="col" className="table-head">
                      Detected On
                    </th>
                    <th scope="col" className="table-head">
                      Applies To
                    </th>
                    <th scope="col" className="table-head">
                      Status
                    </th>
                    <th scope="col" className="table-head text-right">
                      Actions
                    </th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-zinc-100 dark:divide-white/[0.06]">
                  {filteredDevices.map((device) => (
                    <tr
                      key={device.id}
                      className="transition-colors hover:bg-zinc-50 dark:hover:bg-white/[0.03]"
                    >
                      {/* Storage Device */}
                      <td className="table-cell">
                        <div className="flex items-center gap-3">
                          <span className="flex h-8 w-8 shrink-0 items-center justify-center rounded-control bg-zinc-100 text-zinc-500 dark:bg-white/[0.06] dark:text-zinc-400">
                            <HardDrive className="h-4 w-4" />
                          </span>
                          <div className="min-w-0">
                            <div className="truncate text-sm font-medium text-zinc-900 dark:text-zinc-100">
                              {deviceLabel(device)}
                            </div>
                            <div className="truncate text-xs text-zinc-500">
                              {device.capacity || 'Unknown capacity'}
                            </div>
                          </div>
                        </div>
                      </td>

                      {/* Serial Number */}
                      <td className="table-cell">
                        <div className="flex items-center gap-1.5">
                          <span className="font-mono text-xs text-zinc-600 dark:text-zinc-300">
                            {device.serial_number}
                          </span>
                          <CopyButton
                            value={device.serial_number}
                            label="serial number"
                            iconOnly
                            className="shrink-0"
                          />
                        </div>
                      </td>

                      {/* Detected On */}
                      <td className="table-cell">
                        {device.detected_device_id ? (
                          <div className="min-w-0">
                            <Link
                              to={`/devices/${encodeURIComponent(device.detected_device_id)}`}
                              className="block truncate font-mono text-xs text-blue-400 hover:underline"
                            >
                              {device.detected_device_id}
                            </Link>
                            <RelativeTime
                              value={device.detected_at}
                              className="text-xs text-zinc-500"
                            />
                          </div>
                        ) : (
                          <span className="text-xs text-zinc-500">—</span>
                        )}
                      </td>

                      {/* Applies To */}
                      <td className="table-cell">
                        <div className="flex flex-col items-start gap-1">
                          <Badge tone={scopeTone(device.scope)}>
                            {scopeLabel(
                              device.scope,
                              device.scope_target,
                              devices.data ?? [],
                              groups.data ?? [],
                            )}
                          </Badge>
                          <span className="text-xs text-zinc-500">
                            {accessModeLabel(device.access_mode)}
                          </span>
                        </div>
                      </td>

                      {/* Status */}
                      <td className="table-cell">
                        <Badge tone={statusTone(device.status)} dot>
                          {statusLabel(device.status)}
                        </Badge>
                      </td>

                      {/* Actions */}
                      <td className="table-cell">
                        <div className="flex items-center justify-end gap-1.5">
                          {device.status === 'pending' ? (
                            <>
                              <button
                                type="button"
                                onClick={() => void handleApprove(device)}
                                className="btn-success btn-sm"
                              >
                                <ShieldCheck className="h-3.5 w-3.5" />
                                Approve
                              </button>
                              <button
                                type="button"
                                onClick={() => void handleBlock(device)}
                                className="btn-danger btn-sm"
                              >
                                <ShieldOff className="h-3.5 w-3.5" />
                                Block
                              </button>
                            </>
                          ) : null}
                          {device.status === 'approved' ? (
                            <>
                              <button
                                type="button"
                                onClick={() => openScopeEditor(device)}
                                className="btn-secondary btn-sm"
                              >
                                <SlidersHorizontal className="h-3.5 w-3.5" />
                                Scope
                              </button>
                              <button
                                type="button"
                                onClick={() => void handleRevoke(device)}
                                className="btn-ghost btn-sm"
                              >
                                <ShieldAlert className="h-3.5 w-3.5" />
                                Revoke
                              </button>
                            </>
                          ) : null}
                          {device.status === 'blocked' ? (
                            <button
                              type="button"
                              onClick={() => void handleRevoke(device)}
                              className="btn-secondary btn-sm"
                            >
                              <ShieldAlert className="h-3.5 w-3.5" />
                              Unblock
                            </button>
                          ) : null}
                        </div>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>

            {/* Compact list for narrow screens */}
            <ul className="divide-y divide-zinc-100 lg:hidden dark:divide-white/[0.06]">
              {filteredDevices.map((device) => (
                <li key={device.id} className="px-4 py-4">
                  <div className="flex items-start justify-between gap-3">
                    <div className="flex min-w-0 items-center gap-3">
                      <span className="flex h-8 w-8 shrink-0 items-center justify-center rounded-control bg-zinc-100 text-zinc-500 dark:bg-white/[0.06] dark:text-zinc-400">
                        <HardDrive className="h-4 w-4" />
                      </span>
                      <div className="min-w-0">
                        <div className="truncate text-sm font-medium text-zinc-900 dark:text-zinc-100">
                          {deviceLabel(device)}
                        </div>
                        <div className="truncate font-mono text-[11px] text-zinc-500">
                          {device.serial_number}
                        </div>
                      </div>
                    </div>
                    <Badge tone={statusTone(device.status)} dot>
                      {statusLabel(device.status)}
                    </Badge>
                  </div>

                  <dl className="mt-3 grid grid-cols-2 gap-x-3 gap-y-2 text-xs">
                    <div className="min-w-0">
                      <dt className="text-zinc-500">Applies to</dt>
                      <dd className="truncate text-zinc-900 dark:text-zinc-100">
                        {scopeLabel(
                          device.scope,
                          device.scope_target,
                          devices.data ?? [],
                          groups.data ?? [],
                        )}
                      </dd>
                    </div>
                    <div className="min-w-0">
                      <dt className="text-zinc-500">Access</dt>
                      <dd className="truncate text-zinc-900 dark:text-zinc-100">
                        {accessModeLabel(device.access_mode)}
                      </dd>
                    </div>
                    <div className="min-w-0">
                      <dt className="text-zinc-500">Detected on</dt>
                      <dd className="truncate text-zinc-900 dark:text-zinc-100">
                        {device.detected_device_id || '—'}
                      </dd>
                    </div>
                    <div className="min-w-0">
                      <dt className="text-zinc-500">Detected</dt>
                      <dd className="truncate text-zinc-900 dark:text-zinc-100">
                        <RelativeTime value={device.detected_at} />
                      </dd>
                    </div>
                  </dl>

                  <div className="mt-3 flex flex-wrap items-center gap-1.5">
                    {device.status === 'pending' ? (
                      <>
                        <button
                          type="button"
                          onClick={() => void handleApprove(device)}
                          className="btn-success btn-sm"
                        >
                          <ShieldCheck className="h-3.5 w-3.5" />
                          Approve
                        </button>
                        <button
                          type="button"
                          onClick={() => void handleBlock(device)}
                          className="btn-danger btn-sm"
                        >
                          <ShieldOff className="h-3.5 w-3.5" />
                          Block
                        </button>
                      </>
                    ) : null}
                    {device.status === 'approved' ? (
                      <>
                        <button
                          type="button"
                          onClick={() => openScopeEditor(device)}
                          className="btn-secondary btn-sm"
                        >
                          <SlidersHorizontal className="h-3.5 w-3.5" />
                          Scope
                        </button>
                        <button
                          type="button"
                          onClick={() => void handleRevoke(device)}
                          className="btn-ghost btn-sm"
                        >
                          <ShieldAlert className="h-3.5 w-3.5" />
                          Revoke
                        </button>
                      </>
                    ) : null}
                    {device.status === 'blocked' ? (
                      <button
                        type="button"
                        onClick={() => void handleRevoke(device)}
                        className="btn-secondary btn-sm"
                      >
                        <ShieldAlert className="h-3.5 w-3.5" />
                        Unblock
                      </button>
                    ) : null}
                  </div>
                </li>
              ))}
            </ul>
          </>
        )}
      </Card>

      {/* Default peripheral rules */}
      <Card>
        <CardHeader
          title="Default peripheral rules"
          subtitle="These rules apply to every endpoint unless overridden by a group policy."
          icon={<ShieldCheck className="h-4 w-4" />}
        />
        {peripheralRules.loading && !peripheralRules.data ? (
          <div className="space-y-3 p-5">
            {Array.from({ length: 6 }).map((_, i) => (
              <Skeleton key={i} className="h-10 w-full" />
            ))}
          </div>
        ) : peripheralRules.error ? (
          <ErrorState message={peripheralRules.error} onRetry={peripheralRules.refresh} />
        ) : peripheralRules.data && peripheralRules.data.length > 0 ? (
          <div className="grid gap-3 p-4 sm:grid-cols-2 sm:p-5">
            {peripheralRules.data.map((rule) => (
              <div
                key={rule.id}
                className="subpanel flex items-center justify-between gap-4 px-4 py-3"
              >
                <div className="min-w-0">
                  <p className="text-sm font-medium text-zinc-900 dark:text-zinc-100">
                    {rule.name}
                  </p>
                  <p className="mt-0.5 text-xs text-zinc-500">{rule.description}</p>
                </div>
                <Toggle
                  checked={rule.enabled}
                  onChange={() => handleRuleToggle(rule)}
                  label={rule.name}
                  tone="emerald"
                />
              </div>
            ))}
          </div>
        ) : (
          <EmptyState title="No peripheral rules" description="Peripheral rules will appear here when configured." />
        )}
      </Card>

      <PreRegisterUSBDeviceModal open={registerOpen} onClose={() => setRegisterOpen(false)} />
      <ScopeEditorModal
        device={scopeDevice}
        devices={devices.data ?? []}
        groups={groups.data ?? []}
        busy={scopeBusy}
        onClose={() => setScopeDevice(null)}
        onSave={(decision) => void saveScope(decision)}
      />
    </div>
  );
}