import { useCallback, useEffect, useMemo, useState, type ReactNode } from 'react';
import { Link, useParams } from 'react-router-dom';
import {
  AlertTriangle,
  AppWindow,
  ArrowLeft,
  Check,
  Globe2,
  Monitor,
  Plus,
  RefreshCw,
  ShieldAlert,
  ShieldCheck,
  ShieldOff,
  Usb,
  Wifi,
  WifiOff,
} from 'lucide-react';

import {
  fetchDeviceReport,
  fetchPolicyRules,
  saveDevicePolicy,
  savePolicyRules,
} from '../api/admin';
import type { USBDevice, Violation } from '../api/types';
import { Badge, presenceTone } from '../components/ui/Badge';
import {
  Card,
  CardHeader,
  EmptyState,
  ErrorState,
  PageHeader,
  TableSkeleton,
} from '../components/ui/Card';
import { Modal } from '../components/ui/Modal';
import { SegmentedControl } from '../components/ui/Toggle';
import { RelativeTime } from '../components/ui/RelativeTime';
import { useAuth } from '../auth/AuthProvider';
import { useAsyncData } from '../hooks/useAsyncData';
import { useUsbRegistry } from '../context/UsbRegistry';
import { useToast } from '../components/ui/Toast';
import { allowViolation, normaliseDomain, rulePayload } from '../lib/rules';

/** Icon and label for a violation kind. */
function violationMeta(kind: Violation['kind']) {
  switch (kind) {
    case 'application':
      return { icon: AppWindow, label: 'Application' };
    case 'external_device':
      return { icon: Usb, label: 'External device' };
    default:
      return { icon: Globe2, label: 'Website' };
  }
}

/** Capitalises a lowercase API value for display (`enrolled` → `Enrolled`). */
function titleCase(value: string): string {
  if (!value) return value;
  return value.charAt(0).toUpperCase() + value.slice(1);
}

/**
 * A single endpoint, explained in plain language.
 *
 * The left column shows what is happening on the machine right now; the right
 * column holds the two decisions an operator makes for a device: enforcement
 * mode and the websites it may reach.
 */
export function DeviceDetailPage() {
  const { deviceId = '' } = useParams();
  const { can } = useAuth();
  const { push } = useToast();
  const registry = useUsbRegistry();

  const report = useAsyncData(
    (signal) => fetchDeviceReport(deviceId, { signal }),
    { pollMs: 5_000, deps: [deviceId] },
  );
  const refreshReport = report.refresh;

  const [busy, setBusy] = useState(false);
  const [actionError, setActionError] = useState<string | null>(null);
  const [domainInput, setDomainInput] = useState('');
  const [confirmUnrestricted, setConfirmUnrestricted] = useState(false);
  /**
   * Optimistic view of the allowed-domain list.
   *
   * The map holds the local truth for a domain until the control plane has
   * caught up with it: `true` adds the domain, `false` removes it.
   */
  const [domainState, setDomainState] = useState<Record<string, boolean>>({});

  const canManage = can('devices:manage');
  const data = report.data;

  /** Marks a domain as locally allowed. */
  const markDomainAllowed = useCallback((domain: string) => {
    setDomainState((current) => ({ ...current, [domain]: true }));
  }, []);

  /** Marks a domain as locally removed. */
  const markDomainRemoved = useCallback((domain: string) => {
    setDomainState((current) => ({ ...current, [domain]: false }));
  }, []);

  /** Drops the local override so the server is trusted again. */
  const clearDomainState = useCallback((domain: string) => {
    setDomainState((current) => {
      if (!(domain in current)) return current;
      const next = { ...current };
      delete next[domain];
      return next;
    });
  }, []);

  /**
   * Writes the device policy and reports the outcome.
   *
   * The exemption reason is the administrator note recorded in the audit
   * trail; every other change keeps the current reason untouched.
   */
  const persist = async (options: {
    exempt: boolean;
    exemptReason: string;
    overrides: Record<string, boolean>;
    success: { title: string; description?: string };
  }): Promise<boolean> => {
    setBusy(true);
    setActionError(null);
    try {
      await saveDevicePolicy(deviceId, {
        exempt: options.exempt,
        exempt_reason: options.exemptReason,
        domain_overrides: options.overrides,
      });
      refreshReport();
      push({
        title: options.success.title,
        description: options.success.description,
        tone: 'success',
      });
      return true;
    } catch (error) {
      const message =
        error instanceof Error ? error.message : 'Could not update the device';
      setActionError(message);
      push({
        title: 'Could not update the device',
        description: message,
        tone: 'danger',
      });
      return false;
    } finally {
      setBusy(false);
    }
  };

  /** Switching to unrestricted always asks for confirmation first. */
  const setExempt = (exempt: boolean) => {
    if (!data) return;
    if (exempt) {
      setConfirmUnrestricted(true);
      return;
    }
    void persist({
      exempt: false,
      exemptReason: '',
      overrides: data.policy.domain_overrides,
      success: {
        title: `${data.device.device_id} is now enforced`,
        description: 'Blocked apps, devices and websites are denied again.',
      },
    });
  };

  /** Confirmed exemption: the agent stops enforcing on this endpoint. */
  const confirmExemption = async () => {
    if (!data) return;
    setConfirmUnrestricted(false);
    await persist({
      exempt: true,
      exemptReason: 'Administrator device',
      overrides: data.policy.domain_overrides,
      success: {
        title: `${data.device.device_id} is now unrestricted`,
        description: 'The exemption is recorded in the audit trail.',
      },
    });
  };

  /**
   * Allows one blocked attempt.
   *
   * The scope is the device's group, or the organisation default when the
   * device is not grouped. Domain attempts are additionally written as a
   * per-device override so the website shows up in the allowed list.
   */
  const handleAllowViolation = useCallback(
    async (violation: Violation) => {
      if (!data) return;

      const scope = data.device.group || 'global';
      const normalised =
        violation.kind === 'domain' ? normaliseDomain(violation.target) : '';

      // The website appears in the allowed list straight away, before the
      // control plane has answered.
      if (normalised) markDomainAllowed(normalised);

      setBusy(true);
      setActionError(null);

      try {
        // Snapshot the previous state so the toast can undo the change.
        const beforeRules = await fetchPolicyRules(scope);
        const beforeOverrides = { ...data.policy.domain_overrides };

        const nextRules = allowViolation(beforeRules, violation);
        await savePolicyRules(scope, rulePayload(nextRules));

        if (normalised) {
          await saveDevicePolicy(deviceId, {
            exempt: data.policy.exempt,
            exempt_reason: data.policy.exempt_reason,
            domain_overrides: { ...beforeOverrides, [normalised]: true },
          });
        }

        push({
          title: `Allowed ${violation.target} for ${data.device.device_id}`,
          description: normalised
            ? `Added to the allow list for ${data.device.device_id}`
            : `Allowed in the ${scope} policy`,
          tone: 'success',
          action: {
            label: 'Undo',
            onClick: async () => {
              try {
                await savePolicyRules(scope, rulePayload(beforeRules));
                if (normalised) {
                  await saveDevicePolicy(deviceId, {
                    exempt: data.policy.exempt,
                    exempt_reason: data.policy.exempt_reason,
                    domain_overrides: beforeOverrides,
                  });
                  clearDomainState(normalised);
                }
                refreshReport();
                push({
                  title: 'Undone',
                  description: 'Previous rules restored',
                  tone: 'info',
                });
              } catch (error) {
                const message =
                  error instanceof Error
                    ? error.message
                    : 'Could not restore the previous rules';
                push({
                  title: 'Could not undo',
                  description: message,
                  tone: 'danger',
                });
              }
            },
          },
        });

        refreshReport();
      } catch (error) {
        if (normalised) markDomainRemoved(normalised);
        const message =
          error instanceof Error ? error.message : 'Could not allow the violation';
        setActionError(message);
        push({ title: 'Could not allow', description: message, tone: 'danger' });
      } finally {
        setBusy(false);
      }
    },
    [
      clearDomainState,
      data,
      deviceId,
      markDomainAllowed,
      markDomainRemoved,
      push,
      refreshReport,
    ],
  );

  /** Adds one domain to the per-device allow list. */
  const addDomain = async () => {
    if (!data) return;
    const cleaned = normaliseDomain(domainInput);
    if (!cleaned || !cleaned.includes('.')) return;

    markDomainAllowed(cleaned);
    setDomainInput('');
    await persist({
      exempt: data.policy.exempt,
      exemptReason: data.policy.exempt_reason,
      overrides: { ...data.policy.domain_overrides, [cleaned]: true },
      success: {
        title: `Allowed ${cleaned} for ${data.device.device_id}`,
        description: 'Only this PC may reach the website.',
      },
    });
  };

  /** Removes one domain from the per-device allow list. */
  const removeDomain = async (domain: string) => {
    if (!data) return;
    markDomainRemoved(domain);
    await persist({
      exempt: data.policy.exempt,
      exemptReason: data.policy.exempt_reason,
      overrides: { ...data.policy.domain_overrides, [domain]: false },
      success: {
        title: `Removed ${domain} for ${data.device.device_id}`,
        description: 'The website is blocked again.',
      },
    });
  };

  /** The allowed domains, including the optimistic local changes. */
  const allowedDomains = useMemo(() => {
    const serverDomains = data?.allowed_domains ?? [];
    const result: string[] = [];
    for (const domain of serverDomains) {
      if (domainState[domain] === false) continue;
      result.push(domain);
    }
    for (const [domain, allowed] of Object.entries(domainState)) {
      if (allowed && !result.includes(domain)) result.push(domain);
    }
    return result;
  }, [data, domainState]);

  /** The per-device domain overrides (`true` = allowed, `false` = blocked). */
  const overrides = useMemo(
    () => Object.entries(data?.policy.domain_overrides ?? {}),
    [data],
  );

  /** Every external drive that was detected on this endpoint. */
  const detectedStorage = useMemo<USBDevice[]>(() => {
    if (!data) return [];
    return registry.devices.filter(
      (entry) => entry.detected_device_id === data.device.device_id,
    );
  }, [registry.devices, data]);

  // Drop the local override once the control plane agrees with it.
  useEffect(() => {
    if (!data) return;
    const serverDomains = new Set(data.allowed_domains);
    setDomainState((current) => {
      const entries = Object.entries(current);
      if (entries.length === 0) return current;
      const next: Record<string, boolean> = {};
      for (const [domain, allowed] of entries) {
        if (serverDomains.has(domain) === allowed) continue;
        next[domain] = allowed;
      }
      if (Object.keys(next).length === entries.length) return current;
      return next;
    });
  }, [data]);

  if (report.error && !data) {
    return (
      <div>
        <BackLink />
        <ErrorState
          message={report.error}
          offline={report.offline}
          onRetry={refreshReport}
        />
      </div>
    );
  }

  if (!data) {
    return (
      <div>
        <BackLink />
        <Card>
          <TableSkeleton rows={5} columns={3} />
        </Card>
      </div>
    );
  }

  const { device, policy, counts } = data;
  const violations = data.violations;

  const specItems: Array<{ label: string; value: ReactNode }> = [
    {
      label: 'Last seen',
      value: (
        <RelativeTime
          value={device.last_seen_at}
          className="text-zinc-700 dark:text-zinc-300"
        />
      ),
    },
    { label: 'Platform', value: device.platform || '—' },
    {
      label: 'Agent version',
      value: device.agent_version ? `v${device.agent_version}` : '—',
    },
    { label: 'Group', value: device.group || 'Unassigned' },
  ];

  return (
    <div>
      <BackLink />

      <PageHeader
        title={device.device_id}
        description={device.common_name ?? 'Managed endpoint'}
        actions={
          <button
            type="button"
            onClick={refreshReport}
            className="btn-secondary btn-sm"
            disabled={report.loading}
            aria-label="Refresh device report"
          >
            <RefreshCw className={`h-3.5 w-3.5 ${report.loading ? 'animate-spin' : ''}`} />
            Refresh
          </button>
        }
      />

      <div className="grid gap-5 xl:grid-cols-[65fr_35fr]">
        <div className="space-y-5">
          {/* Endpoint spec strip */}
          <Card>
            <div className="flex flex-wrap items-start gap-4 p-5">
              <span className="rounded-control bg-brand-50 p-3 text-brand-600 dark:bg-brand-500/15 dark:text-brand-300">
                <Monitor className="h-6 w-6" />
              </span>
              <div className="min-w-0 flex-1">
                <div className="flex flex-wrap items-center gap-2">
                  <Badge tone={presenceTone(device.presence)} dot>
                    {device.presence === 'online' ? (
                      <Wifi className="h-3 w-3" />
                    ) : device.presence === 'offline' ? (
                      <WifiOff className="h-3 w-3" />
                    ) : null}
                    {titleCase(device.presence)}
                  </Badge>
                  <Badge tone={device.status === 'enrolled' ? 'info' : 'neutral'}>
                    {titleCase(device.status)}
                  </Badge>
                  {policy.exempt ? (
                    <Badge tone="warning">
                      <ShieldOff className="h-3 w-3" />
                      Unrestricted
                    </Badge>
                  ) : (
                    <Badge tone="success">
                      <ShieldCheck className="h-3 w-3" />
                      Protected
                    </Badge>
                  )}
                </div>
                <p className="mt-3 text-sm leading-relaxed text-zinc-700 dark:text-zinc-300">
                  {data.summary}
                </p>
              </div>
            </div>
            <dl className="grid grid-cols-2 gap-px border-t border-zinc-200 bg-zinc-50 dark:border-white/[0.08] dark:bg-white/[0.02] sm:grid-cols-4">
              {specItems.map((item) => (
                <div key={item.label} className="bg-white px-4 py-3 dark:bg-[#111113]">
                  <dt className="text-[11px] font-semibold uppercase tracking-wide text-zinc-500 dark:text-zinc-500">
                    {item.label}
                  </dt>
                  <dd className="mt-0.5 truncate text-sm font-medium text-zinc-900 dark:text-white">
                    {item.value}
                  </dd>
                </div>
              ))}
            </dl>
          </Card>

          {/* Detected External Storage on This PC */}
          <Card>
            <CardHeader
              title="Detected External Storage on This PC"
              subtitle="Hardware serial numbers first seen on this endpoint"
              icon={<Usb className="h-4 w-4" />}
            />
            {detectedStorage.length === 0 ? (
              <EmptyState
                title="No external storage detected"
                description="This endpoint has not reported any USB storage devices."
              />
            ) : (
              <ul className="divide-y divide-zinc-100 dark:divide-white/[0.08]">
                {detectedStorage.map((entry) => (
                  <li
                    key={entry.id}
                    className="flex flex-wrap items-center justify-between gap-3 px-5 py-3"
                  >
                    <div className="min-w-0 flex-1">
                      <div className="flex items-center gap-2">
                        <span className="font-medium text-zinc-900 dark:text-white">
                          {entry.vendor} {entry.model}
                        </span>
                        <span className="text-xs text-zinc-500 dark:text-zinc-400">
                          {entry.capacity}
                        </span>
                      </div>
                      <div className="mt-1 flex flex-wrap items-center gap-2 text-xs text-zinc-500 dark:text-zinc-400">
                        <span className="font-semibold uppercase tracking-wide">
                          Serial
                        </span>
                        <code className="rounded bg-zinc-100 px-1.5 py-0.5 font-mono dark:bg-white/[0.06]">
                          {entry.serial_number}
                        </code>
                        <span>detected</span>
                        <RelativeTime value={entry.detected_at} />
                      </div>
                    </div>
                    <div className="flex shrink-0 items-center gap-2">
                      <Badge
                        tone={
                          entry.status === 'approved'
                            ? 'success'
                            : entry.status === 'blocked'
                              ? 'danger'
                              : 'warning'
                        }
                      >
                        {entry.status}
                      </Badge>
                      {entry.status === 'pending' ? (
                        <button
                          type="button"
                          onClick={async () => {
                            try {
                              await registry.approve(entry.id, {
                                scope: 'device',
                                scope_target: deviceId,
                              });
                              push({
                                title: `Approved ${entry.serial_number} for ${device.device_id}`,
                                description: 'This drive is now allowed on this PC.',
                                tone: 'success',
                                action: {
                                  label: 'Undo',
                                  onClick: async () => {
                                    try {
                                      await registry.revoke(entry.id);
                                      push({
                                        title: 'Revoked',
                                        description: `${entry.serial_number} returned to pending`,
                                        tone: 'info',
                                      });
                                    } catch {
                                      push({
                                        title: 'Could not revoke',
                                        tone: 'danger',
                                      });
                                    }
                                  },
                                },
                              });
                            } catch {
                              push({ title: 'Could not approve', tone: 'danger' });
                            }
                          }}
                          disabled={busy}
                          className="btn-primary btn-sm"
                        >
                          Approve for this PC
                        </button>
                      ) : null}
                      {entry.status === 'approved' || entry.status === 'blocked' ? (
                        <button
                          type="button"
                          onClick={async () => {
                            try {
                              await registry.revoke(entry.id);
                              push({
                                title: 'Revoked',
                                description: `${entry.serial_number} returned to pending`,
                                tone: 'info',
                              });
                            } catch {
                              push({ title: 'Could not revoke', tone: 'danger' });
                            }
                          }}
                          disabled={busy}
                          className="btn-secondary btn-sm"
                        >
                          Revoke
                        </button>
                      ) : null}
                    </div>
                  </li>
                ))}
              </ul>
            )}
          </Card>

          {/* Live Blocked Attempts */}
          <Card>
            <CardHeader
              title="Live Blocked Attempts"
              subtitle="Reported by the endpoint agent — updates automatically"
              icon={<ShieldAlert className="h-4 w-4" />}
              actions={
                <Badge tone={counts.last_24h ? 'danger' : 'neutral'}>
                  {counts.last_24h} in 24h
                </Badge>
              }
            />
            {violations.length === 0 ? (
              <div className="flex flex-col items-center gap-2 px-5 py-12 text-center">
                <ShieldCheck className="h-8 w-8 text-emerald-600 dark:text-emerald-400" />
                <p className="text-sm font-medium text-zinc-900 dark:text-white">
                  Nothing blocked
                </p>
                <p className="max-w-sm text-sm text-zinc-500 dark:text-zinc-400">
                  This endpoint has not tried to use a blocked application, device
                  or website.
                </p>
              </div>
            ) : (
              <ul className="divide-y divide-zinc-100 dark:divide-white/[0.08]">
                {violations.map((violation) => {
                  const meta = violationMeta(violation.kind);
                  const Icon = meta.icon;
                  return (
                    <li
                      key={violation.id}
                      className="flex flex-wrap items-center gap-3 px-5 py-3"
                    >
                      <Icon className="h-4 w-4 shrink-0 text-zinc-400" />
                      <div className="min-w-0 flex-1">
                        <div className="truncate font-mono text-xs font-medium text-zinc-900 dark:text-white">
                          {violation.target}
                        </div>
                        <div className="text-xs text-zinc-500 dark:text-zinc-400">
                          {meta.label}
                          {violation.policy ? ` · ${violation.policy}` : ''}
                        </div>
                      </div>
                      <Badge tone={violation.action === 'blocked' ? 'danger' : 'success'}>
                        {violation.action}
                      </Badge>
                      <RelativeTime
                        value={violation.timestamp}
                        className="hidden shrink-0 text-xs text-zinc-500 sm:inline dark:text-zinc-400"
                      />
                      <button
                        type="button"
                        onClick={() => void handleAllowViolation(violation)}
                        disabled={busy || policy.exempt}
                        title={
                          policy.exempt
                            ? 'The endpoint is unrestricted — enforcement is off'
                            : `Allow ${violation.target}`
                        }
                        className="btn-secondary btn-sm shrink-0"
                      >
                        <Check className="h-3.5 w-3.5" />
                        Allow
                      </button>
                    </li>
                  );
                })}
              </ul>
            )}
          </Card>
        </div>

        <div className="space-y-5">
          {/* Enforcement Mode */}
          <Card>
            <CardHeader
              title="Enforcement Mode"
              subtitle="How the agent treats this endpoint"
              icon={<ShieldCheck className="h-4 w-4" />}
            />
            <div className="p-5">
              <SegmentedControl
                value={policy.exempt ? 'unrestricted' : 'enforced'}
                onChange={(value) => setExempt(value === 'unrestricted')}
                disabled={!canManage || busy}
                options={[
                  {
                    value: 'enforced',
                    label: 'Enforced',
                    icon: <ShieldCheck className="h-4 w-4" />,
                  },
                  {
                    value: 'unrestricted',
                    label: 'Unrestricted',
                    icon: <AlertTriangle className="h-4 w-4" />,
                  },
                ]}
              />
              <p className="mt-3 text-xs leading-relaxed text-zinc-500 dark:text-zinc-400">
                {policy.exempt
                  ? 'No applications, devices or websites are blocked on this endpoint.'
                  : 'Blocked applications, devices and websites are denied and reported.'}
              </p>
              {policy.exempt_reason ? (
                <p className="mt-2 text-xs text-amber-700 dark:text-amber-300">
                  Reason: {policy.exempt_reason}
                </p>
              ) : null}
              {actionError ? (
                <p className="mt-2 text-xs text-rose-600 dark:text-rose-400">
                  {actionError}
                </p>
              ) : null}
            </div>
          </Card>

          {/* Allowed Websites & Overrides */}
          <Card>
            <CardHeader
              title="Allowed Websites & Overrides"
              subtitle={
                policy.exempt
                  ? 'Not applied while unrestricted'
                  : 'Every other domain is blocked'
              }
              icon={<Globe2 className="h-4 w-4" />}
              actions={<Badge tone="info">{allowedDomains.length}</Badge>}
            />
            <div className="border-b border-zinc-200 p-4 dark:border-white/[0.08]">
              <div className="flex gap-2">
                <input
                  type="text"
                  value={domainInput}
                  onChange={(event) => setDomainInput(event.target.value)}
                  onKeyDown={(event) => {
                    if (event.key === 'Enter') void addDomain();
                  }}
                  placeholder="e.g. notion.so"
                  aria-label="Allow a domain on this device"
                  disabled={!canManage || policy.exempt || busy}
                  className="input"
                />
                <button
                  type="button"
                  onClick={() => void addDomain()}
                  disabled={
                    !canManage ||
                    policy.exempt ||
                    busy ||
                    domainInput.trim().length === 0
                  }
                  className="btn-primary btn-sm shrink-0"
                  aria-label="Allow domain"
                  title="Add domain"
                >
                  <Plus className="h-4 w-4" />
                </button>
              </div>
              <p className="mt-2 text-[11px] text-zinc-500 dark:text-zinc-400">
                {policy.exempt
                  ? 'Not applied while unrestricted'
                  : 'Adds an allow rule for this PC only. Sub-domains are included.'}
              </p>
            </div>
            {allowedDomains.length === 0 ? (
              <p className="px-5 py-8 text-center text-sm text-zinc-500 dark:text-zinc-400">
                No domains are allowed on this endpoint.
              </p>
            ) : (
              <ul className="flex flex-wrap gap-2 p-4">
                {allowedDomains.map((domain) => (
                  <li key={domain}>
                    <span className="inline-flex items-center gap-1.5 rounded-full border border-emerald-500/30 bg-emerald-50 px-2.5 py-1 pr-1 text-xs font-medium text-emerald-700 dark:bg-emerald-500/15 dark:text-emerald-200">
                      <Check className="h-3 w-3" />
                      {domain}
                      <button
                        type="button"
                        disabled={!canManage || busy}
                        onClick={() => void removeDomain(domain)}
                        aria-label={`Remove ${domain} from this device`}
                        title={`Remove ${domain}`}
                        className="rounded-full px-1 text-sm leading-none text-emerald-700/70 hover:bg-emerald-200/60 hover:text-emerald-900 disabled:opacity-40 dark:text-emerald-200/70"
                      >
                        ×
                      </button>
                    </span>
                  </li>
                ))}
              </ul>
            )}
            {overrides.length > 0 ? (
              <div className="border-t border-zinc-200 dark:border-white/[0.08]">
                <p className="px-4 pt-4 text-[11px] font-semibold uppercase tracking-wide text-zinc-500 dark:text-zinc-400">
                  This PC&apos;s overrides
                </p>
                <ul className="divide-y divide-zinc-100 dark:divide-white/[0.08]">
                  {overrides.map(([domain, allowed]) => (
                    <li
                      key={domain}
                      className="flex items-center justify-between gap-3 px-4 py-2.5"
                    >
                      <span className="truncate font-mono text-xs text-zinc-700 dark:text-zinc-300">
                        {domain}
                      </span>
                      <Badge tone={allowed ? 'success' : 'danger'}>
                        {allowed ? 'allowed' : 'blocked'}
                      </Badge>
                    </li>
                  ))}
                </ul>
              </div>
            ) : null}
          </Card>
        </div>
      </div>

      <Modal
        open={confirmUnrestricted}
        onClose={() => setConfirmUnrestricted(false)}
        title="Make this device unrestricted?"
        description="The agent will stop blocking applications, devices and websites on this endpoint."
        width="md"
        footer={
          <>
            <button
              type="button"
              onClick={() => setConfirmUnrestricted(false)}
              className="btn-secondary btn-sm"
            >
              Keep enforcing
            </button>
            <button
              type="button"
              onClick={() => void confirmExemption()}
              className="btn-danger btn-sm"
            >
              Make unrestricted
            </button>
          </>
        }
      >
        <p className="text-sm text-zinc-700 dark:text-zinc-300">
          Use this only for administrator workstations that must never be
          blocked. The agent stops blocking applications, external devices and
          websites, and the exemption is recorded in the audit trail and shows
          as an amber badge on the device list.
        </p>
      </Modal>
    </div>
  );
}

/** Back link shared by the loading, error and loaded states. */
function BackLink() {
  return (
    <Link
      to="/devices"
      className="mb-4 inline-flex items-center gap-1.5 text-sm font-medium text-zinc-500 hover:text-brand-600 dark:text-zinc-400 dark:hover:text-brand-400"
    >
      <ArrowLeft className="h-4 w-4" />
      Back to Devices
    </Link>
  );
}
