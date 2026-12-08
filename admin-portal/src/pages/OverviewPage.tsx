import { useCallback, useMemo, useState } from 'react';
import { Link, useNavigate } from 'react-router-dom';
import {
  AlertTriangle,
  ArrowRight,
  CheckCircle2,
  Globe2,
  Monitor,
  RefreshCw,
  ShieldAlert,
  Usb,
  UserPlus,
} from 'lucide-react';

import {
  fetchDevices,
  fetchPolicyRules,
  fetchStats,
  fetchViolations,
  savePolicyRules,
} from '../api/admin';
import type { Device, Stats, Violation } from '../api/types';
import { Badge } from '../components/ui/Badge';
import {
  Card,
  CardHeader,
  EmptyState,
  ErrorState,
  PageHeader,
} from '../components/ui/Card';
import { EnrollDeviceModal } from '../components/EnrollDeviceModal';
import { RelativeTime } from '../components/ui/RelativeTime';
import { useToast } from '../components/ui/Toast';
import { useUsbRegistry } from '../context/UsbRegistry';
import { allowViolation, rulePayload } from '../lib/rules';
import { useAsyncData } from '../hooks/useAsyncData';
import { PreRegisterUSBDeviceModal } from './UsbApprovalsPage';

/** One figure in the fleet status strip. */
interface StatTile {
  label: string;
  value: string | number;
  hint: string;
  icon: React.ReactNode;
  tone: 'info' | 'success' | 'warning' | 'danger';
  /** Optional 0-1 progress indicator. */
  progress?: number;
  to: string;
}

/** The status colour of a figure in the fleet status strip. */
const toneClass: Record<StatTile['tone'], string> = {
  info: 'bg-blue-500/10 text-blue-400',
  success: 'bg-emerald-500/10 text-emerald-400',
  warning: 'bg-amber-500/10 text-amber-400',
  danger: 'bg-rose-500/10 text-rose-400',
};

/**
 * The fleet status strip.
 *
 * The four figures the operator checks every morning sit in a single bar
 * instead of four large cards: one glance, one row, no scrolling.
 */
function FleetStatus({ tiles }: { tiles: StatTile[] }) {
  return (
    <Card className="overflow-hidden">
      <div className="grid grid-cols-1 gap-px bg-zinc-200 sm:grid-cols-2 xl:grid-cols-4 dark:bg-white/[0.08]">
        {tiles.map((tile) => (
          <Link
            key={tile.label}
            to={tile.to}
            className="group flex items-center gap-3.5 bg-white px-4 py-3.5 transition-colors hover:bg-zinc-50 sm:px-5 dark:bg-[#111113] dark:hover:bg-white/[0.03]"
          >
            <span
              className={`flex h-9 w-9 shrink-0 items-center justify-center rounded-control ${toneClass[tile.tone]}`}
            >
              {tile.icon}
            </span>
            <span className="min-w-0 flex-1">
              <span className="block text-[11px] font-medium uppercase tracking-wide text-zinc-500">
                {tile.label}
              </span>
              <span className="mt-0.5 flex items-baseline gap-2">
                <span className="text-xl font-semibold tabular-nums text-zinc-900 dark:text-white">
                  {tile.value}
                </span>
                <span className="truncate text-xs text-zinc-500">{tile.hint}</span>
              </span>
              {tile.progress !== undefined ? (
                <span className="mt-2 block h-1 w-full overflow-hidden rounded-full bg-zinc-200 dark:bg-white/[0.08]">
                  <span
                    className="block h-full rounded-full bg-emerald-500 transition-all"
                    style={{
                      width: `${Math.round(Math.min(1, Math.max(0, tile.progress)) * 100)}%`,
                    }}
                  />
                </span>
              ) : null}
            </span>
            <ArrowRight className="h-4 w-4 shrink-0 text-zinc-700 transition-transform group-hover:translate-x-0.5 group-hover:text-zinc-400 dark:text-zinc-600" />
          </Link>
        ))}
      </div>
    </Card>
  );
}

/** One row of the live activity feed. */
interface FeedItem {
  id: string;
  kind: 'domain' | 'application' | 'device' | 'usb';
  target: string;
  detail: string;
  deviceId: string;
  timestamp: string;
  policy: string;
  /** The original violation, for the actions that need its payload. */
  violation?: Violation;
  /** Set when the item was allowed or approved in this session. */
  resolved?: 'allowed' | 'approved';
}

/** The label shown on the type badge of a feed row. */
const kindLabel: Record<FeedItem['kind'], string> = {
  domain: 'Website',
  application: 'Application',
  device: 'Device',
  usb: 'Storage',
};

/** A titled block inside the "needs attention" rail. */
function AttentionSection({
  title,
  count,
  tone,
  children,
}: {
  title: string;
  count: number;
  tone: 'warning' | 'info' | 'neutral' | 'danger';
  children: React.ReactNode;
}) {
  return (
    <section className="px-4 py-4 sm:px-5">
      <div className="mb-2.5 flex items-center justify-between gap-2">
        <h3 className="text-xs font-semibold uppercase tracking-wide text-zinc-500">
          {title}
        </h3>
        <Badge tone={tone}>{count}</Badge>
      </div>
      {children}
    </section>
  );
}

/**
 * The action centre.
 *
 * The overview answers two questions in one screen: is the fleet healthy, and
 * what needs a decision today. The status strip carries the health, the feed
 * carries the activity and the right rail carries the work.
 */
export function OverviewPage() {
  const navigate = useNavigate();
  const { push } = useToast();
  const registry = useUsbRegistry();
  const [enrollOpen, setEnrollOpen] = useState(false);
  const [registerOpen, setRegisterOpen] = useState(false);
  const [busy, setBusy] = useState<string | null>(null);
  const [resolved, setResolved] = useState<Record<string, 'allowed' | 'approved'>>({});

  const stats = useAsyncData((signal) => fetchStats({ signal }), { pollMs: 30_000 });
  const devices = useAsyncData((signal) => fetchDevices({ signal }), { pollMs: 30_000 });
  const violations = useAsyncData(
    (signal) => fetchViolations({ limit: 12 }, { signal }),
    { pollMs: 15_000 },
  );

  const deviceList: Device[] = devices.data ?? [];
  const statsData: Stats | undefined = stats.data ?? undefined;

  const unrestricted = useMemo(
    () => deviceList.filter((device) => device.exempt),
    [deviceList],
  );

  const expiring = useMemo(
    () =>
      deviceList
        .filter((device) => device.certificate_expiring)
        .sort((left, right) =>
          (left.cert_not_after ?? '').localeCompare(right.cert_not_after ?? ''),
        ),
    [deviceList],
  );

  const urgentExpiring = useMemo(
    () => expiring.filter((device) => device.certificate_expiry_urgent),
    [expiring],
  );

  const pendingUsb = useMemo(
    () => registry.devices.filter((device) => device.status === 'pending'),
    [registry.devices],
  );

  const total = statsData?.total_devices ?? deviceList.length;
  const online = statsData?.online_devices ?? 0;

  /** The policy scope that applies to a device: its group, or the org default. */
  const scopeFor = useCallback(
    (deviceId: string): string => {
      const device = deviceList.find((candidate) => candidate.device_id === deviceId);
      return device?.group ? device.group : 'global';
    },
    [deviceList],
  );

  /** Allows a blocked domain or application for real, with an undo path. */
  const allow = useCallback(
    async (violation: Violation) => {
      setBusy(violation.id);
      const scope = scopeFor(violation.device_id);
      try {
        const current = await fetchPolicyRules(scope);
        const updated = allowViolation(current, violation);
        await savePolicyRules(scope, rulePayload(updated));

        setResolved((state) => ({ ...state, [violation.id]: 'allowed' }));
        violations.refresh();
        push({
          title: `Allowed ${violation.target}`,
          description: `${violation.device_id} · ${scope === 'global' ? 'organisation default' : scope} scope`,
          tone: 'success',
          action: {
            label: 'Undo',
            onClick: () => {
              void savePolicyRules(scope, rulePayload(current)).then(() => {
                setResolved((state) => {
                  const next = { ...state };
                  delete next[violation.id];
                  return next;
                });
                violations.refresh();
                push({ title: 'Allowance undone', tone: 'info', duration: 3000 });
              });
            },
          },
        });
      } catch (cause) {
        push({
          title: 'Could not update the policy',
          description: cause instanceof Error ? cause.message : undefined,
          tone: 'danger',
        });
      } finally {
        setBusy(null);
      }
    },
    [push, scopeFor, violations],
  );

  /** Approves a storage device that was plugged in and blocked. */
  const approve = useCallback(
    async (id: string, label: string) => {
      setBusy(id);
      try {
        await registry.approve(id);
        setResolved((state) => ({ ...state, [id]: 'approved' }));
        push({
          title: `Approved ${label}`,
          description: 'The drive is now allowed on every managed endpoint.',
          tone: 'success',
          action: {
            label: 'Undo',
            onClick: () => {
              void registry.revoke(id);
              push({ title: 'Approval revoked', tone: 'info', duration: 3000 });
            },
          },
        });
      } catch {
        // The registry already reports the failure with a toast.
      } finally {
        setBusy(null);
      }
    },
    [push, registry],
  );

  /** The merged feed: blocked attempts plus newly plugged-in storage. */
  const feed = useMemo<FeedItem[]>(() => {
    const fromViolations: FeedItem[] = (violations.data?.violations ?? []).map(
      (violation) => ({
        id: violation.id,
        kind:
          violation.kind === 'domain'
            ? 'domain'
            : violation.kind === 'application'
              ? 'application'
              : 'device',
        target: violation.target,
        detail: violation.policy ?? 'policy',
        deviceId: violation.device_id,
        timestamp: violation.timestamp,
        policy: violation.policy ?? '',
        violation,
      }),
    );

    const fromUsb: FeedItem[] = registry.devices
      .filter((device) => device.status === 'pending')
      .map((device) => ({
        id: device.id,
        kind: 'usb',
        target: `${device.vendor || 'Storage'} ${device.model || ''}`.trim(),
        detail: `SN ${device.serial_number}`,
        deviceId: device.detected_device_id,
        timestamp: device.detected_at,
        policy: 'usb-storage-control',
      }));

    return [...fromUsb, ...fromViolations]
      .sort(
        (left, right) =>
          Date.parse(right.timestamp) - Date.parse(left.timestamp),
      )
      .slice(0, 12);
  }, [registry.devices, violations.data]);

  const tiles: StatTile[] = [
    {
      label: 'Endpoints online',
      value: `${online} / ${total}`,
      hint:
        total === 0
          ? 'No endpoints enrolled yet'
          : `${Math.round((online / Math.max(1, total)) * 100)}% reachable`,
      icon: <Monitor className="h-4 w-4" />,
      tone: online === total && total > 0 ? 'success' : 'info',
      progress: total === 0 ? 0 : online / total,
      to: '/devices?presence=online',
    },
    {
      label: 'USB approvals',
      value: pendingUsb.length,
      hint: pendingUsb.length > 0 ? 'waiting for a decision' : 'nothing waiting',
      icon: <Usb className="h-4 w-4" />,
      tone: pendingUsb.length > 0 ? 'warning' : 'success',
      to: '/usb-approvals?status=pending',
    },
    {
      label: 'Expiring certificates',
      value: statsData?.expiring_certificates ?? 0,
      hint:
        (statsData?.urgent_certificates ?? 0) > 0
          ? 'renew within 48 hours'
          : (statsData?.expiring_certificates ?? 0) > 0
            ? 'renew within 7 days'
            : 'all certificates valid',
      icon: <AlertTriangle className="h-4 w-4" />,
      tone:
        (statsData?.urgent_certificates ?? 0) > 0
          ? 'danger'
          : (statsData?.expiring_certificates ?? 0) > 0
            ? 'warning'
            : 'success',
      to: '/devices?sort=expiry',
    },
    {
      label: 'Blocked attempts',
      value: statsData?.violations_24h ?? 0,
      hint: 'in the last 24 hours',
      icon: <ShieldAlert className="h-4 w-4" />,
      tone: (statsData?.violations_24h ?? 0) > 0 ? 'danger' : 'success',
      to: '/audit?severity=warning',
    },
  ];

  return (
    <div>
      <PageHeader
        title="Overview"
        description="Your fleet at a glance — health, recent activity and anything waiting for a decision."
        actions={
          <>
            <button
              type="button"
              onClick={() => {
                stats.refresh();
                devices.refresh();
                violations.refresh();
                registry.refresh();
              }}
              className="btn-secondary btn-sm"
              disabled={stats.loading}
              aria-label="Refresh overview"
            >
              <RefreshCw className={`h-3.5 w-3.5 ${stats.loading ? 'animate-spin' : ''}`} />
              Refresh
            </button>
            <button
              type="button"
              onClick={() => setEnrollOpen(true)}
              className="btn-primary btn-sm"
            >
              <UserPlus className="h-3.5 w-3.5" />
              Enroll Device
            </button>
          </>
        }
      />

      {stats.error && !stats.data ? (
        <ErrorState
          message={stats.error}
          offline={stats.offline}
          onRetry={stats.refresh}
        />
      ) : (
        <>
          <FleetStatus tiles={tiles} />

          <div className="mt-5 grid gap-5 xl:grid-cols-[minmax(0,2fr)_minmax(0,1fr)]">
            {/* Activity */}
            <Card className="min-w-0">
              <CardHeader
                title="Recent activity"
                subtitle="Blocked attempts, alerts and newly plugged-in storage"
                icon={<Globe2 className="h-4 w-4" />}
                actions={
                  <Link to="/audit" className="btn-ghost btn-sm">
                    View audit log
                  </Link>
                }
              />
              {violations.loading && !violations.data ? (
                <div className="px-5 py-12 text-center text-sm text-zinc-500">
                  Loading the activity feed…
                </div>
              ) : feed.length === 0 ? (
                <EmptyState
                  title="Nothing is being blocked"
                  description="Blocked domains, applications and storage devices appear here the moment an agent reports them."
                />
              ) : (
                <ul className="divide-y divide-zinc-100 dark:divide-white/[0.06]">
                  {feed.map((item) => {
                    const state = resolved[item.id];
                    const isUsb = item.kind === 'usb';
                    return (
                      <li
                        key={item.id}
                        className="flex flex-wrap items-center gap-x-3 gap-y-2 px-4 py-3 transition-colors hover:bg-zinc-50 dark:hover:bg-white/[0.03] sm:px-5"
                      >
                        <Badge
                          tone={
                            state
                              ? 'success'
                              : isUsb
                                ? 'warning'
                                : item.kind === 'domain'
                                  ? 'danger'
                                  : 'warning'
                          }
                          dot
                          className="w-24 justify-center"
                        >
                          {state
                            ? state === 'approved'
                              ? '✓ Approved'
                              : '✓ Allowed'
                            : kindLabel[item.kind]}
                        </Badge>

                        <div className="min-w-0 flex-1 basis-40">
                          <div className="truncate font-mono text-xs font-medium text-zinc-900 dark:text-zinc-100">
                            {item.target}
                          </div>
                          <div className="truncate text-xs text-zinc-500">
                            {item.detail}
                            {item.deviceId ? ` · ${item.deviceId}` : ''}
                            <span className="hidden sm:inline"> · </span>
                            <span className="hidden sm:inline">
                              <RelativeTime value={item.timestamp} />
                            </span>
                          </div>
                        </div>

                        <div className="flex shrink-0 items-center gap-1.5 sm:ml-auto">
                          {state ? (
                            <span className="text-xs font-medium text-emerald-400">
                              {state === 'approved' ? 'Approved' : 'Allowed'}
                            </span>
                          ) : isUsb ? (
                            <>
                              <button
                                type="button"
                                onClick={() => void approve(item.id, item.target)}
                                disabled={busy === item.id}
                                className="btn-success btn-sm"
                              >
                                <CheckCircle2 className="h-3.5 w-3.5" />
                                Approve
                              </button>
                              <button
                                type="button"
                                onClick={() =>
                                  navigate(
                                    '/usb-approvals?status=pending',
                                  )
                                }
                                className="btn-ghost btn-sm"
                              >
                                Inspect
                              </button>
                            </>
                          ) : (
                            <>
                              <button
                                type="button"
                                onClick={() => {
                                  if (item.violation) void allow(item.violation);
                                }}
                                disabled={busy === item.id}
                                className="btn-secondary btn-sm"
                              >
                                <CheckCircle2 className="h-3.5 w-3.5" />
                                Allow
                              </button>
                              <button
                                type="button"
                                onClick={() =>
                                  navigate(
                                    `/devices/${encodeURIComponent(item.deviceId)}`,
                                  )
                                }
                                className="btn-ghost btn-sm"
                              >
                                Inspect
                              </button>
                            </>
                          )}
                        </div>
                      </li>
                    );
                  })}
                </ul>
              )}
            </Card>

            {/* Needs attention */}
            <Card className="min-w-0 overflow-hidden">
              <CardHeader
                title="Needs attention"
                subtitle="Decisions waiting for you"
                icon={<ShieldAlert className="h-4 w-4" />}
              />

              <AttentionSection title="USB approvals" count={pendingUsb.length} tone="warning">
                {pendingUsb.length === 0 ? (
                  <p className="text-sm text-zinc-500">
                    No storage device is waiting for a decision.
                  </p>
                ) : (
                  <ul className="space-y-2">
                    {pendingUsb.slice(0, 4).map((device) => (
                      <li
                        key={device.id}
                        className="subpanel flex items-center justify-between gap-3 px-3 py-2.5"
                      >
                        <span className="min-w-0">
                          <span className="block truncate text-xs font-medium text-zinc-900 dark:text-zinc-100">
                            {`${device.vendor || 'Storage'} ${device.model || ''}`.trim() ||
                              device.serial_number}
                          </span>
                          <span className="block truncate font-mono text-[11px] text-zinc-500">
                            {device.detected_device_id || device.serial_number}
                          </span>
                        </span>
                        <button
                          type="button"
                          onClick={() =>
                            void approve(
                              device.id,
                              `${device.vendor || 'Storage'} ${device.model || ''}`.trim() ||
                                device.serial_number,
                            )
                          }
                          disabled={busy === device.id}
                          className="btn-success btn-sm shrink-0"
                        >
                          Approve
                        </button>
                      </li>
                    ))}
                  </ul>
                )}
                <div className="mt-3 flex items-center gap-2">
                  <Link to="/usb-approvals?status=pending" className="btn-ghost btn-sm">
                    Review all
                  </Link>
                  <button
                    type="button"
                    onClick={() => setRegisterOpen(true)}
                    className="btn-ghost btn-sm"
                  >
                    Pre-register serial
                  </button>
                </div>
              </AttentionSection>

              <div className="border-t border-zinc-200 dark:border-white/[0.08]">
                <AttentionSection
                  title="Expiring certificates"
                  count={expiring.length}
                  tone={urgentExpiring.length > 0 ? 'danger' : 'warning'}
                >
                  {expiring.length === 0 ? (
                    <p className="text-sm text-zinc-500">
                      No certificates expire in the next 7 days.
                    </p>
                  ) : (
                    <ul className="space-y-1">
                      {expiring.slice(0, 5).map((device) => (
                        <li key={device.device_id}>
                          <Link
                            to={`/devices/${encodeURIComponent(device.device_id)}`}
                            className="flex items-center justify-between gap-3 rounded-control px-2 py-1.5 transition-colors hover:bg-white/[0.04]"
                          >
                            <span className="min-w-0">
                              <span className="block truncate font-mono text-xs font-medium text-zinc-900 dark:text-zinc-100">
                                {device.device_id}
                              </span>
                              <span className="block truncate text-[11px] text-zinc-500">
                                {device.cert_not_after
                                  ? device.certificate_expiry_urgent
                                    ? `Renew within 48h · ${new Date(device.cert_not_after).toLocaleDateString()}`
                                    : `Expires ${new Date(device.cert_not_after).toLocaleDateString()}`
                                  : 'Expiry unknown'}
                              </span>
                            </span>
                            <ArrowRight className="h-3.5 w-3.5 shrink-0 text-zinc-600" />
                          </Link>
                        </li>
                      ))}
                    </ul>
                  )}
                </AttentionSection>
              </div>

              <div className="border-t border-zinc-200 dark:border-white/[0.08]">
                <AttentionSection title="Unrestricted devices" count={unrestricted.length} tone="neutral">
                  {unrestricted.length === 0 ? (
                    <p className="text-sm text-zinc-500">
                      Every endpoint enforces policy.
                    </p>
                  ) : (
                    <ul className="space-y-1">
                      {unrestricted.map((device) => (
                        <li key={device.device_id}>
                          <Link
                            to={`/devices/${encodeURIComponent(device.device_id)}`}
                            className="flex items-center justify-between gap-3 rounded-control px-2 py-1.5 transition-colors hover:bg-white/[0.04]"
                          >
                            <span className="min-w-0">
                              <span className="block truncate font-mono text-xs font-medium text-zinc-900 dark:text-zinc-100">
                                {device.device_id}
                              </span>
                              <span className="block truncate text-[11px] text-zinc-500">
                                {device.group || 'No group'}
                              </span>
                            </span>
                            <Badge tone="warning">Unrestricted</Badge>
                          </Link>
                        </li>
                      ))}
                    </ul>
                  )}
                </AttentionSection>
              </div>

              <div className="border-t border-zinc-200 px-4 py-4 dark:border-white/[0.08] sm:px-5">
                <button
                  type="button"
                  onClick={() => setEnrollOpen(true)}
                  className="btn-secondary w-full justify-start"
                >
                  <UserPlus className="h-4 w-4" />
                  Enroll a new endpoint
                </button>
              </div>
            </Card>
          </div>
        </>
      )}

      <EnrollDeviceModal open={enrollOpen} onClose={() => setEnrollOpen(false)} />
      <PreRegisterUSBDeviceModal
        open={registerOpen}
        onClose={() => setRegisterOpen(false)}
      />
    </div>
  );
}
