import { useEffect, useMemo, useState } from 'react';
import { Link, useSearchParams } from 'react-router-dom';
import {
  AlertTriangle,
  Fingerprint,
  HardDrive,
  Info,
  Link2,
  Lock,
  RefreshCw,
  Search,
  ShieldAlert,
  ShieldCheck,
  X,
} from 'lucide-react';

import { fetchAudit } from '../api/admin';
import type { AuditEvent, AuditSeverity } from '../api/types';
import { Badge, severityTone } from '../components/ui/Badge';
import {
  Card,
  EmptyState,
  ErrorState,
  PageHeader,
} from '../components/ui/Card';
import { Drawer } from '../components/ui/Drawer';
import { CopyButton, RelativeTime, exactTime } from '../components/ui/RelativeTime';
import { useAsyncData } from '../hooks/useAsyncData';

/** The severity filters offered above the event list. */
const SEVERITIES = ['all', 'critical', 'warning', 'info'] as const;
type SeverityFilter = (typeof SEVERITIES)[number];

/** Icon and label for a severity level. */
function severityMeta(severity: AuditSeverity) {
  switch (severity) {
    case 'critical':
      return { icon: ShieldAlert, label: 'Critical' };
    case 'warning':
      return { icon: AlertTriangle, label: 'Warning' };
    default:
      return { icon: Info, label: 'Info' };
  }
}

/** Tone for a USB event type. */
function usbEventTone(eventType: string): 'info' | 'warning' {
  switch (eventType) {
    case 'usb.storage_detected':
    case 'usb.serial_approved':
    case 'usb.serial_registered':
      return 'info';
    case 'usb.serial_blocked':
    case 'usb.serial_revoked':
      return 'warning';
    default:
      return 'info';
  }
}

/** Checks if an event type is USB-related. */
function isUsbEvent(eventType: string): boolean {
  return eventType.startsWith('usb.');
}

/** Shortens a hash for inline display while keeping the full value copyable. */
function shortHash(value?: string): string {
  if (!value) return '—';
  if (value.length <= 18) return value;
  return `${value.slice(0, 10)}…${value.slice(-6)}`;
}

/**
 * The audit log.
 *
 * Every event in the list is immutable and chained: each record carries the
 * hash of its payload and the hash of the record before it, and the chain is
 * periodically anchored to a signed Merkle root. The inspector drawer shows
 * those fields so an auditor can verify the chain without leaving the page.
 */
export function AuditPage() {
  const [searchParams, setSearchParams] = useSearchParams();
  const [search, setSearch] = useState('');
  const [selected, setSelected] = useState<AuditEvent | null>(null);

  const severity = (searchParams.get('severity') ?? 'all') as SeverityFilter;
  const audit = useAsyncData((signal) => fetchAudit({ signal }), { pollMs: 20_000 });

  const setSeverity = (next: SeverityFilter) => {
    const params = new URLSearchParams(searchParams);
    if (next === 'all') params.delete('severity');
    else params.set('severity', next);
    setSearchParams(params, { replace: true });
  };

  const events = audit.data?.events ?? [];

  const visible = useMemo(() => {
    const term = search.trim().toLowerCase();
    return events.filter((event) => {
      if (severity !== 'all' && event.severity !== severity) return false;
      if (!term) return true;
      return (
        event.summary?.toLowerCase().includes(term) ||
        event.event_type?.toLowerCase().includes(term) ||
        event.device_id?.toLowerCase().includes(term) ||
        event.actor?.toLowerCase().includes(term) ||
        event.policy?.toLowerCase().includes(term) ||
        event.target?.toLowerCase().includes(term) ||
        event.event_id?.toLowerCase().includes(term)
      );
    });
  }, [events, severity, search]);

  const counts = useMemo(
    () => ({
      all: events.length,
      critical: events.filter((event) => event.severity === 'critical').length,
      warning: events.filter((event) => event.severity === 'warning').length,
      info: events.filter((event) => event.severity === 'info').length,
    }),
    [events],
  );

  const anchor = audit.data?.anchor ?? null;

  return (
    <div>
      <PageHeader
        title="Audit Log"
        description="Every enforcement decision, chained and tamper-evident."
        actions={
          <button
            type="button"
            onClick={audit.refresh}
            className="btn-secondary btn-sm"
            disabled={audit.loading}
            aria-label="Refresh audit log"
          >
            <RefreshCw className={`h-3.5 w-3.5 ${audit.loading ? 'animate-spin' : ''}`} />
            Refresh
          </button>
        }
      />

      {/* Immutable chain notice */}
      <div className="mb-5 flex flex-wrap items-start gap-3 rounded-control border border-emerald-500/30 bg-emerald-500/10 px-4 py-3">
        <Lock className="mt-0.5 h-4 w-4 shrink-0 text-emerald-400" />
        <div className="min-w-0 flex-1">
          <p className="text-sm font-semibold text-emerald-300">
            Immutable Merkle anchor chain
          </p>
          <p className="mt-0.5 text-xs text-emerald-300/80">
            Audit events are append-only. Every record links to the one before
            it, and each anchor publishes a signed Merkle root that proves the
            chain has not been rewritten.
          </p>
        </div>
        {anchor ? (
          <div className="flex shrink-0 items-center gap-2 rounded-control border border-white/[0.08] bg-white/[0.04] px-2.5 py-1.5">
            <Fingerprint className="h-3.5 w-3.5 text-emerald-400" />
            <span className="font-mono text-[11px] text-white">
              root {shortHash(anchor.root)}
            </span>
            <span className="text-[11px] text-zinc-400">
              seq {anchor.seq}
            </span>
            <CopyButton value={anchor.root} label="Copy" />
          </div>
        ) : (
          <Badge tone="neutral">no anchor yet</Badge>
        )}
      </div>

      <Card>
        <div className="flex flex-wrap items-center gap-3 border-b border-white/[0.08] px-4 py-3">
          <div className="relative min-w-0 flex-1 sm:max-w-sm">
            <Search className="pointer-events-none absolute left-3 top-1/2 h-4 w-4 -translate-y-1/2 text-zinc-500" />
            <input
              type="search"
              value={search}
              onChange={(event) => setSearch(event.target.value)}
              placeholder="Search events, endpoints, policies…"
              aria-label="Search audit events"
              className="input pl-9"
            />
          </div>

          <div className="flex flex-wrap items-center gap-1.5">
            {SEVERITIES.map((value) => (
              <button
                key={value}
                type="button"
                onClick={() => setSeverity(value)}
                aria-pressed={severity === value}
                className={`pill ${severity === value ? 'pill-active' : 'pill-idle'}`}
              >
                {value === 'all' ? 'All' : value[0].toUpperCase() + value.slice(1)}
                <span className="tabular-nums opacity-70">{counts[value]}</span>
              </button>
            ))}
          </div>

          <span className="ml-auto text-xs text-zinc-500">
            {visible.length} event{visible.length === 1 ? '' : 's'}
          </span>
        </div>

        {audit.error && !audit.data ? (
          <ErrorState
            message={audit.error}
            offline={audit.offline}
            onRetry={audit.refresh}
          />
        ) : visible.length === 0 ? (
          <EmptyState
            title="No events match"
            description={
              events.length === 0
                ? 'Audit events appear as soon as an agent reports a decision.'
                : 'Adjust the search term or pick another severity.'
            }
            action={
              search || severity !== 'all' ? (
                <button
                  type="button"
                  onClick={() => {
                    setSearch('');
                    setSeverity('all');
                  }}
                  className="btn-secondary btn-sm"
                >
                  <X className="h-3.5 w-3.5" />
                  Clear filters
                </button>
              ) : null
            }
          />
        ) : (
          <ul className="divide-y divide-white/[0.06]">
            {visible.map((event) => {
              const meta = severityMeta(event.severity);
              const Icon = meta.icon;
              const isUsb = isUsbEvent(event.event_type);
              return (
                <li key={event.event_id}>
                  <button
                    type="button"
                    onClick={() => setSelected(event)}
                    className="flex w-full items-center gap-3 px-5 py-3 text-left transition-colors hover:bg-white/[0.03]"
                  >
                    <span
                      className={`flex h-8 w-8 shrink-0 items-center justify-center rounded-control ${
                        event.severity === 'critical'
                          ? 'bg-rose-500/15 text-rose-400'
                          : event.severity === 'warning'
                            ? 'bg-amber-500/15 text-amber-400'
                            : 'bg-emerald-500/15 text-emerald-400'
                      }`}
                    >
                      <Icon className="h-4 w-4" />
                    </span>

                    <div className="min-w-0 flex-1">
                      <div className="flex flex-wrap items-center gap-2">
                        <Badge tone={severityTone(event.severity)}>{meta.label}</Badge>
                        {isUsb && (
                          <Badge tone={usbEventTone(event.event_type)}>USB</Badge>
                        )}
                        <span className="whitespace-nowrap text-sm font-medium text-white">
                          {event.summary}
                        </span>
                      </div>
                      <div className="mt-0.5 flex flex-wrap items-center gap-x-2 text-xs text-zinc-500">
                        <Link
                          to={`/devices/${encodeURIComponent(event.device_id)}`}
                          onClick={(click) => click.stopPropagation()}
                          className="font-mono hover:text-blue-400 hover:underline"
                        >
                          {event.device_id}
                        </Link>
                        <span aria-hidden="true">·</span>
                        <span className="font-mono">{event.event_type}</span>
                        {event.policy ? (
                          <>
                            <span aria-hidden="true">·</span>
                            <span>policy {event.policy}</span>
                          </>
                        ) : null}
                      </div>
                    </div>

                    <RelativeTime
                      value={event.timestamp}
                      className="shrink-0 text-xs text-zinc-500"
                    />
                  </button>
                </li>
              );
            })}
          </ul>
        )}
      </Card>

      <AuditInspector event={selected} onClose={() => setSelected(null)} />
    </div>
  );
}

/** The slide-over inspector with the tamper-evidence fields. */
function AuditInspector({
  event,
  onClose,
}: {
  event: AuditEvent | null;
  onClose: () => void;
}) {
  // Keep the drawer content in sync when the row is re-selected.
  const [current, setCurrent] = useState<AuditEvent | null>(event);
  useEffect(() => setCurrent(event), [event]);

  const meta = current ? severityMeta(current.severity) : null;
  const Icon = meta?.icon ?? Info;
  const isUsb = current ? isUsbEvent(current.event_type) : false;

  return (
    <Drawer
      open={current !== null}
      onClose={onClose}
      title={current ? `Event ${current.event_id}` : 'Event'}
      subtitle={current ? current.event_type : undefined}
    >
      {current ? (
        <div className="space-y-5">
          <div className="flex flex-wrap items-center gap-2">
            <Badge tone={severityTone(current.severity)} dot>
              <Icon className="h-3 w-3" />
              {meta?.label}
            </Badge>
            {isUsb && (
              <Badge tone={usbEventTone(current.event_type)} dot>
                <HardDrive className="h-3 w-3" />
                USB
              </Badge>
            )}
            <span className="text-sm text-zinc-300">
              {current.summary}
            </span>
          </div>

          <dl className="divide-y divide-white/[0.06] overflow-hidden rounded-control border border-white/[0.08]">
            <Field label="Event ID" value={current.event_id} mono copy />
            <Field label="Severity" value={meta?.label ?? current.severity} />
            <Field label="Exact timestamp" value={exactTime(current.timestamp)} mono />
            <Field
              label="Target endpoint"
              value={current.device_id || 'Unassigned'}
              mono
              copy
            />
            <Field label="Actor" value={current.actor || 'System'} />
            <Field label="Triggered policy" value={current.policy || '—'} mono />
            {current.target ? (
              <Field label="Target" value={current.target} mono copy />
            ) : null}
            {isUsb && (
              <Field
                label="Hardware Serial Number"
                value={
                  (current as unknown as Record<string, unknown>).serial_number as string ??
                  ((current as unknown as Record<string, unknown>).metadata as Record<string, unknown> | undefined)?.serial_number as string ??
                  '—'
                }
                mono
                copy
              />
            )}
          </dl>

          <section>
            <h3 className="mb-2 flex items-center gap-2 text-xs font-semibold uppercase tracking-wide text-zinc-500">
              <ShieldCheck className="h-3.5 w-3.5" />
              Tamper-proof fields
            </h3>
            <div className="space-y-2">
              <HashField
                label="Event hash"
                value={current.event_hash}
                hint="SHA-256 of the event payload"
              />
              <HashField
                label="Previous hash"
                value={current.previous_hash}
                hint="Hash of the preceding event in the chain"
              />
              <HashField
                label="Merkle anchor root"
                value={current.merkle_root}
                hint="Signed root that currently covers the chain"
              />
            </div>
          </section>

          <div className="flex items-start gap-2 rounded-control border border-white/[0.08] bg-white/[0.03] px-3 py-2.5 text-xs text-zinc-400">
            <Link2 className="mt-0.5 h-3.5 w-3.5 shrink-0" />
            <p>
              Each event hash is folded into the next one, so removing or
              editing a record invalidates every hash after it. The anchor root
              is signed by the organisation key.
            </p>
          </div>
        </div>
      ) : null}
    </Drawer>
  );
}

/** One labelled value inside the inspector. */
function Field({
  label,
  value,
  mono,
  copy,
}: {
  label: string;
  value: string;
  mono?: boolean;
  copy?: boolean;
}) {
  return (
    <div className="flex items-start justify-between gap-3 bg-white/[0.03] px-4 py-2.5">
      <dt className="shrink-0 text-xs font-medium text-zinc-500">
        {label}
      </dt>
      <dd className="flex min-w-0 items-center gap-2 text-right">
        <span
          className={`min-w-0 break-all text-sm text-white ${
            mono ? 'font-mono text-xs' : ''
          }`}
        >
          {value}
        </span>
        {copy ? <CopyButton value={value} label="Copy" /> : null}
      </dd>
    </div>
  );
}

/** One cryptographic field with its own copy button. */
function HashField({
  label,
  value,
  hint,
}: {
  label: string;
  value?: string;
  hint: string;
}) {
  return (
    <div className="rounded-control border border-white/[0.08] bg-white/[0.03] px-3 py-2.5">
      <div className="flex items-center justify-between gap-2">
        <span className="text-xs font-semibold text-zinc-300">
          {label}
        </span>
        {value ? <CopyButton value={value} label="Copy" /> : null}
      </div>
      <p className="mt-1 break-all font-mono text-[11px] text-zinc-500">
        {value ?? '—'}
      </p>
      <p className="mt-1 text-[11px] text-zinc-600">{hint}</p>
    </div>
  );
}