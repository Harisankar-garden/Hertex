import { useMemo, useState } from 'react';
import { Link, useNavigate, useSearchParams } from 'react-router-dom';
import {
  FolderTree,
  Monitor,
  Plus,
  Search,
  ShieldAlert,
  ShieldCheck,
  ShieldOff,
  X,
} from 'lucide-react';

import { createGroup, fetchDevices, fetchGroups } from '../api/admin';
import type { Device } from '../api/types';
import { Badge, presenceTone, type Tone } from '../components/ui/Badge';
import {
  Card,
  EmptyState,
  ErrorState,
  PageHeader,
  Skeleton,
} from '../components/ui/Card';
import { EnrollDeviceModal } from '../components/EnrollDeviceModal';
import { Modal } from '../components/ui/Modal';
import { RelativeTime } from '../components/ui/RelativeTime';
import { useToast } from '../components/ui/Toast';
import { slugify } from '../lib/rules';
import { useAuth } from '../auth/AuthProvider';
import { useAsyncData } from '../hooks/useAsyncData';

/** The presence filters offered above the device table. */
type PresenceFilter = 'all' | 'online' | 'offline' | 'unrestricted';

/** A group with the device count rolled up from its descendants. */
interface GroupSummary {
  id: string;
  name: string;
  depth: number;
  count: number;
}

/** Short month names used by the certificate column. */
const MONTHS = [
  'Jan',
  'Feb',
  'Mar',
  'Apr',
  'May',
  'Jun',
  'Jul',
  'Aug',
  'Sep',
  'Oct',
  'Nov',
  'Dec',
];

/** Parses the `presence` query parameter into a known filter. */
function parsePresence(value: string | null): PresenceFilter {
  switch (value) {
    case 'online':
    case 'offline':
    case 'unrestricted':
      return value;
    default:
      return 'all';
  }
}

/**
 * True when a group is the ancestor itself or lives below it.
 *
 * The walk is cycle-safe because the API contract does not guarantee that the
 * group tree is acyclic.
 */
function isWithin(
  groupId: string | undefined,
  ancestorId: string,
  parents: Map<string, string | undefined>,
): boolean {
  let current = groupId;
  const seen = new Set<string>();
  while (current && !seen.has(current)) {
    if (current === ancestorId) return true;
    seen.add(current);
    current = parents.get(current);
  }
  return false;
}

/** Formats an ISO date as `23 Sep 2027`. */
function formatDate(value: string): string {
  const date = new Date(value);
  if (Number.isNaN(date.getTime())) return '';
  const month = MONTHS[date.getMonth()] ?? '';
  return `${date.getDate()} ${month} ${date.getFullYear()}`;
}

/**
 * Formats a certificate expiry as `Valid · 23 Sep 2027`, `Exp · 8 Jan 2027`
 * (inside seven days) or `Renew · 8 Jan 2027` (inside 48 hours).
 */
function certificateLabel(device: Device): {
  text: string;
  expiring: boolean;
  urgent: boolean;
} {
  if (!device.cert_not_after) return { text: '—', expiring: false, urgent: false };
  const formatted = formatDate(device.cert_not_after);
  if (!formatted) return { text: '—', expiring: false, urgent: false };
  if (device.certificate_expiry_urgent) {
    return { text: `Renew · ${formatted}`, expiring: true, urgent: true };
  }
  return device.certificate_expiring
    ? { text: `Exp · ${formatted}`, expiring: true, urgent: false }
    : { text: `Valid · ${formatted}`, expiring: false, urgent: false };
}

/** Maps an enrollment state to a badge tone. */
function enrollmentToneLocal(status: Device['status']): Tone {
  switch (status) {
    case 'enrolled':
      return 'info';
    case 'revoked':
    case 'decommissioned':
      return 'danger';
    default:
      return 'neutral';
  }
}

/**
 * The device inventory.
 *
 * The table is full width: groups are picked from a horizontal pill bar, the
 * presence filter and the sort order live in the URL so the dashboard KPI
 * cards can deep-link into a pre-filtered list.
 */
export function DevicesPage() {
  const { can } = useAuth();
  const { push } = useToast();
  const navigate = useNavigate();
  const [searchParams, setSearchParams] = useSearchParams();

  const [search, setSearch] = useState('');
  const [enrollOpen, setEnrollOpen] = useState(false);
  const [groupModalOpen, setGroupModalOpen] = useState(false);
  const [newGroupName, setNewGroupName] = useState('');
  const [groupError, setGroupError] = useState<string | null>(null);
  const [creatingGroup, setCreatingGroup] = useState(false);

  const presence = parsePresence(searchParams.get('presence'));
  const sort = searchParams.get('sort') ?? '';
  const selectedGroup = searchParams.get('group') ?? '';

  const devices = useAsyncData((signal) => fetchDevices({ signal }), { pollMs: 20_000 });
  const groups = useAsyncData((signal) => fetchGroups({ signal }));

  const deviceList = useMemo(() => devices.data ?? [], [devices.data]);
  const groupList = useMemo(() => groups.data ?? [], [groups.data]);

  const parents = useMemo(() => {
    const map = new Map<string, string | undefined>();
    for (const group of groupList) map.set(group.id, group.parent_id || undefined);
    return map;
  }, [groupList]);

  const groupNames = useMemo(() => {
    const map = new Map<string, string>();
    for (const group of groupList) map.set(group.id, group.name);
    return map;
  }, [groupList]);

  /**
   * The top-level groups shown as pills.
   *
   * Only the direct children of the synthetic root become pills; every nested
   * group is rolled up into its parent so the bar stays short and readable.
   */
  const groupSummaries = useMemo<GroupSummary[]>(
    () =>
      groupList
        .filter((group) => group.id !== 'root' && group.depth <= 1)
        .map((group) => ({
          id: group.id,
          name: group.name,
          depth: group.depth,
          count: deviceList.filter((device) =>
            isWithin(device.group, group.id, parents),
          ).length,
        }))
        .sort((left, right) =>
          left.depth === right.depth
            ? left.name.localeCompare(right.name)
            : left.depth - right.depth,
        ),
    [deviceList, groupList, parents],
  );

  /** Writes one query parameter without losing the other filters. */
  const setParam = (key: string, value: string | null) => {
    const params = new URLSearchParams(searchParams);
    if (value === null || value === '') params.delete(key);
    else params.set(key, value);
    setSearchParams(params, { replace: true });
  };

  const setPresence = (next: PresenceFilter) => {
    setParam('presence', next === 'all' ? null : next);
  };

  const selectGroup = (id: string) => {
    setParam('group', id === selectedGroup ? null : id);
  };

  const visibleDevices = useMemo(() => {
    let list = deviceList;

    // The group scope rolls child groups up into their parent.
    if (selectedGroup && groups.data) {
      list = list.filter((device) =>
        isWithin(device.group, selectedGroup, parents),
      );
    }

    if (presence === 'unrestricted') {
      list = list.filter((device) => device.exempt === true);
    } else if (presence !== 'all') {
      list = list.filter((device) => device.presence === presence);
    }

    const term = search.trim().toLowerCase();
    if (term) {
      list = list.filter((device) => {
        const groupName = device.group ? groupNames.get(device.group) : undefined;
        return (
          device.device_id.toLowerCase().includes(term) ||
          (device.common_name?.toLowerCase().includes(term) ?? false) ||
          (device.group?.toLowerCase().includes(term) ?? false) ||
          (groupName?.toLowerCase().includes(term) ?? false)
        );
      });
    }

    if (sort === 'expiry') {
      list = [...list].sort((left, right) => {
        const leftTime = left.cert_not_after
          ? Date.parse(left.cert_not_after)
          : Number.POSITIVE_INFINITY;
        const rightTime = right.cert_not_after
          ? Date.parse(right.cert_not_after)
          : Number.POSITIVE_INFINITY;
        const leftSafe = Number.isNaN(leftTime) ? Number.POSITIVE_INFINITY : leftTime;
        const rightSafe = Number.isNaN(rightTime)
          ? Number.POSITIVE_INFINITY
          : rightTime;
        return leftSafe - rightSafe;
      });
    }

    return list;
  }, [deviceList, groupList, groups.data, groupNames, parents, presence, search, selectedGroup, sort]);

  const selectedGroupName = useMemo(() => {
    if (!selectedGroup) return 'All Devices';
    return groupNames.get(selectedGroup) ?? selectedGroup;
  }, [groupNames, selectedGroup]);

  const createNewGroup = async () => {
    const name = newGroupName.trim();
    if (!name) return;
    setCreatingGroup(true);
    setGroupError(null);
    try {
      const id = slugify(name);
      if (!id) {
        setGroupError('The group name must contain at least one letter or digit.');
        return;
      }
      await createGroup({ id, name, parent_id: selectedGroup || 'root' });
      setNewGroupName('');
      setGroupModalOpen(false);
      groups.refresh();
      push({
        title: 'Group created',
        description: name,
        tone: 'success',
      });
    } catch (error) {
      const message = error instanceof Error ? error.message : 'Could not create the group';
      setGroupError(message);
      push({ title: 'Could not create the group', description: message, tone: 'danger' });
    } finally {
      setCreatingGroup(false);
    }
  };

  const clearFilters = () => {
    setSearch('');
    setSearchParams(new URLSearchParams(), { replace: true });
  };

  const filtersActive =
    Boolean(search) || Boolean(selectedGroup) || presence !== 'all' || sort === 'expiry';

  return (
    <div>
      <PageHeader
        title="Devices"
        description="Every managed endpoint, scoped by group, with live presence."
        actions={
          <>
            <button
              type="button"
              onClick={() => setGroupModalOpen(true)}
              disabled={!can('groups:manage')}
              title={
                can('groups:manage')
                  ? 'Create a new group'
                  : 'Your role cannot manage groups'
              }
              className="btn-secondary btn-sm"
            >
              <Plus className="h-3.5 w-3.5" />
              New Group
            </button>
            <button
              type="button"
              onClick={() => setEnrollOpen(true)}
              className="btn-primary btn-sm"
            >
              <Plus className="h-3.5 w-3.5" />
              Enroll Device
            </button>
          </>
        }
      />

      <Card className="overflow-hidden">
        {/* Inline filter bar: group pills on the left, search and status on the right. */}
        <div className="flex flex-wrap items-center gap-x-4 gap-y-3 border-b border-zinc-200 px-5 py-4 dark:border-white/[0.08]">
          <div className="flex min-w-0 flex-1 flex-wrap items-center gap-2">
            <button
              type="button"
              onClick={() => setParam('group', null)}
              aria-pressed={!selectedGroup}
              className={`pill ${selectedGroup ? 'pill-idle' : 'pill-active'}`}
            >
              <Monitor className="h-3 w-3" />
              All Devices ({deviceList.length})
            </button>

            {groupSummaries.map((group) => {
              const active = selectedGroup === group.id;
              return (
                <button
                  key={group.id}
                  type="button"
                  onClick={() => selectGroup(group.id)}
                  aria-pressed={active}
                  title={group.name}
                  className={`pill ${active ? 'pill-active' : 'pill-idle'}`}
                >
                  <FolderTree className="h-3 w-3" />
                  {group.name} ({group.count})
                </button>
              );
            })}
          </div>

          <div className="flex flex-wrap items-center gap-3">
            <div className="relative w-full sm:w-64">
              <Search className="pointer-events-none absolute left-3 top-1/2 h-4 w-4 -translate-y-1/2 text-zinc-400" />
              <input
                type="search"
                value={search}
                onChange={(event) => setSearch(event.target.value)}
                placeholder="Search hostname, FQDN or group…"
                aria-label="Search devices by hostname, FQDN or group"
                className="input pl-9"
              />
            </div>

            <div className="flex flex-wrap items-center gap-1.5">
              {(
                [
                  ['all', 'All'],
                  ['online', 'Online'],
                  ['offline', 'Offline'],
                  ['unrestricted', 'Unrestricted'],
                ] as const
              ).map(([value, label]) => (
                <button
                  key={value}
                  type="button"
                  onClick={() => setPresence(value)}
                  aria-pressed={presence === value}
                  className={`pill ${presence === value ? 'pill-active' : 'pill-idle'}`}
                >
                  {label}
                </button>
              ))}
            </div>
          </div>
        </div>

        {devices.error && !devices.data ? (
          <ErrorState
            message={devices.error}
            offline={devices.offline}
            onRetry={devices.refresh}
          />
        ) : devices.loading && !devices.data ? (
          <div className="divide-y divide-zinc-100 dark:divide-white/[0.06]">
            {Array.from({ length: 6 }).map((_, rowIndex) => (
              <div key={rowIndex} className="flex items-center gap-4 px-5 py-4">
                <Skeleton className="h-4 w-48" />
                <Skeleton className="h-4 w-24" />
                <Skeleton className="h-4 w-28" />
                <Skeleton className="h-4 w-24" />
              </div>
            ))}
          </div>
        ) : visibleDevices.length === 0 ? (
          <EmptyState
            title="No devices match"
            description="Adjust the search term or pick another group."
            action={
              filtersActive ? (
                <button type="button" onClick={clearFilters} className="btn-secondary btn-sm">
                  <X className="h-3.5 w-3.5" />
                  Clear filters
                </button>
              ) : null
            }
          />
        ) : (
          <>
            <div className="flex flex-wrap items-center justify-between gap-2 border-b border-zinc-200 px-5 py-2.5 dark:border-white/[0.08]">
              <p className="text-xs text-zinc-500 dark:text-zinc-400">
                {selectedGroupName} · {visibleDevices.length} of {deviceList.length} device
                {deviceList.length === 1 ? '' : 's'}
              </p>
              {sort === 'expiry' ? (
                <p className="text-xs text-zinc-500 dark:text-zinc-400">
                  Sorted by certificate expiry
                </p>
              ) : null}
            </div>

            <div className="hidden overflow-x-auto lg:block">
              <table className="w-full min-w-[980px]">
                <thead className="border-b border-zinc-200 bg-zinc-50 dark:border-white/[0.08] dark:bg-white/[0.02]">
                  <tr>
                    <th scope="col" className="table-head">
                      Device
                    </th>
                    <th scope="col" className="table-head">
                      Status
                    </th>
                    <th scope="col" className="table-head">
                      Group
                    </th>
                    <th scope="col" className="table-head">
                      Protection
                    </th>
                    <th scope="col" className="table-head">
                      Platform
                    </th>
                    <th scope="col" className="table-head">
                      Certificate
                    </th>
                    <th scope="col" className="table-head">
                      Last Seen
                    </th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-zinc-100 dark:divide-white/[0.06]">
                  {visibleDevices.map((device) => {
                    const certificate = certificateLabel(device);
                    const groupName = device.group
                      ? groupNames.get(device.group)
                      : undefined;
                    return (
                      <tr
                        key={device.device_id}
                        onClick={() =>
                          navigate(`/devices/${encodeURIComponent(device.device_id)}`)
                        }
                        className="cursor-pointer transition-colors hover:bg-zinc-50 dark:hover:bg-white/[0.03]"
                      >
                        <td className="table-cell">
                          <div className="flex items-center gap-2.5">
                            <Monitor className="h-4 w-4 shrink-0 text-zinc-400" />
                            <div className="min-w-0">
                              <Link
                                to={`/devices/${encodeURIComponent(device.device_id)}`}
                                onClick={(event) => event.stopPropagation()}
                                className="block font-medium text-zinc-900 hover:text-blue-600 hover:underline dark:text-zinc-100 dark:hover:text-blue-400"
                              >
                                {device.device_id}
                              </Link>
                              <div className="font-mono text-xs text-zinc-500 dark:text-zinc-400">
                                {device.common_name ?? '—'}
                              </div>
                            </div>
                          </div>
                        </td>
                        <td className="table-cell">
                          <div className="flex flex-wrap items-center gap-1.5">
                            <Badge tone={presenceTone(device.presence)} dot>
                              {device.presence}
                            </Badge>
                            <Badge tone={enrollmentToneLocal(device.status)}>
                              {device.status}
                            </Badge>
                          </div>
                        </td>
                        <td className="table-cell whitespace-nowrap">
                          {groupName ?? (device.group || 'Unassigned')}
                        </td>
                        <td className="table-cell">
                          <div className="flex flex-wrap items-center gap-1.5">
                            {device.exempt ? (
                              <Badge tone="warning">
                                <ShieldOff className="h-3 w-3" />
                                Unrestricted
                              </Badge>
                            ) : (
                              <Badge tone="success">
                                <ShieldCheck className="h-3 w-3" />
                                Enforced
                              </Badge>
                            )}
                            {device.violation_count ? (
                              <Badge tone="danger">
                                <ShieldAlert className="h-3 w-3" />
                                {device.violation_count} violation
                                {device.violation_count === 1 ? '' : 's'}
                              </Badge>
                            ) : null}
                          </div>
                        </td>
                        <td className="table-cell whitespace-nowrap">
                          {device.platform || '—'}
                        </td>
                        <td className="table-cell whitespace-nowrap">
                          <span
                            className={
                              certificate.urgent
                                ? 'font-semibold text-red-600 dark:text-red-400'
                                : certificate.expiring
                                  ? 'font-medium text-amber-600 dark:text-amber-400'
                                  : 'text-zinc-700 dark:text-zinc-300'
                            }
                          >
                            {certificate.text}
                          </span>
                        </td>
                        <td className="table-cell whitespace-nowrap">
                          <RelativeTime
                            value={device.last_seen_at}
                            className="text-xs text-zinc-500 dark:text-zinc-400"
                          />
                        </td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>

            {/* Compact list for narrow screens */}
            <ul className="divide-y divide-zinc-100 lg:hidden dark:divide-white/[0.06]">
              {visibleDevices.map((device) => {
                const certificate = certificateLabel(device);
                const groupName = device.group
                  ? groupNames.get(device.group)
                  : undefined;
                return (
                  <li key={device.device_id}>
                    <Link
                      to={`/devices/${encodeURIComponent(device.device_id)}`}
                      className="block px-4 py-4 transition-colors hover:bg-zinc-50 dark:hover:bg-white/[0.03]"
                    >
                      <div className="flex items-start justify-between gap-3">
                        <div className="flex min-w-0 items-center gap-2.5">
                          <Monitor className="h-4 w-4 shrink-0 text-zinc-400" />
                          <div className="min-w-0">
                            <div className="truncate text-sm font-medium text-zinc-900 dark:text-zinc-100">
                              {device.device_id}
                            </div>
                            <div className="truncate font-mono text-[11px] text-zinc-500">
                              {device.common_name ?? '—'}
                            </div>
                          </div>
                        </div>
                        <Badge tone={presenceTone(device.presence)} dot>
                          {device.presence}
                        </Badge>
                      </div>

                      <div className="mt-2.5 flex flex-wrap items-center gap-1.5">
                        <Badge tone={enrollmentToneLocal(device.status)}>
                          {device.status}
                        </Badge>
                        {device.exempt ? (
                          <Badge tone="warning">
                            <ShieldOff className="h-3 w-3" />
                            Unrestricted
                          </Badge>
                        ) : (
                          <Badge tone="success">
                            <ShieldCheck className="h-3 w-3" />
                            Enforced
                          </Badge>
                        )}
                        {device.violation_count ? (
                          <Badge tone="danger">
                            <ShieldAlert className="h-3 w-3" />
                            {device.violation_count} violation
                            {device.violation_count === 1 ? '' : 's'}
                          </Badge>
                        ) : null}
                      </div>

                      <dl className="mt-3 grid grid-cols-2 gap-x-3 gap-y-2 text-xs">
                        <div className="min-w-0">
                          <dt className="text-zinc-500">Group</dt>
                          <dd className="truncate text-zinc-900 dark:text-zinc-100">
                            {groupName ?? (device.group || 'Unassigned')}
                          </dd>
                        </div>
                        <div className="min-w-0">
                          <dt className="text-zinc-500">Platform</dt>
                          <dd className="truncate text-zinc-900 dark:text-zinc-100">
                            {device.platform || '—'}
                          </dd>
                        </div>
                        <div className="min-w-0">
                          <dt className="text-zinc-500">Certificate</dt>
                          <dd
                            className={
                              certificate.urgent
                                ? 'truncate font-semibold text-red-600 dark:text-red-400'
                                : certificate.expiring
                                  ? 'truncate font-medium text-amber-600 dark:text-amber-400'
                                  : 'truncate text-zinc-900 dark:text-zinc-100'
                            }
                          >
                            {certificate.text}
                          </dd>
                        </div>
                        <div className="min-w-0">
                          <dt className="text-zinc-500">Last seen</dt>
                          <dd className="truncate text-zinc-900 dark:text-zinc-100">
                            <RelativeTime value={device.last_seen_at} />
                          </dd>
                        </div>
                      </dl>
                    </Link>
                  </li>
                );
              })}
            </ul>
          </>
        )}
      </Card>

      <EnrollDeviceModal
        open={enrollOpen}
        initialGroup={selectedGroup || undefined}
        onClose={() => setEnrollOpen(false)}
      />

      <Modal
        open={groupModalOpen}
        onClose={() => setGroupModalOpen(false)}
        title="New group"
        description={
          selectedGroup
            ? `Nested under ${selectedGroupName}.`
            : 'A new top-level group.'
        }
        width="md"
        footer={
          <>
            <button
              type="button"
              onClick={() => setGroupModalOpen(false)}
              className="btn-secondary btn-sm"
            >
              Cancel
            </button>
            <button
              type="button"
              onClick={() => void createNewGroup()}
              disabled={creatingGroup || newGroupName.trim().length === 0}
              className="btn-primary btn-sm"
            >
              {creatingGroup ? 'Creating…' : 'Create group'}
            </button>
          </>
        }
      >
        <label
          htmlFor="new-group-name"
          className="mb-1.5 block text-xs font-semibold uppercase tracking-wide text-zinc-500 dark:text-zinc-400"
        >
          Group name
        </label>
        <input
          id="new-group-name"
          value={newGroupName}
          onChange={(event) => {
            setNewGroupName(event.target.value);
            setGroupError(null);
          }}
          onKeyDown={(event) => {
            if (event.key === 'Enter') void createNewGroup();
          }}
          placeholder="e.g. Contractors"
          className="input"
        />
        {groupError ? (
          <p className="mt-2 text-xs text-rose-600 dark:text-rose-400">{groupError}</p>
        ) : null}
      </Modal>
    </div>
  );
}