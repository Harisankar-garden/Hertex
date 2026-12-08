import { useEffect, useMemo, useState } from 'react';
import { Link } from 'react-router-dom';
import {
  CheckCircle2,
  Copy,
  Loader2,
  Monitor,
  Terminal,
  UserPlus,
} from 'lucide-react';

import { createEnrollmentToken, fetchDevices, fetchGroups } from '../api/admin';
import type { DeviceGroup, EnrollmentToken } from '../api/types';
import { Badge } from '../components/ui/Badge';
import { encodeJoinCode, joinCodeNeedsInsecure } from '../lib/joinCode';
import { Modal } from './ui/Modal';
import { useAsyncData } from '../hooks/useAsyncData';

/** The operating systems an agent can be installed on. */
const PLATFORMS = [
  { id: 'windows', label: 'Windows', icon: <Monitor className="h-4 w-4" /> },
  { id: 'linux', label: 'Linux (dev)', icon: <Terminal className="h-4 w-4" /> },
] as const;

/** Props for the enrollment dialog. */
export interface EnrollDeviceModalProps {
  open: boolean;
  onClose: () => void;
  /** Pre-selected group id. */
  initialGroup?: string;
}

/**
 * The "Enroll new device" dialog.
 *
 * It issues a single-use enrollment token and shows the one-line command the
 * operator runs on the new endpoint. While the command is live the dialog
 * polls the inventory and reports when the agent connects.
 */
export function EnrollDeviceModal({ open, onClose, initialGroup }: EnrollDeviceModalProps) {
  const [group, setGroup] = useState(initialGroup ?? '');
  const [platform, setPlatform] = useState<(typeof PLATFORMS)[number]['id']>('windows');
  const [server, setServer] = useState('https://localhost:50051');
  const [hostname, setHostname] = useState('');
  const [token, setToken] = useState<EnrollmentToken | null>(null);
  const [issueError, setIssueError] = useState<string | null>(null);
  const [issuing, setIssuing] = useState(false);
  const [copied, setCopied] = useState(false);

  const groups = useAsyncData((signal) => fetchGroups({ signal }), {
    enabled: open,
  });
  const devices = useAsyncData((signal) => fetchDevices({ signal }), {
    enabled: open && Boolean(token),
    pollMs: 4_000,
  });

  // The synthetic root is the tree itself, not a real group, so it is not
  // offered as an enrollment target.
  const groupOptions: DeviceGroup[] = (groups.data ?? []).filter(
    (option) => option.id !== 'root',
  );

  // Reset the dialog whenever it is opened.
  useEffect(() => {
    if (!open) return;
    setGroup(initialGroup ?? '');
    setPlatform('windows');
    setServer('https://localhost:50051');
    setHostname('');
    setToken(null);
    setIssueError(null);
    setCopied(false);
  }, [open, initialGroup]);

  const command = useMemo(() => {
    if (!token) return '';

    const target = server.trim() || 'https://localhost:50051';
    const insecure = joinCodeNeedsInsecure(target);
    const code = encodeJoinCode({
      orgId: token.org_id,
      jti: token.jti,
      server: target,
      expiresAt: token.expires_at,
      allowInsecure: insecure,
    });

    if (platform === 'windows') {
      // The agent is installed as a Windows service; the installer decodes the
      // join code and writes appsettings.json. There is no `enroll` CLI.
      const args = [
        'HertexAgentSetup.exe /VERYSILENT /SUPPRESSMSGBOXES /NORESTART `',
        `  /SERVER=${target} /CODE=${code}`,
      ];
      if (insecure) {
        args[1] += ' /ALLOWINSECURE=1';
      }
      return args.join('\n');
    }

    // Linux is a development-only path: run the service from source.
    return [
      `export HERTEX_CP_ADDRESS=${target}`,
      `export HERTEX_ORG_ID=${token.org_id}`,
      `export HERTEX_JTI=${token.jti}`,
      insecure ? 'export HERTEX_ALLOW_INSECURE=1' : '',
      'dotnet run --project endpoint-agent/Agent.Service',
    ]
      .filter(Boolean)
      .join('\n');
  }, [token, platform, server]);

  const connected = useMemo(() => {
    if (!token) return undefined;
    const key = hostname.trim().toLowerCase();
    if (!key) return undefined;
    return (devices.data ?? []).find(
      (device) =>
        device.device_id.toLowerCase() === key ||
        device.common_name?.toLowerCase().startsWith(`${key}.`) ||
        device.common_name?.toLowerCase() === key,
    );
  }, [devices.data, token, hostname]);

  const issue = async () => {
    setIssuing(true);
    setIssueError(null);
    try {
      const issued = await createEnrollmentToken({
        device_hint: hostname.trim() || undefined,
        ttl_seconds: 900,
      });
      setToken(issued);
    } catch (error) {
      setIssueError(
        error instanceof Error ? error.message : 'Could not issue an enrollment token',
      );
    } finally {
      setIssuing(false);
    }
  };

  const copyCommand = async () => {
    try {
      await navigator.clipboard.writeText(command);
      setCopied(true);
      window.setTimeout(() => setCopied(false), 1800);
    } catch {
      setCopied(false);
    }
  };

  return (
    <Modal
      open={open}
      onClose={onClose}
      title="Enroll new device"
      description="Issue a one-time token, then install the agent with the generated command."
      footer={
        <>
          <button type="button" onClick={onClose} className="btn-secondary btn-sm">
            Close
          </button>
          {!token ? (
            <button
              type="button"
              onClick={() => void issue()}
              disabled={issuing}
              className="btn-primary btn-sm"
            >
              {issuing ? (
                <Loader2 className="h-3.5 w-3.5 animate-spin" />
              ) : (
                <UserPlus className="h-3.5 w-3.5" />
              )}
              {issuing ? 'Issuing…' : 'Generate command'}
            </button>
          ) : null}
        </>
      }
    >
      <div className="space-y-5">
        <div>
          <label
            htmlFor="enroll-group"
            className="mb-1.5 block text-xs font-semibold uppercase tracking-wide text-surface-500 dark:text-slate-400"
          >
            Target group
          </label>
          <select
            id="enroll-group"
            value={group}
            onChange={(event) => setGroup(event.target.value)}
            className="input"
          >
            <option value="">All Devices (no group)</option>
            {groupOptions.map((option) => (
              <option key={option.id} value={option.id}>
                {option.name}
              </option>
            ))}
          </select>
        </div>

        <div>
          <label
            htmlFor="enroll-server"
            className="mb-1.5 block text-xs font-semibold uppercase tracking-wide text-surface-500 dark:text-slate-400"
          >
            Control-plane address
          </label>
          <input
            id="enroll-server"
            value={server}
            onChange={(event) => setServer(event.target.value)}
            placeholder="https://192.168.1.50:50051"
            className="input font-mono"
          />
          <p className="mt-1.5 text-[11px] text-surface-500 dark:text-slate-400">
            The endpoint must reach this address. An IP is enough — the installer
            adds <code className="font-mono">https://</code> and{' '}
            <code className="font-mono">:50051</code> when they are omitted.
          </p>
        </div>

        <div>
          <span className="mb-1.5 block text-xs font-semibold uppercase tracking-wide text-surface-500 dark:text-slate-400">
            Operating system
          </span>
          <div className="flex gap-2">
            {PLATFORMS.map((option) => {
              const active = platform === option.id;
              return (
                <button
                  key={option.id}
                  type="button"
                  onClick={() => setPlatform(option.id)}
                  aria-pressed={active}
                  className={`pill ${active ? 'pill-active' : 'pill-idle'} px-3 py-2`}
                >
                  {option.icon}
                  {option.label}
                </button>
              );
            })}
          </div>
        </div>

        <div>
          <label
            htmlFor="enroll-hostname"
            className="mb-1.5 block text-xs font-semibold uppercase tracking-wide text-surface-500 dark:text-slate-400"
          >
            Device hostname (optional)
          </label>
          <input
            id="enroll-hostname"
            value={hostname}
            onChange={(event) => setHostname(event.target.value)}
            placeholder="LAPTOP-FIN-019"
            className="input font-mono"
          />
        </div>

        {issueError ? (
          <p className="rounded-control border border-danger-500/30 bg-danger-50 px-3 py-2 text-xs text-danger-700 dark:bg-danger-500/10 dark:text-danger-300">
            {issueError}
          </p>
        ) : null}

        {token ? (
          <>
            <div>
              <span className="mb-1.5 block text-xs font-semibold uppercase tracking-wide text-surface-500 dark:text-slate-400">
                Enrollment command
              </span>
              <div className="flex items-start gap-2 rounded-control border border-zinc-200 bg-zinc-50 p-3 dark:border-white/[0.08] dark:bg-white/[0.04]">
                <code className="min-w-0 flex-1 whitespace-pre-wrap break-all font-mono text-xs text-surface-800 dark:text-slate-200">
                  {command}
                </code>
                <button
                  type="button"
                  onClick={() => void copyCommand()}
                  className="btn-secondary btn-sm shrink-0"
                  aria-label="Copy enrollment command"
                >
                  {copied ? (
                    <CheckCircle2 className="h-3.5 w-3.5 text-success-600" />
                  ) : (
                    <Copy className="h-3.5 w-3.5" />
                  )}
                  {copied ? 'Copied' : 'Copy'}
                </button>
              </div>
              <p className="mt-1.5 text-[11px] text-surface-500 dark:text-slate-400">
                Run this once, as Administrator, on the new endpoint. The join code
                carries the organisation, the single-use token and the server
                address; it expires with the token. Use{' '}
                <code className="font-mono">/ALLOWINSECURE=1</code> only for a lab
                stack that serves plaintext <code className="font-mono">http://</code>.
              </p>
            </div>

            <div className="flex items-center gap-3 rounded-control border border-zinc-200 px-3 py-2.5 dark:border-white/[0.08]">
              {connected ? (
                <>
                  <CheckCircle2 className="h-4 w-4 shrink-0 text-success-600 dark:text-success-400" />
                  <div className="min-w-0 flex-1 text-xs text-surface-700 dark:text-slate-300">
                    Agent connected —{' '}
                    <Link
                      to={`/devices/${encodeURIComponent(connected.device_id)}`}
                      className="font-mono text-brand-600 hover:underline dark:text-brand-400"
                    >
                      {connected.device_id}
                    </Link>{' '}
                    is enrolled.
                  </div>
                  <Badge tone="success">connected</Badge>
                </>
              ) : (
                <>
                  <Loader2 className="h-4 w-4 shrink-0 animate-spin text-brand-600 dark:text-brand-400" />
                  <div className="min-w-0 flex-1 text-xs text-surface-700 dark:text-slate-300">
                    Waiting for the agent to connect…
                  </div>
                  <Badge tone="info">waiting</Badge>
                </>
              )}
            </div>
          </>
        ) : (
          <p className="text-xs text-surface-500 dark:text-slate-400">
            A token is valid for 15 minutes and can be used once. Generate the
            installer command, then run it on the new endpoint as administrator.
          </p>
        )}
      </div>
    </Modal>
  );
}
