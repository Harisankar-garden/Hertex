import { useEffect, useMemo, useState } from 'react';
import { Link } from 'react-router-dom';
import {
  AlertTriangle,
  Ban,
  CheckCircle2,
  Copy,
  Loader2,
  Monitor,
  Terminal,
  UserPlus,
} from 'lucide-react';

import {
  createEnrollmentToken,
  fetchEnrollmentConfig,
  fetchEnrollmentTokenStatus,
  fetchGroups,
  revokeEnrollmentToken,
} from '../api/admin';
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

/**
 * Picks the control-plane address the join code should carry.
 *
 * Operators used to retype the server on every enrollment, which is both
 * friction and a source of typos. The public gRPC address is usually the same
 * host as the console, so derive it from the page and keep an override for
 * split-host deployments.
 */
function detectDefaultServer(): string {
  const configured = import.meta.env.VITE_GRPC_PUBLIC_ADDR?.trim();
  if (configured) return configured;

  const scheme = window.location.protocol === 'https:' ? 'https' : 'http';
  const host = window.location.hostname || 'localhost';
  return `${scheme}://${host}:50051`;
}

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
 * It issues an enrollment token, embeds the organisation policy key and the
 * control-plane CA in an `HRTX1` join code, and shows the one-line installer
 * command. While the command is live the dialog polls the token itself, so it
 * reports the enrolled device even when the operator never typed a hostname.
 */
export function EnrollDeviceModal({ open, onClose, initialGroup }: EnrollDeviceModalProps) {
  const defaultServer = useMemo(detectDefaultServer, []);
  const [group, setGroup] = useState(initialGroup ?? '');
  const [mode, setMode] = useState<'single' | 'fleet'>('single');
  const [maxUses, setMaxUses] = useState('');
  const [platform, setPlatform] = useState<(typeof PLATFORMS)[number]['id']>('windows');
  const [server, setServer] = useState(defaultServer);
  const [showAdvanced, setShowAdvanced] = useState(false);
  const [hostname, setHostname] = useState('');
  const [token, setToken] = useState<EnrollmentToken | null>(null);
  const [issueError, setIssueError] = useState<string | null>(null);
  const [issuing, setIssuing] = useState(false);
  const [revoking, setRevoking] = useState(false);
  const [copied, setCopied] = useState<'cmd' | 'powershell' | null>(null);

  const groups = useAsyncData((signal) => fetchGroups({ signal }), {
    enabled: open,
  });
  const config = useAsyncData((signal) => fetchEnrollmentConfig({ signal }), {
    enabled: open,
  });
  const status = useAsyncData(
    (signal) =>
      token
        ? fetchEnrollmentTokenStatus(token.jti, { signal })
        : Promise.resolve(null),
    {
      enabled: open && Boolean(token),
      pollMs: 3_000,
      deps: [token?.jti],
    },
  );

  // The synthetic root is the tree itself, not a real group, so it is not
  // offered as an enrollment target.
  const groupOptions: DeviceGroup[] = (groups.data ?? []).filter(
    (option) => option.id !== 'root',
  );

  // Reset the dialog whenever it is opened.
  useEffect(() => {
    if (!open) return;
    setGroup(initialGroup ?? '');
    setMode('single');
    setMaxUses('');
    setPlatform('windows');
    setServer(defaultServer);
    setShowAdvanced(false);
    setHostname('');
    setToken(null);
    setIssueError(null);
    setCopied(null);
  }, [open, initialGroup, defaultServer]);

  const target = server.trim() || defaultServer;

  const joinCode = useMemo(() => {
    if (!token) return '';
    return encodeJoinCode({
      orgId: token.org_id,
      jti: token.jti,
      server: target,
      expiresAt: token.expires_at,
      // The issue response carries the key; fall back to the config endpoint
      // for an older server that does not include it.
      policyKey: token.policy_signing_public_key || config.data?.policy_public_key || undefined,
      caPem: config.data?.server_ca_pem || undefined,
      caFingerprint: config.data?.server_ca_fingerprint || undefined,
      allowInsecure: joinCodeNeedsInsecure(target),
    });
  }, [token, target, config.data]);

  const command = useMemo(() => {
    if (!token) return '';

    if (platform === 'windows') {
      // One line, no backticks: it pastes cleanly into cmd.exe. The download
      // and the installer are same-origin with the console, and /CODE carries
      // everything the installer needs, so no local file transfer or /SERVER.
      return (
        `curl.exe -fsSL "${window.location.origin}/downloads/HertexAgentSetup.exe"` +
        ` -o "%TEMP%\\hertex-setup.exe" && "%TEMP%\\hertex-setup.exe"` +
        ` /VERYSILENT /NORESTART /CODE=${joinCode}`
      );
    }

    // Linux is a development-only path: run the service from source.
    return [
      `export HERTEX_CP_ADDRESS=${target}`,
      `export HERTEX_ORG_ID=${token.org_id}`,
      `export HERTEX_JTI=${token.jti}`,
      joinCodeNeedsInsecure(target) ? 'export HERTEX_ALLOW_INSECURE=1' : '',
      'dotnet run --project endpoint-agent/Agent.Service',
    ]
      .filter(Boolean)
      .join('\n');
  }, [token, platform, target, joinCode]);

  const powershellCommand = useMemo(() => {
    if (!token) return '';
    return (
      `curl.exe -fsSL "${window.location.origin}/downloads/HertexAgentSetup.exe"` +
      ` -o "$env:TEMP\\hertex-setup.exe"; & "$env:TEMP\\hertex-setup.exe"` +
      ` /VERYSILENT /NORESTART /CODE=${joinCode}`
    );
  }, [token, joinCode]);

  const issue = async () => {
    let limit: number | undefined;
    if (mode === 'fleet' && maxUses.trim()) {
      const parsed = Number(maxUses);
      if (!Number.isInteger(parsed) || parsed <= 0) {
        setIssueError('Max uses must be a positive whole number, or leave it blank for unlimited.');
        return;
      }
      limit = parsed;
    }

    setIssuing(true);
    setIssueError(null);
    try {
      const issued = await createEnrollmentToken({
        // A reusable key must not fix a device id: every PC that runs the same
        // command would otherwise enroll as the same device.
        device_hint: mode === 'single' ? hostname.trim() || undefined : undefined,
        ttl_seconds: mode === 'single' ? 900 : 7 * 24 * 60 * 60,
        group_id: group || undefined,
        reusable: mode === 'fleet',
        max_uses: limit,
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

  const revoke = async () => {
    if (!token) return;
    setRevoking(true);
    setIssueError(null);
    try {
      await revokeEnrollmentToken(token.jti);
      status.refresh();
    } catch (error) {
      setIssueError(
        error instanceof Error ? error.message : 'Could not revoke the enrollment token',
      );
    } finally {
      setRevoking(false);
    }
  };

  const copy = async (kind: 'cmd' | 'powershell', value: string) => {
    try {
      await navigator.clipboard.writeText(value);
      setCopied(kind);
      window.setTimeout(() => setCopied(null), 1800);
    } catch {
      setCopied(null);
    }
  };

  const warnings = [
    ...(config.data?.warnings ?? []),
    ...(config.error ? [`Enrollment keys could not be loaded: ${config.error}`] : []),
  ];
  const state = status.data?.status;
  const connectedDevice = status.data?.device_id;
  const revoked = state === 'revoked';
  const expired = state === 'expired';
  const exhausted = state === 'exhausted';
  const fleetUses = status.data?.uses ?? token?.uses ?? 0;
  // Once a token is issued its own mode decides the UI; toggling the radio
  // afterwards must not relabel a single-use token as a fleet key.
  const fleetKey = token ? token.reusable === true : mode === 'fleet';

  return (
    <Modal
      open={open}
      onClose={onClose}
      title="Enroll new device"
      description="Issue an enrollment key, then run the generated command on the endpoint."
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
          <p className="mt-1.5 text-[11px] text-surface-500 dark:text-slate-400">
            New devices join this group automatically, so scoped policy applies on
            their first connection.
          </p>
        </div>

        <div>
          <span className="mb-1.5 block text-xs font-semibold uppercase tracking-wide text-surface-500 dark:text-slate-400">
            Key type
          </span>
          <div className="flex gap-2">
            <button
              type="button"
              onClick={() => setMode('single')}
              aria-pressed={mode === 'single'}
              className={`pill ${mode === 'single' ? 'pill-active' : 'pill-idle'} px-3 py-2`}
            >
              Single device
            </button>
            <button
              type="button"
              onClick={() => setMode('fleet')}
              aria-pressed={mode === 'fleet'}
              className={`pill ${mode === 'fleet' ? 'pill-active' : 'pill-idle'} px-3 py-2`}
            >
              Fleet / group key
            </button>
          </div>
          <p className="mt-1.5 text-[11px] text-surface-500 dark:text-slate-400">
            {mode === 'single'
              ? 'Single use, expires in 15 minutes. Use it for one PC.'
              : 'Reusable and revocable. One command enrolls a whole group of PCs; leave max uses blank for unlimited.'}
          </p>
        </div>

        {mode === 'fleet' ? (
          <div>
            <label
              htmlFor="enroll-max-uses"
              className="mb-1.5 block text-xs font-semibold uppercase tracking-wide text-surface-500 dark:text-slate-400"
            >
              Max uses (optional)
            </label>
            <input
              id="enroll-max-uses"
              value={maxUses}
              onChange={(event) => setMaxUses(event.target.value)}
              inputMode="numeric"
              placeholder="Unlimited"
              className="input font-mono"
            />
          </div>
        ) : (
          <div>
            <label
              htmlFor="enroll-hostname"
              className="mb-1.5 block text-xs font-semibold uppercase tracking-wide text-surface-500 dark:text-slate-400"
            >
              Device name (optional)
            </label>
            <input
              id="enroll-hostname"
              value={hostname}
              onChange={(event) => setHostname(event.target.value)}
              placeholder="LAPTOP-FIN-019"
              className="input font-mono"
            />
            <p className="mt-1.5 text-[11px] text-surface-500 dark:text-slate-400">
              Used as the device id. Leave blank to let the endpoint choose one.
            </p>
          </div>
        )}

        <div>
          <div className="mb-1.5 flex items-center justify-between gap-2">
            <span className="text-xs font-semibold uppercase tracking-wide text-surface-500 dark:text-slate-400">
              Control-plane address
            </span>
            <button
              type="button"
              onClick={() => setShowAdvanced((value) => !value)}
              className="text-[11px] font-medium text-brand-600 hover:underline dark:text-brand-400"
            >
              {showAdvanced ? 'Use detected address' : 'Advanced'}
            </button>
          </div>
          {showAdvanced ? (
            <input
              value={server}
              onChange={(event) => setServer(event.target.value)}
              placeholder={defaultServer}
              className="input font-mono"
            />
          ) : (
            <code className="block rounded-control border border-zinc-200 bg-zinc-50 px-3 py-2 font-mono text-xs text-surface-700 dark:border-white/[0.08] dark:bg-white/[0.04] dark:text-slate-300">
              {target}
            </code>
          )}
          <p className="mt-1.5 text-[11px] text-surface-500 dark:text-slate-400">
            Detected from this console. An IP is enough — the installer adds{' '}
            <code className="font-mono">https://</code> and{' '}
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

        {warnings.length > 0 ? (
          <div className="rounded-control border border-warning-500/30 bg-warning-50 px-3 py-2 text-xs text-warning-700 dark:bg-warning-500/10 dark:text-warning-300">
            <div className="flex items-start gap-2">
              <AlertTriangle className="mt-0.5 h-3.5 w-3.5 shrink-0" />
              <ul className="list-disc space-y-1 pl-4">
                {warnings.map((warning) => (
                  <li key={warning}>{warning}</li>
                ))}
              </ul>
            </div>
          </div>
        ) : null}

        {issueError ? (
          <p className="rounded-control border border-danger-500/30 bg-danger-50 px-3 py-2 text-xs text-danger-700 dark:bg-danger-500/10 dark:text-danger-300">
            {issueError}
          </p>
        ) : null}

        {token ? (
          <>
            <div>
              <div className="mb-1.5 flex items-center justify-between gap-2">
                <span className="text-xs font-semibold uppercase tracking-wide text-surface-500 dark:text-slate-400">
                  Enrollment command
                </span>
                <Badge tone={fleetKey ? 'info' : 'neutral'}>
                  {fleetKey ? 'fleet key' : 'single use'}
                </Badge>
              </div>
              <div className="flex items-start gap-2 rounded-control border border-zinc-200 bg-zinc-50 p-3 dark:border-white/[0.08] dark:bg-white/[0.04]">
                <code className="min-w-0 flex-1 whitespace-pre-wrap break-all font-mono text-xs text-surface-800 dark:text-slate-200">
                  {command}
                </code>
                <button
                  type="button"
                  onClick={() => void copy('cmd', command)}
                  className="btn-secondary btn-sm shrink-0"
                  aria-label="Copy enrollment command"
                >
                  {copied === 'cmd' ? (
                    <CheckCircle2 className="h-3.5 w-3.5 text-success-600" />
                  ) : (
                    <Copy className="h-3.5 w-3.5" />
                  )}
                  {copied === 'cmd' ? 'Copied' : 'Copy'}
                </button>
              </div>
              {platform === 'windows' ? (
                <div className="mt-2 flex items-center justify-between gap-2">
                  <p className="text-[11px] text-surface-500 dark:text-slate-400">
                    Run once, as Administrator, in <code className="font-mono">cmd.exe</code>.
                    PowerShell 5.1 needs a different form.
                  </p>
                  <button
                    type="button"
                    onClick={() => void copy('powershell', powershellCommand)}
                    className="btn-secondary btn-sm shrink-0"
                  >
                    {copied === 'powershell' ? (
                      <CheckCircle2 className="h-3.5 w-3.5 text-success-600" />
                    ) : (
                      <Copy className="h-3.5 w-3.5" />
                    )}
                    {copied === 'powershell' ? 'Copied' : 'Copy PowerShell'}
                  </button>
                </div>
              ) : null}
            </div>

            <div className="flex items-center gap-3 rounded-control border border-zinc-200 px-3 py-2.5 dark:border-white/[0.08]">
              {revoked ? (
                <>
                  <Ban className="h-4 w-4 shrink-0 text-danger-600 dark:text-danger-400" />
                  <div className="min-w-0 flex-1 text-xs text-surface-700 dark:text-slate-300">
                    This key was revoked. It can no longer enroll devices.
                  </div>
                  <Badge tone="danger">revoked</Badge>
                </>
              ) : expired || exhausted ? (
                <>
                  <AlertTriangle className="h-4 w-4 shrink-0 text-warning-600 dark:text-warning-400" />
                  <div className="min-w-0 flex-1 text-xs text-surface-700 dark:text-slate-300">
                    {expired
                      ? 'This key has expired. Issue a new one to continue.'
                      : 'This key has reached its maximum number of uses.'}
                  </div>
                  <Badge tone="warning">{expired ? 'expired' : 'exhausted'}</Badge>
                </>
              ) : token.reusable ? (
                <>
                  {connectedDevice ? (
                    <CheckCircle2 className="h-4 w-4 shrink-0 text-success-600 dark:text-success-400" />
                  ) : (
                    <Loader2 className="h-4 w-4 shrink-0 animate-spin text-brand-600 dark:text-brand-400" />
                  )}
                  <div className="min-w-0 flex-1 text-xs text-surface-700 dark:text-slate-300">
                    {connectedDevice ? (
                      <>
                        {fleetUses} device{fleetUses === 1 ? '' : 's'} enrolled. Latest:{' '}
                        <Link
                          to={`/devices/${encodeURIComponent(connectedDevice)}`}
                          className="font-mono text-brand-600 hover:underline dark:text-brand-400"
                        >
                          {connectedDevice}
                        </Link>
                      </>
                    ) : (
                      'Waiting for the first device to connect…'
                    )}
                  </div>
                  <Badge tone={connectedDevice ? 'success' : 'info'}>
                    {connectedDevice ? 'active' : 'waiting'}
                  </Badge>
                </>
              ) : connectedDevice ? (
                <>
                  <CheckCircle2 className="h-4 w-4 shrink-0 text-success-600 dark:text-success-400" />
                  <div className="min-w-0 flex-1 text-xs text-surface-700 dark:text-slate-300">
                    Agent connected —{' '}
                    <Link
                      to={`/devices/${encodeURIComponent(connectedDevice)}`}
                      className="font-mono text-brand-600 hover:underline dark:text-brand-400"
                    >
                      {connectedDevice}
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

            {!revoked ? (
              <button
                type="button"
                onClick={() => void revoke()}
                disabled={revoking}
                className="btn-secondary btn-sm text-danger-700 dark:text-danger-300"
              >
                {revoking ? (
                  <Loader2 className="h-3.5 w-3.5 animate-spin" />
                ) : (
                  <Ban className="h-3.5 w-3.5" />
                )}
                Revoke this key
              </button>
            ) : null}
          </>
        ) : (
          <p className="text-xs text-surface-500 dark:text-slate-400">
            The join code embeds the organisation policy key and the server CA, so
            the agent verifies signed policy and pins the control plane without any
            manual file copying.
          </p>
        )}
      </div>
    </Modal>
  );
}
