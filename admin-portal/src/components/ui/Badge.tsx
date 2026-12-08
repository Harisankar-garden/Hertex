import type { ReactNode } from 'react';

/** Visual variants shared by status pills. */
export type Tone = 'success' | 'warning' | 'danger' | 'info' | 'neutral';

const toneClass: Record<Tone, string> = {
  success: 'badge-success',
  warning: 'badge-warning',
  danger: 'badge-danger',
  info: 'badge-info',
  neutral: 'badge-neutral',
};

/** A small status pill. */
export function Badge({
  tone = 'neutral',
  children,
  className = '',
  dot = false,
}: {
  tone?: Tone;
  children: ReactNode;
  className?: string;
  /** Renders a leading status dot. */
  dot?: boolean;
}) {
  const dotColor: Record<Tone, string> = {
    success: 'bg-success-500',
    warning: 'bg-warning-500',
    danger: 'bg-danger-500',
    info: 'bg-brand-500',
    neutral: 'bg-slate-400',
  };

  return (
    <span className={`${toneClass[tone]} ${className}`}>
      {dot ? <span className={`h-1.5 w-1.5 rounded-full ${dotColor[tone]}`} /> : null}
      {children}
    </span>
  );
}

/** Maps a device presence state to a badge tone. */
export function presenceTone(presence: string): Tone {
  switch (presence) {
    case 'online':
      return 'success';
    case 'offline':
      return 'warning';
    default:
      return 'neutral';
  }
}

/** Maps a device enrollment status to a badge tone. */
export function deviceStatusTone(status: string): Tone {
  switch (status) {
    case 'enrolled':
      return 'success';
    case 'pending':
      return 'neutral';
    case 'revoked':
    case 'decommissioned':
      return 'danger';
    default:
      return 'neutral';
  }
}

/** Maps a policy status to a badge tone. */
export function policyStatusTone(status: string): Tone {
  return status === 'active' ? 'success' : 'neutral';
}

/** Maps an audit severity to a badge tone. */
export function severityTone(severity: string): Tone {
  switch (severity) {
    case 'critical':
      return 'danger';
    case 'warning':
      return 'warning';
    default:
      return 'info';
  }
}
