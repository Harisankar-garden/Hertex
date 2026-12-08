import { useState, type ReactNode } from 'react';
import { Check, Copy } from 'lucide-react';

import { useToast } from './Toast';

/**
 * Formats an ISO timestamp as a compact relative string.
 *
 * "5 mins ago", "2h ago", "3d ago" — the exact timestamp is always available
 * as a tooltip on the rendered element.
 */
export function relativeTime(value?: string | null): string {
  if (!value) return '—';
  const timestamp = Date.parse(value);
  if (Number.isNaN(timestamp)) return '—';

  const seconds = Math.floor((Date.now() - timestamp) / 1000);
  if (seconds < 0) return 'just now';
  if (seconds < 60) return 'just now';
  const minutes = Math.floor(seconds / 60);
  if (minutes < 60) return `${minutes} min${minutes === 1 ? '' : 's'} ago`;
  const hours = Math.floor(minutes / 60);
  if (hours < 24) return `${hours}h ago`;
  const days = Math.floor(hours / 24);
  if (days < 30) return `${days}d ago`;
  const months = Math.floor(days / 30);
  return `${months}mo ago`;
}

/** Formats an ISO timestamp as an exact, readable date and time. */
export function exactTime(value?: string | null): string {
  if (!value) return '—';
  const timestamp = Date.parse(value);
  if (Number.isNaN(timestamp)) return '—';
  return new Date(timestamp).toLocaleString(undefined, {
    year: 'numeric',
    month: 'short',
    day: '2-digit',
    hour: '2-digit',
    minute: '2-digit',
    second: '2-digit',
  });
}

/** Props for the relative timestamp element. */
export interface RelativeTimeProps {
  value?: string | null;
  className?: string;
  /** Rendered when the timestamp is missing. */
  fallback?: ReactNode;
}

/**
 * A relative timestamp with the exact timestamp in a hover tooltip.
 */
export function RelativeTime({ value, className = '', fallback = '—' }: RelativeTimeProps) {
  if (!value) {
    return <span className={className}>{fallback}</span>;
  }
  return (
    <time dateTime={value} title={exactTime(value)} className={className}>
      {relativeTime(value)}
    </time>
  );
}

/** Props for the copy-to-clipboard button. */
export interface CopyButtonProps {
  value: string;
  label?: string;
  className?: string;
  /** Renders only the icon, for dense table cells. */
  iconOnly?: boolean;
}

/**
 * A one-click copy button with inline confirmation.
 *
 * Every copy also raises a toast so the operator gets feedback even when the
 * button is far away in a dense table.
 */
export function CopyButton({
  value,
  label = 'Copy',
  className = '',
  iconOnly = false,
}: CopyButtonProps) {
  const [copied, setCopied] = useState(false);
  const { push } = useToast();

  const copy = async () => {
    try {
      if (navigator.clipboard?.writeText) {
        await navigator.clipboard.writeText(value);
      } else {
        const field = document.createElement('textarea');
        field.value = value;
        document.body.appendChild(field);
        field.select();
        document.execCommand('copy');
        document.body.removeChild(field);
      }
      setCopied(true);
      window.setTimeout(() => setCopied(false), 1600);
      push({
        title: 'Copied to clipboard',
        description: value.length > 48 ? `${value.slice(0, 48)}…` : value,
        tone: 'info',
        duration: 2500,
      });
    } catch {
      setCopied(false);
      push({
        title: 'Could not copy to the clipboard',
        tone: 'danger',
        duration: 3000,
      });
    }
  };

  return (
    <button
      type="button"
      onClick={() => void copy()}
      title={`Copy ${label.toLowerCase()}`}
      aria-label={`Copy ${label.toLowerCase()}`}
      className={`inline-flex items-center gap-1.5 rounded-control border border-zinc-200 bg-zinc-50 font-medium text-zinc-600 transition-colors hover:bg-zinc-100 hover:text-zinc-900 dark:border-white/[0.08] dark:bg-white/[0.04] dark:text-zinc-400 dark:hover:bg-white/[0.08] dark:hover:text-zinc-100 ${
        iconOnly ? 'p-1.5' : 'px-2 py-1 text-[11px]'
      } ${className}`}
    >
      {copied ? (
        <Check className="h-3 w-3 text-success-600 dark:text-emerald-400" />
      ) : (
        <Copy className="h-3 w-3" />
      )}
      {iconOnly ? null : <span>{copied ? 'Copied' : label}</span>}
    </button>
  );
}
