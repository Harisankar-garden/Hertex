import { useEffect, useMemo, useRef, useState } from 'react';
import { useNavigate } from 'react-router-dom';
import { CornerDownLeft, Search, Usb } from 'lucide-react';

import { fetchDevices } from '../../api/admin';
import type { Device } from '../../api/types';
import { useUsbRegistry } from '../../context/UsbRegistry';

/** The pages the palette can jump to. */
const PAGES = [
  { label: 'Overview', path: '/', hint: 'Fleet health and live feed' },
  { label: 'USB Approvals', path: '/usb-approvals', hint: 'External storage registry' },
  { label: 'Devices', path: '/devices', hint: 'Endpoints and groups' },
  { label: 'Policies', path: '/policies', hint: 'Applications and domains' },
  { label: 'Audit Log', path: '/audit', hint: 'Tamper-evident trail' },
];

/** Props for {@link CommandPalette}. */
export interface CommandPaletteProps {
  open: boolean;
  onClose: () => void;
}

/**
 * The quick-search palette.
 *
 * It is opened with ⌘K (or Ctrl+K) and the `/` key, and it jumps to pages,
 * endpoints and registered storage devices.
 */
export function CommandPalette({ open, onClose }: CommandPaletteProps) {
  const navigate = useNavigate();
  const { devices: usbDevices } = useUsbRegistry();
  const [query, setQuery] = useState('');
  const [devices, setDevices] = useState<Device[]>([]);
  const [active, setActive] = useState(0);
  const inputRef = useRef<HTMLInputElement>(null);

  useEffect(() => {
    if (!open) return undefined;
    setQuery('');
    setActive(0);
    const controller = new AbortController();
    fetchDevices({ signal: controller.signal })
      .then(setDevices)
      .catch(() => setDevices([]));
    inputRef.current?.focus();
    return () => controller.abort();
  }, [open]);

  const results = useMemo(() => {
    const term = query.trim().toLowerCase();

    const pages = PAGES.filter(
      (page) =>
        !term ||
        page.label.toLowerCase().includes(term) ||
        page.hint.toLowerCase().includes(term),
    ).map((page) => ({
      key: `page:${page.path}`,
      label: page.label,
      hint: page.hint,
      icon: 'page' as const,
      path: page.path,
    }));

    const deviceResults = devices
      .filter(
        (device) =>
          !term ||
          device.device_id.toLowerCase().includes(term) ||
          device.common_name?.toLowerCase().includes(term) ||
          device.group?.toLowerCase().includes(term),
      )
      .slice(0, 6)
      .map((device) => ({
        key: `device:${device.device_id}`,
        label: device.device_id,
        hint: device.common_name ?? device.group ?? 'Endpoint',
        icon: 'device' as const,
        path: `/devices/${encodeURIComponent(device.device_id)}`,
      }));

    const usbResults = usbDevices
      .filter(
        (device) =>
          !term ||
          device.serial_number.toLowerCase().includes(term) ||
          device.vendor.toLowerCase().includes(term) ||
          device.model.toLowerCase().includes(term),
      )
      .slice(0, 5)
      .map((device) => ({
        key: `usb:${device.id}`,
        label: `${device.vendor || 'Storage'} ${device.model || ''}`.trim(),
        hint: `SN ${device.serial_number}`,
        icon: 'usb' as const,
        path: '/usb-approvals',
      }));

    return [...pages, ...deviceResults, ...usbResults].slice(0, 12);
  }, [query, devices, usbDevices]);

  useEffect(() => {
    if (!open) return undefined;
    const listener = (event: KeyboardEvent) => {
      if (event.key === 'Escape') {
        onClose();
        return;
      }
      if (event.key === 'ArrowDown') {
        event.preventDefault();
        setActive((current) => Math.min(current + 1, results.length - 1));
      }
      if (event.key === 'ArrowUp') {
        event.preventDefault();
        setActive((current) => Math.max(current - 1, 0));
      }
      if (event.key === 'Enter') {
        event.preventDefault();
        const target = results[active];
        if (target) {
          navigate(target.path);
          onClose();
        }
      }
    };
    window.addEventListener('keydown', listener);
    return () => window.removeEventListener('keydown', listener);
  }, [open, results, active, navigate, onClose]);

  if (!open) return null;

  return (
    <div className="fixed inset-0 z-[65] flex items-start justify-center px-4 pt-[12vh]">
      <div
        className="absolute inset-0 bg-black/50 backdrop-blur-[2px]"
        onClick={onClose}
        aria-hidden="true"
      />
      <div
        role="dialog"
        aria-modal="true"
        aria-label="Quick search"
        className="relative w-full max-w-xl overflow-hidden rounded-card border border-white/[0.08] bg-[#111113] shadow-overlay animate-slide-up"
      >
        <div className="flex items-center gap-3 border-b border-white/[0.08] px-4">
          <Search className="h-4 w-4 shrink-0 text-zinc-500" />
          <input
            ref={inputRef}
            value={query}
            onChange={(event) => {
              setQuery(event.target.value);
              setActive(0);
            }}
            placeholder="Search pages, endpoints and storage serials…"
            aria-label="Search"
            className="h-12 w-full bg-transparent text-sm text-zinc-100 placeholder:text-zinc-500 focus:outline-none"
          />
          <kbd className="hidden rounded border border-white/10 px-1.5 py-0.5 text-[10px] font-medium text-zinc-500 sm:block">
            ESC
          </kbd>
        </div>

        <ul className="max-h-80 overflow-y-auto p-2">
          {results.length === 0 ? (
            <li className="px-3 py-6 text-center text-sm text-zinc-500">
              Nothing matches “{query}”.
            </li>
          ) : (
            results.map((result, index) => (
              <li key={result.key}>
                <button
                  type="button"
                  onMouseEnter={() => setActive(index)}
                  onClick={() => {
                    navigate(result.path);
                    onClose();
                  }}
                  className={`flex w-full items-center gap-3 rounded-control px-3 py-2.5 text-left transition-colors ${
                    index === active
                      ? 'bg-white/[0.08] text-white'
                      : 'text-zinc-300 hover:bg-white/[0.04]'
                  }`}
                >
                  <span className="flex h-7 w-7 shrink-0 items-center justify-center rounded-control bg-white/[0.06] text-zinc-400">
                    {result.icon === 'usb' ? (
                      <Usb className="h-3.5 w-3.5" />
                    ) : (
                      <Search className="h-3.5 w-3.5" />
                    )}
                  </span>
                  <span className="min-w-0 flex-1">
                    <span className="block truncate text-sm font-medium">{result.label}</span>
                    <span className="block truncate text-xs text-zinc-500">{result.hint}</span>
                  </span>
                  {index === active ? (
                    <CornerDownLeft className="h-3.5 w-3.5 shrink-0 text-zinc-500" />
                  ) : null}
                </button>
              </li>
            ))
          )}
        </ul>
      </div>
    </div>
  );
}
