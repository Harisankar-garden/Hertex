import { useEffect, useRef, useState } from 'react';
import { NavLink, useNavigate } from 'react-router-dom';
import {
  ChevronDown,
  LogOut,
  Search,
  ShieldCheck,
  Usb,
} from 'lucide-react';

import { useAuth } from '../../auth/AuthProvider';
import { useUsbRegistry } from '../../context/UsbRegistry';
import { CommandPalette } from './CommandPalette';

/** The primary navigation entries shown in the top bar. */
const NAV_ITEMS = [
  { label: 'Overview', path: '/', short: 'Overview' },
  { label: 'USB Approvals', path: '/usb-approvals', short: 'USB', badge: 'usb' },
  { label: 'Devices', path: '/devices', short: 'Devices' },
  { label: 'Policies', path: '/policies', short: 'Policies' },
  { label: 'Audit Log', path: '/audit', short: 'Audit' },
] as const;

/** The pending-approval counter rendered next to the USB tab. */
function PendingBadge({ count }: { count: number }) {
  if (count <= 0) return null;
  return (
    <span className="inline-flex h-4 min-w-4 items-center justify-center rounded-full bg-warning-500/20 px-1 text-[10px] font-semibold text-amber-300">
      {count}
    </span>
  );
}

/**
 * The single top navigation bar.
 *
 * There is no left sidebar: the Hertex brand, the five workflow destinations
 * and the account utilities all live in one row. Below the medium breakpoint
 * the destinations move into a scrollable second row so the bar never
 * squashes its own items.
 */
export function TopNav() {
  const { session, signOut } = useAuth();
  const { counts } = useUsbRegistry();
  const navigate = useNavigate();
  const [paletteOpen, setPaletteOpen] = useState(false);
  const [menuOpen, setMenuOpen] = useState(false);
  const menuRef = useRef<HTMLDivElement>(null);

  // ⌘K / Ctrl+K and "/" open the quick search.
  useEffect(() => {
    const listener = (event: KeyboardEvent) => {
      const target = event.target as HTMLElement | null;
      const typing =
        target &&
        (target.tagName === 'INPUT' ||
          target.tagName === 'TEXTAREA' ||
          target.isContentEditable);

      if ((event.metaKey || event.ctrlKey) && event.key.toLowerCase() === 'k') {
        event.preventDefault();
        setPaletteOpen((current) => !current);
        return;
      }
      if (event.key === '/' && !typing) {
        event.preventDefault();
        setPaletteOpen(true);
      }
    };
    window.addEventListener('keydown', listener);
    return () => window.removeEventListener('keydown', listener);
  }, []);

  // Close the account menu when clicking outside it.
  useEffect(() => {
    if (!menuOpen) return undefined;
    const listener = (event: MouseEvent) => {
      if (!menuRef.current?.contains(event.target as Node)) setMenuOpen(false);
    };
    document.addEventListener('mousedown', listener);
    return () => document.removeEventListener('mousedown', listener);
  }, [menuOpen]);

  const roleLabel = session?.role
    ? session.role[0].toUpperCase() + session.role.slice(1)
    : 'Admin';
  const initials = (session?.role ?? 'admin').slice(0, 2).toUpperCase();

  return (
    <header className="shrink-0 border-b border-white/[0.08] bg-[#09090B]/95 backdrop-blur-md">
      <div className="flex h-14 items-center justify-between gap-3 px-4 sm:px-6">
        {/* Brand */}
        <div className="flex min-w-0 shrink-0 items-center gap-2.5">
          <span className="flex h-7 w-7 items-center justify-center rounded-control bg-brand-500/15 text-brand-400">
            <ShieldCheck className="h-4 w-4" />
          </span>
          <span className="text-[15px] font-semibold tracking-tight text-white">
            Hertex
          </span>
          <span className="hidden h-4 w-px bg-white/10 lg:block" />
          <span className="hidden text-xs font-medium text-zinc-500 lg:block">
            Endpoint Security
          </span>
        </div>

        {/* Primary navigation */}
        <nav className="hidden min-w-0 flex-1 items-stretch justify-center gap-5 md:flex" aria-label="Primary">
          {NAV_ITEMS.map((item) => (
            <NavLink
              key={item.path}
              to={item.path}
              end={item.path === '/'}
              className={({ isActive }) =>
                `top-tab ${isActive ? 'top-tab-active' : ''}`
              }
            >
              {item.label}
              {'badge' in item && item.badge === 'usb' ? (
                <PendingBadge count={counts.pending} />
              ) : null}
            </NavLink>
          ))}
        </nav>

        {/* Account + utilities */}
        <div className="flex shrink-0 items-center gap-1.5">
          <button
            type="button"
            onClick={() => setPaletteOpen(true)}
            className="hidden items-center gap-2 rounded-control border border-white/[0.08] bg-white/[0.04] px-2.5 py-1.5 text-xs text-zinc-400 transition-colors hover:bg-white/[0.08] hover:text-zinc-200 lg:flex"
            aria-label="Open quick search"
          >
            <Search className="h-3.5 w-3.5" />
            <span>Search</span>
            <kbd className="rounded border border-white/10 px-1 py-0.5 text-[10px] font-medium text-zinc-500">
              ⌘K
            </kbd>
          </button>

          <div className="relative" ref={menuRef}>
            <button
              type="button"
              onClick={() => setMenuOpen((current) => !current)}
              className="flex items-center gap-2 rounded-control py-1 pl-1 pr-1.5 transition-colors hover:bg-white/[0.06] sm:pr-2"
              aria-haspopup="menu"
              aria-expanded={menuOpen}
              aria-label="Account menu"
            >
              <span className="flex h-7 w-7 items-center justify-center rounded-full bg-brand-500/20 text-[11px] font-semibold text-blue-300">
                {initials}
              </span>
              <span className="hidden text-left leading-tight lg:block">
                <span className="block text-xs font-medium text-zinc-200">
                  {roleLabel}
                </span>
                <span className="block max-w-[180px] truncate text-[11px] text-zinc-500">
                  {session?.subject ?? 'Signed in'}
                </span>
              </span>
              <ChevronDown className="hidden h-3.5 w-3.5 text-zinc-500 lg:block" />
            </button>

            {menuOpen ? (
              <div
                role="menu"
                className="absolute right-0 top-11 z-50 w-56 overflow-hidden rounded-card border border-white/[0.08] bg-[#111113] p-1 shadow-overlay animate-slide-up"
              >
                <div className="border-b border-white/[0.08] px-3 py-2.5">
                  <p className="text-xs font-medium text-zinc-200">{roleLabel}</p>
                  <p className="truncate text-[11px] text-zinc-500">
                    {session?.subject ?? 'Signed in'}
                  </p>
                </div>
                <button
                  type="button"
                  role="menuitem"
                  onClick={() => {
                    setMenuOpen(false);
                    setPaletteOpen(true);
                  }}
                  className="flex w-full items-center gap-2 rounded-control px-3 py-2 text-left text-xs text-zinc-300 transition-colors hover:bg-white/[0.06]"
                >
                  <Search className="h-3.5 w-3.5" />
                  Quick search
                </button>
                <button
                  type="button"
                  role="menuitem"
                  onClick={() => {
                    setMenuOpen(false);
                    navigate('/usb-approvals');
                  }}
                  className="flex w-full items-center gap-2 rounded-control px-3 py-2 text-left text-xs text-zinc-300 transition-colors hover:bg-white/[0.06]"
                >
                  <Usb className="h-3.5 w-3.5" />
                  USB approvals
                  {counts.pending > 0 ? (
                    <span className="ml-auto rounded-full bg-warning-500/20 px-1.5 text-[10px] font-semibold text-amber-300">
                      {counts.pending}
                    </span>
                  ) : null}
                </button>
                <button
                  type="button"
                  role="menuitem"
                  onClick={signOut}
                  className="flex w-full items-center gap-2 rounded-control px-3 py-2 text-left text-xs text-zinc-300 transition-colors hover:bg-white/[0.06]"
                >
                  <LogOut className="h-3.5 w-3.5" />
                  Sign out
                </button>
              </div>
            ) : null}
          </div>
        </div>
      </div>

      {/* Compact navigation for small screens. */}
      <nav
        className="scrollbar-thin flex items-center gap-1 overflow-x-auto border-t border-white/[0.06] px-4 py-2 md:hidden"
        aria-label="Primary mobile"
      >
        {NAV_ITEMS.map((item) => (
          <NavLink
            key={item.path}
            to={item.path}
            end={item.path === '/'}
            className={({ isActive }) =>
              `flex shrink-0 items-center gap-1.5 rounded-control px-2.5 py-1.5 text-xs font-medium transition-colors ${
                isActive
                  ? 'bg-white/[0.08] text-white'
                  : 'text-zinc-500 hover:text-zinc-200'
              }`
            }
          >
            {item.short}
            {'badge' in item && item.badge === 'usb' ? (
              <PendingBadge count={counts.pending} />
            ) : null}
          </NavLink>
        ))}
      </nav>

      <CommandPalette open={paletteOpen} onClose={() => setPaletteOpen(false)} />
    </header>
  );
}
