import type { ReactNode } from 'react';

/** Props for the on/off switch. */
export interface ToggleProps {
  checked: boolean;
  onChange: () => void;
  disabled?: boolean;
  label: string;
  tone?: 'emerald' | 'amber';
}

/**
 * A compact switch used by every rule row.
 *
 * The switch is a real button with `role="switch"` so it is reachable by
 * keyboard and announced correctly by screen readers.
 */
export function Toggle({
  checked,
  onChange,
  disabled = false,
  label,
  tone = 'emerald',
}: ToggleProps) {
  const activeClass =
    tone === 'amber' ? 'bg-amber-500' : 'bg-emerald-500';

  return (
    <button
      type="button"
      role="switch"
      aria-checked={checked}
      aria-label={label}
      disabled={disabled}
      onClick={onChange}
      className={`relative inline-flex h-6 w-11 shrink-0 items-center rounded-full transition-colors ${
        checked ? activeClass : 'bg-zinc-300 dark:bg-white/[0.12]'
      } ${disabled ? 'cursor-not-allowed opacity-50' : ''}`}
    >
      <span
        className={`inline-block h-4 w-4 transform rounded-full bg-white shadow transition-transform ${
          checked ? 'translate-x-6' : 'translate-x-1'
        }`}
      />
    </button>
  );
}

/** Props for the segmented control. */
export interface SegmentedControlProps<T extends string> {
  value: T;
  onChange: (value: T) => void;
  disabled?: boolean;
  options: Array<{ value: T; label: string; icon?: ReactNode }>;
}

/**
 * A two-option segmented control.
 *
 * It replaces stacked toggle rows with mutually exclusive choices so the
 * enforcement mode of a device is always obvious.
 */
export function SegmentedControl<T extends string>({
  value,
  onChange,
  disabled = false,
  options,
}: SegmentedControlProps<T>) {
  return (
    <div
      role="radiogroup"
      className="inline-flex w-full rounded-control border border-zinc-200 bg-zinc-50 p-1 dark:border-white/[0.08] dark:bg-white/[0.04]"
    >
      {options.map((option) => {
        const active = option.value === value;
        return (
          <button
            key={option.value}
            type="button"
            role="radio"
            aria-checked={active}
            disabled={disabled}
            onClick={() => onChange(option.value)}
            className={`inline-flex flex-1 items-center justify-center gap-2 rounded-[6px] px-3 py-2 text-sm font-medium transition-colors ${
              active
                ? 'bg-white text-zinc-900 shadow-sm ring-1 ring-zinc-200 dark:bg-white/[0.08] dark:text-white dark:ring-white/10'
                : 'text-zinc-500 hover:text-zinc-800 dark:text-zinc-400 dark:hover:text-zinc-200'
            } ${disabled ? 'cursor-not-allowed opacity-50' : ''}`}
          >
            {option.icon}
            {option.label}
          </button>
        );
      })}
    </div>
  );
}
