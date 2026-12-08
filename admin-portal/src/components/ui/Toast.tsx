import {
  createContext,
  useCallback,
  useContext,
  useEffect,
  useMemo,
  useRef,
  useState,
  type ReactNode,
} from 'react';
import { AlertTriangle, CheckCircle2, Info, X, XCircle } from 'lucide-react';

/** The visual tone of a toast. */
export type ToastTone = 'info' | 'success' | 'warning' | 'danger';

/** An optional inline action (usually "Undo"). */
export interface ToastAction {
  label: string;
  onClick: () => void;
}

/** The payload accepted by {@link useToast}.push. */
export interface ToastInput {
  title: string;
  description?: string;
  tone?: ToastTone;
  /** An inline action, for example "Undo". */
  action?: ToastAction;
  /** Milliseconds before the toast disappears. 0 keeps it until dismissed. */
  duration?: number;
}

/** One live toast. */
interface ToastRecord extends ToastInput {
  id: number;
}

/** The toast API exposed to components. */
export interface ToastApi {
  push: (toast: ToastInput) => void;
  dismiss: (id: number) => void;
}

const ToastContext = createContext<ToastApi | null>(null);

/** Props for {@link ToastProvider}. */
export interface ToastProviderProps {
  children: ReactNode;
}

/**
 * Provides the global toast queue.
 *
 * Every state-changing action in the console reports its outcome here, so the
 * operator always sees what happened without hunting through the UI.
 */
export function ToastProvider({ children }: ToastProviderProps) {
  const [toasts, setToasts] = useState<ToastRecord[]>([]);
  const nextId = useRef(1);
  const timers = useRef(new Map<number, ReturnType<typeof setTimeout>>());

  const dismiss = useCallback((id: number) => {
    const timer = timers.current.get(id);
    if (timer) {
      clearTimeout(timer);
      timers.current.delete(id);
    }
    setToasts((current) => current.filter((toast) => toast.id !== id));
  }, []);

  const push = useCallback(
    (toast: ToastInput) => {
      const id = nextId.current;
      nextId.current += 1;
      const record: ToastRecord = { duration: 6000, tone: 'info', ...toast, id };
      setToasts((current) => [...current.slice(-3), record]);
      if (record.duration && record.duration > 0) {
        timers.current.set(
          id,
          setTimeout(() => dismiss(id), record.duration),
        );
      }
    },
    [dismiss],
  );

  // Clear pending timers when the provider unmounts.
  useEffect(() => {
    const pending = timers.current;
    return () => {
      pending.forEach((timer) => clearTimeout(timer));
      pending.clear();
    };
  }, []);

  const api = useMemo<ToastApi>(() => ({ push, dismiss }), [push, dismiss]);

  return (
    <ToastContext.Provider value={api}>
      {children}
      <Toaster toasts={toasts} onDismiss={dismiss} />
    </ToastContext.Provider>
  );
}

/** Returns the toast API. Must be used inside a {@link ToastProvider}. */
export function useToast(): ToastApi {
  const context = useContext(ToastContext);
  if (!context) {
    throw new Error('useToast must be used inside a ToastProvider');
  }
  return context;
}

const toneIcon = {
  info: Info,
  success: CheckCircle2,
  warning: AlertTriangle,
  danger: XCircle,
} as const;

const toneClass = {
  info: 'text-brand-600 dark:text-blue-400',
  success: 'text-success-600 dark:text-emerald-400',
  warning: 'text-warning-600 dark:text-amber-400',
  danger: 'text-danger-600 dark:text-rose-400',
} as const;

/** Renders the toast stack in the bottom-right corner. */
function Toaster({
  toasts,
  onDismiss,
}: {
  toasts: ToastRecord[];
  onDismiss: (id: number) => void;
}) {
  if (toasts.length === 0) return null;

  return (
    <div
      className="pointer-events-none fixed bottom-5 right-5 z-[70] flex w-[360px] max-w-[calc(100vw-2.5rem)] flex-col gap-2"
      role="region"
      aria-label="Notifications"
    >
      {toasts.map((toast) => {
        const Icon = toneIcon[toast.tone ?? 'info'];
        return (
          <div
            key={toast.id}
            role="status"
            className="card pointer-events-auto flex items-start gap-3 p-3.5 shadow-overlay animate-slide-up"
          >
            <Icon className={`mt-0.5 h-4 w-4 shrink-0 ${toneClass[toast.tone ?? 'info']}`} />
            <div className="min-w-0 flex-1">
              <p className="text-sm font-medium text-zinc-900 dark:text-zinc-50">
                {toast.title}
              </p>
              {toast.description ? (
                <p className="mt-0.5 text-xs leading-relaxed text-zinc-500 dark:text-zinc-400">
                  {toast.description}
                </p>
              ) : null}
              {toast.action ? (
                <button
                  type="button"
                  onClick={() => {
                    toast.action?.onClick();
                    onDismiss(toast.id);
                  }}
                  className="mt-2 text-xs font-semibold text-brand-600 hover:underline dark:text-blue-400"
                >
                  {toast.action.label}
                </button>
              ) : null}
            </div>
            <button
              type="button"
              onClick={() => onDismiss(toast.id)}
              aria-label="Dismiss notification"
              className="rounded-control p-1 text-zinc-400 transition-colors hover:bg-zinc-100 hover:text-zinc-700 dark:hover:bg-white/[0.06] dark:hover:text-zinc-200"
            >
              <X className="h-3.5 w-3.5" />
            </button>
          </div>
        );
      })}
    </div>
  );
}
