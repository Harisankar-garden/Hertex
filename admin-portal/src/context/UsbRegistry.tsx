import {
  createContext,
  useCallback,
  useContext,
  useEffect,
  useMemo,
  useState,
  type ReactNode,
} from 'react';

import {
  approveUSBDevice,
  blockUSBDevice,
  createUSBDevice,
  fetchUSBDevices,
  revokeUSBDevice,
} from '../api/admin';
import type {
  USBAccessMode,
  USBDevice,
  USBRegistration,
  USBScope,
} from '../api/types';
import { useToast } from '../components/ui/Toast';

/** The decision fields an admin can set while approving a drive. */
export interface USBDecision {
  access_mode?: USBAccessMode;
  scope?: USBScope;
  scope_target?: string;
}

/** The registry API shared by the navigation badge and every USB screen. */
export interface UsbRegistryApi {
  devices: USBDevice[];
  counts: { pending: number; approved: number; blocked: number };
  loading: boolean;
  error: string | null;
  /** Re-reads the registry from the control plane. */
  refresh: () => void;
  /** Approves a serial number (optimistic, reverted on failure). */
  approve: (id: string, decision?: USBDecision) => Promise<void>;
  /** Blocks a serial number (optimistic, reverted on failure). */
  block: (id: string) => Promise<void>;
  /** Returns an approved or blocked drive to the pending state. */
  revoke: (id: string) => Promise<void>;
  /** Registers a serial number before it is ever seen on an endpoint. */
  preRegister: (registration: USBRegistration) => Promise<USBDevice>;
}

const UsbRegistryContext = createContext<UsbRegistryApi | null>(null);

/** Props for {@link UsbRegistryProvider}. */
export interface UsbRegistryProviderProps {
  children: ReactNode;
}

/**
 * Holds the USB / external storage registry for the whole console.
 *
 * A single provider keeps the top-navigation badge, the overview feed, the
 * approval screen and the device report in sync: approving a drive in one
 * place immediately updates the counters everywhere else.
 */
export function UsbRegistryProvider({ children }: UsbRegistryProviderProps) {
  const { push } = useToast();
  const [devices, setDevices] = useState<USBDevice[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [nonce, setNonce] = useState(0);

  const refresh = useCallback(() => setNonce((value) => value + 1), []);

  useEffect(() => {
    const controller = new AbortController();
    let active = true;

    const load = async (showSpinner: boolean) => {
      if (showSpinner) setLoading(true);
      try {
        const result = await fetchUSBDevices({ signal: controller.signal });
        if (!active) return;
        setDevices(result.devices);
        setError(null);
      } catch (cause) {
        if (!active) return;
        setError(cause instanceof Error ? cause.message : 'Could not load USB devices');
      } finally {
        if (active && showSpinner) setLoading(false);
      }
    };

    void load(true);
    const timer = setInterval(() => void load(false), 20_000);

    return () => {
      active = false;
      controller.abort();
      clearInterval(timer);
    };
  }, [nonce]);

  /** Applies a status change locally so the UI reacts instantly. */
  const patch = useCallback((id: string, changes: Partial<USBDevice>) => {
    setDevices((current) =>
      current.map((device) => (device.id === id ? { ...device, ...changes } : device)),
    );
  }, []);

  /** Restores the previous entry after a failed mutation. */
  const restore = useCallback((previous: USBDevice | undefined) => {
    if (!previous) return;
    setDevices((current) =>
      current.map((device) => (device.id === previous.id ? previous : device)),
    );
  }, []);

  const mutate = useCallback(
    async (
      id: string,
      status: USBDevice['status'],
      call: () => Promise<USBDevice>,
      failure: string,
    ) => {
      const previous = devices.find((device) => device.id === id);
      patch(id, { status });
      try {
        const updated = await call();
        setDevices((current) =>
          current.map((device) => (device.id === id ? updated : device)),
        );
      } catch (cause) {
        restore(previous);
        push({
          title: failure,
          description: cause instanceof Error ? cause.message : undefined,
          tone: 'danger',
        });
        throw cause;
      }
    },
    [devices, patch, push, restore],
  );

  const approve = useCallback(
    async (id: string, decision: USBDecision = {}) => {
      await mutate(
        id,
        'approved',
        () => approveUSBDevice(id, decision),
        'Could not approve the storage device',
      );
    },
    [mutate],
  );

  const block = useCallback(
    async (id: string) => {
      await mutate(id, 'blocked', () => blockUSBDevice(id), 'Could not block the storage device');
    },
    [mutate],
  );

  const revoke = useCallback(
    async (id: string) => {
      await mutate(
        id,
        'pending',
        () => revokeUSBDevice(id),
        'Could not revoke the approval',
      );
    },
    [mutate],
  );

  const preRegister = useCallback(
    async (registration: USBRegistration) => {
      const created = await createUSBDevice(registration);
      setDevices((current) => [created, ...current]);
      return created;
    },
    [],
  );

  const counts = useMemo(
    () => ({
      pending: devices.filter((device) => device.status === 'pending').length,
      approved: devices.filter((device) => device.status === 'approved').length,
      blocked: devices.filter((device) => device.status === 'blocked').length,
    }),
    [devices],
  );

  const api = useMemo<UsbRegistryApi>(
    () => ({
      devices,
      counts,
      loading,
      error,
      refresh,
      approve,
      block,
      revoke,
      preRegister,
    }),
    [devices, counts, loading, error, refresh, approve, block, revoke, preRegister],
  );

  return <UsbRegistryContext.Provider value={api}>{children}</UsbRegistryContext.Provider>;
}

/** Returns the USB registry API. Must be used inside the provider. */
export function useUsbRegistry(): UsbRegistryApi {
  const context = useContext(UsbRegistryContext);
  if (!context) {
    throw new Error('useUsbRegistry must be used inside a UsbRegistryProvider');
  }
  return context;
}
