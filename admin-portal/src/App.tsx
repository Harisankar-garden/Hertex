import { BrowserRouter, Navigate, Route, Routes, useLocation } from 'react-router-dom';
import { ShieldCheck } from 'lucide-react';

import { AppShell } from './components/layout/AppShell';
import { AuthProvider, useAuth } from './auth/AuthProvider';
import { Skeleton } from './components/ui/Card';
import { ToastProvider } from './components/ui/Toast';
import { UsbRegistryProvider } from './context/UsbRegistry';
import { AuditPage } from './pages/AuditPage';
import { DeviceDetailPage } from './pages/DeviceDetailPage';
import { DevicesPage } from './pages/DevicesPage';
import { LoginPage } from './pages/LoginPage';
import { NotFoundPage } from './pages/NotFoundPage';
import { OidcCallbackPage } from './pages/OidcCallbackPage';
import { OverviewPage } from './pages/OverviewPage';
import { PoliciesPage } from './pages/PoliciesPage';
import { UsbApprovalsPage } from './pages/UsbApprovalsPage';

/** The branded loading skeleton shown while the session is restored. */
function SessionLoader() {
  return (
    <div
      className="app-shell flex flex-col overflow-hidden bg-[#09090B] text-[#FAFAFA]"
      role="status"
      aria-label="Loading Hertex"
    >
      <header className="flex h-14 shrink-0 items-center gap-2.5 border-b border-white/[0.08] px-4 sm:px-6">
        <span className="flex h-7 w-7 items-center justify-center rounded-control bg-brand-500/15 text-brand-400">
          <ShieldCheck className="h-4 w-4" />
        </span>
        <span className="text-[15px] font-semibold tracking-tight">Hertex</span>
        <span className="hidden h-4 w-px bg-white/10 sm:block" />
        <span className="hidden text-xs font-medium text-zinc-500 sm:block">
          Endpoint Security
        </span>
      </header>

      <main className="scrollbar-thin min-h-0 flex-1 overflow-y-auto" aria-hidden="true">
        <div className="mx-auto w-full max-w-[1440px] px-4 py-5 sm:px-6 sm:py-6 lg:px-8 lg:py-8">
          <div className="mb-6 space-y-2">
            <Skeleton className="h-7 w-36" />
            <Skeleton className="h-4 w-full max-w-lg" />
          </div>

          <div className="grid grid-cols-1 gap-px overflow-hidden rounded-card border border-white/[0.08] bg-white/[0.08] sm:grid-cols-2 xl:grid-cols-4">
            {Array.from({ length: 4 }).map((_, index) => (
              <div key={index} className="flex items-center gap-3.5 bg-[#111113] px-5 py-4">
                <Skeleton className="h-9 w-9 shrink-0" />
                <div className="min-w-0 flex-1 space-y-2">
                  <Skeleton className="h-3 w-24" />
                  <Skeleton className="h-5 w-16" />
                </div>
              </div>
            ))}
          </div>

          <div className="mt-5 grid gap-5 xl:grid-cols-[minmax(0,2fr)_minmax(0,1fr)]">
            <div className="overflow-hidden rounded-card border border-white/[0.08] bg-[#111113]">
              <div className="space-y-2 border-b border-white/[0.08] px-5 py-4">
                <Skeleton className="h-4 w-32" />
                <Skeleton className="h-3 w-64 max-w-full" />
              </div>
              {Array.from({ length: 6 }).map((_, index) => (
                <div key={index} className="flex items-center gap-3 border-b border-white/[0.06] px-5 py-4 last:border-b-0">
                  <Skeleton className="h-6 w-24 shrink-0 rounded-full" />
                  <div className="min-w-0 flex-1 space-y-2">
                    <Skeleton className="h-3.5 w-3/5" />
                    <Skeleton className="h-3 w-2/5" />
                  </div>
                </div>
              ))}
            </div>

            <div className="space-y-3 rounded-card border border-white/[0.08] bg-[#111113] p-5">
              <Skeleton className="h-4 w-36" />
              {Array.from({ length: 4 }).map((_, index) => (
                <Skeleton key={index} className="h-16 w-full" />
              ))}
            </div>
          </div>
        </div>
      </main>
      <span className="sr-only">Loading Hertex…</span>
    </div>
  );
}

/**
 * Routes between the sign-in screen and the authenticated application.
 *
 * The console has five workflow destinations in the top navigation bar:
 * Overview, USB Approvals, Devices, Policies and Audit Log. The device detail
 * screen hangs off the fleet section and the old standalone groups page now
 * redirects into it.
 */
function AppRoutes() {
  const { session, loading } = useAuth();
  const location = useLocation();

  // The provider redirects back here before any session exists, so the
  // callback route must be handled outside the signed-in gate.
  if (location.pathname === '/auth/callback') {
    return <OidcCallbackPage />;
  }

  if (loading) return <SessionLoader />;
  if (!session) return <LoginPage />;

  return (
    <UsbRegistryProvider>
      <Routes>
        <Route element={<AppShell />}>
          <Route index element={<OverviewPage />} />
          <Route path="usb-approvals" element={<UsbApprovalsPage />} />
          <Route path="devices" element={<DevicesPage />} />
          <Route path="devices/:deviceId" element={<DeviceDetailPage />} />
          <Route path="policies" element={<PoliciesPage />} />
          <Route path="audit" element={<AuditPage />} />
          <Route path="groups" element={<Navigate to="/devices" replace />} />
          <Route path="*" element={<NotFoundPage />} />
        </Route>
      </Routes>
    </UsbRegistryProvider>
  );
}

/** The application root. */
export function App() {
  return (
    <BrowserRouter>
      <ToastProvider>
        <AuthProvider>
          <AppRoutes />
        </AuthProvider>
      </ToastProvider>
    </BrowserRouter>
  );
}

/** Re-exported so route guards can redirect to the dashboard. */
export { Navigate };
