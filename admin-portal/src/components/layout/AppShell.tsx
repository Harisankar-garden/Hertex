import type { ReactNode } from 'react';
import { Outlet } from 'react-router-dom';

import { TopNav } from './TopNav';

/**
 * The application chrome.
 *
 * The viewport is locked: a 56px top bar, then one scrollable canvas. Because
 * the shell is a flex column with `overflow-hidden`, nothing can ever slide
 * under the navigation bar or be clipped by it.
 *
 * `min-h-0` on the scroll container is what keeps the layout stable on short
 * screens: without it the flex item keeps its content height, the parent
 * clips it and the page can no longer be scrolled to the bottom.
 */
export function AppShell() {
  return (
    <div className="app-shell flex w-full flex-col overflow-hidden bg-[#09090B] text-[#FAFAFA]">
      <TopNav />

      <main className="scrollbar-thin min-h-0 flex-1 overflow-y-auto overflow-x-hidden">
        <div className="mx-auto w-full max-w-[1440px] px-4 py-5 sm:px-6 sm:py-6 lg:px-8 lg:py-8">
          <Outlet />
        </div>
      </main>
    </div>
  );
}

/** A full-page error boundary fallback. */
export function RouteError({ children }: { children: ReactNode }) {
  return <>{children}</>;
}
