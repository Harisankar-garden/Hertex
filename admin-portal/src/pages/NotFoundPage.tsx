import { FileQuestion, Home } from 'lucide-react';
import { Link } from 'react-router-dom';

/** The fallback route shown for an unknown URL. */
export function NotFoundPage() {
  return (
    <div className="flex min-h-[60vh] flex-col items-center justify-center text-center">
      <div className="mb-5 flex h-14 w-14 items-center justify-center rounded-2xl bg-surface-100 text-surface-400 dark:bg-surface-800">
        <FileQuestion className="h-7 w-7" />
      </div>
      <h1 className="text-2xl font-bold text-surface-900 dark:text-surface-50">Page not found</h1>
      <p className="mt-2 max-w-md text-sm text-surface-500 dark:text-surface-400">
        The page you requested does not exist or has been moved.
      </p>
      <Link to="/" className="btn-primary mt-6">
        <Home className="h-4 w-4" />
        Back to dashboard
      </Link>
    </div>
  );
}
