"use client";

import { useEffect } from "react";

interface ErrorBoundaryProps {
  error: Error & { digest?: string };
  reset: () => void;
}

export default function GlobalError({ error, reset }: ErrorBoundaryProps) {
  useEffect(() => {
    console.error("VulFinder UI error boundary:", error);
  }, [error]);

  return (
    <div
      role="alert"
      className="rounded-[var(--vf-radius-lg)] border border-rose-500/30 bg-[var(--vf-surface)] p-6"
    >
      <h1 className="text-lg font-semibold text-rose-300">Something went wrong</h1>
      <p className="mt-2 text-sm text-[var(--vf-text-secondary)]">
        An unexpected error occurred while rendering this view.
      </p>
      {error.digest ? (
        <p className="mt-2 font-mono text-xs text-[var(--vf-text-muted)]">Digest: {error.digest}</p>
      ) : null}
      <button
        type="button"
        onClick={reset}
        className="mt-4 rounded-[var(--vf-radius-sm)] bg-[var(--vf-accent)] px-4 py-2 text-sm font-medium text-slate-950 transition hover:bg-[var(--vf-accent-hover)]"
      >
        Try again
      </button>
    </div>
  );
}
