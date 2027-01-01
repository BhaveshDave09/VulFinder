export default function Loading() {
  return (
    <div className="space-y-4" role="status" aria-live="polite" aria-label="Loading VulFinder">
      <div className="h-8 w-64 animate-pulse rounded bg-[var(--vf-surface-elevated)]" />
      <div className="grid gap-4 md:grid-cols-2">
        <div className="h-32 animate-pulse rounded-[var(--vf-radius-lg)] border border-[var(--vf-border)] bg-[var(--vf-surface)]" />
        <div className="h-32 animate-pulse rounded-[var(--vf-radius-lg)] border border-[var(--vf-border)] bg-[var(--vf-surface)]" />
      </div>
    </div>
  );
}
