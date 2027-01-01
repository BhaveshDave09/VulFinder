import type { ReactNode } from "react";
import { env } from "@/lib/env";
import { StatusBadge } from "./ui/status-badge";

interface AppShellProps {
  children: ReactNode;
}

export function AppShell({ children }: AppShellProps) {
  return (
    <div className="min-h-screen bg-[var(--vf-bg)] text-[var(--vf-text-primary)]">
      <header className="border-b border-[var(--vf-border)] bg-[var(--vf-surface)]/80 backdrop-blur">
        <div className="mx-auto flex max-w-5xl items-center justify-between px-6 py-4">
          <div className="flex items-center gap-3">
            <span className="h-2.5 w-2.5 rounded-full bg-[var(--vf-accent)]" aria-hidden="true" />
            <span className="text-lg font-semibold tracking-tight">{env.appName}</span>
            <StatusBadge label="Phase 2 Scaffold" tone="accent" />
          </div>
          <span className="font-mono text-xs text-[var(--vf-text-muted)]">v0.1.0</span>
        </div>
      </header>
      <main className="mx-auto max-w-5xl px-6 py-10">{children}</main>
    </div>
  );
}
